//! DynamoDB and DynamoDB Streams JSON 1.0 handlers.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use serde_json::Value;

use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::{AuthorizationError, AuthorizationRequest};
use locallycloud_core::integration::dynamodb::{
    table_operation_resource, REPLICATION_SERVICE_PRINCIPAL,
};
use locallycloud_core::integration::request_context::verified_request_context;
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use locallycloud_state::StateDb;

use crate::error::DdbError;
use crate::leading_keys::{self, PartitionKeys};
use crate::ops::{self, Ctx};
use crate::partiql;
use crate::store::TableStore;
use crate::streams;

pub(crate) const TARGET_PREFIX: &str = "DynamoDB_20120810";
pub(crate) const STREAMS_TARGET_PREFIX: &str = "DynamoDBStreams_20120810";

// Notify after mutations finish or are cancelled, including error paths.
struct MaintenanceWake<'a>(&'a tokio::sync::Notify);

impl Drop for MaintenanceWake<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

/// The natively-implemented DynamoDB service.
pub struct DynamoHandler {
    store: Arc<TableStore>,
    registry: Weak<ServiceRegistry>,
    reaper_started: AtomicBool,
}

/// DynamoDB Streams uses a separate target prefix while sharing the same table store.
pub struct StreamsHandler {
    store: Arc<TableStore>,
    registry: Weak<ServiceRegistry>,
}

impl Default for DynamoHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl DynamoHandler {
    pub fn new() -> Self {
        Self::with_store(Arc::new(TableStore::new()), Weak::new())
    }

    fn with_store(store: Arc<TableStore>, registry: Weak<ServiceRegistry>) -> Self {
        DynamoHandler {
            store,
            registry,
            reaper_started: AtomicBool::new(false),
        }
    }

    /// Return a Streams handler over the same in-memory state (used by direct integration tests).
    pub fn streams_handler(&self) -> StreamsHandler {
        StreamsHandler {
            store: self.store.clone(),
            registry: self.registry.clone(),
        }
    }

    fn ensure_reaper(&self) {
        if self
            .reaper_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let store = Arc::downgrade(&self.store);
        let changed = self.store.maintenance_changed.clone();
        let registry = self.registry.clone();
        tokio::spawn(async move {
            let mut last_run = tokio::time::Instant::now();
            loop {
                let notified = changed.notified();
                tokio::pin!(notified);
                // Register before checking the weak store so shutdown cannot lose its wakeup.
                notified.as_mut().enable();
                let Some(current) = store.upgrade() else {
                    break;
                };
                let deadline = current.maintenance_deadline(last_run);
                drop(current);
                match deadline {
                    Some(deadline) => {
                        tokio::select! {
                            _ = &mut notified => continue,
                            _ = tokio::time::sleep_until(deadline) => {}
                        }
                    }
                    None => {
                        notified.await;
                        continue;
                    }
                }
                let Some(current) = store.upgrade() else {
                    break;
                };
                ops::run_maintenance(&current, &registry).await;
                last_run = tokio::time::Instant::now();
            }
        });
    }

    async fn dispatch(
        &self,
        request: &ServiceRequest,
        op: &str,
        ctx: &Ctx<'_>,
        body: &Value,
    ) -> Result<Value, DdbError> {
        match op {
            "CreateTable" if body.get("GlobalTableSourceArn").is_some() => {
                crate::global_tables::create_replica(ctx, &self.registry, request, body).await
            }
            "CreateTable" => ops::create_table(ctx, body).await,
            "DescribeTable" => ops::describe_table(ctx, body).await,
            "UpdateTable" => {
                match crate::global_tables::update(ctx, &self.registry, request, body).await? {
                    Some(response) => Ok(response),
                    None => {
                        ops::update_table_with_replication_role(
                            ctx,
                            body,
                            self.ensure_replication_role(request),
                            Some(crate::native_encryption::ReplicaKeyProvisioner {
                                store: &self.store,
                                registry: &self.registry,
                                request,
                            }),
                        )
                        .await
                    }
                }
            }
            "PutResourcePolicy" | "GetResourcePolicy" | "DeleteResourcePolicy" => {
                crate::resource_policy::dispatch(&self.registry, request, ctx, op, body).await
            }
            "DeleteTable" => ops::delete_table(ctx, body).await,
            "ListTables" => ops::list_tables(ctx, body).await,
            "PutItem" => ops::put_item(ctx, body).await,
            "GetItem" => ops::get_item(ctx, body).await,
            "DeleteItem" => ops::delete_item(ctx, body).await,
            "UpdateItem" => ops::update_item(ctx, body).await,
            "Query" => ops::query(ctx, body).await,
            "Scan" => ops::scan(ctx, body).await,
            "BatchWriteItem" => ops::batch_write_item(ctx, body).await,
            "BatchGetItem" => ops::batch_get_item(ctx, body).await,
            "TransactWriteItems" => ops::transact_write_items(ctx, body).await,
            "TransactGetItems" => ops::transact_get_items(ctx, body).await,
            "DescribeTimeToLive" => ops::describe_time_to_live(ctx, body).await,
            "UpdateTimeToLive" => ops::update_time_to_live(ctx, body).await,
            "DescribeContinuousBackups" => ops::describe_continuous_backups(ctx, body).await,
            "UpdateContinuousBackups" => ops::update_continuous_backups(ctx, body).await,
            "ListTagsOfResource" => ops::list_tags_of_resource(ctx, body).await,
            "TagResource" => ops::tag_resource(ctx, body).await,
            "UntagResource" => ops::untag_resource(ctx, body).await,
            "EnableKinesisStreamingDestination" => {
                ops::enable_kinesis_streaming_destination(ctx, body).await
            }
            "DisableKinesisStreamingDestination" => {
                ops::disable_kinesis_streaming_destination(ctx, body).await
            }
            "DescribeKinesisStreamingDestination" => {
                ops::describe_kinesis_streaming_destination(ctx, body).await
            }
            "ExportTableToPointInTime" => ops::export_table_to_point_in_time(ctx, body).await,
            "DescribeExport" => ops::describe_export(ctx, body).await,
            "ListExports" => ops::list_exports(ctx, body).await,
            "ExecuteStatement" => partiql::execute_statement(ctx, body).await,
            "ExecuteTransaction" => partiql::execute_transaction(ctx, body).await,
            "BatchExecuteStatement" => partiql::batch_execute_statement(ctx, body).await,
            other => Err(DdbError::UnknownOperation(format!(
                "unsupported operation {other}"
            ))),
        }
    }

    async fn ensure_replication_role(&self, request: &ServiceRequest) -> Result<(), DdbError> {
        let Some(evaluator) = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
        else {
            return Ok(());
        };
        let caller = AuthorizationRequest {
            request_identity: crate::resource_policy::caller(request),
            delegated_identity: crate::resource_policy::delegated(request),
            source_service: "dynamodb".into(),
            action: "iam:CreateServiceLinkedRole".into(),
            resource: "*".into(),
            context: verified_request_context(request),
        };
        tokio::task::spawn_blocking(move || {
            evaluator.ensure_service_linked_role(caller, REPLICATION_SERVICE_PRINCIPAL)
        })
        .await
        .map_err(|_| DdbError::Internal("DynamoDB replication role is unavailable".into()))?
        .map_err(|error| match error {
            AuthorizationError::Denied => DdbError::AccessDenied(
                "Not authorized to create the DynamoDB replication service-linked role".into(),
            ),
            AuthorizationError::Unavailable
            | AuthorizationError::InvalidRequest
            | AuthorizationError::Internal => {
                DdbError::Internal("DynamoDB replication role is unavailable".into())
            }
        })
    }
}

pub(crate) fn operation(request: &ServiceRequest, prefix: &str) -> Option<String> {
    let target = request.headers.get("x-amz-target")?.to_str().ok()?;
    let op = target.strip_prefix(prefix)?.strip_prefix('.')?;
    (!op.is_empty() && !op.contains('.')).then(|| op.to_string())
}

pub(crate) fn parse_body(request: &ServiceRequest) -> Result<Value, DdbError> {
    let body = if request.body.is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_slice(&request.body)
            .map_err(|e| DdbError::Validation(format!("invalid JSON body: {e}")))?
    };
    if !body.is_object() {
        return Err(DdbError::Validation(
            "request body must be a JSON object".into(),
        ));
    }
    Ok(body)
}

fn context<'a>(store: &'a TableStore, request: &'a ServiceRequest) -> Ctx<'a> {
    Ctx {
        store,
        region: &request.region,
        account: &request.account_id,
    }
}

fn resource_arn_prefix(request: &ServiceRequest) -> String {
    format!(
        "arn:aws:dynamodb:{}:{}:",
        request.region, request.account_id
    )
}

fn resolve_query_table(
    request: &ServiceRequest,
    op: &str,
    body: &mut Value,
) -> Result<(), DdbError> {
    if op != "Query" {
        return Ok(());
    }
    let Some(Value::String(table)) = body.get_mut("TableName") else {
        return Ok(());
    };
    if !table.starts_with("arn:") {
        return Ok(());
    }
    let scope = resource_arn_prefix(request);
    let resource = table.strip_prefix(&scope).ok_or_else(|| {
        DdbError::UnsupportedOperation(
            "Cross-account or cross-Region resource access is not supported".into(),
        )
    })?;
    let name = resource
        .strip_prefix("table/")
        .ok_or_else(|| DdbError::Validation("TableName must identify a table".into()))?;
    crate::store::validate_table_name(name)?;
    *table = name.to_owned();
    Ok(())
}

pub(crate) async fn authorize(
    registry: &Weak<ServiceRegistry>,
    keys: &dyn PartitionKeys,
    request: &ServiceRequest,
    op: &str,
    body: &Value,
) -> Result<(), DdbError> {
    let scope = resource_arn_prefix(request);
    for (_, resource) in authorization_targets(op, body)? {
        if resource.starts_with("arn:") && !resource.starts_with(&scope) {
            return Err(DdbError::UnsupportedOperation(
                "Cross-account or cross-Region resource access is not supported".into(),
            ));
        }
    }
    let registry = registry.upgrade();
    let evaluator = registry
        .as_ref()
        .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")));
    let strict = evaluator
        .as_ref()
        .is_some_and(|evaluator| evaluator.strict_sigv4_required());
    let access_key = crate::resource_policy::caller(request).access_key_id;
    let delegated_identity = crate::resource_policy::delegated(request);
    crate::ops::check_entry_limits(op, body)?;
    let parsed = partiql::prepare_authorization(op, body)?;
    let mut targets = match &parsed {
        Some(parsed) => parsed.targets(),
        None => authorization_targets(op, body)?,
    };
    if op == "DeleteTable" {
        if let Some((_, table)) = targets.first() {
            if keys.global_member(request, table).await? {
                targets.push(("DeleteTableReplica".into(), table.clone()));
            }
        }
    }
    if op == "UpdateTable"
        && body
            .get("ReplicaUpdates")
            .and_then(Value::as_array)
            .is_some_and(|updates| {
                updates
                    .iter()
                    .any(|update| update.get("Disassociate").is_some())
            })
    {
        if let Some((_, table)) = targets.first() {
            targets.push(("DisassociateTableReplica".into(), table.clone()));
        }
    }
    let mut seen = std::collections::HashSet::new();
    targets.retain(|target| seen.insert(target.clone()));
    for (action, table) in targets {
        let policy = keys.resource_policy(request, &table).await?;
        if !strict && policy.is_none() {
            continue;
        }
        let evaluator = evaluator.as_ref().ok_or_else(|| {
            DdbError::AccessDenied("ResourcePolicy authorization is unavailable".into())
        })?;
        if access_key.is_none() && delegated_identity.is_none() && policy.is_none() {
            continue;
        }
        let root_recovery = action == "DeleteResourcePolicy"
            && delegated_identity.is_none()
            && evaluator
                .is_account_root(&crate::resource_policy::caller(request))
                .unwrap_or(false);
        let leading_keys =
            leading_keys::values(keys, request, op, body, &action, &table, parsed.as_ref()).await;
        let resource = if table == "*" {
            table
        } else {
            table_operation_resource(
                op,
                &table,
                body.get("IndexName").and_then(Value::as_str),
                &request.region,
                &request.account_id,
            )
        };
        let mut context = verified_request_context(request);
        if let Some(values) = leading_keys
            .as_ref()
            .ok()
            .filter(|values| !values.is_empty())
        {
            context.insert(leading_keys::CONTEXT_KEY.into(), values.clone());
        }
        let authorization = AuthorizationRequest {
            request_identity: RequestIdentity {
                account_id: request.account_id.clone(),
                access_key_id: access_key.clone(),
                arn: None,
            },
            delegated_identity: delegated_identity.clone(),
            source_service: "dynamodb".into(),
            action: format!("dynamodb:{action}"),
            resource,
            context,
        };
        let decision = match policy.as_deref().filter(|_| !root_recovery) {
            Some(policy) => evaluator.authorize_resource_policy_explained(
                authorization,
                Some(policy),
                &request.account_id,
            ),
            None => evaluator.authorize_explained(authorization),
        };
        decision.map_err(|refusal| DdbError::denied(&action, refusal))?;
        // Never run a request whose leading keys IAM could not see.
        leading_keys?;
    }
    Ok(())
}

pub(crate) fn pitr_source(body: &Value) -> Result<&str, DdbError> {
    match (body.get("SourceTableName"), body.get("SourceTableArn")) {
        (Some(source), None) | (None, Some(source)) => source
            .as_str()
            .ok_or_else(|| DdbError::Validation("PITR source must be a string".into())),
        _ => Err(DdbError::Validation(
            "Specify exactly one SourceTableName or SourceTableArn".into(),
        )),
    }
}

const TRANSACT_GET_ACTIONS: &[(&str, &str)] = &[("Get", "GetItem")];
const TRANSACT_WRITE_ACTIONS: &[(&str, &str)] = &[
    ("Put", "PutItem"),
    ("Update", "UpdateItem"),
    ("Delete", "DeleteItem"),
    ("ConditionCheck", "ConditionCheckItem"),
];

/// One `TransactItems` entry: its request member and the IAM action it needs.
pub(crate) fn transact_entry<'a>(
    op: &str,
    item: &'a Value,
) -> Result<(&'a Value, &'static str), DdbError> {
    let actions = if op == "TransactGetItems" {
        TRANSACT_GET_ACTIONS
    } else {
        TRANSACT_WRITE_ACTIONS
    };
    actions
        .iter()
        .find_map(|(member, action)| item.get(*member).map(|inner| (inner, *action)))
        .ok_or_else(|| DdbError::Validation("invalid transaction action".into()))
}

const RESTORE_DATA_ACTIONS: &[&str] = &[
    "BatchWriteItem",
    "DeleteItem",
    "GetItem",
    "PutItem",
    "Query",
    "Scan",
    "UpdateItem",
];

/// Resource targets shared by authorization and optional storage routing.
pub fn authorization_targets(op: &str, body: &Value) -> Result<Vec<(String, String)>, DdbError> {
    let mut targets = Vec::new();
    match op {
        "ListBackups" => targets.push((op.into(), "*".into())),
        "DescribeBackup" | "DeleteBackup" => {
            let arn = body
                .get("BackupArn")
                .and_then(Value::as_str)
                .ok_or_else(|| DdbError::Validation("BackupArn is required".into()))?;
            targets.push((op.into(), arn.into()));
        }
        "RestoreTableFromBackup" => {
            let backup = body
                .get("BackupArn")
                .and_then(Value::as_str)
                .ok_or_else(|| DdbError::Validation("BackupArn is required".into()))?;
            let target = body
                .get("TargetTableName")
                .and_then(Value::as_str)
                .ok_or_else(|| DdbError::Validation("TargetTableName is required".into()))?;
            targets.push((op.into(), backup.into()));
            targets.push((op.into(), target.into()));
            for action in RESTORE_DATA_ACTIONS {
                targets.push(((*action).into(), target.into()));
            }
        }
        "TagResource" | "UntagResource" | "ListTagsOfResource" => {
            let arn = body
                .get("ResourceArn")
                .and_then(Value::as_str)
                .ok_or_else(|| DdbError::Validation("ResourceArn is required".into()))?;
            targets.push((op.into(), arn.into()));
        }
        "RestoreTableToPointInTime" => {
            let source = pitr_source(body)?;
            let target = body
                .get("TargetTableName")
                .and_then(Value::as_str)
                .ok_or_else(|| DdbError::Validation("TargetTableName is required".into()))?;
            targets.push((op.into(), source.into()));
            for action in RESTORE_DATA_ACTIONS {
                targets.push(((*action).into(), target.into()));
            }
        }
        "BatchGetItem" | "BatchWriteItem" => {
            let items = body
                .get("RequestItems")
                .and_then(Value::as_object)
                .ok_or_else(|| DdbError::Validation("RequestItems is required".into()))?;
            targets.extend(items.keys().map(|table| (op.to_string(), table.clone())));
        }
        "TransactGetItems" | "TransactWriteItems" => {
            let items = body
                .get("TransactItems")
                .and_then(Value::as_array)
                .ok_or_else(|| DdbError::Validation("TransactItems is required".into()))?;
            for item in items {
                let (inner, action) = transact_entry(op, item)?;
                let table = inner
                    .get("TableName")
                    .and_then(Value::as_str)
                    .ok_or_else(|| DdbError::Validation("TableName is required".into()))?;
                targets.push((action.into(), table.into()));
            }
        }
        "ExecuteStatement" | "ExecuteTransaction" | "BatchExecuteStatement" => {
            targets = partiql::authorization_targets(op, body)?;
        }
        _ => {
            let table = body
                .get("TableName")
                .or_else(|| body.get("ResourceArn"))
                .or_else(|| body.get("TableArn"))
                .or_else(|| body.get("StreamArn"))
                .and_then(Value::as_str)
                .unwrap_or("*");
            targets.push((op.into(), table.into()));
        }
    }
    Ok(targets)
}

#[async_trait]
impl NativeHandler for DynamoHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        Ok(self
            .store
            .all_tables()
            .into_iter()
            .filter(|(owner, _, _)| owner == account)
            .map(|(_, region, _)| region)
            .collect())
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        self.ensure_reaper();
        let op = match operation(&request, TARGET_PREFIX) {
            Some(op) => op,
            None => {
                return DdbError::UnknownOperation(
                    "invalid or missing DynamoDB X-Amz-Target".into(),
                )
                .into_response(&request.request_id, None)
            }
        };
        let mut body = match parse_body(&request) {
            Ok(body) => body,
            Err(err) => return err.into_response(&request.request_id, Some(op.as_str())),
        };
        if let Err(error) = resolve_query_table(&request, &op, &mut body) {
            return error.into_response(&request.request_id, Some(op.as_str()));
        }
        if let Err(error) =
            authorize(&self.registry, self.store.as_ref(), &request, &op, &body).await
        {
            return error.into_response(&request.request_id, Some(op.as_str()));
        }
        if op == "CreateTable" {
            if let Err(error) = crate::resource_policy::create_document(&self.registry, &body) {
                return error.into_response(&request.request_id, Some(op.as_str()));
            }
        }
        let mut prepared = match crate::native_encryption::prepare(
            &self.store,
            &self.registry,
            &request,
            &op,
            &mut body,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(error) => return error.into_response(&request.request_id, Some(op.as_str())),
        };
        let gate = self.store.operation_gate.clone().lock_owned().await;
        if let Err(error) = prepared.validate(&self.store, &request) {
            return error.into_response(&request.request_id, Some(op.as_str()));
        }
        let gate = if self.store.has_uncommitted() {
            match self.store.persist_locked(gate).await {
                Ok(gate) => gate,
                Err(err) => return err.into_response(&request.request_id, Some(op.as_str())),
            }
        } else {
            gate
        };
        if let Err(error) =
            authorize(&self.registry, self.store.as_ref(), &request, &op, &body).await
        {
            return error.into_response(&request.request_id, Some(op.as_str()));
        }
        let read_only = matches!(
            op.as_str(),
            "DescribeTable"
                | "GetResourcePolicy"
                | "ListTables"
                | "GetItem"
                | "Query"
                | "Scan"
                | "BatchGetItem"
                | "TransactGetItems"
                | "DescribeTimeToLive"
                | "DescribeContinuousBackups"
                | "ListTagsOfResource"
                | "DescribeKinesisStreamingDestination"
                | "DescribeExport"
                | "ListExports"
        );
        let _maintenance_wake = if read_only {
            None
        } else {
            Some(MaintenanceWake(&self.store.maintenance_changed))
        };
        let may_mutate = !read_only;
        if may_mutate {
            self.store.mark_uncommitted();
        }
        let mut result = match (prepared.create.take(), prepared.restore.take()) {
            (Some(data), _) => {
                let name = data.def.name.clone();
                match self
                    .store
                    .create(&request.account_id, &request.region, data)
                {
                    Ok(()) => ops::describe_table(
                        &context(&self.store, &request),
                        &serde_json::json!({"TableName":name}),
                    )
                    .await
                    .map(|value| serde_json::json!({"TableDescription":value["Table"]})),
                    Err(error) => Err(error),
                }
            }
            (None, Some((point, keys))) => {
                ops::restore_table_to_point_in_time(&context(&self.store, &request), point, keys)
                    .await
            }
            (None, None) => {
                self.dispatch(&request, &op, &context(&self.store, &request), &body)
                    .await
            }
        };
        if let Ok(value) = &mut result {
            crate::native_encryption::describe(&self.store, &self.registry, &request, &op, value)
                .await;
        }
        if !read_only || self.store.has_dirty_items().await {
            if let Err(err) = self.store.persist_locked(gate).await {
                return err.into_response(&request.request_id, Some(op.as_str()));
            }
        } else if may_mutate {
            self.store.clear_uncommitted();
        }
        match result {
            Ok(value) => json_response(value),
            Err(err) => err.into_response(&request.request_id, Some(op.as_str())),
        }
    }
}

#[async_trait]
impl NativeHandler for StreamsHandler {
    async fn handle(&self, request: ServiceRequest) -> Response {
        let op = match operation(&request, STREAMS_TARGET_PREFIX) {
            Some(op) => op,
            None => {
                return DdbError::UnknownOperation(
                    "invalid or missing DynamoDB Streams X-Amz-Target".into(),
                )
                .into_response(&request.request_id, None)
            }
        };
        let body = match parse_body(&request) {
            Ok(body) => body,
            Err(err) => return err.into_response(&request.request_id, Some(op.as_str())),
        };
        let authorization_body = match op.as_str() {
            "GetRecords" => {
                let iterator = body
                    .get("ShardIterator")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match streams::decode_iterator(iterator) {
                    Ok((arn, _)) => serde_json::json!({"StreamArn":arn}),
                    Err(error) => {
                        return error.into_response(&request.request_id, Some(op.as_str()))
                    }
                }
            }
            "DescribeStream" | "GetShardIterator" => {
                serde_json::json!({"StreamArn":body.get("StreamArn")})
            }
            _ => body.clone(),
        };
        let stream = match authorization_body.get("StreamArn").and_then(Value::as_str) {
            Some(arn) => {
                match streams::validate_stream_scope(&request.account_id, &request.region, arn) {
                    Ok(name) => Some((name, arn)),
                    Err(error) => {
                        return error.into_response(&request.request_id, Some(op.as_str()))
                    }
                }
            }
            None => None,
        };
        if let Err(error) = authorize(
            &self.registry,
            self.store.as_ref(),
            &request,
            &op,
            &authorization_body,
        )
        .await
        {
            return error.into_response(&request.request_id, Some(op.as_str()));
        }
        let prepared = if let Some((name, arn)) = stream {
            match crate::native_encryption::prepare_stream(
                &self.store,
                &self.registry,
                &request,
                name,
                arn,
            )
            .await
            {
                Ok(prepared) => Some(prepared),
                Err(error) => return error.into_response(&request.request_id, Some(op.as_str())),
            }
        } else {
            None
        };
        let gate = self.store.operation_gate.clone().lock_owned().await;
        let recheck_permissions = if let Some((prepared, used_kms)) = prepared {
            if let Err(error) = prepared.validate(&self.store, &request) {
                return error.into_response(&request.request_id, Some(op.as_str()));
            }
            used_kms
        } else {
            false
        };
        let gate = if self.store.has_uncommitted() {
            match self.store.persist_locked(gate).await {
                Ok(gate) => gate,
                Err(err) => return err.into_response(&request.request_id, Some(op.as_str())),
            }
        } else {
            gate
        };
        let _gate = gate;
        if recheck_permissions {
            if let Err(error) = authorize(
                &self.registry,
                self.store.as_ref(),
                &request,
                &op,
                &authorization_body,
            )
            .await
            {
                return error.into_response(&request.request_id, Some(op.as_str()));
            }
        }
        let ctx = context(&self.store, &request);
        let result = match op.as_str() {
            "ListStreams" => streams::list_streams(&ctx, &body).await,
            "DescribeStream" => streams::describe_stream(&ctx, &body).await,
            "GetShardIterator" => streams::get_shard_iterator(&ctx, &body).await,
            "GetRecords" => streams::get_records(&ctx, &body).await,
            other => Err(DdbError::UnknownOperation(format!(
                "unsupported operation {other}"
            ))),
        };
        match result {
            Ok(value) => json_response(value),
            Err(err) => err.into_response(&request.request_id, Some(op.as_str())),
        }
    }
}

fn json_response(value: Value) -> Response {
    http::Response::builder()
        .status(200)
        .header("content-type", "application/x-amz-json-1.0")
        .body(Body::from(value.to_string()))
        .expect("json 1.0 response is always valid")
}

/// Register DynamoDB and DynamoDB Streams as separate Native JSON 1.0 services.
pub fn register(registry: &Arc<ServiceRegistry>) {
    register_store(registry, Arc::new(TableStore::new()));
}

pub fn register_with_config(
    registry: &Arc<ServiceRegistry>,
    config: crate::DynamoDbConfig,
) -> Result<(), DdbError> {
    register_store(registry, Arc::new(TableStore::with_config(config)?));
    Ok(())
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
) -> Result<(), DdbError> {
    register_with_state_and_config(registry, state, crate::DynamoDbConfig::default())
}

pub fn register_with_state_and_config(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
    config: crate::DynamoDbConfig,
) -> Result<(), DdbError> {
    register_store(
        registry,
        Arc::new(TableStore::with_state_and_config(state, config)?),
    );
    Ok(())
}

fn register_store(registry: &Arc<ServiceRegistry>, store: Arc<TableStore>) {
    let registry_ref = Arc::downgrade(registry);
    registry.register_native(
        ServiceName::new("dynamodb"),
        ServiceMetadata::new(AwsProtocol::Json10, Some(TARGET_PREFIX)),
        Arc::new(DynamoHandler::with_store(
            store.clone(),
            registry_ref.clone(),
        )),
    );
    registry.register_native_with_dynamodb_streams_api(
        ServiceName::new("streams.dynamodb"),
        ServiceMetadata::new(AwsProtocol::Json10, Some(STREAMS_TARGET_PREFIX)),
        Arc::new(StreamsHandler {
            store: store.clone(),
            registry: registry_ref,
        }),
        Arc::new(streams::NativeStreamsApi { store }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue, Method};
    use std::sync::Mutex;
    use std::time::Duration;

    #[derive(Default)]
    struct KinesisRecorder {
        requests: Mutex<Vec<ServiceRequest>>,
    }

    #[async_trait]
    impl NativeHandler for KinesisRecorder {
        async fn handle(&self, request: ServiceRequest) -> Response {
            self.requests.lock().unwrap().push(request);
            http::Response::builder()
                .status(200)
                .body(Body::from(r#"{"SequenceNumber":"1","ShardId":"shard-0"}"#))
                .unwrap()
        }
    }

    fn request_with_prefix(prefix: &str, op: &str, body: &str) -> ServiceRequest {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("{prefix}.{op}")).unwrap(),
        );
        ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers,
            body: Bytes::copy_from_slice(body.as_bytes()),
            region: "us-east-1".to_string(),
            account_id: "000000000000".to_string(),
            request_id: "rid".to_string(),
        }
    }

    fn request(op: &str, body: &str) -> ServiceRequest {
        request_with_prefix(TARGET_PREFIX, op, body)
    }

    async fn call(h: &DynamoHandler, op: &str, body: &str) -> Response {
        h.handle(request(op, body)).await
    }

    #[tokio::test]
    async fn table_and_item_lifecycle() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        assert_eq!(call(&h, "CreateTable", create).await.status(), 200);

        let put = r#"{"TableName":"tbl","Item":{"id":{"S":"a"},"n":{"N":"1"}}}"#;
        assert_eq!(call(&h, "PutItem", put).await.status(), 200);

        let get = r#"{"TableName":"tbl","Key":{"id":{"S":"a"}}}"#;
        let resp = call(&h, "GetItem", get).await;
        assert_eq!(resp.status(), 200);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["Item"]["n"]["N"], "1");
    }

    #[tokio::test]
    async fn acknowledged_api_writes_survive_restart() {
        let root = std::env::temp_dir().join(format!(
            "locallycloud-ddb-api-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let h = DynamoHandler::with_store(
            Arc::new(TableStore::with_state(state.clone()).unwrap()),
            Weak::new(),
        );
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST","StreamSpecification":{"StreamEnabled":true,"StreamViewType":"NEW_AND_OLD_IMAGES"}}"#;
        assert_eq!(call(&h, "CreateTable", create).await.status(), 200);
        assert_eq!(
            call(
                &h,
                "PutItem",
                r#"{"TableName":"tbl","Item":{"id":{"S":"a"},"n":{"N":"1"}}}"#
            )
            .await
            .status(),
            200
        );
        let transaction = r#"{"ClientRequestToken":"restart-token","TransactItems":[{"Put":{"TableName":"tbl","Item":{"id":{"S":"b"}}}}]}"#;
        assert_eq!(
            call(&h, "TransactWriteItems", transaction).await.status(),
            200
        );
        drop(h);
        let h = DynamoHandler::with_store(
            Arc::new(TableStore::with_state(state).unwrap()),
            Weak::new(),
        );
        let (status, body) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"tbl","Key":{"id":{"S":"a"}}}"#,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["Item"]["n"]["N"], "1");
        assert_eq!(
            call(&h, "TransactWriteItems", transaction).await.status(),
            200
        );
        let table = h.store.get("000000000000", "us-east-1", "tbl").unwrap();
        assert_eq!(table.read().await.stream_seq, 2);
        drop(h);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn unchanged_reads_do_not_require_the_sqlite_writer() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../compatibility-tests/.work")
            .join(format!("ddb-unchanged-reads-{}", uuid::Uuid::new_v4()));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let h = DynamoHandler::with_store(
            Arc::new(TableStore::with_state(state.clone()).unwrap()),
            Weak::new(),
        );
        h.reaper_started.store(true, Ordering::Release);
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        assert_eq!(call(&h, "CreateTable", create).await.status(), 200);
        assert_eq!(
            call(
                &h,
                "PutItem",
                r#"{"TableName":"tbl","Item":{"id":{"S":"a"}}}"#
            )
            .await
            .status(),
            200
        );

        let mut competing_writer = state.connection().unwrap();
        let transaction = competing_writer
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        for (operation, body) in [
            ("GetItem", r#"{"TableName":"tbl","Key":{"id":{"S":"a"}}}"#),
            (
                "Query",
                r#"{"TableName":"tbl","KeyConditionExpression":"id = :id","ExpressionAttributeValues":{":id":{"S":"a"}}}"#,
            ),
            ("Scan", r#"{"TableName":"tbl"}"#),
        ] {
            let (status, body) = call_json(&h, operation, body).await;
            assert_eq!(status, 200, "{operation}: {body}");
            let item = if operation == "GetItem" {
                &body["Item"]
            } else {
                &body["Items"][0]
            };
            assert_eq!(item["id"]["S"], "a", "{operation}: {body}");
            assert!(!h.store.has_uncommitted(), "{operation}");
        }
        transaction.rollback().unwrap();
        drop(competing_writer);
        drop(h);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn sqlite_writer_wait_keeps_runtime_live_and_cancelled_commit_exclusive() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-state")
            .join(format!("ddb-writer-{}", uuid::Uuid::new_v4()));
        let db = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let h = Arc::new(DynamoHandler::with_store(
            Arc::new(TableStore::with_state(db.clone()).unwrap()),
            Weak::new(),
        ));
        h.reaper_started.store(true, Ordering::Release);
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        assert_eq!(call(&h, "CreateTable", create).await.status(), 200);
        let (ready_send, ready_receive) = tokio::sync::oneshot::channel();
        let (release_send, release_receive) = std::sync::mpsc::channel();
        let writer_db = db.clone();
        let writer = std::thread::spawn(move || {
            let mut connection = writer_db.connection().unwrap();
            let transaction = connection
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .unwrap();
            ready_send.send(()).unwrap();
            // The fallback also makes a regression fail instead of hanging the test runtime.
            let _ = release_receive.recv_timeout(Duration::from_secs(3));
            transaction.commit().unwrap();
        });
        ready_receive.await.unwrap();
        let put_handler = h.clone();
        let put = tokio::spawn(async move {
            call(
                &put_handler,
                "PutItem",
                r#"{"TableName":"tbl","Item":{"id":{"S":"cancelled"}}}"#,
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !put.is_finished(),
            "the timer must run while SQLite still waits"
        );
        assert!(h.store.has_uncommitted());
        put.abort();
        assert!(put.await.unwrap_err().is_cancelled());
        let reader = h.clone();
        let read = tokio::spawn(async move {
            call_json(
                &reader,
                "GetItem",
                r#"{"TableName":"tbl","Key":{"id":{"S":"cancelled"}}}"#,
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !read.is_finished(),
            "cancelled callers must not release the commit gate"
        );
        release_send.send(()).unwrap();
        tokio::task::spawn_blocking(move || writer.join().unwrap())
            .await
            .unwrap();
        let (status, item) = tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(item["Item"]["id"]["S"], "cancelled");
        assert!(!h.store.has_uncommitted());
        drop(h);
        let restored = DynamoHandler::with_store(
            Arc::new(TableStore::with_state(db.clone()).unwrap()),
            Weak::new(),
        );
        let (status, item) = call_json(
            &restored,
            "GetItem",
            r#"{"TableName":"tbl","Key":{"id":{"S":"cancelled"}}}"#,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(item["Item"]["id"]["S"], "cancelled");
        drop(restored);
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn cancelled_metadata_commit_is_flushed_before_read() {
        let root = std::env::temp_dir().join(format!(
            "locallycloud-ddb-poison-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let store = Arc::new(TableStore::with_state(state.clone()).unwrap());
        let h = DynamoHandler::with_store(store.clone(), Weak::new());
        // Keep this test deterministic: no maintenance task can commit the simulated cancelled write.
        h.reaper_started.store(true, Ordering::Release);
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        assert_eq!(call(&h, "CreateTable", create).await.status(), 200);
        store.mark_uncommitted();
        store
            .get("000000000000", "us-east-1", "tbl")
            .unwrap()
            .write()
            .await
            .def
            .billing_mode = "PROVISIONED".into();
        assert_eq!(
            call(
                &h,
                "GetItem",
                r#"{"TableName":"tbl","Key":{"id":{"S":"a"}}}"#
            )
            .await
            .status(),
            200
        );
        let (status, body) = call_json(&h, "DescribeTable", r#"{"TableName":"tbl"}"#).await;
        assert_eq!(status, 200);
        assert_eq!(
            body["Table"]["BillingModeSummary"]["BillingMode"],
            "PROVISIONED"
        );
        assert!(!store.has_uncommitted());
        drop(h);
        drop(store);
        let reopened = TableStore::with_state(state).unwrap();
        assert_eq!(
            reopened
                .get("000000000000", "us-east-1", "tbl")
                .unwrap()
                .read()
                .await
                .def
                .billing_mode,
            "PROVISIONED"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn rejected_metadata_update_keeps_original_definition() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        assert_eq!(call(&h, "CreateTable", create).await.status(), 200);
        let rejected = r#"{"TableName":"tbl","BillingMode":"PROVISIONED","ProvisionedThroughput":{"ReadCapacityUnits":1,"WriteCapacityUnits":1},"GlobalSecondaryIndexUpdates":[{"Delete":{"IndexName":"missing"}}]}"#;
        assert_eq!(call(&h, "UpdateTable", rejected).await.status(), 400);
        let (_, body) = call_json(&h, "DescribeTable", r#"{"TableName":"tbl"}"#).await;
        assert_eq!(
            body["Table"]["BillingModeSummary"]["BillingMode"],
            "PAY_PER_REQUEST"
        );
    }

    #[tokio::test]
    async fn get_missing_table_is_400_resource_not_found() {
        let h = DynamoHandler::new();
        let resp = call(
            &h,
            "GetItem",
            r#"{"TableName":"nope","Key":{"id":{"S":"a"}}}"#,
        )
        .await;
        assert_eq!(resp.status(), 400);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v["__type"]
            .as_str()
            .unwrap()
            .contains("ResourceNotFoundException"));
    }

    #[tokio::test]
    async fn conditional_put_fails_when_exists() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        call(&h, "CreateTable", create).await;
        let put = r#"{"TableName":"tbl","Item":{"id":{"S":"a"}}}"#;
        call(&h, "PutItem", put).await;
        let cond = r#"{"TableName":"tbl","Item":{"id":{"S":"a"}},"ConditionExpression":"attribute_not_exists(id)"}"#;
        let resp = call(&h, "PutItem", cond).await;
        assert_eq!(resp.status(), 400);
    }

    #[tokio::test]
    async fn unknown_operation_is_400() {
        let h = DynamoHandler::new();
        assert_eq!(call(&h, "Frobnicate", "{}").await.status(), 400);
    }

    async fn call_json(h: &DynamoHandler, op: &str, body: &str) -> (u16, Value) {
        let resp = if matches!(
            op,
            "ListStreams" | "DescribeStream" | "GetShardIterator" | "GetRecords"
        ) {
            h.streams_handler()
                .handle(request_with_prefix(STREAMS_TARGET_PREFIX, op, body))
                .await
        } else {
            call(h, op, body).await
        };
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn assert_validation(h: &DynamoHandler, operation: &str, body: Value) {
        let (status, response) = call_json(h, operation, &body.to_string()).await;
        assert_eq!(status, 400, "{operation}: {response}");
        assert_eq!(
            response["__type"], "com.amazonaws.dynamodb.v20120810#ValidationException",
            "{operation}: {response}"
        );
    }

    // Contract: https://repost.aws/knowledge-center/dynamodb-accidental-delete-protection
    #[tokio::test]
    async fn deletion_protection_survives_restart_and_preserves_table_and_items() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-state")
            .join(format!("ddb-deletion-protection-{}", uuid::Uuid::new_v4()));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let make_handler = || {
            DynamoHandler::with_store(
                Arc::new(TableStore::with_state(state.clone()).unwrap()),
                Weak::new(),
            )
        };
        let mut h = make_handler();
        let create = serde_json::json!({"TableName":"protected", "BillingMode":"PAY_PER_REQUEST",
            "AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],
            "KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"DeletionProtectionEnabled":true});
        let (status, body) = call_json(&h, "CreateTable", &create.to_string()).await;
        assert_eq!(status, 200);
        assert_eq!(body["TableDescription"]["DeletionProtectionEnabled"], true);
        assert_eq!(
            call(
                &h,
                "PutItem",
                r#"{"TableName":"protected","Item":{"id":{"S":"kept"}}}"#
            )
            .await
            .status(),
            200
        );
        for _ in 0..2 {
            let (status, body) = call_json(&h, "DeleteTable", r#"{"TableName":"protected"}"#).await;
            assert_eq!(status, 400);
            assert_eq!(
                body["__type"],
                "com.amazonaws.dynamodb.v20120810#ValidationException"
            );
            assert_eq!(body["message"], "Resource cannot be deleted as it is currently protected against deletion. Disable deletion protection first.");
            let (status, body) =
                call_json(&h, "DescribeTable", r#"{"TableName":"protected"}"#).await;
            assert_eq!(status, 200);
            assert_eq!(body["Table"]["DeletionProtectionEnabled"], true);
            let (_, body) = call_json(
                &h,
                "GetItem",
                r#"{"TableName":"protected","Key":{"id":{"S":"kept"}}}"#,
            )
            .await;
            assert_eq!(body["Item"]["id"]["S"], "kept");
            drop(h);
            h = make_handler();
        }
        // An unrelated update must preserve protection.
        assert_eq!(call(&h, "UpdateTable", r#"{"TableName":"protected","WarmThroughput":{"ReadUnitsPerSecond":12000,"WriteUnitsPerSecond":4000}}"#).await.status(), 200);
        let (_, body) = call_json(&h, "DescribeTable", r#"{"TableName":"protected"}"#).await;
        assert_eq!(body["Table"]["DeletionProtectionEnabled"], true);
        let (status, body) = call_json(
            &h,
            "UpdateTable",
            r#"{"TableName":"protected","DeletionProtectionEnabled":false}"#,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["TableDescription"]["DeletionProtectionEnabled"], false);
        drop(h);
        let h = make_handler();
        let (_, body) = call_json(&h, "DescribeTable", r#"{"TableName":"protected"}"#).await;
        assert_eq!(body["Table"]["DeletionProtectionEnabled"], false);
        assert_eq!(
            call(&h, "DeleteTable", r#"{"TableName":"protected"}"#)
                .await
                .status(),
            200
        );
        assert_eq!(
            call(&h, "DescribeTable", r#"{"TableName":"protected"}"#)
                .await
                .status(),
            400
        );
        drop(h);
        drop(state);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn deletion_protection_defaults_and_invalid_values_are_atomic() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        let (_, body) = call_json(&h, "DescribeTable", r#"{"TableName":"tbl"}"#).await;
        assert_eq!(body["Table"]["DeletionProtectionEnabled"], false);
        for invalid in [
            serde_json::json!(null),
            serde_json::json!("true"),
            serde_json::json!(1),
            serde_json::json!({}),
        ] {
            assert_validation(&h, "CreateTable", serde_json::json!({"TableName":"invalid", "BillingMode":"PAY_PER_REQUEST",
                "AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],
                "KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"DeletionProtectionEnabled":invalid})).await;
            assert_eq!(
                call(&h, "DescribeTable", r#"{"TableName":"invalid"}"#)
                    .await
                    .status(),
                400
            );
            assert_validation(
                &h,
                "UpdateTable",
                serde_json::json!({"TableName":"tbl", "DeletionProtectionEnabled":invalid}),
            )
            .await;
        }
        let (status, body) = call_json(
            &h,
            "UpdateTable",
            r#"{"TableName":"tbl","DeletionProtectionEnabled":true}"#,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["TableDescription"]["DeletionProtectionEnabled"], true);
        assert_validation(&h, "UpdateTable", serde_json::json!({"TableName":"tbl","DeletionProtectionEnabled":false,"BillingMode":"invalid"})).await;
        assert_validation(&h, "DeleteTable", serde_json::json!({"TableName":"tbl"})).await;
    }

    #[tokio::test]
    async fn malformed_expression_maps_are_rejected_before_item_mutation_or_empty_reads() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        let item = serde_json::json!({"id":{"S":"a"},"payload":{"S":"original"}});
        assert_eq!(
            call_json(
                &h,
                "PutItem",
                &serde_json::json!({"TableName":"tbl","Item":item}).to_string()
            )
            .await
            .0,
            200
        );
        for names in [
            Value::Null,
            serde_json::json!([]),
            serde_json::json!(true),
            serde_json::json!({"#unused":7}),
            serde_json::json!({"#unused":null}),
        ] {
            for (operation, mut body) in [
                (
                    "PutItem",
                    serde_json::json!({"TableName":"tbl","Item":{"id":{"S":"a"}}}),
                ),
                (
                    "DeleteItem",
                    serde_json::json!({"TableName":"tbl","Key":{"id":{"S":"a"}}}),
                ),
                (
                    "UpdateItem",
                    serde_json::json!({"TableName":"tbl","Key":{"id":{"S":"a"}},"UpdateExpression":"SET payload = :v","ExpressionAttributeValues":{":v":{"S":"changed"}}}),
                ),
            ] {
                body["ExpressionAttributeNames"] = names.clone();
                assert_validation(&h, operation, body).await;
                let (_, response) = call_json(
                    &h,
                    "GetItem",
                    r#"{"TableName":"tbl","Key":{"id":{"S":"a"}}}"#,
                )
                .await;
                assert_eq!(response["Item"], item);
            }
            for (operation, mut body) in [
                (
                    "GetItem",
                    serde_json::json!({"TableName":"tbl","Key":{"id":{"S":"absent"}},"ProjectionExpression":"id"}),
                ),
                (
                    "Query",
                    serde_json::json!({"TableName":"tbl","KeyConditionExpression":"id = :id","ExpressionAttributeValues":{":id":{"S":"absent"}}}),
                ),
                (
                    "Scan",
                    serde_json::json!({"TableName":"tbl","Select":"COUNT"}),
                ),
            ] {
                body["ExpressionAttributeNames"] = names.clone();
                assert_validation(&h, operation, body).await;
            }
            assert_validation(&h, "BatchGetItem", serde_json::json!({"RequestItems":{"tbl":{"Keys":[{"id":{"S":"absent"}}],"ExpressionAttributeNames":names}}})).await;
            assert_validation(&h, "TransactGetItems", serde_json::json!({"TransactItems":[{"Get":{"TableName":"tbl","Key":{"id":{"S":"absent"}},"ExpressionAttributeNames":names}}]})).await;
            assert_validation(&h, "TransactWriteItems", serde_json::json!({"TransactItems":[{"Put":{"TableName":"tbl","Item":{"id":{"S":"a"}},"ExpressionAttributeNames":names}}]})).await;
            let (_, response) = call_json(
                &h,
                "GetItem",
                r#"{"TableName":"tbl","Key":{"id":{"S":"a"}}}"#,
            )
            .await;
            assert_eq!(response["Item"], item);
        }
        let (status, response) = call_json(&h, "UpdateItem", r##"{"TableName":"tbl","Key":{"id":{"S":"a"}},"UpdateExpression":"SET #p = :v","ExpressionAttributeNames":{"#p":"payload"},"ExpressionAttributeValues":{":v":{"S":"updated"}},"ReturnValues":"ALL_NEW"}"##).await;
        assert_eq!(status, 200);
        assert_eq!(response["Attributes"]["payload"]["S"], "updated");
        for values in [Value::Null, serde_json::json!([]), serde_json::json!(true)] {
            assert_validation(&h, "UpdateItem", serde_json::json!({"TableName":"tbl","Key":{"id":{"S":"a"}},"UpdateExpression":"REMOVE payload","ExpressionAttributeValues":values})).await;
            assert_validation(&h, "Scan", serde_json::json!({"TableName":"tbl","FilterExpression":"attribute_exists(id)","ExpressionAttributeValues":values})).await;
            let (_, response) = call_json(
                &h,
                "GetItem",
                r#"{"TableName":"tbl","Key":{"id":{"S":"a"}}}"#,
            )
            .await;
            assert_eq!(response["Item"]["payload"]["S"], "updated");
        }
    }

    #[tokio::test]
    async fn malformed_tags_do_not_create_tables_or_partially_tag_existing_tables() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        let arn = "arn:aws:dynamodb:us-east-1:000000000000:table/tbl";
        assert_eq!(
            call_json(
                &h,
                "TagResource",
                &serde_json::json!({"ResourceArn":arn,"Tags":[{"Key":"kept","Value":""}]})
                    .to_string()
            )
            .await
            .0,
            200
        );
        for tags in [
            Value::Null,
            serde_json::json!({}),
            serde_json::json!(["invalid"]),
            serde_json::json!([{"Key":"new","Value":"valid"},{"Key":"missing-value"}]),
            serde_json::json!([{"Key":true,"Value":"invalid"}]),
            serde_json::json!([{"Key":"invalid","Value":1}]),
        ] {
            assert_validation(&h, "CreateTable", serde_json::json!({"TableName":"invalid","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST","Tags":tags})).await;
            let (_, tables) = call_json(&h, "ListTables", "{}").await;
            assert_eq!(tables["TableNames"], serde_json::json!(["tbl"]));
            assert_validation(
                &h,
                "TagResource",
                serde_json::json!({"ResourceArn":arn,"Tags":tags}),
            )
            .await;
            let (status, response) = call_json(
                &h,
                "ListTagsOfResource",
                &serde_json::json!({"ResourceArn":arn}).to_string(),
            )
            .await;
            assert_eq!(status, 200);
            assert_eq!(
                response["Tags"],
                serde_json::json!([{"Key":"kept","Value":""}])
            );
        }
        assert_validation(&h, "TagResource", serde_json::json!({"ResourceArn":arn})).await;
        assert_eq!(
            call_json(
                &h,
                "TagResource",
                &serde_json::json!({"ResourceArn":arn,"Tags":[]}).to_string()
            )
            .await
            .0,
            200
        );
    }

    #[tokio::test]
    async fn malformed_throughput_preserves_table_and_index_definitions() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        let (_, before) = call_json(&h, "DescribeTable", r#"{"TableName":"tbl"}"#).await;
        for throughput in [
            Value::Null,
            serde_json::json!({}),
            serde_json::json!({"ReadCapacityUnits":"5","WriteCapacityUnits":5}),
            serde_json::json!({"ReadCapacityUnits":-1,"WriteCapacityUnits":5}),
            serde_json::json!({"ReadCapacityUnits":0,"WriteCapacityUnits":5}),
            serde_json::json!({"ReadCapacityUnits":9223372036854775808u64,"WriteCapacityUnits":5}),
        ] {
            assert_validation(
                &h,
                "UpdateTable",
                serde_json::json!({"TableName":"tbl","ProvisionedThroughput":throughput}),
            )
            .await;
            assert_validation(&h, "CreateTable", serde_json::json!({"TableName":"invalid","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"ProvisionedThroughput":throughput})).await;
            let (_, after) = call_json(&h, "DescribeTable", r#"{"TableName":"tbl"}"#).await;
            assert_eq!(after, before);
            let (_, tables) = call_json(&h, "ListTables", "{}").await;
            assert_eq!(tables["TableNames"], serde_json::json!(["tbl"]));
        }
        assert_validation(&h, "UpdateTable", serde_json::json!({"TableName":"tbl","AttributeDefinitions":[{"AttributeName":"g","AttributeType":"S"}],"GlobalSecondaryIndexUpdates":[{"Create":{"IndexName":"g-index","KeySchema":[{"AttributeName":"g","KeyType":"HASH"}],"Projection":{"ProjectionType":"ALL"},"ProvisionedThroughput":{"ReadCapacityUnits":9223372036854775808u64,"WriteCapacityUnits":5}}}]})).await;
        let (_, after) = call_json(&h, "DescribeTable", r#"{"TableName":"tbl"}"#).await;
        assert_eq!(after, before);
        let valid = serde_json::json!({"TableName":"tbl","AttributeDefinitions":[{"AttributeName":"g","AttributeType":"S"}],"GlobalSecondaryIndexUpdates":[{"Create":{"IndexName":"g-index","KeySchema":[{"AttributeName":"g","KeyType":"HASH"}],"Projection":{"ProjectionType":"ALL"},"ProvisionedThroughput":{"ReadCapacityUnits":5,"WriteCapacityUnits":5}}}]});
        assert_eq!(
            call_json(&h, "UpdateTable", &valid.to_string()).await.0,
            200
        );
        let (_, indexed) = call_json(&h, "DescribeTable", r#"{"TableName":"tbl"}"#).await;
        assert_validation(&h, "UpdateTable", serde_json::json!({"TableName":"tbl","GlobalSecondaryIndexUpdates":[{"Update":{"IndexName":"g-index","ProvisionedThroughput":{"ReadCapacityUnits":5,"WriteCapacityUnits":9223372036854775808u64}}}]})).await;
        let (_, after) = call_json(&h, "DescribeTable", r#"{"TableName":"tbl"}"#).await;
        assert_eq!(after, indexed);
        assert_eq!(call_json(&h, "CreateTable", r#"{"TableName":"ondemand","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#).await.0, 200);
    }

    async fn create_provisioned(h: &DynamoHandler) {
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PROVISIONED","ProvisionedThroughput":{"ReadCapacityUnits":5,"WriteCapacityUnits":5}}"#;
        assert_eq!(call(h, "CreateTable", create).await.status(), 200);
    }

    #[tokio::test]
    async fn warm_throughput_is_monotonic_atomic_and_durable() {
        let root =
            std::env::temp_dir().join(format!("locallycloud-ddb-warm-{}", uuid::Uuid::new_v4()));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let h = DynamoHandler::with_store(
            Arc::new(TableStore::with_state(state.clone()).unwrap()),
            Weak::new(),
        );
        let create = serde_json::json!({
            "TableName":"tbl", "BillingMode":"PAY_PER_REQUEST",
            "KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],
            "AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}, {"AttributeName":"category","AttributeType":"S"}],
            "GlobalSecondaryIndexes":[{"IndexName":"category", "KeySchema":[{"AttributeName":"category","KeyType":"HASH"}], "Projection":{"ProjectionType":"ALL"},
                "WarmThroughput":{"ReadUnitsPerSecond":20000}}]
        });
        let (status, created) = call_json(&h, "CreateTable", &create.to_string()).await;
        assert_eq!(status, 200, "{created}");
        assert_eq!(
            created["TableDescription"]["WarmThroughput"],
            serde_json::json!({"ReadUnitsPerSecond":12000,"WriteUnitsPerSecond":4000,"Status":"ACTIVE"})
        );
        assert_eq!(
            created["TableDescription"]["GlobalSecondaryIndexes"][0]["WarmThroughput"]
                ["ReadUnitsPerSecond"],
            20000
        );
        let update = serde_json::json!({"TableName":"tbl", "WarmThroughput":{"ReadUnitsPerSecond":30000},
            "GlobalSecondaryIndexUpdates":[{"Update":{"IndexName":"category", "WarmThroughput":{"WriteUnitsPerSecond":8000}}}]});
        assert_eq!(
            call(&h, "UpdateTable", &update.to_string()).await.status(),
            200
        );
        for invalid in [
            serde_json::json!({"ReadUnitsPerSecond":29999}),
            serde_json::json!({"WriteUnitsPerSecond":0}),
            serde_json::json!({"WriteUnitsPerSecond":2.5}),
            serde_json::json!({"ReadUnitsPerSecond":"40000"}),
            serde_json::json!({}),
        ] {
            let rejected = serde_json::json!({"TableName":"tbl", "WarmThroughput":invalid, "BillingMode":"PROVISIONED", "ProvisionedThroughput":{"ReadCapacityUnits":5,"WriteCapacityUnits":5}});
            assert_eq!(
                call(&h, "UpdateTable", &rejected.to_string())
                    .await
                    .status(),
                400
            );
        }
        drop(h);
        let h = DynamoHandler::with_store(
            Arc::new(TableStore::with_state(state).unwrap()),
            Weak::new(),
        );
        let (_, body) = call_json(&h, "DescribeTable", r#"{"TableName":"tbl"}"#).await;
        assert_eq!(
            body["Table"]["BillingModeSummary"]["BillingMode"],
            "PAY_PER_REQUEST"
        );
        assert_eq!(body["Table"]["WarmThroughput"]["ReadUnitsPerSecond"], 30000);
        assert_eq!(body["Table"]["WarmThroughput"]["WriteUnitsPerSecond"], 4000);
        assert_eq!(
            body["Table"]["GlobalSecondaryIndexes"][0]["WarmThroughput"]["WriteUnitsPerSecond"],
            8000
        );
        // Provisioned high-water marks remain after subsequently lowering capacity.
        for read in [50000, 5] {
            let update = serde_json::json!({"TableName":"tbl", "BillingMode":"PROVISIONED", "ProvisionedThroughput":{"ReadCapacityUnits":read,"WriteCapacityUnits":5}, "GlobalSecondaryIndexUpdates":[{"Update":{"IndexName":"category","ProvisionedThroughput":{"ReadCapacityUnits":read,"WriteCapacityUnits":5}}}]});
            let (status, body) = call_json(&h, "UpdateTable", &update.to_string()).await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(
                body["TableDescription"]["WarmThroughput"]["ReadUnitsPerSecond"],
                50000
            );
            assert_eq!(
                body["TableDescription"]["GlobalSecondaryIndexes"][0]["WarmThroughput"]
                    ["ReadUnitsPerSecond"],
                50000
            );
        }
        drop(h);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn legacy_descriptions_and_replica_warm_updates() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        assert_eq!(
            call(
                &h,
                "UpdateTable",
                r#"{"TableName":"tbl","DeletionProtectionEnabled":true}"#
            )
            .await
            .status(),
            200
        );
        let table = h.store.get("000000000000", "us-east-1", "tbl").unwrap();
        // Deserialize the shape persisted before warm marks existed.
        let mut old = serde_json::to_value(&table.read().await.def).unwrap();
        old.as_object_mut().unwrap().remove("warm_throughput");
        table.write().await.def = serde_json::from_value(old).unwrap();
        let (_, body) = call_json(&h, "DescribeTable", r#"{"TableName":"tbl"}"#).await;
        assert_eq!(body["Table"]["WarmThroughput"]["Status"], "ACTIVE");
        assert_eq!(
            call(
                &h,
                "UpdateTable",
                r#"{"TableName":"tbl","ReplicaUpdates":[{"Create":{"RegionName":"us-west-2"}}]}"#
            )
            .await
            .status(),
            200
        );
        assert_eq!(
            call(
                &h,
                "UpdateTable",
                r#"{"TableName":"tbl","WarmThroughput":{"ReadUnitsPerSecond":40000}}"#
            )
            .await
            .status(),
            200
        );
        let peer = h.store.get("000000000000", "us-west-2", "tbl").unwrap();
        assert_eq!(peer.read().await.def.warm_throughput.unwrap().read, 40000);
        assert!(table.read().await.def.deletion_protection_enabled);
        assert!(!peer.read().await.def.deletion_protection_enabled);
    }

    #[tokio::test]
    async fn protected_replica_removal_preserves_topology_until_disabled() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        assert_eq!(
            call(
                &h,
                "UpdateTable",
                r#"{"TableName":"tbl","ReplicaUpdates":[{"Create":{"RegionName":"us-west-2"}}]}"#
            )
            .await
            .status(),
            200
        );
        let mut update = request(
            "UpdateTable",
            r#"{"TableName":"tbl","DeletionProtectionEnabled":true}"#,
        );
        update.region = "us-west-2".into();
        assert_eq!(h.handle(update).await.status(), 200);
        let remove = serde_json::json!({"TableName":"tbl","ReplicaUpdates":[{"Delete":{"RegionName":"us-west-2"}}]});
        assert_validation(&h, "UpdateTable", remove.clone()).await;
        let source = h.store.get("000000000000", "us-east-1", "tbl").unwrap();
        let replica = h.store.get("000000000000", "us-west-2", "tbl").unwrap();
        assert!(replica.read().await.def.deletion_protection_enabled);
        assert_eq!(source.read().await.def.replicas.len(), 2);
        assert_eq!(replica.read().await.def.replicas.len(), 2);
        let mut update = request(
            "UpdateTable",
            r#"{"TableName":"tbl","DeletionProtectionEnabled":false}"#,
        );
        update.region = "us-west-2".into();
        assert_eq!(h.handle(update).await.status(), 200);
        assert_eq!(
            call(&h, "UpdateTable", &remove.to_string()).await.status(),
            200
        );
        assert!(h.store.get("000000000000", "us-west-2", "tbl").is_none());
        assert!(source.read().await.def.replicas.is_empty());
    }

    #[tokio::test]
    async fn update_table_throughput_and_gsi_lifecycle() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;

        // Bump throughput.
        let (s, v) = call_json(
            &h,
            "UpdateTable",
            r#"{"TableName":"tbl","ProvisionedThroughput":{"ReadCapacityUnits":10,"WriteCapacityUnits":20}}"#,
        )
        .await;
        assert_eq!(s, 200);
        assert_eq!(
            v["TableDescription"]["ProvisionedThroughput"]["ReadCapacityUnits"],
            10
        );
        assert_eq!(
            v["TableDescription"]["ProvisionedThroughput"]["WriteCapacityUnits"],
            20
        );

        // Create a GSI (new attribute definition supplied).
        let create_gsi = r#"{"TableName":"tbl","AttributeDefinitions":[{"AttributeName":"gsk","AttributeType":"S"}],"GlobalSecondaryIndexUpdates":[{"Create":{"IndexName":"gsi1","KeySchema":[{"AttributeName":"gsk","KeyType":"HASH"}],"Projection":{"ProjectionType":"ALL"},"ProvisionedThroughput":{"ReadCapacityUnits":5,"WriteCapacityUnits":5}}}]}"#;
        let (s, v) = call_json(&h, "UpdateTable", create_gsi).await;
        assert_eq!(s, 200);
        assert_eq!(
            v["TableDescription"]["GlobalSecondaryIndexes"][0]["IndexName"],
            "gsi1"
        );

        // Creating the same GSI again is rejected.
        let (s, _) = call_json(&h, "UpdateTable", create_gsi).await;
        assert_eq!(s, 400);

        // Delete the GSI.
        let (s, v) = call_json(
            &h,
            "UpdateTable",
            r#"{"TableName":"tbl","GlobalSecondaryIndexUpdates":[{"Delete":{"IndexName":"gsi1"}}]}"#,
        )
        .await;
        assert_eq!(s, 200);
        assert!(v["TableDescription"]
            .get("GlobalSecondaryIndexes")
            .is_none());

        // Deleting a missing GSI is a 400 (ResourceNotFound).
        let (s, _) = call_json(
            &h,
            "UpdateTable",
            r#"{"TableName":"tbl","GlobalSecondaryIndexUpdates":[{"Delete":{"IndexName":"nope"}}]}"#,
        )
        .await;
        assert_eq!(s, 400);
    }

    #[tokio::test]
    async fn update_table_stream_enable_disable() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        let (s, v) = call_json(
            &h,
            "UpdateTable",
            r#"{"TableName":"tbl","StreamSpecification":{"StreamEnabled":true,"StreamViewType":"NEW_AND_OLD_IMAGES"}}"#,
        )
        .await;
        assert_eq!(s, 200);
        assert!(v["TableDescription"]["LatestStreamArn"]
            .as_str()
            .unwrap()
            .contains("/stream/"));
        // Disable.
        let (s, v) = call_json(
            &h,
            "UpdateTable",
            r#"{"TableName":"tbl","StreamSpecification":{"StreamEnabled":false}}"#,
        )
        .await;
        assert_eq!(s, 200);
        assert!(v["TableDescription"].get("LatestStreamArn").is_none());
    }

    #[tokio::test]
    async fn update_table_switch_to_provisioned_requires_throughput() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        call(&h, "CreateTable", create).await;
        let (s, _) = call_json(
            &h,
            "UpdateTable",
            r#"{"TableName":"tbl","BillingMode":"PROVISIONED"}"#,
        )
        .await;
        assert_eq!(s, 400);
    }

    #[tokio::test]
    async fn legacy_expected_value_and_exists() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        call(&h, "CreateTable", create).await;
        call(
            &h,
            "PutItem",
            r#"{"TableName":"tbl","Item":{"id":{"S":"a"},"v":{"N":"1"}}}"#,
        )
        .await;

        // Expected: v == 1 → succeeds (update v to 2).
        let ok = r#"{"TableName":"tbl","Item":{"id":{"S":"a"},"v":{"N":"2"}},"Expected":{"v":{"Value":{"N":"1"}}}}"#;
        let (s, _) = call_json(&h, "PutItem", ok).await;
        assert_eq!(s, 200);

        // Expected: v == 1 now fails (v is 2).
        let stale = r#"{"TableName":"tbl","Item":{"id":{"S":"a"},"v":{"N":"9"}},"Expected":{"v":{"Value":{"N":"1"}}}}"#;
        let (s, v) = call_json(&h, "PutItem", stale).await;
        assert_eq!(s, 400);
        assert!(v["__type"]
            .as_str()
            .unwrap()
            .contains("ConditionalCheckFailedException"));

        // Expected: id must not exist → fails for an existing item.
        let exists =
            r#"{"TableName":"tbl","Item":{"id":{"S":"a"}},"Expected":{"id":{"Exists":false}}}"#;
        let (s, _) = call_json(&h, "PutItem", exists).await;
        assert_eq!(s, 400);
    }

    #[tokio::test]
    async fn legacy_expected_comparison_operator_and_or() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        call(&h, "CreateTable", create).await;
        call(
            &h,
            "PutItem",
            r#"{"TableName":"tbl","Item":{"id":{"S":"a"},"n":{"N":"5"}}}"#,
        )
        .await;

        // GT 3 (true) AND NOT_NULL n (true) → delete succeeds.
        let del = r#"{"TableName":"tbl","Key":{"id":{"S":"a"}},"Expected":{"n":{"ComparisonOperator":"GT","AttributeValueList":[{"N":"3"}]},"id":{"ComparisonOperator":"NOT_NULL"}}}"#;
        let (s, _) = call_json(&h, "DeleteItem", del).await;
        assert_eq!(s, 200);

        // Re-put, then OR where one branch is false but the other true → succeeds.
        call(
            &h,
            "PutItem",
            r#"{"TableName":"tbl","Item":{"id":{"S":"a"},"n":{"N":"5"}}}"#,
        )
        .await;
        let or = r#"{"TableName":"tbl","Item":{"id":{"S":"a"},"n":{"N":"6"}},"ConditionalOperator":"OR","Expected":{"n":{"ComparisonOperator":"LT","AttributeValueList":[{"N":"0"}]},"id":{"ComparisonOperator":"EQ","AttributeValueList":[{"S":"a"}]}}}"#;
        let (s, _) = call_json(&h, "PutItem", or).await;
        assert_eq!(s, 200);
    }

    #[tokio::test]
    async fn rejects_condition_expression_with_expected() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        call(&h, "CreateTable", create).await;
        let mixed = r#"{"TableName":"tbl","Item":{"id":{"S":"a"}},"ConditionExpression":"attribute_not_exists(id)","Expected":{"id":{"Exists":false}}}"#;
        let (s, v) = call_json(&h, "PutItem", mixed).await;
        assert_eq!(s, 400);
        assert!(v["__type"]
            .as_str()
            .unwrap()
            .contains("ValidationException"));
    }

    #[tokio::test]
    async fn tag_lifecycle_and_invalid_arn() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        let arn = "arn:aws:dynamodb:us-east-1:000000000000:table/tbl";
        let tag = format!(r#"{{"ResourceArn":"{arn}","Tags":[{{"Key":"env","Value":"prod"}}]}}"#);
        assert_eq!(call(&h, "TagResource", &tag).await.status(), 200);
        let (s, v) = call_json(
            &h,
            "ListTagsOfResource",
            &format!(r#"{{"ResourceArn":"{arn}"}}"#),
        )
        .await;
        assert_eq!(s, 200);
        assert_eq!(v["Tags"][0]["Key"], "env");
        assert_eq!(v["Tags"][0]["Value"], "prod");
        // Untag.
        let untag = format!(r#"{{"ResourceArn":"{arn}","TagKeys":["env"]}}"#);
        assert_eq!(call(&h, "UntagResource", &untag).await.status(), 200);
        let (_, v) = call_json(
            &h,
            "ListTagsOfResource",
            &format!(r#"{{"ResourceArn":"{arn}"}}"#),
        )
        .await;
        assert!(v["Tags"].as_array().unwrap().is_empty());
        // Invalid ARN → ValidationException.
        let (s, v) = call_json(&h, "ListTagsOfResource", r#"{"ResourceArn":"not-an-arn"}"#).await;
        assert_eq!(s, 400);
        assert!(v["__type"]
            .as_str()
            .unwrap()
            .contains("ValidationException"));
    }

    #[tokio::test]
    async fn sse_seals_items_streams_metadata_and_recovery_and_requires_original_key() {
        let root =
            std::env::temp_dir().join(format!("locallycloud-ddb-sse-{}", uuid::Uuid::new_v4()));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let cipher = Arc::new(locallycloud_state::StateCipher::with_key(&[19; 32]));
        let h = DynamoHandler::with_store(
            Arc::new(
                TableStore::with_state_and_cipher(state.clone(), Some(cipher.clone())).unwrap(),
            ),
            Weak::new(),
        );
        let (status,description)=call_json(&h,"CreateTable",r#"{"TableName":"tbl","BillingMode":"PAY_PER_REQUEST","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"SSESpecification":{"Enabled":true},"StreamSpecification":{"StreamEnabled":true,"StreamViewType":"NEW_AND_OLD_IMAGES"}}"#).await;
        assert_eq!(status, 200, "{description}");
        assert_eq!(
            description["TableDescription"]["SSEDescription"]["Status"],
            "ENABLED"
        );
        assert_eq!(call(&h,"PutItem",r#"{"TableName":"tbl","Item":{"id":{"S":"a"},"payload":{"S":"sensitive-ledger-payload"}}}"#).await.status(),200);
        assert_eq!(call(&h,"UpdateContinuousBackups",r#"{"TableName":"tbl","PointInTimeRecoverySpecification":{"PointInTimeRecoveryEnabled":true}}"#).await.status(),200);
        let db = state.connection().unwrap();
        for (table, column) in [
            ("dynamodb_tables", "metadata"),
            ("dynamodb_items", "item"),
            ("dynamodb_stream_records", "record"),
            ("dynamodb_recovery_items", "item"),
        ] {
            let stored: String = db
                .query_row(
                    &format!("SELECT {column} FROM {table} LIMIT 1"),
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(stored.starts_with("dynamodb-sealed-v1:"), "{table}");
            assert!(!stored.contains("sensitive-ledger-payload"));
        }
        drop(db);
        drop(h);
        let wrong = Arc::new(locallycloud_state::StateCipher::with_key(&[20; 32]));
        assert!(TableStore::with_state_and_cipher(state.clone(), Some(wrong)).is_err());
        assert!(TableStore::with_state_and_cipher(state.clone(), None).is_err());
        let h = DynamoHandler::with_store(
            Arc::new(TableStore::with_state_and_cipher(state.clone(), Some(cipher)).unwrap()),
            Weak::new(),
        );
        let (_, item) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"tbl","Key":{"id":{"S":"a"}}}"#,
        )
        .await;
        assert_eq!(item["Item"]["payload"]["S"], "sensitive-ledger-payload");
        assert_eq!(call(&h,"RestoreTableToPointInTime",r#"{"SourceTableName":"tbl","TargetTableName":"restored","UseLatestRestorableTime":true}"#).await.status(),200);
        let (_, item) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"restored","Key":{"id":{"S":"a"}}}"#,
        )
        .await;
        assert_eq!(item["Item"]["payload"]["S"], "sensitive-ledger-payload");
        drop(h);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recovery_restores_checkpoint_updates_and_deletes_after_restart() {
        let root = std::env::temp_dir().join(format!(
            "locallycloud-ddb-recovery-{}",
            uuid::Uuid::new_v4()
        ));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let h = DynamoHandler::with_store(
            Arc::new(TableStore::with_state(state.clone()).unwrap()),
            Weak::new(),
        );
        create_provisioned(&h).await;
        assert_eq!(
            call(
                &h,
                "UpdateTable",
                r#"{"TableName":"tbl","DeletionProtectionEnabled":true}"#
            )
            .await
            .status(),
            200
        );
        assert_eq!(
            call(
                &h,
                "PutItem",
                r#"{"TableName":"tbl","Item":{"id":{"S":"a"},"n":{"N":"1"}}}"#
            )
            .await
            .status(),
            200
        );
        let (status, description) = call_json(&h,"UpdateContinuousBackups",r#"{"TableName":"tbl","PointInTimeRecoverySpecification":{"PointInTimeRecoveryEnabled":true,"RecoveryPeriodInDays":1}}"#).await;
        assert_eq!(status, 200, "{description}");
        let before = description["ContinuousBackupsDescription"]["PointInTimeRecoveryDescription"]
            ["LatestRestorableDateTime"]
            .as_f64()
            .unwrap();
        assert_eq!(call(&h,"TransactWriteItems",r#"{"TransactItems":[{"Put":{"TableName":"tbl","Item":{"id":{"S":"a"},"n":{"N":"2"}}}},{"Put":{"TableName":"tbl","Item":{"id":{"S":"b"}}}}]}"#).await.status(),200);
        let (_, description) =
            call_json(&h, "DescribeContinuousBackups", r#"{"TableName":"tbl"}"#).await;
        let middle = description["ContinuousBackupsDescription"]["PointInTimeRecoveryDescription"]
            ["LatestRestorableDateTime"]
            .as_f64()
            .unwrap();
        assert_eq!(
            call(
                &h,
                "DeleteItem",
                r#"{"TableName":"tbl","Key":{"id":{"S":"a"}}}"#
            )
            .await
            .status(),
            200
        );
        drop(h);
        let h = DynamoHandler::with_store(
            Arc::new(TableStore::with_state(state.clone()).unwrap()),
            Weak::new(),
        );
        for (target, timestamp, expected) in [("before", before, "1"), ("middle", middle, "2")] {
            let request = serde_json::json!({"SourceTableName":"tbl","TargetTableName":target,"RestoreDateTime":timestamp}).to_string();
            let (status, body) = call_json(&h, "RestoreTableToPointInTime", &request).await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(body["TableDescription"]["DeletionProtectionEnabled"], false);
            let (_, body) = call_json(
                &h,
                "GetItem",
                &serde_json::json!({"TableName":target,"Key":{"id":{"S":"a"}}}).to_string(),
            )
            .await;
            assert_eq!(body["Item"]["n"]["N"], expected);
        }
        assert_eq!(call(&h,"RestoreTableToPointInTime",r#"{"SourceTableName":"tbl","TargetTableName":"latest","UseLatestRestorableTime":true}"#).await.status(),200);
        let (_, body) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"latest","Key":{"id":{"S":"a"}}}"#,
        )
        .await;
        assert!(body.get("Item").is_none());
        let (_, body) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"latest","Key":{"id":{"S":"b"}}}"#,
        )
        .await;
        assert_eq!(body["Item"]["id"]["S"], "b");
        let (status, body) = call_json(
            &h,
            "RestoreTableToPointInTime",
            r#"{"SourceTableName":"tbl","TargetTableName":"invalid","RestoreDateTime":0}"#,
        )
        .await;
        assert_eq!(status, 400);
        assert!(body["__type"]
            .as_str()
            .unwrap()
            .ends_with("InvalidRestoreTimeException"));
        assert_eq!(call(&h,"UpdateContinuousBackups",r#"{"TableName":"tbl","PointInTimeRecoverySpecification":{"PointInTimeRecoveryEnabled":true,"RecoveryPeriodInDays":36}}"#).await.status(),400);
        assert_eq!(call(&h,"UpdateContinuousBackups",r#"{"TableName":"tbl","PointInTimeRecoverySpecification":{"PointInTimeRecoveryEnabled":false}}"#).await.status(),200);
        drop(h);
        let h = DynamoHandler::with_store(
            Arc::new(TableStore::with_state(state).unwrap()),
            Weak::new(),
        );
        let (_, body) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"before","Key":{"id":{"S":"a"}}}"#,
        )
        .await;
        assert_eq!(body["Item"]["n"]["N"], "1");
        drop(h);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn continuous_backups_pitr_toggle() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        let (s, v) = call_json(&h, "DescribeContinuousBackups", r#"{"TableName":"tbl"}"#).await;
        assert_eq!(s, 200);
        assert_eq!(
            v["ContinuousBackupsDescription"]["PointInTimeRecoveryDescription"]
                ["PointInTimeRecoveryStatus"],
            "DISABLED"
        );
        let enable = r#"{"TableName":"tbl","PointInTimeRecoverySpecification":{"PointInTimeRecoveryEnabled":true}}"#;
        let (s, v) = call_json(&h, "UpdateContinuousBackups", enable).await;
        assert_eq!(s, 400);
        assert!(v["message"].as_str().unwrap().contains("unavailable"));
        // Enabling PITR must not claim a recoverable backup.
        let (_, v) = call_json(&h, "DescribeContinuousBackups", r#"{"TableName":"tbl"}"#).await;
        assert_eq!(
            v["ContinuousBackupsDescription"]["PointInTimeRecoveryDescription"]
                ["PointInTimeRecoveryStatus"],
            "DISABLED"
        );
    }

    async fn create_streamed(h: &DynamoHandler) {
        let create = r#"{"TableName":"sbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST","StreamSpecification":{"StreamEnabled":true,"StreamViewType":"NEW_AND_OLD_IMAGES"}}"#;
        assert_eq!(call(h, "CreateTable", create).await.status(), 200);
    }

    #[tokio::test]
    async fn list_streams_resumes_after_the_returned_stream_and_checks_scope() {
        use serde_json::json;

        // https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_streams_ListStreams.html
        let h = DynamoHandler::new();
        for (name, enabled) in [
            ("aaa-stream", true),
            ("bbb-no-stream", false),
            ("ccc-stream", true),
        ] {
            let mut input = json!({
                "TableName": name,
                "KeySchema": [{"AttributeName":"id","KeyType":"HASH"}],
                "AttributeDefinitions": [{"AttributeName":"id","AttributeType":"S"}],
                "BillingMode": "PAY_PER_REQUEST"
            });
            if enabled {
                input["StreamSpecification"] =
                    json!({"StreamEnabled":true,"StreamViewType":"NEW_IMAGE"});
            }
            let (status, reply) = call_json(&h, "CreateTable", &input.to_string()).await;
            assert_eq!(status, 200, "{reply}");
        }
        let (status, first) = call_json(&h, "ListStreams", r#"{"Limit":1}"#).await;
        assert_eq!(status, 200);
        assert_eq!(first["Streams"].as_array().unwrap().len(), 1);
        assert_eq!(first["Streams"][0]["TableName"], "aaa-stream");
        assert_eq!(
            first["LastEvaluatedStreamArn"],
            first["Streams"][0]["StreamArn"]
        );

        let cursor = first["LastEvaluatedStreamArn"].as_str().unwrap();
        let input = json!({"Limit":1,"ExclusiveStartStreamArn":cursor});
        let (status, second) = call_json(&h, "ListStreams", &input.to_string()).await;
        assert_eq!(status, 200);
        assert_eq!(second["Streams"].as_array().unwrap().len(), 1);
        assert_eq!(second["Streams"][0]["TableName"], "ccc-stream");
        assert!(second.get("LastEvaluatedStreamArn").is_none());

        assert_validation(
            &h,
            "ListStreams",
            json!({"ExclusiveStartStreamArn":cursor.replace("us-east-1", "us-west-2")}),
        )
        .await;
        assert_validation(&h, "ListStreams", json!({"Limit":"1"})).await;
    }

    #[tokio::test]
    async fn streams_capture_changes_and_read_in_order() {
        let h = DynamoHandler::new();
        create_streamed(&h).await;

        // INSERT, MODIFY, REMOVE produce three ordered records.
        call(
            &h,
            "PutItem",
            r#"{"TableName":"sbl","Item":{"id":{"S":"a"},"v":{"N":"1"}}}"#,
        )
        .await;
        call(
            &h,
            "PutItem",
            r#"{"TableName":"sbl","Item":{"id":{"S":"a"},"v":{"N":"2"}}}"#,
        )
        .await;
        call(
            &h,
            "DeleteItem",
            r#"{"TableName":"sbl","Key":{"id":{"S":"a"}}}"#,
        )
        .await;

        // ListStreams returns the stream.
        let (s, v) = call_json(&h, "ListStreams", r#"{"TableName":"sbl"}"#).await;
        assert_eq!(s, 200);
        let stream_arn = v["Streams"][0]["StreamArn"].as_str().unwrap().to_string();
        assert!(stream_arn.contains("/stream/"));

        // DescribeStream exposes a single shard.
        let (s, v) = call_json(
            &h,
            "DescribeStream",
            &format!(r#"{{"StreamArn":"{stream_arn}"}}"#),
        )
        .await;
        assert_eq!(s, 200);
        let shard_id = v["StreamDescription"]["Shards"][0]["ShardId"]
            .as_str()
            .unwrap()
            .to_string();

        // TRIM_HORIZON iterator → all three records in commit order.
        let it_req = format!(
            r#"{{"StreamArn":"{stream_arn}","ShardId":"{shard_id}","ShardIteratorType":"TRIM_HORIZON"}}"#
        );
        let (s, v) = call_json(&h, "GetShardIterator", &it_req).await;
        assert_eq!(s, 200);
        let iterator = v["ShardIterator"].as_str().unwrap().to_string();

        let (s, v) = call_json(
            &h,
            "GetRecords",
            &format!(r#"{{"ShardIterator":"{iterator}"}}"#),
        )
        .await;
        assert_eq!(s, 200);
        let records = v["Records"].as_array().unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0]["eventName"], "INSERT");
        assert_eq!(records[0]["dynamodb"]["NewImage"]["v"]["N"], "1");
        assert_eq!(records[1]["eventName"], "MODIFY");
        assert_eq!(records[1]["dynamodb"]["OldImage"]["v"]["N"], "1");
        assert_eq!(records[1]["dynamodb"]["NewImage"]["v"]["N"], "2");
        assert_eq!(records[2]["eventName"], "REMOVE");
        assert_eq!(records[2]["dynamodb"]["OldImage"]["v"]["N"], "2");
        // Strictly increasing sequence numbers.
        let s0 = records[0]["dynamodb"]["SequenceNumber"].as_str().unwrap();
        let s1 = records[1]["dynamodb"]["SequenceNumber"].as_str().unwrap();
        assert!(s1 > s0);
        // The shard stays open: a next iterator is always returned.
        assert!(v["NextShardIterator"].as_str().is_some());
    }

    #[tokio::test]
    async fn streams_latest_iterator_skips_existing() {
        let h = DynamoHandler::new();
        create_streamed(&h).await;
        call(
            &h,
            "PutItem",
            r#"{"TableName":"sbl","Item":{"id":{"S":"a"}}}"#,
        )
        .await;
        let (_, v) = call_json(&h, "ListStreams", r#"{"TableName":"sbl"}"#).await;
        let arn = v["Streams"][0]["StreamArn"].as_str().unwrap().to_string();
        let (_, d) = call_json(&h, "DescribeStream", &format!(r#"{{"StreamArn":"{arn}"}}"#)).await;
        let shard_id = d["StreamDescription"]["Shards"][0]["ShardId"]
            .as_str()
            .unwrap()
            .to_string();
        let (_, v) = call_json(
            &h,
            "GetShardIterator",
            &format!(
                r#"{{"StreamArn":"{arn}","ShardId":"{shard_id}","ShardIteratorType":"LATEST"}}"#
            ),
        )
        .await;
        let it = v["ShardIterator"].as_str().unwrap().to_string();
        // LATEST starts at the end → no existing records.
        let (_, v) = call_json(&h, "GetRecords", &format!(r#"{{"ShardIterator":"{it}"}}"#)).await;
        assert_eq!(v["Records"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn describe_stream_unknown_is_not_found() {
        let h = DynamoHandler::new();
        let arn = "arn:aws:dynamodb:us-east-1:000000000000:table/missing/stream/0";
        let (s, v) = call_json(&h, "DescribeStream", &format!(r#"{{"StreamArn":"{arn}"}}"#)).await;
        assert_eq!(s, 400);
        assert!(v["__type"]
            .as_str()
            .unwrap()
            .contains("ResourceNotFoundException"));
    }

    #[tokio::test]
    async fn gsi_query_applies_keys_only_projection() {
        let h = DynamoHandler::new();
        // Table with a KEYS_ONLY GSI on `gsk`.
        let create = r#"{"TableName":"gbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"},{"AttributeName":"gsk","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST","GlobalSecondaryIndexes":[{"IndexName":"gsi","KeySchema":[{"AttributeName":"gsk","KeyType":"HASH"}],"Projection":{"ProjectionType":"KEYS_ONLY"}}]}"#;
        assert_eq!(call(&h, "CreateTable", create).await.status(), 200);
        call(
            &h,
            "PutItem",
            r#"{"TableName":"gbl","Item":{"id":{"S":"a"},"gsk":{"S":"x"},"extra":{"S":"hidden"}}}"#,
        )
        .await;

        let q = r#"{"TableName":"gbl","IndexName":"gsi","KeyConditionExpression":"gsk = :v","ExpressionAttributeValues":{":v":{"S":"x"}}}"#;
        let (s, v) = call_json(&h, "Query", q).await;
        assert_eq!(s, 200);
        let item = &v["Items"][0];
        // KEYS_ONLY → only table key + index key, never `extra`.
        assert_eq!(item["id"]["S"], "a");
        assert_eq!(item["gsk"]["S"], "x");
        assert!(item.get("extra").is_none());

        // https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_Query.html
        let arn = "arn:aws:dynamodb:us-east-1:000000000000:table/gbl";
        let query = |table: &str| q.replacen("gbl", table, 1);
        let (status, by_arn) = call_json(&h, "Query", &query(arn)).await;
        assert_eq!(status, 200);
        assert_eq!(by_arn, v);
        for invalid_table in [
            "arn:aws:dynamodb:us-west-2:000000000000:table/gbl",
            "arn:aws:dynamodb:us-east-1:111111111111:table/gbl",
            "arn:aws:dynamodb:us-east-1:000000000000:table/gbl/index/gsi",
        ] {
            assert_eq!(call(&h, "Query", &query(invalid_table)).await.status(), 400);
        }

        // GSI consistent read is rejected.
        let qc = r#"{"TableName":"gbl","IndexName":"gsi","ConsistentRead":true,"KeyConditionExpression":"gsk = :v","ExpressionAttributeValues":{":v":{"S":"x"}}}"#;
        assert_eq!(call(&h, "Query", qc).await.status(), 400);
        let sc = r#"{"TableName":"gbl","IndexName":"gsi","ConsistentRead":true}"#;
        let (s, v) = call_json(&h, "Scan", sc).await;
        assert_eq!(s, 400);
        assert!(v["__type"]
            .as_str()
            .unwrap()
            .contains("ValidationException"));
        let scan = r#"{"TableName":"gbl","IndexName":"gsi"}"#;
        assert_eq!(call(&h, "Scan", scan).await.status(), 200);
    }

    #[tokio::test]
    async fn update_item_updated_values_return_only_updated_attributes() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"upd","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        call(&h, "CreateTable", create).await;
        call(
            &h,
            "PutItem",
            r#"{"TableName":"upd","Item":{"id":{"S":"a"},"n":{"N":"1"},"gone":{"S":"x"},"other":{"S":"kept"}}}"#,
        )
        .await;
        let update = |values: &str| {
            format!(
                r#"{{"TableName":"upd","Key":{{"id":{{"S":"a"}}}},"UpdateExpression":"SET n = n + :one REMOVE gone","ExpressionAttributeValues":{{":one":{{"N":"1"}}}},"ReturnValues":"{values}"}}"#
            )
        };
        let (_, old) = call_json(&h, "UpdateItem", &update("UPDATED_OLD")).await;
        assert_eq!(
            old["Attributes"],
            serde_json::json!({"n":{"N":"1"},"gone":{"S":"x"}})
        );
        let (_, new) = call_json(&h, "UpdateItem", &update("UPDATED_NEW")).await;
        assert_eq!(new["Attributes"], serde_json::json!({"n":{"N":"3"}}));
        let (_, all) = call_json(&h, "UpdateItem", &update("ALL_NEW")).await;
        assert_eq!(
            all["Attributes"],
            serde_json::json!({"id":{"S":"a"},"n":{"N":"4"},"other":{"S":"kept"}})
        );
    }

    #[tokio::test]
    async fn gsi_query_include_projection() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"gbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"},{"AttributeName":"gsk","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST","GlobalSecondaryIndexes":[{"IndexName":"gsi","KeySchema":[{"AttributeName":"gsk","KeyType":"HASH"}],"Projection":{"ProjectionType":"INCLUDE","NonKeyAttributes":["keep"]}}]}"#;
        call(&h, "CreateTable", create).await;
        call(&h, "PutItem", r#"{"TableName":"gbl","Item":{"id":{"S":"a"},"gsk":{"S":"x"},"keep":{"S":"yes"},"drop":{"S":"no"}}}"#).await;
        let q = r#"{"TableName":"gbl","IndexName":"gsi","KeyConditionExpression":"gsk = :v","ExpressionAttributeValues":{":v":{"S":"x"}}}"#;
        let (_, v) = call_json(&h, "Query", q).await;
        let item = &v["Items"][0];
        assert_eq!(item["keep"]["S"], "yes");
        assert!(item.get("drop").is_none());
    }

    #[tokio::test]
    async fn ttl_expired_items_stay_readable_until_reaped() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../compatibility-tests/.work")
            .join(format!("ddb-read-expiry-{}", uuid::Uuid::new_v4()));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let h = DynamoHandler::with_store(
            Arc::new(TableStore::with_state(state.clone()).unwrap()),
            Weak::new(),
        );
        h.reaper_started.store(true, Ordering::Release);
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST","StreamSpecification":{"StreamEnabled":true,"StreamViewType":"OLD_IMAGE"}}"#;
        call(&h, "CreateTable", create).await;
        let (s, _) = call_json(
            &h,
            "UpdateTimeToLive",
            r#"{"TableName":"tbl","TimeToLiveSpecification":{"Enabled":true,"AttributeName":"exp"}}"#,
        )
        .await;
        assert_eq!(s, 200);
        // An already-expired item (epoch 1) and a far-future item.
        call(
            &h,
            "PutItem",
            r#"{"TableName":"tbl","Item":{"id":{"S":"old"},"exp":{"N":"1"}}}"#,
        )
        .await;
        call(
            &h,
            "PutItem",
            r#"{"TableName":"tbl","Item":{"id":{"S":"new"},"exp":{"N":"99999999999"}}}"#,
        )
        .await;

        let (status, backup) = call_json(&h, "UpdateContinuousBackups", r#"{"TableName":"tbl","PointInTimeRecoverySpecification":{"PointInTimeRecoveryEnabled":true}}"#).await;
        assert_eq!(status, 200, "{backup}");
        let before_expiry = backup["ContinuousBackupsDescription"]
            ["PointInTimeRecoveryDescription"]["LatestRestorableDateTime"]
            .as_f64()
            .unwrap();

        // As in AWS, an expired item stays readable until the reaper deletes it.
        let (_, v) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"tbl","Key":{"id":{"S":"old"}}}"#,
        )
        .await;
        assert_eq!(v["Item"]["id"]["S"], "old");
        ops::sweep_expired(&h.store).await;
        let (_, v) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"tbl","Key":{"id":{"S":"old"}}}"#,
        )
        .await;
        assert!(v.get("Item").is_none());
        assert!(!h.store.has_uncommitted());
        drop(h);
        let h = DynamoHandler::with_store(
            Arc::new(TableStore::with_state(state.clone()).unwrap()),
            Weak::new(),
        );
        h.reaper_started.store(true, Ordering::Release);
        assert_eq!(
            h.store
                .get("000000000000", "us-east-1", "tbl")
                .unwrap()
                .read()
                .await
                .items
                .len(),
            1
        );
        // The live item remains.
        let (_, v) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"tbl","Key":{"id":{"S":"new"}}}"#,
        )
        .await;
        assert_eq!(v["Item"]["id"]["S"], "new");

        // A REMOVE stream record was emitted for the reaped item.
        let (_, ls) = call_json(&h, "ListStreams", r#"{"TableName":"tbl"}"#).await;
        let arn = ls["Streams"][0]["StreamArn"].as_str().unwrap().to_string();
        let (_, d) = call_json(&h, "DescribeStream", &format!(r#"{{"StreamArn":"{arn}"}}"#)).await;
        let shard = d["StreamDescription"]["Shards"][0]["ShardId"]
            .as_str()
            .unwrap()
            .to_string();
        let (_, it) = call_json(
            &h,
            "GetShardIterator",
            &format!(
                r#"{{"StreamArn":"{arn}","ShardId":"{shard}","ShardIteratorType":"TRIM_HORIZON"}}"#
            ),
        )
        .await;
        let iter = it["ShardIterator"].as_str().unwrap().to_string();
        let (_, rec) = call_json(
            &h,
            "GetRecords",
            &format!(r#"{{"ShardIterator":"{iter}"}}"#),
        )
        .await;
        let names: Vec<&str> = rec["Records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["eventName"].as_str().unwrap())
            .collect();
        assert_eq!(names.iter().filter(|name| **name == "REMOVE").count(), 1);

        for (target, timestamp, present) in [
            ("prior", Some(before_expiry), true),
            ("latest", None, false),
        ] {
            let mut restore = serde_json::json!({"SourceTableName":"tbl","TargetTableName":target});
            if let Some(timestamp) = timestamp {
                restore["RestoreDateTime"] = serde_json::json!(timestamp);
            } else {
                restore["UseLatestRestorableTime"] = serde_json::json!(true);
            }
            let (status, restored) =
                call_json(&h, "RestoreTableToPointInTime", &restore.to_string()).await;
            assert_eq!(status, 200, "{restored}");
            let (_, item) = call_json(
                &h,
                "GetItem",
                &serde_json::json!({"TableName":target,"Key":{"id":{"S":"old"}}}).to_string(),
            )
            .await;
            assert_eq!(item.get("Item").is_some(), present, "{target}: {item}");
        }
        drop(h);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn ttl_reenable_with_different_attribute_rejected() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        let en = r#"{"TableName":"tbl","TimeToLiveSpecification":{"Enabled":true,"AttributeName":"exp"}}"#;
        assert_eq!(call(&h, "UpdateTimeToLive", en).await.status(), 200);
        let other = r#"{"TableName":"tbl","TimeToLiveSpecification":{"Enabled":true,"AttributeName":"different"}}"#;
        assert_eq!(call(&h, "UpdateTimeToLive", other).await.status(), 400);
    }

    #[tokio::test]
    async fn kinesis_streaming_destination_lifecycle() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        let arn = "arn:aws:kinesis:us-east-1:000000000000:stream/s";
        let en = format!(r#"{{"TableName":"tbl","StreamArn":"{arn}"}}"#);
        let (s, v) = call_json(&h, "EnableKinesisStreamingDestination", &en).await;
        assert_eq!(s, 200);
        assert_eq!(v["DestinationStatus"], "ACTIVE");
        let (_, v) = call_json(
            &h,
            "DescribeKinesisStreamingDestination",
            r#"{"TableName":"tbl"}"#,
        )
        .await;
        assert_eq!(v["KinesisDataStreamDestinations"][0]["StreamArn"], arn);
        let (_, v) = call_json(&h, "DisableKinesisStreamingDestination", &en).await;
        assert_eq!(v["DestinationStatus"], "DISABLED");
        let (_, v) = call_json(
            &h,
            "DescribeKinesisStreamingDestination",
            r#"{"TableName":"tbl"}"#,
        )
        .await;
        assert!(v["KinesisDataStreamDestinations"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn export_rejects_without_materialized_backup() {
        let h = DynamoHandler::new();
        create_provisioned(&h).await;
        let arn = "arn:aws:dynamodb:us-east-1:000000000000:table/tbl";
        let req = format!(r#"{{"TableArn":"{arn}","S3Bucket":"my-bucket"}}"#);
        let (status, body) = call_json(&h, "ExportTableToPointInTime", &req).await;
        assert_eq!(status, 400);
        assert!(body["message"].as_str().unwrap().contains("unavailable"));
        let (_, listed) = call_json(&h, "ListExports", r#"{}"#).await;
        assert!(listed["ExportSummaries"].as_array().unwrap().is_empty());
    }

    /// Region/account scoping: same table name in different scopes is independent.
    #[tokio::test]
    async fn tables_are_scoped_by_account_and_region() {
        let h = DynamoHandler::new();
        let create = |account: &str, region: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "x-amz-target",
                HeaderValue::from_str(&format!("{TARGET_PREFIX}.CreateTable")).unwrap(),
            );
            ServiceRequest {
                method: Method::POST,
                uri: "/".parse().unwrap(),
                headers,
                body: Bytes::from(
                    r#"{"TableName":"shared","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#,
                ),
                region: region.to_string(),
                account_id: account.to_string(),
                request_id: "rid".to_string(),
            }
        };
        // Same name in account A / region us-east-1 and account B / eu-west-1.
        assert_eq!(
            h.handle(create("111111111111", "us-east-1")).await.status(),
            200
        );
        assert_eq!(
            h.handle(create("222222222222", "eu-west-1")).await.status(),
            200
        );

        // Put in scope A; it must not be visible from scope B.
        let put_a = ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers: {
                let mut hm = HeaderMap::new();
                hm.insert(
                    "x-amz-target",
                    HeaderValue::from_static("DynamoDB_20120810.PutItem"),
                );
                hm
            },
            body: Bytes::from(r#"{"TableName":"shared","Item":{"id":{"S":"only-a"}}}"#),
            region: "us-east-1".to_string(),
            account_id: "111111111111".to_string(),
            request_id: "rid".to_string(),
        };
        assert_eq!(h.handle(put_a).await.status(), 200);

        let get_b = ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers: {
                let mut hm = HeaderMap::new();
                hm.insert(
                    "x-amz-target",
                    HeaderValue::from_static("DynamoDB_20120810.GetItem"),
                );
                hm
            },
            body: Bytes::from(r#"{"TableName":"shared","Key":{"id":{"S":"only-a"}}}"#),
            region: "eu-west-1".to_string(),
            account_id: "222222222222".to_string(),
            request_id: "rid".to_string(),
        };
        let resp = h.handle(get_b).await;
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            v.get("Item").is_none(),
            "item from scope A must not appear in scope B"
        );
    }

    #[tokio::test]
    async fn partiql_insert_select_update_delete() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        call(&h, "CreateTable", create).await;

        // INSERT with a parameter and literals.
        let ins = r#"{"Statement":"INSERT INTO tbl VALUE {'id': ?, 'n': 1, 'live': true}","Parameters":[{"S":"a"}]}"#;
        assert_eq!(call(&h, "ExecuteStatement", ins).await.status(), 200);

        // SELECT with a filter.
        let sel = r#"{"Statement":"SELECT * FROM tbl WHERE n >= ?","Parameters":[{"N":"1"}]}"#;
        let (s, v) = call_json(&h, "ExecuteStatement", sel).await;
        assert_eq!(s, 200);
        assert_eq!(v["Items"].as_array().unwrap().len(), 1);
        assert_eq!(v["Items"][0]["id"]["S"], "a");

        // UPDATE then verify.
        let upd = r#"{"Statement":"UPDATE tbl SET n = ? WHERE id = ?","Parameters":[{"N":"42"},{"S":"a"}]}"#;
        assert_eq!(call(&h, "ExecuteStatement", upd).await.status(), 200);
        let (_, g) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"tbl","Key":{"id":{"S":"a"}}}"#,
        )
        .await;
        assert_eq!(g["Item"]["n"]["N"], "42");

        // DELETE then verify gone.
        let del = r#"{"Statement":"DELETE FROM tbl WHERE id = ?","Parameters":[{"S":"a"}]}"#;
        assert_eq!(call(&h, "ExecuteStatement", del).await.status(), 200);
        let (_, g) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"tbl","Key":{"id":{"S":"a"}}}"#,
        )
        .await;
        assert!(g.get("Item").is_none());
    }

    #[tokio::test]
    async fn partiql_transaction_is_atomic() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        call(&h, "CreateTable", create).await;
        let tx = r#"{"TransactStatements":[
            {"Statement":"INSERT INTO tbl VALUE {'id': ?}","Parameters":[{"S":"x"}]},
            {"Statement":"INSERT INTO tbl VALUE {'id': ?}","Parameters":[{"S":"y"}]}
        ]}"#;
        assert_eq!(call(&h, "ExecuteTransaction", tx).await.status(), 200);
        let (_, gx) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"tbl","Key":{"id":{"S":"x"}}}"#,
        )
        .await;
        assert_eq!(gx["Item"]["id"]["S"], "x");
        let (_, gy) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"tbl","Key":{"id":{"S":"y"}}}"#,
        )
        .await;
        assert_eq!(gy["Item"]["id"]["S"], "y");
    }

    #[tokio::test]
    async fn partiql_batch_reports_per_statement() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        call(&h, "CreateTable", create).await;
        call(
            &h,
            "PutItem",
            r#"{"TableName":"tbl","Item":{"id":{"S":"a"}}}"#,
        )
        .await;
        let batch = r#"{"Statements":[
            {"Statement":"SELECT * FROM tbl WHERE id = ?","Parameters":[{"S":"a"}]},
            {"Statement":"SELECT * FROM missing WHERE id = ?","Parameters":[{"S":"a"}]}
        ]}"#;
        let (s, v) = call_json(&h, "BatchExecuteStatement", batch).await;
        assert_eq!(s, 200);
        let responses = v["Responses"].as_array().unwrap();
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["Item"]["id"]["S"], "a");
        assert!(responses[1]["Error"]["Code"]
            .as_str()
            .unwrap()
            .contains("ResourceNotFound"));
    }

    #[tokio::test]
    async fn target_prefixes_are_strict_and_services_are_separate() {
        let registry = ServiceRegistry::with_known_services();
        register(&registry);
        assert_eq!(
            registry.disposition(&ServiceName::new("dynamodb")),
            locallycloud_core::registry::Disposition::Native
        );
        assert_eq!(
            registry.disposition(&ServiceName::new("streams.dynamodb")),
            locallycloud_core::registry::Disposition::Native
        );

        let h = DynamoHandler::new();
        let wrong = h
            .handle(request_with_prefix(
                STREAMS_TARGET_PREFIX,
                "ListStreams",
                "{}",
            ))
            .await;
        assert_eq!(wrong.status(), 400);
        let wrong = h
            .streams_handler()
            .handle(request_with_prefix(TARGET_PREFIX, "ListStreams", "{}"))
            .await;
        assert_eq!(wrong.status(), 400);
    }

    #[tokio::test]
    async fn transaction_token_replays_once_and_rejects_mismatch() {
        let h = DynamoHandler::new();
        create_streamed(&h).await;
        let transaction = r#"{"ClientRequestToken":"token-1","TransactItems":[{"Put":{"TableName":"sbl","Item":{"id":{"S":"a"},"v":{"N":"1"}}}}]}"#;
        assert_eq!(
            call(&h, "TransactWriteItems", transaction).await.status(),
            200
        );
        assert_eq!(
            call(&h, "TransactWriteItems", transaction).await.status(),
            200
        );

        let (_, listed) = call_json(&h, "ListStreams", r#"{"TableName":"sbl"}"#).await;
        let arn = listed["Streams"][0]["StreamArn"].as_str().unwrap();
        let (_, described) =
            call_json(&h, "DescribeStream", &format!(r#"{{"StreamArn":"{arn}"}}"#)).await;
        let shard = described["StreamDescription"]["Shards"][0]["ShardId"]
            .as_str()
            .unwrap();
        let (_, iterator) = call_json(
            &h,
            "GetShardIterator",
            &format!(
                r#"{{"StreamArn":"{arn}","ShardId":"{shard}","ShardIteratorType":"TRIM_HORIZON"}}"#
            ),
        )
        .await;
        let iterator = iterator["ShardIterator"].as_str().unwrap();
        let (_, records) = call_json(
            &h,
            "GetRecords",
            &format!(r#"{{"ShardIterator":"{iterator}"}}"#),
        )
        .await;
        assert_eq!(records["Records"].as_array().unwrap().len(), 1);

        let mismatch = r#"{"ClientRequestToken":"token-1","TransactItems":[{"Put":{"TableName":"sbl","Item":{"id":{"S":"b"}}}}]}"#;
        let (status, body) = call_json(&h, "TransactWriteItems", mismatch).await;
        assert_eq!(status, 400);
        assert!(body["__type"]
            .as_str()
            .unwrap()
            .contains("IdempotentParameterMismatchException"));
    }

    #[tokio::test]
    async fn transaction_stages_late_update_errors_before_commit() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"tbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        call(&h, "CreateTable", create).await;
        call(
            &h,
            "PutItem",
            r#"{"TableName":"tbl","Item":{"id":{"S":"a"}}}"#,
        )
        .await;
        let transaction = r#"{"TransactItems":[
            {"Put":{"TableName":"tbl","Item":{"id":{"S":"b"}}}},
            {"Update":{"TableName":"tbl","Key":{"id":{"S":"a"}},"UpdateExpression":"SET value = :missing"}}
        ]}"#;
        assert_eq!(
            call(&h, "TransactWriteItems", transaction).await.status(),
            400
        );
        let (_, item) = call_json(
            &h,
            "GetItem",
            r#"{"TableName":"tbl","Key":{"id":{"S":"b"}}}"#,
        )
        .await;
        assert!(item.get("Item").is_none());
    }

    #[tokio::test]
    async fn kinesis_destination_forwards_through_internal_dispatcher() {
        let registry = ServiceRegistry::with_known_services();
        let recorder = Arc::new(KinesisRecorder::default());
        registry.register_native(
            ServiceName::new("kinesis"),
            ServiceMetadata::new(AwsProtocol::Json11, Some("Kinesis_20131202")),
            recorder.clone(),
        );
        register(&registry);
        registry.set_internal_dispatcher(Arc::new(
            locallycloud_core::integration::InternalDispatcher::new_shared(
                &registry,
                locallycloud_core::proxy::ProxyConfig {
                    backend_url: "http://127.0.0.1:1".into(),
                    upstream_timeout: Duration::from_secs(1),
                },
                locallycloud_core::proxy::LegacyHealth::new(true),
                "us-east-1".into(),
                "000000000000".into(),
            ),
        ));
        let handler = registry
            .native_handler(&ServiceName::new("dynamodb"))
            .unwrap();
        let create = r#"{"TableName":"kbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        assert_eq!(
            handler
                .handle(request("CreateTable", create))
                .await
                .status(),
            200
        );
        let destination = r#"{"TableName":"kbl","StreamArn":"arn:aws:kinesis:us-east-1:000000000000:stream/events"}"#;
        assert_eq!(
            handler
                .handle(request("EnableKinesisStreamingDestination", destination))
                .await
                .status(),
            200
        );
        assert_eq!(
            handler
                .handle(request(
                    "PutItem",
                    r#"{"TableName":"kbl","Item":{"id":{"S":"one"}}}"#,
                ))
                .await
                .status(),
            200
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
        let requests = recorder.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let payload: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(payload["StreamName"], "events");
        assert!(payload["Data"].as_str().is_some());
    }

    #[tokio::test]
    async fn maintenance_does_not_write_lock_unrelated_tables() {
        let h = DynamoHandler::new();
        h.reaper_started.store(true, Ordering::Release);
        for name in ["plain", "expires"] {
            let create = serde_json::json!({"TableName":name,"KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"});
            assert_eq!(
                call(&h, "CreateTable", &create.to_string()).await.status(),
                200
            );
        }
        call(&h, "UpdateTimeToLive", r#"{"TableName":"expires","TimeToLiveSpecification":{"Enabled":true,"AttributeName":"exp"}}"#).await;
        call(
            &h,
            "PutItem",
            r#"{"TableName":"expires","Item":{"id":{"S":"old"},"exp":{"N":"1"}}}"#,
        )
        .await;
        let unrelated = h.store.get("000000000000", "us-east-1", "plain").unwrap();
        let _reader = unrelated.read().await;
        tokio::time::timeout(
            Duration::from_secs(1),
            ops::run_maintenance(&h.store, &Weak::new()),
        )
        .await
        .unwrap();
        assert!(h
            .store
            .get("000000000000", "us-east-1", "expires")
            .unwrap()
            .read()
            .await
            .items
            .is_empty());
        assert!(h
            .store
            .maintenance_deadline(tokio::time::Instant::now())
            .is_none());
    }

    #[tokio::test]
    async fn ttl_reaper_runs_without_a_read_trigger() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"ttl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST","StreamSpecification":{"StreamEnabled":true,"StreamViewType":"OLD_IMAGE"}}"#;
        call(&h, "CreateTable", create).await;
        call(
            &h,
            "UpdateTimeToLive",
            r#"{"TableName":"ttl","TimeToLiveSpecification":{"Enabled":true,"AttributeName":"exp"}}"#,
        )
        .await;
        // Give the empty TTL table's worker a chance to enter its idle wait.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(h
            .store
            .maintenance_deadline(tokio::time::Instant::now())
            .is_none());
        call(
            &h,
            "PutItem",
            r#"{"TableName":"ttl","Item":{"id":{"S":"old"},"exp":{"N":"1"}}}"#,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(250)).await;

        let table = h.store.get("000000000000", "us-east-1", "ttl").unwrap();
        let guard = table.read().await;
        assert!(guard.items.is_empty());
        assert_eq!(
            guard
                .stream_records
                .iter()
                .filter(|record| record.event_name == "REMOVE")
                .count(),
            1
        );
        drop(guard);
        assert!(h
            .store
            .maintenance_deadline(tokio::time::Instant::now())
            .is_none());
        let changed = h.store.maintenance_changed.clone();
        drop(h);
        tokio::time::timeout(Duration::from_secs(1), async {
            while Arc::strong_count(&changed) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn partiql_next_token_resumes_without_duplicates() {
        let h = DynamoHandler::new();
        let create = r#"{"TableName":"pbl","KeySchema":[{"AttributeName":"id","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"id","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#;
        call(&h, "CreateTable", create).await;
        for id in ["a", "b", "c"] {
            call(
                &h,
                "PutItem",
                &format!(r#"{{"TableName":"pbl","Item":{{"id":{{"S":"{id}"}}}}}}"#),
            )
            .await;
        }
        let (_, first) = call_json(
            &h,
            "ExecuteStatement",
            r#"{"Statement":"SELECT * FROM pbl","Limit":2}"#,
        )
        .await;
        assert_eq!(first["Items"].as_array().unwrap().len(), 2);
        let token = first["NextToken"].as_str().unwrap();
        let (_, second) = call_json(
            &h,
            "ExecuteStatement",
            &format!(r#"{{"Statement":"SELECT * FROM pbl","Limit":2,"NextToken":"{token}"}}"#),
        )
        .await;
        assert_eq!(second["Items"].as_array().unwrap().len(), 1);
        assert_ne!(first["Items"][0]["id"], second["Items"][0]["id"]);
        assert_ne!(first["Items"][1]["id"], second["Items"][0]["id"]);
    }
}
