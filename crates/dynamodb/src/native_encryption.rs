//! Customer-managed table keys for the native row store.

use std::sync::{Arc, Weak};

use locallycloud_core::{
    handler::ServiceRequest,
    integration::{kms::KmsInternalError, RequestIdentity},
    registry::ServiceRegistry,
};
use locallycloud_state::StateCipher;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    encryption::{TableKeyEnvelope, TableKeyScope, TableKeys},
    error::DdbError,
    ops,
    service::authorization_targets,
    store::{StoredTable, TableData, TableStore},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeKey {
    pub scope: TableKeyScope,
    pub envelope: TableKeyEnvelope,
    pub arn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication_grant: Option<String>,
}

pub(crate) struct NativeDataKey {
    key: NativeKey,
    cipher: Arc<StateCipher>,
}

impl NativeDataKey {
    pub fn install(self, data: &mut TableData) {
        data.cmk = Some(self.key);
        data.data_cipher = Some(self.cipher);
    }
}

pub(crate) struct RestoreKeys {
    pub source: Arc<StateCipher>,
    pub target: NativeDataKey,
}

#[derive(Default)]
pub(crate) struct Prepared {
    pub create: Option<TableData>,
    pub restore: Option<(ops::RestorePoint, Option<RestoreKeys>)>,
    targets: Vec<(String, Option<Arc<StoredTable>>)>,
}

impl Prepared {
    // Pin the table incarnation between asynchronous KMS checks and the operation gate.
    pub fn validate(&self, store: &TableStore, request: &ServiceRequest) -> Result<(), DdbError> {
        for (name, expected) in &self.targets {
            let current = store.get(&request.account_id, &request.region, name);
            let same = match (expected, &current) {
                (Some(expected), Some(current)) => Arc::ptr_eq(expected, current),
                (None, None) => true,
                _ => false,
            };
            if !same {
                return Err(DdbError::ResourceInUse(
                    "Table changed during KMS authorization; retry the request".into(),
                ));
            }
        }
        Ok(())
    }
}

fn unavailable() -> DdbError {
    DdbError::Internal("Encrypted table storage is unavailable".into())
}

fn kms_error(error: KmsInternalError) -> DdbError {
    match error {
        KmsInternalError::AccessDenied
        | KmsInternalError::Disabled
        | KmsInternalError::NotFound
        | KmsInternalError::InvalidState
        | KmsInternalError::InvalidCiphertext => {
            DdbError::AccessDenied("KMS key access denied".into())
        }
        KmsInternalError::InvalidRequest => DdbError::Validation("Invalid DynamoDB KMS key".into()),
        KmsInternalError::Unavailable | KmsInternalError::Internal => unavailable(),
    }
}

fn keys(store: &TableStore, registry: &Weak<ServiceRegistry>) -> Result<TableKeys, DdbError> {
    let dispatcher = registry
        .upgrade()
        .and_then(|r| r.internal_dispatcher())
        .ok_or_else(unavailable)?;
    TableKeys::with_config(
        dispatcher,
        store.cipher.clone().ok_or_else(unavailable)?,
        &store.kms_config,
    )
    .map_err(|_| unavailable())
}

fn identity(request: &ServiceRequest) -> RequestIdentity {
    RequestIdentity {
        account_id: request.account_id.clone(),
        access_key_id: request
            .headers
            .get(http::header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(RequestIdentity::access_key_from_authorization),
        arn: None,
    }
}

fn selector(body: &Value) -> Result<Option<&str>, DdbError> {
    let Some(spec) = body.get("SSESpecification") else {
        return Ok(None);
    };
    let Some(key) = spec.get("KMSMasterKeyId") else {
        return Ok(None);
    };
    if spec.get("Enabled").and_then(Value::as_bool) != Some(true)
        || spec
            .get("SSEType")
            .is_some_and(|kind| kind.as_str() != Some("KMS"))
    {
        return Err(DdbError::Validation(
            "Customer-managed keys require Enabled=true and SSEType=KMS".into(),
        ));
    }
    key.as_str()
        .filter(|key| !key.is_empty())
        .map(Some)
        .ok_or_else(|| {
            DdbError::Validation("KMSMasterKeyId must be a nonempty key ID, ARN or alias".into())
        })
}

fn normalize(body: &mut Value) {
    if let Some(spec) = body
        .get_mut("SSESpecification")
        .and_then(Value::as_object_mut)
    {
        spec.remove("KMSMasterKeyId");
    }
}

fn data_operation(operation: &str) -> bool {
    matches!(
        operation,
        "PutItem"
            | "GetItem"
            | "UpdateItem"
            | "DeleteItem"
            | "Query"
            | "Scan"
            | "BatchWriteItem"
            | "BatchGetItem"
            | "TransactWriteItems"
            | "TransactGetItems"
            | "ExecuteStatement"
            | "ExecuteTransaction"
            | "BatchExecuteStatement"
    )
}

fn supported_integrations(operation: &str) -> Result<(), DdbError> {
    if matches!(
        operation,
        "ExportTableToPointInTime"
            | "EnableKinesisStreamingDestination"
            | "TransactWriteItems"
            | "ExecuteTransaction"
    ) {
        return Err(DdbError::Validation(
            "Native customer-managed tables do not support exports or write transactions".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn prepare(
    store: &Arc<TableStore>,
    registry: &Weak<ServiceRegistry>,
    request: &ServiceRequest,
    operation: &str,
    body: &mut Value,
) -> Result<Prepared, DdbError> {
    let mut prepared = Prepared::default();
    if operation == "CreateTable" && body.get("GlobalTableSourceArn").is_some() {
        if body.get("SSESpecification").is_some() {
            return Err(DdbError::UnsupportedOperation(
                "SSESpecification on native multi-account replicas is not supported".into(),
            ));
        }
        return Ok(prepared);
    }
    if operation == "CreateTable" {
        let Some(selected) = selector(body)?.map(str::to_owned) else {
            return Ok(prepared);
        };
        normalize(body);
        let ctx = ops::Ctx {
            store,
            region: &request.region,
            account: &request.account_id,
        };
        let mut data = ops::prepare_create_table(&ctx, body)?;
        supported_integrations(operation)?;
        if store
            .get(&request.account_id, &request.region, &data.def.name)
            .is_some()
        {
            return Err(DdbError::ResourceInUse("Table already exists".into()));
        }
        let keys = keys(store, registry)?;
        let scope = TableKeyScope::new(
            &request.account_id,
            &request.region,
            &data.def.name,
            uuid::Uuid::new_v4(),
        )?;
        generate_data_key(&keys, scope, &selected, request)
            .await?
            .install(&mut data);
        prepared.create = Some(data);
        return Ok(prepared);
    }
    if operation == "RestoreTableToPointInTime" {
        return prepare_restore(store, registry, request, body).await;
    }
    for (_, target) in authorization_targets(operation, body)? {
        let prefix = format!(
            "arn:aws:dynamodb:{}:{}:table/",
            request.region, request.account_id
        );
        let name = target.strip_prefix(&prefix).unwrap_or(&target).to_owned();
        if prepared
            .targets
            .iter()
            .any(|(existing, _)| existing == &name)
        {
            continue;
        }
        let table = store.get(&request.account_id, &request.region, &name);
        prepared.targets.push((name, table.clone()));
        let Some(table) = table else { continue };
        let (cmk, loaded) = {
            let data = table.read().await;
            (data.cmk.clone(), data.data_cipher.is_some())
        };
        let Some(cmk) = cmk else { continue };
        supported_integrations(operation)?;
        if operation == "UpdateContinuousBackups"
            && body
                .pointer("/PointInTimeRecoverySpecification/PointInTimeRecoveryEnabled")
                .and_then(Value::as_bool)
                == Some(true)
        {
            let keys = keys(store, registry)?;
            keys.authorize(
                &cmk.scope,
                decryption_context(&keys, &cmk, request)?,
                &cmk.envelope,
            )
            .await
            .map_err(kms_error)?;
        }
        if operation == "UpdateTable" && body.get("SSESpecification").is_some() {
            let selected = selector(body)?.ok_or_else(|| {
                DdbError::Validation("Changing a native table KMS key is not implemented".into())
            })?;
            let (_, canonical) = keys(store, registry)?
                .generation_context(
                    &cmk.scope,
                    Some(selected),
                    &request.request_id,
                    identity(request),
                    locallycloud_core::integration::identity::trusted_role(request),
                )
                .await
                .map_err(kms_error)?;
            if canonical != cmk.arn {
                return Err(DdbError::Validation(
                    "Changing a native table KMS key is not implemented".into(),
                ));
            }
            normalize(body);
        }
        if !data_operation(operation) {
            continue;
        }
        authorize_data_key(store, registry, request, table, cmk, loaded).await?;
    }
    Ok(prepared)
}

async fn generate_data_key(
    keys: &TableKeys,
    scope: TableKeyScope,
    selected: &str,
    request: &ServiceRequest,
) -> Result<NativeDataKey, DdbError> {
    let (call, canonical) = keys
        .generation_context(
            &scope,
            Some(selected),
            &request.request_id,
            identity(request),
            locallycloud_core::integration::identity::trusted_role(request),
        )
        .await
        .map_err(kms_error)?;
    let material = keys
        .generate(&scope, call, Some(&canonical))
        .await
        .map_err(kms_error)?;
    let bytes = material
        .plaintext
        .as_slice()
        .try_into()
        .map_err(|_| unavailable())?;
    Ok(NativeDataKey {
        key: NativeKey {
            scope,
            envelope: material.envelope,
            arn: material.key_arn,
            replication_grant: None,
        },
        cipher: Arc::new(StateCipher::with_key(bytes)),
    })
}

pub(crate) struct ReplicaKeyProvisioner<'a> {
    pub store: &'a Arc<TableStore>,
    pub registry: &'a Weak<ServiceRegistry>,
    pub request: &'a ServiceRequest,
}

impl ReplicaKeyProvisioner<'_> {
    pub(crate) async fn provision(
        &self,
        source: Arc<StoredTable>,
        mut key: NativeKey,
        region: &str,
        selected: &str,
    ) -> Result<(NativeKey, NativeDataKey), DdbError> {
        self.authorize_destination(region, key.scope.table_name())?;
        let keys = keys(self.store, self.registry)?;
        let call = decryption_context(&keys, &key, self.request)?;
        open_table(self.store.clone(), source, &keys, &key, call).await?;
        let scope = TableKeyScope::new(
            key.scope.account(),
            region,
            key.scope.table_name(),
            uuid::Uuid::new_v4(),
        )?;
        let mut replica = generate_data_key(&keys, scope, selected, self.request).await?;
        if key.replication_grant.is_none() {
            key.replication_grant = Some(self.grant(&keys, &key).await?);
        } else {
            check_replication_key(&keys, &key).await?;
        }
        replica.key.replication_grant = Some(self.grant(&keys, &replica.key).await?);
        Ok((key, replica))
    }

    fn authorize_destination(&self, region: &str, table: &str) -> Result<(), DdbError> {
        let dispatcher = self
            .registry
            .upgrade()
            .and_then(|registry| registry.internal_dispatcher())
            .ok_or_else(unavailable)?;
        let mut context =
            locallycloud_core::integration::request_context::verified_request_context(self.request);
        context.insert("aws:requestedregion".into(), vec![region.into()]);
        let resource = locallycloud_core::integration::arn::Arn::for_resource(
            "dynamodb",
            region,
            &self.request.account_id,
            &format!("table/{table}"),
        )
        .to_arn_string();
        // https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/globaltables-security.html
        for action in [
            "CreateTable",
            "CreateTableReplica",
            "Query",
            "Scan",
            "UpdateItem",
            "PutItem",
            "GetItem",
            "DeleteItem",
            "BatchWriteItem",
        ] {
            dispatcher
                .authorize_explained(
                    locallycloud_core::integration::authorization::AuthorizationRequest {
                        request_identity: identity(self.request),
                        delegated_identity: locallycloud_core::integration::identity::trusted_role(
                            self.request,
                        ),
                        source_service: "dynamodb".into(),
                        action: format!("dynamodb:{action}"),
                        resource: resource.clone(),
                        context: context.clone(),
                    },
                )
                .map_err(|error| DdbError::denied(action, error))?;
        }
        Ok(())
    }

    async fn grant(&self, keys: &TableKeys, key: &NativeKey) -> Result<String, DdbError> {
        keys.create_replication_grant(
            &key.scope,
            &key.arn,
            &self.request.request_id,
            identity(self.request),
            locallycloud_core::integration::identity::trusted_role(self.request),
        )
        .await
        .map_err(kms_error)
    }
}

async fn check_replication_key(keys: &TableKeys, key: &NativeKey) -> Result<(), DdbError> {
    let grant = key.replication_grant.as_deref().ok_or_else(unavailable)?;
    let call = keys
        .replication_context(&key.scope, &key.arn, grant)
        .map_err(kms_error)?;
    keys.authorize(&key.scope, call, &key.envelope)
        .await
        .map_err(kms_error)
}

pub(crate) async fn authorize_replication(
    store: &Arc<TableStore>,
    registry: &Weak<ServiceRegistry>,
    table: Arc<StoredTable>,
    cmk: &NativeKey,
) -> Result<(), DdbError> {
    let keys = keys(store, registry)?;
    let grant = cmk.replication_grant.as_deref().ok_or_else(unavailable)?;
    let call = keys
        .replication_context(&cmk.scope, &cmk.arn, grant)
        .map_err(kms_error)?;
    open_table(store.clone(), table, &keys, cmk, call).await
}

async fn open_table(
    store: Arc<TableStore>,
    table: Arc<StoredTable>,
    keys: &TableKeys,
    key: &NativeKey,
    call: locallycloud_core::integration::kms::KmsCallContext,
) -> Result<(), DdbError> {
    if table.read().await.data_cipher.is_some() {
        return keys
            .authorize(&key.scope, call, &key.envelope)
            .await
            .map_err(kms_error);
    }
    let plaintext = keys
        .open(&key.scope, call, &key.envelope)
        .await
        .map_err(kms_error)?;
    let bytes = plaintext.as_slice().try_into().map_err(|_| unavailable())?;
    load(
        store,
        table,
        Arc::new(StateCipher::with_key(bytes)),
        key.clone(),
    )
    .await
}

async fn prepare_restore(
    store: &TableStore,
    registry: &Weak<ServiceRegistry>,
    request: &ServiceRequest,
    body: &Value,
) -> Result<Prepared, DdbError> {
    let restore = ops::RestorePoint::parse(body)?;
    let ctx = ops::Ctx {
        store,
        account: &request.account_id,
        region: &request.region,
    };
    let source = ops::get_table(&ctx, &restore.source).await?;
    if store
        .get(&request.account_id, &request.region, &restore.target)
        .is_some()
    {
        return Err(DdbError::ResourceInUse(format!(
            "Table already exists: {}",
            restore.target
        )));
    }
    let (cmk, cipher) = {
        let data = source.read().await;
        (data.cmk.clone(), data.data_cipher.clone())
    };
    let restore_keys = match cmk {
        Some(cmk) => {
            let keys = keys(store, registry)?;
            let call = decryption_context(&keys, &cmk, request)?;
            let source = match cipher {
                Some(cipher) => {
                    keys.authorize(&cmk.scope, call, &cmk.envelope)
                        .await
                        .map_err(kms_error)?;
                    cipher
                }
                None => {
                    let plaintext = keys
                        .open(&cmk.scope, call, &cmk.envelope)
                        .await
                        .map_err(kms_error)?;
                    let bytes = plaintext.as_slice().try_into().map_err(|_| unavailable())?;
                    Arc::new(StateCipher::with_key(bytes))
                }
            };
            let scope = TableKeyScope::new(
                &request.account_id,
                &request.region,
                &restore.target,
                uuid::Uuid::new_v4(),
            )?;
            let target = generate_data_key(&keys, scope, &cmk.arn, request).await?;
            Some(RestoreKeys { source, target })
        }
        None => None,
    };
    let targets = vec![
        (restore.source.clone(), Some(source)),
        (restore.target.clone(), None),
    ];
    Ok(Prepared {
        restore: Some((restore, restore_keys)),
        targets,
        ..Prepared::default()
    })
}

fn decryption_context(
    keys: &TableKeys,
    cmk: &NativeKey,
    request: &ServiceRequest,
) -> Result<locallycloud_core::integration::kms::KmsCallContext, DdbError> {
    keys.decryption_context(
        &cmk.scope,
        &cmk.envelope,
        &request.request_id,
        identity(request),
        locallycloud_core::integration::identity::trusted_role(request),
    )
    .map_err(kms_error)
}

pub(crate) async fn prepare_stream(
    store: &Arc<TableStore>,
    registry: &Weak<ServiceRegistry>,
    request: &ServiceRequest,
    name: &str,
    stream_arn: &str,
) -> Result<(Prepared, bool), DdbError> {
    let table = store.get(&request.account_id, &request.region, name);
    let prepared = Prepared {
        targets: vec![(name.into(), table.clone())],
        ..Prepared::default()
    };
    let Some(table) = table else {
        return Ok((prepared, false));
    };
    let (cmk, loaded) = {
        let data = table.read().await;
        let Some(cmk) = data.cmk.clone() else {
            return Ok((prepared, false));
        };
        if data.stream_arn().as_deref() != Some(stream_arn) {
            return Err(DdbError::ResourceNotFound(format!(
                "Stream not found: {stream_arn}"
            )));
        }
        (cmk, data.data_cipher.is_some())
    };
    authorize_data_key(store, registry, request, table, cmk, loaded).await?;
    Ok((prepared, true))
}

async fn authorize_data_key(
    store: &Arc<TableStore>,
    registry: &Weak<ServiceRegistry>,
    request: &ServiceRequest,
    table: Arc<StoredTable>,
    cmk: NativeKey,
    loaded: bool,
) -> Result<(), DdbError> {
    let keys = keys(store, registry)?;
    let call = decryption_context(&keys, &cmk, request)?;
    if loaded {
        return keys
            .authorize(&cmk.scope, call, &cmk.envelope)
            .await
            .map_err(kms_error);
    }
    let plaintext = keys
        .open(&cmk.scope, call, &cmk.envelope)
        .await
        .map_err(kms_error)?;
    let bytes = plaintext.as_slice().try_into().map_err(|_| unavailable())?;
    load(
        store.clone(),
        table,
        Arc::new(StateCipher::with_key(bytes)),
        cmk,
    )
    .await
}

async fn load(
    store: Arc<TableStore>,
    table: Arc<StoredTable>,
    cipher: Arc<StateCipher>,
    key: NativeKey,
) -> Result<(), DdbError> {
    tokio::task::spawn_blocking(move || {
        let mut data = table.data.blocking_write();
        if data.data_cipher.is_some() { return Ok(()); }
        let state = store.state.as_ref().ok_or_else(unavailable)?;
        let connection = state.connection().map_err(|_| unavailable())?;
        let [account, region, name] = [key.scope.account(), key.scope.region(), key.scope.table_name()];
        let scope = rusqlite::params![account, region, name];
        let mut query = connection.prepare("SELECT item_key,item FROM dynamodb_items WHERE account=?1 AND region=?2 AND name=?3 ORDER BY item_key")
            .map_err(|_| unavailable())?;
        let mut rows = query.query(scope).map_err(|_| unavailable())?;
        // Publish only a complete authenticated load, so a corrupt row never exposes partial data.
        let mut items = std::collections::BTreeMap::new();
        while let Some(row) = rows.next().map_err(|_| unavailable())? {
            let encoded_key: String = row.get(0).map_err(|_| unavailable())?;
            let encoded_item: String = row.get(1).map_err(|_| unavailable())?;
            let item = crate::recovery::decode_item(Some(&cipher), &[account, region, name], &encoded_key, &encoded_item)?;
            let item_key = serde_json::from_str(&encoded_key).map_err(|_| unavailable())?;
            items.insert(item_key, item);
        }
        let mut query = connection.prepare("SELECT sequence,record FROM dynamodb_stream_records WHERE account=?1 AND region=?2 AND name=?3 ORDER BY sequence")
            .map_err(|_| unavailable())?;
        let mut rows = query.query(scope).map_err(|_| unavailable())?;
        let mut stream_records = Vec::new();
        while let Some(row) = rows.next().map_err(|_| unavailable())? {
            let sequence: i64 = row.get(0).map_err(|_| unavailable())?;
            let record: String = row.get(1).map_err(|_| unavailable())?;
            if !record.starts_with(crate::recovery::SEALED) {
                return Err(unavailable());
            }
            stream_records.push(crate::recovery::decode_stream(
                Some(&cipher),
                &[account, region, name],
                sequence,
                &record,
            )?);
        }
        if let Some(sealed) = data.sealed_replica_pending.as_deref() {
            if !sealed.starts_with(crate::recovery::SEALED) {
                return Err(unavailable());
            }
            let decoded = crate::recovery::decode(Some(&cipher), &["dynamodb-replica-outbox", account, region, name], sealed)?;
            data.replica_pending = serde_json::from_str(&decoded).map_err(|_| unavailable())?;
            data.sealed_replica_pending = None;
        }
        data.items = items;
        data.stream_persisted = stream_records.len();
        data.stream_records = stream_records;
        data.data_cipher = Some(cipher);
        Ok(())
    }).await.map_err(|_| unavailable())?
}

pub(crate) async fn describe(
    store: &TableStore,
    registry: &Weak<ServiceRegistry>,
    request: &ServiceRequest,
    operation: &str,
    value: &mut Value,
) {
    let field = match operation {
        "DescribeTable" => "Table",
        "CreateTable" | "UpdateTable" | "RestoreTableToPointInTime" => "TableDescription",
        _ => return,
    };
    let Some(name) = value
        .get(field)
        .and_then(|table| table.get("TableName"))
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return;
    };
    let Some(table) = store.get(&request.account_id, &request.region, &name) else {
        return;
    };
    let Some(key) = table.read().await.cmk.clone() else {
        return;
    };
    value[field]["SSEDescription"] =
        json!({"Status":"ENABLED","SSEType":"KMS","KMSMasterKeyArn":key.arn});
    let (Some(replicas), Ok(keys)) = (
        value[field]["Replicas"].as_array_mut(),
        keys(store, registry),
    ) else {
        return;
    };
    for replica in replicas {
        let Some(region) = replica["RegionName"].as_str() else {
            continue;
        };
        let Some(peer) = store.get(&request.account_id, region, &name) else {
            continue;
        };
        let Some(key) = peer.read().await.cmk.clone() else {
            continue;
        };
        let inaccessible = check_replication_key(&keys, &key).await.is_err();
        replica["KMSMasterKeyId"] = json!(key.arn);
        if inaccessible {
            replica["ReplicaStatus"] = json!("INACCESSIBLE_ENCRYPTION_CREDENTIALS");
        }
    }
}
