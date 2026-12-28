use std::sync::{Arc, Mutex, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use apache_avro::{types::Value as AvroValue, Reader as AvroReader};
use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use http::{HeaderMap, HeaderValue, Method, Uri};
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::handler::{IngressMetadata, NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::{
    verified_caller, AuthorizationError, AuthorizationEvaluator, AuthorizationRequest, Refusal,
};
use locallycloud_core::integration::identity::{
    trusted_role, CallerIdentity, IdentityPropagator, PRINCIPAL_HEADER,
};
use locallycloud_core::integration::RequestIdentity;
#[cfg(test)]
use locallycloud_core::registry::AwsProtocol;
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use parquet::file::reader::{FileReader, SerializedFileReader};
use parquet::record::Field as ParquetField;
use quick_xml::events::Event;
use quick_xml::Reader;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::state::Scope;

mod dml;
mod duckdb;
mod flat;
pub(crate) mod history;
#[cfg(test)]
mod history_tests;
mod parameters;
#[cfg(test)]
mod partitioned_dml_test;
mod sql;
mod unload;
#[cfg(test)]
mod unload_tests;
mod wire;
pub(crate) mod workgroups;
use duckdb::IcebergQueryEngine;
pub use duckdb::{DuckDbEngine, DuckDbInstallation, DuckDbSource};
use sql::{
    apply_limit, apply_predicates, sum_result, Predicate, Projection, QueryResult, ResultColumn,
    SqlParser,
};

pub(crate) const TARGET_PREFIX: &str = "AmazonAthena";
const CONTENT_TYPE: &str = "application/x-amz-json-1.1";
const SCAN_LIMIT: u64 = 64 * 1024 * 1024;
const MAX_S3_LIST_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const JSON_INPUT_FORMAT: &str = "org.apache.hadoop.mapred.TextInputFormat";
const JSON_SERDE: &str = "org.openx.data.jsonserde.JsonSerDe";
const MIN_CLIENT_REQUEST_TOKEN: usize = 32;
const MAX_CLIENT_REQUEST_TOKEN: usize = 128;
const MAX_QUERY_STRING_BYTES: usize = 262_144;
const MIN_EXECUTION_PARAMETERS: usize = 1;
const MIN_EXECUTION_PARAMETER_LENGTH: usize = 1;
const MAX_EXECUTION_PARAMETER_LENGTH: usize = 1024;

#[derive(Clone, Eq, Hash, PartialEq)]
struct QueryKey {
    scope: Scope,
    id: String,
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct TokenKey {
    scope: Scope,
    token: String,
}

#[derive(Clone)]
struct TokenEntry {
    query_id: String,
    spec: String,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
struct QuerySpec {
    query_string: String,
    context: Option<QueryExecutionContext>,
    result_configuration: ResultConfiguration,
    work_group: Option<String>,
    engine: workgroups::Engine,
    selected_engine: String,
    managed_results: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum QueryState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl QueryState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "QUEUED",
            Self::Running => "RUNNING",
            Self::Succeeded => "SUCCEEDED",
            Self::Failed => "FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }

    fn is_active(self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }
}

#[derive(Clone)]
struct AthenaCaller {
    request_identity: RequestIdentity,
    delegated_identity: Option<CallerIdentity>,
}

impl AthenaCaller {
    fn permissive(
        evaluator: &dyn AuthorizationEvaluator,
        request: &ServiceRequest,
    ) -> Option<Self> {
        let (mut request_identity, delegated_identity) =
            verified_caller(evaluator, request).ok().or_else(|| {
                // In permissive mode the front door admits unsigned requests.
                // Only a verified signature can become a forwarded AWS identity.
                let access_key_id = RequestIdentity::access_key_from_authorization(
                    request
                        .headers
                        .get(http::header::AUTHORIZATION)?
                        .to_str()
                        .ok()?,
                )?;
                evaluator
                    .verify_sigv4(
                        &request.account_id,
                        &request.method,
                        &request.uri,
                        &request.headers,
                        &request.body,
                        &request.region,
                        "athena",
                    )
                    .then(|| {
                        (
                            RequestIdentity {
                                account_id: request.account_id.clone(),
                                access_key_id: Some(access_key_id),
                                arn: None,
                            },
                            None,
                        )
                    })
            })?;
        if delegated_identity.is_none() {
            request_identity.arn = Some(evaluator.resolve_caller_arn(&request_identity).ok()??);
        }
        Some(Self {
            request_identity,
            delegated_identity,
        })
    }
}

fn attach_dispatch_identity(
    headers: &mut HeaderMap,
    caller: Option<&AthenaCaller>,
    region: &str,
    service: &str,
) -> Result<(), http::header::InvalidHeaderValue> {
    let delegated = caller.and_then(|caller| caller.delegated_identity.as_ref());
    let access_key = match delegated {
        Some(identity) => {
            IdentityPropagator::attach(headers, identity);
            None
        }
        None => {
            if let Some(arn) = caller.and_then(|caller| caller.request_identity.arn.as_deref()) {
                headers.insert(PRINCIPAL_HEADER, HeaderValue::from_str(arn)?);
            }
            caller.and_then(|caller| caller.request_identity.access_key_id.as_deref())
        }
    };
    let access_key = access_key.unwrap_or("locallycloud");
    headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!(
            "AWS4-HMAC-SHA256 Credential={access_key}/19700101/{region}/{service}/aws4_request"
        ))?,
    );
    Ok(())
}

#[derive(Clone)]
struct QueryRecord {
    lazy_result: bool,
    mutation: QueryMutation,
    lifecycle: Arc<Mutex<()>>,
    persistence: Option<history::QueryPersistence>,
    id: String,
    spec: QuerySpec,
    effective_output_location: S3Location,
    state: QueryState,
    submission_time: f64,
    completion_time: Option<f64>,
    reason: Option<String>,
    failure_kind: Option<QueryFailureKind>,
    scanned_bytes: u64,
    result: Option<QueryResult>,
    result_token: String,
    caller: Option<AthenaCaller>,
}

#[derive(Clone)]
enum QueryMutation {
    None,
    Publishing(Option<IcebergPublication>),
    Committed(u64),
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct IcebergPublication {
    database: String,
    table: String,
    metadata_location: String,
    updated: u64,
    scanned: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    receipt_required: bool,
}

impl QueryMutation {
    fn update_count(&self) -> Option<u64> {
        match self {
            Self::None | Self::Publishing(_) => None,
            Self::Committed(count) => Some(*count),
        }
    }

    fn is_publishing(&self) -> bool {
        matches!(self, Self::Publishing(_))
    }

    fn intent(&self) -> Option<&IcebergPublication> {
        match self {
            Self::Publishing(intent) => intent.as_ref(),
            Self::None | Self::Committed(_) => None,
        }
    }
}

#[derive(Clone)]
pub(crate) struct AthenaHandler {
    pub(crate) state: Arc<crate::state::AnalyticsState>,
    query_engine: Option<DuckDbSource>,
    registry: Weak<ServiceRegistry>,
    queries: Arc<DashMap<QueryKey, Arc<Mutex<QueryRecord>>>>,
    tokens: Arc<DashMap<TokenKey, TokenEntry>>,
    lifecycle: Arc<Mutex<()>>,
}

impl AthenaHandler {
    #[cfg(test)]
    pub(crate) fn new(registry: Weak<ServiceRegistry>) -> Self {
        Self::with_query_engine(registry, None)
    }

    #[cfg(test)]
    pub(crate) fn with_query_engine(
        registry: Weak<ServiceRegistry>,
        query_engine: Option<Arc<DuckDbEngine>>,
    ) -> Self {
        Self::with_state(
            Arc::new(crate::state::AnalyticsState::new()),
            registry,
            query_engine.map(DuckDbSource::Explicit),
        )
    }

    pub(crate) fn with_state(
        state: Arc<crate::state::AnalyticsState>,
        registry: Weak<ServiceRegistry>,
        query_engine: Option<DuckDbSource>,
    ) -> Self {
        Self {
            queries: Arc::clone(&state.query_history.queries),
            tokens: Arc::clone(&state.query_history.tokens),
            lifecycle: Arc::clone(&state.query_history.lifecycle),
            state,
            query_engine,
            registry,
        }
    }

    async fn process(&self, request: &ServiceRequest) -> Result<Value, AthenaError> {
        let (operation, body) = wire::Protocol::for_path(request.uri.path()).decode(request)?;
        let caller = self.authorize(request, operation, &body)?;
        let scope = Scope::new(&request.account_id, &request.region);
        if matches!(
            operation,
            "CreateWorkGroup" | "UpdateWorkGroup" | "StartQueryExecution"
        ) {
            let state = Arc::clone(&self.state);
            let role_scope = scope.clone();
            let role_operation = operation.to_owned();
            let body = body.clone();
            let required = tokio::task::spawn_blocking(move || {
                workgroups::requires_service_role(&state, &role_scope, &role_operation, &body)
            })
            .await
            .map_err(|_| AthenaError::Internal)??;
            if required {
                self.ensure_service_linked_role(&scope, caller.as_ref())
                    .await?;
            }
        }
        if matches!(
            operation,
            "CreateWorkGroup"
                | "GetWorkGroup"
                | "UpdateWorkGroup"
                | "DeleteWorkGroup"
                | "ListWorkGroups"
                | "ListEngineVersions"
        ) {
            let handler = self.clone();
            let scope = Scope::new(&request.account_id, &request.region);
            let operation = operation.to_owned();
            return tokio::task::spawn_blocking(move || {
                let _gate = handler
                    .lifecycle
                    .lock()
                    .map_err(|_| AthenaError::Internal)?;
                if operation == "DeleteWorkGroup" {
                    return handler.delete_workgroup(&scope, &body);
                }
                workgroups::operation(&handler.state, &scope, &operation, &body)
            })
            .await
            .map_err(|_| AthenaError::Internal)?;
        }
        match operation {
            "ListQueryExecutions" => {
                let state = Arc::clone(&self.state);
                let input = decode(&body)?;
                tokio::task::spawn_blocking(move || state.query_history.list(&state, &scope, input))
                    .await
                    .map_err(|_| AthenaError::Internal)?
            }
            "StartQueryExecution" => {
                self.start_query_execution(decode(&body)?, request, caller)
                    .await
            }
            "GetQueryExecution" => self.get_query_execution(decode(&body)?, request),
            "StopQueryExecution" => {
                let handler = self.clone();
                let input = decode(&body)?;
                tokio::task::spawn_blocking(move || handler.stop_query_execution(input, &scope))
                    .await
                    .map_err(|_| AthenaError::Internal)?
            }
            "GetQueryResultStream" => Err(AthenaError::Unsupported(
                "GetQueryResultStream (Arrow streaming) is not supported by native Athena".into(),
            )),
            "GetQueryResults" => {
                self.get_query_results(decode(&body)?, request, caller.as_ref())
                    .await
            }
            _ => Err(AthenaError::InvalidRequest(
                "The requested Athena operation is not supported".into(),
            )),
        }
    }

    async fn ensure_service_linked_role(
        &self,
        scope: &Scope,
        caller: Option<&AthenaCaller>,
    ) -> Result<(), AthenaError> {
        const SERVICE: &str = "ops.athena.amazonaws.com";
        let registry = self.registry.upgrade().ok_or(AthenaError::Internal)?;
        let evaluator = registry
            .authorization_evaluator(&ServiceName::new("iam"))
            .ok_or(AthenaError::Internal)?;
        if evaluator
            .service_linked_role_exists(scope.account_id(), SERVICE)
            .map_err(|_| AthenaError::Internal)?
        {
            return Ok(());
        }
        let dispatcher = registry
            .internal_dispatcher()
            .ok_or(AthenaError::Internal)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        attach_dispatch_identity(&mut headers, caller, scope.region(), "iam")
            .map_err(|_| AthenaError::Internal)?;
        let response = dispatcher.dispatch_scoped(&Method::POST,&Uri::from_static("/"),&headers,Bytes::from_static(b"Action=CreateServiceLinkedRole&Version=2010-05-08&AWSServiceName=ops.athena.amazonaws.com"),&Uuid::new_v4().to_string(),scope.account_id(),scope.region()).await;
        let status = response.status();
        if status.is_success()
            || evaluator
                .service_linked_role_exists(scope.account_id(), SERVICE)
                .map_err(|_| AthenaError::Internal)?
        {
            return Ok(());
        }
        if matches!(status.as_u16(), 400 | 401 | 403) {
            return Err(AthenaError::ModeledInvalidRequest { message:"Cannot create the Athena service-linked role. Grant iam:CreateServiceLinkedRole for ops.athena.amazonaws.com or ask an administrator to create the role.".into(), code:"SLR_CREATION_ACCESS_DENIED" });
        }
        Err(AthenaError::Internal)
    }

    fn authorize(
        &self,
        request: &ServiceRequest,
        operation: &str,
        body: &[u8],
    ) -> Result<Option<AthenaCaller>, AthenaError> {
        let Some(registry) = self.registry.upgrade() else {
            return Err(AthenaError::Internal);
        };
        let Some(evaluator) = registry.authorization_evaluator(&ServiceName::new("iam")) else {
            return Ok(None);
        };
        if !evaluator.strict_sigv4_required() {
            return Ok(match operation {
                "StartQueryExecution"
                | "GetQueryResults"
                | "CreateWorkGroup"
                | "UpdateWorkGroup" => AthenaCaller::permissive(evaluator.as_ref(), request),
                _ => None,
            });
        }
        let delegated_identity = trusted_role(request);
        let access_key_id = if delegated_identity.is_some() {
            None
        } else {
            if ![
                "x-locallycloud-verified-external-sigv4",
                "x-locallycloud-verified-internal-scope",
            ]
            .iter()
            .any(|header| request.headers.get(*header) == Some(&HeaderValue::from_static("1")))
            {
                return Err(AthenaError::AccessDenied);
            }
            Some(
                request
                    .headers
                    .get(http::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .and_then(RequestIdentity::access_key_from_authorization)
                    .ok_or(AthenaError::AccessDenied)?,
            )
        };
        let caller = AthenaCaller {
            request_identity: RequestIdentity {
                account_id: request.account_id.clone(),
                access_key_id,
                arn: None,
            },
            delegated_identity,
        };
        let input: Value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(body)
                .map_err(|_| AthenaError::InvalidRequest("Request body is invalid".into()))?
        };
        let work_group = input
            .get("WorkGroup")
            .or_else(|| input.get("Name"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                let id = input.get("QueryExecutionId")?.as_str()?;
                let query = self.query(&request.account_id, &request.region, id).ok()?;
                let query = query.lock().ok()?;
                Some(
                    query
                        .spec
                        .work_group
                        .clone()
                        .unwrap_or_else(|| workgroups::PRIMARY.into()),
                )
            })
            .unwrap_or_else(|| workgroups::PRIMARY.into());
        let resource = if matches!(operation, "ListEngineVersions" | "ListWorkGroups") {
            "*".into()
        } else {
            format!(
                "arn:aws:athena:{}:{}:workgroup/{work_group}",
                request.region, request.account_id
            )
        };
        evaluator
            .authorize_explained(AuthorizationRequest {
                request_identity: caller.request_identity.clone(),
                delegated_identity: caller.delegated_identity.clone(),
                source_service: "athena".into(),
                action: format!("athena:{operation}"),
                resource,
                context: Default::default(),
            })
            .map_err(AthenaError::from)?;
        Ok(Some(caller))
    }

    async fn start_query_execution(
        &self,
        input: StartQueryExecutionRequest,
        request: &ServiceRequest,
        caller: Option<AthenaCaller>,
    ) -> Result<Value, AthenaError> {
        let handler = self.clone();
        let scope = Scope::new(&request.account_id, &request.region);
        tokio::task::spawn_blocking(move || {
            let _gate = handler
                .lifecycle
                .lock()
                .map_err(|_| AthenaError::Internal)?;
            handler.start_query_blocking(input, scope, caller)
        })
        .await
        .map_err(|_| AthenaError::Internal)?
    }

    fn start_query_blocking(
        &self,
        mut input: StartQueryExecutionRequest,
        scope: Scope,
        caller: Option<AthenaCaller>,
    ) -> Result<Value, AthenaError> {
        validate_start(&input)?;
        let token_spec = serde_json::to_string(&input).map_err(|_| AthenaError::Internal)?;
        let workgroup = workgroups::resolve(
            &self.state,
            &scope,
            input.work_group.as_deref().unwrap_or(workgroups::PRIMARY),
        )?;
        let (engine, managed_results) = workgroups::select(&workgroup, &mut input)?;
        let selected_engine = input
            .engine_version
            .clone()
            .unwrap_or_else(|| workgroup.selected_engine().into());
        let query_string = parameters::bind(
            &input.query_string,
            input.execution_parameters.as_deref().unwrap_or(&[]),
            engine,
        )?;
        let spec = QuerySpec {
            engine,
            selected_engine,
            managed_results,
            query_string,
            context: input.query_execution_context,
            result_configuration: ResultConfiguration {
                output_location: input
                    .result_configuration
                    .and_then(|config| config.output_location)
                    .unwrap_or_default(),
            },
            work_group: input.work_group,
        };

        if let Some(token) = input.client_request_token {
            let token_key = TokenKey {
                scope: scope.clone(),
                token,
            };
            match self.tokens.entry(token_key) {
                Entry::Occupied(entry) => {
                    let prior = entry.get();
                    if prior.spec != token_spec {
                        return Err(AthenaError::InvalidRequest(
                            "ClientRequestToken was reused with different query parameters".into(),
                        ));
                    }
                    return Ok(json!({ "QueryExecutionId": prior.query_id }));
                }
                Entry::Vacant(entry) => {
                    let query_id = self.insert_query(
                        scope,
                        spec.clone(),
                        caller.clone(),
                        Some((&entry.key().token, &token_spec)),
                    )?;
                    entry.insert(TokenEntry {
                        query_id: query_id.clone(),
                        spec: token_spec,
                    });
                    return Ok(json!({ "QueryExecutionId": query_id }));
                }
            }
        }

        let query_id = self.insert_query(scope, spec, caller, None)?;
        Ok(json!({ "QueryExecutionId": query_id }))
    }

    fn delete_workgroup(&self, scope: &Scope, body: &[u8]) -> Result<Value, AthenaError> {
        let (name, recursive) = workgroups::deletion(body)?;
        let mut has_queries = false;
        for entry in self
            .queries
            .iter()
            .filter(|entry| entry.key().scope == *scope)
        {
            let query = entry.value().lock().map_err(|_| AthenaError::Internal)?;
            let belongs_to_group = query
                .spec
                .work_group
                .as_deref()
                .unwrap_or(workgroups::PRIMARY)
                == name;
            if belongs_to_group && query.mutation.is_publishing() {
                return Err(AthenaError::InvalidRequest(
                    "A query is publishing Iceberg changes in this workgroup".into(),
                ));
            }
            has_queries |= belongs_to_group;
        }
        if has_queries && !recursive {
            return Err(AthenaError::InvalidRequest(
                "WorkGroup is not empty. Set RecursiveDeleteOption to delete its contents.".into(),
            ));
        }
        let output = workgroups::operation(&self.state, scope, "DeleteWorkGroup", body)?;
        if recursive {
            self.queries.retain(|key, query| {
                if key.scope != *scope {
                    return true;
                }
                let Ok(mut query) = query.lock() else {
                    return true;
                };
                if query
                    .spec
                    .work_group
                    .as_deref()
                    .unwrap_or(workgroups::PRIMARY)
                    != name
                {
                    return true;
                }
                if query.state.is_active() {
                    query.state = QueryState::Cancelled;
                    query.completion_time = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .ok()
                        .map(|time| time.as_secs_f64());
                }
                false
            });
            self.tokens.retain(|key, token| {
                key.scope != *scope
                    || self.queries.contains_key(&QueryKey {
                        scope: scope.clone(),
                        id: token.query_id.clone(),
                    })
            });
        }
        Ok(output)
    }

    fn insert_query(
        &self,
        scope: Scope,
        spec: QuerySpec,
        caller: Option<AthenaCaller>,
        token: Option<(&str, &str)>,
    ) -> Result<String, AthenaError> {
        let id = Uuid::new_v4().to_string();
        let output = if spec.managed_results {
            S3Location {
                bucket: String::new(),
                key: String::new(),
            }
        } else {
            parse_s3_location(&spec.result_configuration.output_location)
                .map_err(|_| AthenaError::Internal)?
        };
        let effective_output_location = S3Location {
            bucket: output.bucket,
            key: if unload::is_unload(&spec.query_string) {
                unload::manifest_key(&output.key, &id)
            } else {
                output_key(&output.key, &id)
            },
        };
        let record = Arc::new(Mutex::new(QueryRecord {
            lazy_result: false,
            mutation: QueryMutation::None,
            lifecycle: self.lifecycle.clone(),
            persistence: self.state.persistence.as_ref().map(|store| {
                history::QueryPersistence::new(
                    Arc::clone(store),
                    scope.clone(),
                    Arc::clone(&self.lifecycle),
                )
            }),
            id: id.clone(),
            spec,
            effective_output_location,
            state: QueryState::Queued,
            submission_time: now_epoch()?,
            completion_time: None,
            reason: None,
            failure_kind: None,
            scanned_bytes: 0,
            result: None,
            result_token: Uuid::new_v4().to_string(),
            caller,
        }));
        {
            let query = record.lock().map_err(|_| AthenaError::Internal)?;
            if let Some(persistence) = &query.persistence {
                persistence
                    .insert(&query, token)
                    .map_err(|_| AthenaError::Internal)?;
            }
        }
        self.queries.insert(
            QueryKey {
                scope: scope.clone(),
                id: id.clone(),
            },
            Arc::clone(&record),
        );
        let registry = self.registry.clone();
        let engine = self.query_engine.clone();
        tokio::spawn(async move {
            run_query(registry, scope, record, engine).await;
        });
        Ok(id)
    }

    fn get_query_execution(
        &self,
        input: QueryExecutionRequest,
        request: &ServiceRequest,
    ) -> Result<Value, AthenaError> {
        let record = self.query(
            &request.account_id,
            &request.region,
            &input.query_execution_id,
        )?;
        let record = record.lock().map_err(|_| AthenaError::Internal)?;
        let mut status = serde_json::Map::new();
        status.insert("State".into(), record.state.as_str().into());
        status.insert("SubmissionDateTime".into(), record.submission_time.into());
        if let Some(time) = record.completion_time {
            status.insert("CompletionDateTime".into(), time.into());
        }
        if let Some(reason) = &record.reason {
            status.insert("StateChangeReason".into(), reason.clone().into());
        }
        if let (Some(QueryFailureKind::IcebergCommitConflict), Some(reason)) =
            (record.failure_kind, &record.reason)
        {
            status.insert("AthenaError".into(), iceberg_conflict_error(reason));
        }
        let context = serde_json::to_value(record.spec.context.clone().unwrap_or_default())
            .map_err(|_| AthenaError::Internal)?;
        let result_configuration = if record.spec.managed_results {
            json!({})
        } else {
            json!({ "OutputLocation": record.effective_output_location.uri() })
        };
        let mut response = json!({
            "QueryExecution": {
                "QueryExecutionId": record.id,
                "Query": record.spec.query_string,
                "StatementType": "DML",
                "QueryExecutionContext": context,
                "ResultConfiguration": result_configuration,
                "Status": Value::Object(status),
                "Statistics": { "DataScannedInBytes": record.scanned_bytes },
                "WorkGroup": record.spec.work_group.as_deref().unwrap_or("primary"),
                "EngineVersion": { "SelectedEngineVersion": record.spec.selected_engine, "EffectiveEngineVersion": record.spec.engine.name() },
                "ManagedQueryResultsConfiguration": { "Enabled": record.spec.managed_results }
            }
        });
        if unload::is_unload(&record.spec.query_string) {
            response["QueryExecution"]["SubstatementType"] = json!("UNLOAD");
            if record.state == QueryState::Succeeded && !record.spec.managed_results {
                response["QueryExecution"]["Statistics"]["DataManifestLocation"] =
                    json!(record.effective_output_location.uri());
            }
        }
        Ok(response)
    }

    fn stop_query_execution(
        &self,
        input: QueryExecutionRequest,
        scope: &Scope,
    ) -> Result<Value, AthenaError> {
        let record = self.query(
            scope.account_id(),
            scope.region(),
            &input.query_execution_id,
        )?;
        let completed = now_epoch()?;
        commit_query(
            &record,
            |query| query.state.is_active() && !query.mutation.is_publishing(),
            move |query| {
                query.state = QueryState::Cancelled;
                query.completion_time = Some(completed);
                query.reason = Some("Query was cancelled by StopQueryExecution".into());
            },
        )
        .map_err(|_| AthenaError::Internal)?;
        Ok(json!({}))
    }

    async fn get_query_results(
        &self,
        input: GetQueryResultsRequest,
        request: &ServiceRequest,
        caller: Option<&AthenaCaller>,
    ) -> Result<Value, AthenaError> {
        match input.query_result_type.as_deref() {
            None | Some("DATA_ROWS" | "DATA_MANIFEST") => {}
            Some(_) => {
                return Err(AthenaError::ModeledInvalidRequest {
                    message: "1 validation error detected: Value at 'queryResultType' failed to satisfy constraint: Member must satisfy enum value set: [DATA_MANIFEST, DATA_ROWS]".into(),
                    code: "INVALID_INPUT",
                });
            }
        }
        let max_results = input.max_results.unwrap_or(1000);
        if max_results > 1000 {
            return Err(AthenaError::ModeledInvalidRequest {
                message: "MaxResults is more than maximum allowed length 1000".into(),
                code: "INVALID_INPUT",
            });
        }
        if max_results < 1 {
            return Err(AthenaError::InvalidRequest(
                "MaxResults must be between 1 and 1000".into(),
            ));
        }
        let record = self.query(
            &request.account_id,
            &request.region,
            &input.query_execution_id,
        )?;
        let manifest = input.query_result_type.as_deref() == Some("DATA_MANIFEST");
        let is_unload = {
            let query = record.lock().map_err(|_| AthenaError::Internal)?;
            unload::is_unload(&query.spec.query_string)
        };
        if manifest && !is_unload {
            return Err(AthenaError::ModeledInvalidRequest {
                message: format!("Manifest files are only available for INSERT, CTAS (CREATE TABLE AS SELECT), and UNLOAD queries. query {} does not generate a manifest file.", input.query_execution_id),
                code: "RESULT_NOT_FOUND",
            });
        }
        if is_unload && !manifest {
            return Err(AthenaError::Unsupported(
                "Native UNLOAD results require QueryResultType DATA_MANIFEST".into(),
            ));
        }
        let lazy = {
            let query = record.lock().map_err(|_| AthenaError::Internal)?;
            if query.state == QueryState::Succeeded
                && query.spec.managed_results
                && query.lazy_result
            {
                Some(query.clone())
            } else {
                None
            }
        };
        if let Some(query) = lazy {
            let result_token = query.result_token.clone();
            let update_count = query.mutation.update_count().unwrap_or_default();
            let result = tokio::task::spawn_blocking(move || {
                query
                    .persistence
                    .as_ref()
                    .ok_or_else(|| std::io::Error::other("query persistence unavailable"))?
                    .load_result(&query)
            })
            .await
            .map_err(|_| AthenaError::Internal)?
            .map_err(|_| AthenaError::Internal)?
            .ok_or_else(|| AthenaError::ModeledInvalidRequest {
                message: "Could not find results".into(),
                code: "RESULT_NOT_FOUND",
            })?;
            let columns = result.columns.iter().map(ResultColumn::metadata).collect();
            return result_page(
                &input,
                if manifest {
                    result.rows.get(1..).ok_or(AthenaError::Internal)?
                } else {
                    &result.rows
                },
                columns,
                &result_token,
                max_results as usize,
                update_count,
            );
        }
        let (columns, bucket, key, result_token, update_count) = {
            let record = record.lock().map_err(|_| AthenaError::Internal)?;
            if record.state != QueryState::Succeeded {
                return Err(AthenaError::InvalidRequest(
                    "Query results are available only for SUCCEEDED queries".into(),
                ));
            }
            let result = record.result.as_ref().ok_or(AthenaError::Internal)?;
            let columns = result
                .columns
                .iter()
                .map(ResultColumn::metadata)
                .collect::<Vec<_>>();
            let update_count = record.mutation.update_count().unwrap_or_default();
            if record.spec.managed_results {
                return result_page(
                    &input,
                    if manifest {
                        result.rows.get(1..).ok_or(AthenaError::Internal)?
                    } else {
                        &result.rows
                    },
                    columns,
                    &record.result_token,
                    max_results as usize,
                    update_count,
                );
            }
            (
                columns,
                record.effective_output_location.bucket.clone(),
                record.effective_output_location.key.clone(),
                record.result_token.clone(),
                update_count,
            )
        };
        let uri = format!(
            "/{}/{}",
            percent_encode(&bucket, false),
            percent_encode(&key, true)
        )
        .parse()
        .map_err(|_| AthenaError::Internal)?;
        let response = s3_request(
            &self.registry,
            &Scope::new(&request.account_id, &request.region),
            caller,
            "s3:GetObject",
            format!("arn:aws:s3:::{bucket}/{key}"),
            Method::GET,
            uri,
            HeaderMap::new(),
            Bytes::new(),
        )
        .await
        .map_err(|error| match error {
            WorkerFailure::Failed {
                kind: Some(QueryFailureKind::AccessDenied),
                ..
            } => AthenaError::AccessDenied,
            _ => AthenaError::Internal,
        })?;
        match response.status().as_u16() {
            401 | 403 => return Err(AthenaError::AccessDenied),
            404 => {
                return Err(AthenaError::ModeledInvalidRequest {
                    message: "Could not find results".into(),
                    code: "RESULT_NOT_FOUND",
                });
            }
            200..=299 => {}
            _ => {
                return Err(AthenaError::InvalidRequest(
                    "Query result object could not be read from S3".into(),
                ));
            }
        }
        let body = axum::body::to_bytes(response.into_body(), MAX_RESULT_BYTES)
            .await
            .map_err(|_| AthenaError::Internal)?;
        // Decode the currently authorized object, rather than cached execution rows.
        // The existing S3 read retains reader identity and IAM/KMS checks.
        let rows =
            sql::result_csv_rows(&body, columns.len()).map_err(AthenaError::InvalidRequest)?;
        result_page(
            &input,
            &rows,
            columns,
            &result_token,
            max_results as usize,
            update_count,
        )
    }

    fn query(
        &self,
        account_id: &str,
        region: &str,
        query_id: &str,
    ) -> Result<Arc<Mutex<QueryRecord>>, AthenaError> {
        self.queries
            .get(&QueryKey {
                scope: Scope::new(account_id, region),
                id: query_id.to_owned(),
            })
            .map(|record| Arc::clone(record.value()))
            .ok_or_else(|| AthenaError::ModeledInvalidRequest {
                message: format!("QueryExecution {query_id} was not found"),
                code: "QUERY_EXECUTION_NOT_FOUND",
            })
    }
}

fn result_page(
    input: &GetQueryResultsRequest,
    rows: &[Vec<Option<String>>],
    columns: Vec<Value>,
    result_token: &str,
    max_results: usize,
    update_count: u64,
) -> Result<Value, AthenaError> {
    let invalid_token = || AthenaError::ModeledInvalidRequest {
        message: format!(
            "Malformed nextPageToken {}",
            input.next_token.as_deref().unwrap_or("")
        ),
        code: "INVALID_INPUT",
    };
    let start = match input.next_token.as_deref() {
        None => 0,
        Some(token) if token == result_token => 1,
        Some(token) => token
            .strip_prefix(&format!("{result_token}:"))
            .and_then(|offset| offset.parse::<usize>().ok())
            .filter(|offset| *offset > 0 && *offset <= rows.len())
            .ok_or_else(invalid_token)?,
    };
    if start > rows.len() {
        return Err(invalid_token());
    }
    let end = start.saturating_add(max_results).min(rows.len());
    let page = rows[start..end]
        .iter()
        .map(|row| {
            json!({
                "Data": row.iter().map(|value| match value {
                    Some(value) => json!({"VarCharValue": value}),
                    None => json!({}),
                }).collect::<Vec<_>>()
            })
        })
        .collect::<Vec<_>>();
    let mut output = json!({
        "ResultSet": {"ResultSetMetadata": {"ColumnInfo": columns}, "Rows": page},
        "UpdateCount": update_count
    });
    // AWS may emit a cursor after a full final page; a shorter page terminates.
    if end - start == max_results {
        output["NextToken"] = format!("{result_token}:{end}").into();
    }
    Ok(output)
}

#[async_trait]
impl NativeHandler for AthenaHandler {
    fn ingress_metadata(&self, method: &Method, path: &str) -> Option<IngressMetadata> {
        let protocol = wire::Protocol::for_path(path);
        match protocol {
            wire::Protocol::JsonRpc => None,
            wire::Protocol::Rest => Some(IngressMetadata {
                protocol: protocol.error_protocol(),
                operation: wire::rest_operation(method, path),
            }),
        }
    }

    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let state = self.state.clone();
        let account = account.to_owned();
        tokio::task::spawn_blocking(move || {
            let groups = state
                .workgroups
                .lock()
                .map_err(|_| "Athena inventory unavailable")?;
            Ok(groups
                .iter()
                .filter(|(scope, groups)| {
                    scope.account_id() == account
                        && groups.keys().any(|name| name != workgroups::PRIMARY)
                })
                .map(|(scope, _)| scope.region().to_owned())
                .collect())
        })
        .await
        .map_err(|_| "Athena inventory worker failed")?
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let protocol = wire::Protocol::for_path(request.uri.path());
        match self.process(&request).await {
            Ok(value) => Response::builder()
                .status(200)
                .header(http::header::CONTENT_TYPE, protocol.content_type())
                .header("x-amzn-RequestId", &request.request_id)
                .body(Body::from(value.to_string()))
                .expect("Athena JSON response is valid"),
            Err(error) => {
                let detail = match &error {
                    AthenaError::ModeledInvalidRequest { code, .. } => Some(*code),
                    _ => None,
                };
                let mut rendered = AwsError::from(error)
                    .with_request_id(request.request_id)
                    .with_rest_json_message_key("Message")
                    .render(protocol.error_protocol());
                if let Some(code) = detail {
                    let mut body: Value =
                        serde_json::from_str(&rendered.body).expect("rendered JSON error is valid");
                    body["AthenaErrorCode"] = code.into();
                    rendered.body = body.to_string();
                }
                rendered.into_response()
            }
        }
    }
}

#[derive(Debug)]
enum AthenaError {
    InvalidRequest(String),
    ModeledInvalidRequest {
        message: String,
        code: &'static str,
    },
    AccessDenied,
    /// A same-account IAM denial with the AWS explanation.
    AccessDeniedExplained(String),
    Internal,
    Unsupported(String),
}

const ATHENA_ACCESS_DENIED: &str = "AccessDeniedException";
const ATHENA_UNEXPLAINED_DENIAL: &str = "Access denied";
/// Athena reports AccessDeniedException with HTTP 400.
const ATHENA_ACCESS_DENIED_STATUS: u16 = 400;

/// AWS explains same-account IAM denials; other refusals keep the generic message.
impl From<Refusal> for AthenaError {
    fn from(refusal: Refusal) -> Self {
        match refusal.denial {
            Some(denial) => AthenaError::AccessDeniedExplained(denial.message()),
            None => AthenaError::AccessDenied,
        }
    }
}

impl From<AthenaError> for AwsError {
    fn from(error: AthenaError) -> Self {
        match error {
            AthenaError::Unsupported(message) => {
                AwsError::new("UnsupportedOperation", message, 400)
            }
            AthenaError::ModeledInvalidRequest { message, .. }
            | AthenaError::InvalidRequest(message) => {
                AwsError::new("InvalidRequestException", message, 400)
            }
            AthenaError::AccessDenied => AwsError::new(
                ATHENA_ACCESS_DENIED,
                ATHENA_UNEXPLAINED_DENIAL,
                ATHENA_ACCESS_DENIED_STATUS,
            ),
            AthenaError::AccessDeniedExplained(message) => {
                AwsError::new(ATHENA_ACCESS_DENIED, message, ATHENA_ACCESS_DENIED_STATUS)
            }
            AthenaError::Internal => AwsError::new(
                "InternalServerException",
                "Athena could not complete the request",
                500,
            ),
        }
    }
}

#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct QueryExecutionContext {
    database: Option<String>,
    catalog: Option<String>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct ResultConfiguration {
    output_location: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct QueryResultConfiguration {
    output_location: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct StartQueryExecutionRequest {
    query_string: String,
    client_request_token: Option<String>,
    query_execution_context: Option<QueryExecutionContext>,
    result_configuration: Option<QueryResultConfiguration>,
    work_group: Option<String>,
    engine_version: Option<String>,
    execution_parameters: Option<Vec<String>>,
    #[serde(flatten)]
    unsupported: std::collections::BTreeMap<String, Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct QueryExecutionRequest {
    query_execution_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct GetQueryResultsRequest {
    query_result_type: Option<String>,
    query_execution_id: String,
    max_results: Option<i64>,
    next_token: Option<String>,
}

fn validate_start(input: &StartQueryExecutionRequest) -> Result<(), AthenaError> {
    for (field, value) in &input.unsupported {
        if !matches!(
            field.as_str(),
            "EngineConfiguration" | "ResultReuseConfiguration"
        ) {
            return Err(AthenaError::InvalidRequest(
                "Request body contains an unknown field".into(),
            ));
        }
        let inactive_reuse = field == "ResultReuseConfiguration"
            && value == &json!({"ResultReuseByAgeConfiguration":{"Enabled":false}});
        if !value.is_null() && value != &json!({}) && value != &json!([]) && !inactive_reuse {
            return Err(AthenaError::Unsupported(format!(
                "{field} is not supported by native Athena"
            )));
        }
    }
    if input.query_string.is_empty() || input.query_string.len() > MAX_QUERY_STRING_BYTES {
        return Err(AthenaError::InvalidRequest(format!(
            "QueryString must contain 1 to {MAX_QUERY_STRING_BYTES} UTF-8 bytes"
        )));
    }
    if input.client_request_token.as_ref().is_some_and(|token| {
        !(MIN_CLIENT_REQUEST_TOKEN..=MAX_CLIENT_REQUEST_TOKEN).contains(&token.chars().count())
    }) {
        return Err(AthenaError::InvalidRequest(
            format!("ClientRequestToken must contain {MIN_CLIENT_REQUEST_TOKEN} to {MAX_CLIENT_REQUEST_TOKEN} characters"),
        ));
    }
    if let Some(parameters) = &input.execution_parameters {
        if parameters.len() < MIN_EXECUTION_PARAMETERS {
            return Err(AthenaError::InvalidRequest(format!(
                "ExecutionParameters must contain at least {MIN_EXECUTION_PARAMETERS} value"
            )));
        }
        for parameter in parameters {
            let length = parameter
                .chars()
                .take(MAX_EXECUTION_PARAMETER_LENGTH + 1)
                .count();
            if !(MIN_EXECUTION_PARAMETER_LENGTH..=MAX_EXECUTION_PARAMETER_LENGTH).contains(&length)
            {
                return Err(AthenaError::InvalidRequest(format!(
                    "ExecutionParameters values must contain {MIN_EXECUTION_PARAMETER_LENGTH} to {MAX_EXECUTION_PARAMETER_LENGTH} characters"
                )));
            }
        }
    }
    if let Some(context) = &input.query_execution_context {
        if context
            .database
            .as_ref()
            .is_some_and(|name| name.is_empty())
        {
            return Err(AthenaError::InvalidRequest(
                "Database must not be empty".into(),
            ));
        }
        if context
            .catalog
            .as_deref()
            .is_some_and(|catalog| catalog != "AwsDataCatalog")
        {
            return Err(AthenaError::InvalidRequest(
                "Only the AwsDataCatalog catalog is supported".into(),
            ));
        }
    }
    if let Some(location) = input
        .result_configuration
        .as_ref()
        .and_then(|config| config.output_location.as_deref())
    {
        parse_s3_location(location).map_err(|reason| {
            AthenaError::InvalidRequest(format!("OutputLocation is invalid: {reason}"))
        })?;
    }
    Ok(())
}

fn target(headers: &HeaderMap) -> Result<&str, AthenaError> {
    let target = headers
        .get("x-amz-target")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| AthenaError::InvalidRequest("X-Amz-Target is required".into()))?;
    target
        .strip_prefix(TARGET_PREFIX)
        .and_then(|value| value.strip_prefix('.'))
        .filter(|operation| !operation.is_empty() && !operation.contains('.'))
        .ok_or_else(|| AthenaError::InvalidRequest("X-Amz-Target is invalid".into()))
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, AthenaError> {
    let mut value: Value = serde_json::from_slice(body)
        .map_err(|_| AthenaError::InvalidRequest("Request body is invalid".into()))?;
    reject_result_features(&mut value)?;
    serde_json::from_value(value)
        .map_err(|_| AthenaError::InvalidRequest("Request body is invalid".into()))
}

fn reject_result_features(value: &mut Value) -> Result<(), AthenaError> {
    for parent in [None, Some("Configuration"), Some("ConfigurationUpdates")] {
        let config = match parent {
            None => &mut *value,
            Some(name) => match value.get_mut(name) {
                Some(config) => config,
                None => continue,
            },
        };
        for field in ["ResultConfiguration", "ResultConfigurationUpdates"] {
            if let Some(result) = config.get_mut(field).and_then(Value::as_object_mut) {
                for unsupported in [
                    "EncryptionConfiguration",
                    "AclConfiguration",
                    "ExpectedBucketOwner",
                ] {
                    if let Some(setting) = result.remove(unsupported) {
                        if !empty_setting(&setting) {
                            return Err(AthenaError::Unsupported(format!(
                                "{field}.{unsupported} is not supported by native Athena"
                            )));
                        }
                    }
                }
            }
        }
        for field in [
            "ManagedQueryResultsConfiguration",
            "ManagedQueryResultsConfigurationUpdates",
        ] {
            if let Some(result) = config.get_mut(field).and_then(Value::as_object_mut) {
                if let Some(setting) = result.remove("EncryptionConfiguration") {
                    if !empty_setting(&setting) {
                        return Err(AthenaError::Unsupported(format!(
                            "{field}.EncryptionConfiguration is not supported by native Athena"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

fn empty_setting(value: &Value) -> bool {
    value.is_null()
        || value == &Value::Bool(false)
        || value == &json!({})
        || value == &json!([])
        || value == ""
}

fn now_epoch() -> Result<f64, AthenaError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .map_err(|_| AthenaError::Internal)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum QueryFailureKind {
    AccessDenied,
    IcebergCommitConflict,
}

fn iceberg_conflict_error(reason: &str) -> Value {
    // The AWS error catalog lists Iceberg as type 233. A commit failure
    // recorded in Athena reported USER and Retryable=false.
    const USER_ERROR_CATEGORY: u32 = 2;
    const ICEBERG_ERROR_TYPE: u32 = 233;
    json!({
        "ErrorCategory": USER_ERROR_CATEGORY,
        "ErrorType": ICEBERG_ERROR_TYPE,
        "Retryable": false,
        "ErrorMessage": reason,
    })
}

#[derive(Debug)]
enum WorkerFailure {
    Cancelled,
    Failed {
        reason: String,
        scanned: u64,
        kind: Option<QueryFailureKind>,
    },
}

impl WorkerFailure {
    fn failed(reason: impl Into<String>, scanned: u64) -> Self {
        Self::Failed {
            reason: reason.into(),
            scanned,
            kind: None,
        }
    }

    fn iceberg_commit_conflict(scanned: u64) -> Self {
        Self::Failed {
            reason: "ICEBERG_COMMIT_ERROR: Iceberg target changed during the mutation".into(),
            scanned,
            kind: Some(QueryFailureKind::IcebergCommitConflict),
        }
    }
}

#[cfg(test)]
fn iam_allows(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    action: &str,
    resource: &str,
) -> bool {
    require_iam(registry, scope, caller, action, resource, 0).is_ok()
}

fn require_iam(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    action: &str,
    resource: &str,
    scanned: u64,
) -> Result<(), WorkerFailure> {
    let denied = || WorkerFailure::Failed {
        reason: format!("Access denied for {action} on {resource}"),
        scanned,
        kind: Some(QueryFailureKind::AccessDenied),
    };
    let registry = registry
        .upgrade()
        .ok_or_else(|| WorkerFailure::failed("Service registry is unavailable", scanned))?;
    let Some(evaluator) = registry.authorization_evaluator(&ServiceName::new("iam")) else {
        return if caller.is_none() {
            Ok(())
        } else {
            Err(WorkerFailure::failed(
                "Authorization evaluator is unavailable",
                scanned,
            ))
        };
    };
    if !evaluator.strict_sigv4_required() {
        return Ok(());
    }
    let caller = caller
        .filter(|caller| caller.request_identity.account_id == scope.account_id())
        .ok_or_else(denied)?;
    if action.starts_with("s3:") && registry.native_handler(&ServiceName::new("s3")).is_some() {
        // The verified caller remains attached to dispatch. Native S3 evaluates identity
        // and bucket policy together, including revoked credentials and explicit Deny.
        return Ok(());
    }
    evaluator
        .authorize(AuthorizationRequest {
            request_identity: caller.request_identity.clone(),
            delegated_identity: caller.delegated_identity.clone(),
            source_service: "athena".into(),
            action: action.into(),
            resource: resource.into(),
            context: Default::default(),
        })
        .map_err(|error| match error {
            AuthorizationError::Denied | AuthorizationError::InvalidRequest => denied(),
            AuthorizationError::Internal | AuthorizationError::Unavailable => {
                WorkerFailure::failed("Authorization evaluation is unavailable", scanned)
            }
        })
}

const QUERY_STORAGE_FAILURE: &str = "Athena query state could not be saved";

#[derive(Debug)]
enum QueryCommitError {
    Unavailable,
    Storage,
}

fn commit_query<F>(
    record: &Arc<Mutex<QueryRecord>>,
    eligible: fn(&QueryRecord) -> bool,
    update: F,
) -> Result<bool, QueryCommitError>
where
    F: FnOnce(&mut QueryRecord),
{
    let lifecycle = record
        .lock()
        .map_err(|_| QueryCommitError::Unavailable)?
        .lifecycle
        .clone();
    let _gate = lifecycle
        .lock()
        .map_err(|_| QueryCommitError::Unavailable)?;
    let persistence = record
        .lock()
        .map_err(|_| QueryCommitError::Unavailable)?
        .persistence
        .clone();
    let Some(persistence) = persistence else {
        let mut query = record.lock().map_err(|_| QueryCommitError::Unavailable)?;
        if !eligible(&query) {
            return Ok(false);
        }
        update(&mut query);
        return Ok(true);
    };
    let mut candidate = {
        let query = record.lock().map_err(|_| QueryCommitError::Unavailable)?;
        if !eligible(&query) {
            return Ok(false);
        }
        query.clone()
    };
    update(&mut candidate);
    if !persistence
        .update(&candidate)
        .map_err(|_| QueryCommitError::Storage)?
    {
        return Ok(false);
    }
    if candidate.state == QueryState::Succeeded {
        if let Some(result) = &mut candidate.result {
            result.rows.truncate(1);
        }
        candidate.lazy_result = candidate.spec.managed_results;
    }
    *record.lock().map_err(|_| QueryCommitError::Unavailable)? = candidate;
    Ok(true)
}

async fn commit_query_async<F>(
    record: &Arc<Mutex<QueryRecord>>,
    eligible: fn(&QueryRecord) -> bool,
    update: F,
) -> Result<bool, QueryCommitError>
where
    F: FnOnce(&mut QueryRecord) + Send + 'static,
{
    let record = Arc::clone(record);
    tokio::task::spawn_blocking(move || commit_query(&record, eligible, update))
        .await
        .map_err(|_| QueryCommitError::Unavailable)?
}

async fn fail_query(
    record: &Arc<Mutex<QueryRecord>>,
    reason: String,
    scanned: u64,
    kind: Option<QueryFailureKind>,
) {
    let completed = now_epoch().ok();
    let result = commit_query_async(
        record,
        |query| query.state.is_active(),
        move |query| {
            query.state = QueryState::Failed;
            query.mutation = QueryMutation::None;
            query.completion_time = completed;
            query.reason = Some(reason);
            query.failure_kind = kind;
            query.scanned_bytes = scanned;
            query.result = None;
            query.lazy_result = false;
        },
    )
    .await;
    if result.is_err() {
        let record = Arc::clone(record);
        let _ = tokio::task::spawn_blocking(move || {
            let lifecycle = match record.lock() {
                Ok(query) => query.lifecycle.clone(),
                Err(_) => return,
            };
            let _gate = lifecycle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Ok(mut query) = record.lock() {
                if query.state.is_active() {
                    query.state = QueryState::Failed;
                    query.mutation = QueryMutation::None;
                    query.completion_time = completed;
                    query.reason = Some(QUERY_STORAGE_FAILURE.into());
                    query.scanned_bytes = scanned;
                    query.result = None;
                    query.lazy_result = false;
                }
            }
        })
        .await;
    }
}

async fn run_query(
    registry: Weak<ServiceRegistry>,
    scope: Scope,
    record: Arc<Mutex<QueryRecord>>,
    engine: Option<DuckDbSource>,
) {
    match commit_query_async(
        &record,
        |query| query.state == QueryState::Queued,
        |query| {
            query.state = QueryState::Running;
        },
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => return,
        Err(_) => {
            fail_query(&record, QUERY_STORAGE_FAILURE.into(), 0, None).await;
            return;
        }
    }
    let (spec, effective_output_location, caller) = {
        let Ok(query) = record.lock() else {
            return;
        };
        (
            query.spec.clone(),
            query.effective_output_location.clone(),
            query.caller.clone(),
        )
    };
    let engine = match engine {
        Some(source) => match source.resolve().await {
            Ok(engine) => engine,
            Err(_) => {
                tracing::warn!(
                    service = "athena",
                    cause_code = "invalid_duckdb_pack",
                    "DuckDB runtime pack unavailable"
                );
                None
            }
        },
        None => None,
    };
    match execute_query(
        &registry,
        &scope,
        caller.as_ref(),
        &record,
        &spec,
        &effective_output_location,
        engine
            .as_deref()
            .map(|engine| engine as &dyn IcebergQueryEngine),
    )
    .await
    {
        Ok(()) | Err(WorkerFailure::Cancelled) => {}
        Err(WorkerFailure::Failed {
            reason,
            scanned,
            kind,
        }) => fail_query(&record, reason, scanned, kind).await,
    }
}

async fn execute_query(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    record: &Arc<Mutex<QueryRecord>>,
    spec: &QuerySpec,
    effective_output_location: &S3Location,
    engine: Option<&dyn IcebergQueryEngine>,
) -> Result<(), WorkerFailure> {
    let access = || duckdb::QueryAccess {
        registry,
        scope,
        caller,
        record,
    };
    let unload =
        unload::parse(&spec.query_string).map_err(|reason| WorkerFailure::failed(reason, 0))?;
    let is_unload = unload.is_some();
    let mut mutation = None;
    let (result, scanned) = match unload {
        Some(query) => unload::execute(query, access(), spec, engine).await?,
        None if matches!(
            sql::statement_keyword(&spec.query_string).as_str(),
            "INSERT" | "UPDATE" | "DELETE" | "MERGE"
        ) =>
        {
            let engine = engine.ok_or_else(|| {
                WorkerFailure::failed(
                    "Iceberg writes require the DuckDB engine. Run locallycloud runtime install duckdb",
                    0,
                )
            })?;
            let prepared = dml::prepare(
                access(),
                &spec.query_string,
                spec.context
                    .as_ref()
                    .and_then(|context| context.database.as_deref()),
                engine,
            )
            .await?;
            let result = QueryResult::count("rows".into(), prepared.updated);
            let scanned = prepared.scanned;
            mutation = Some(prepared);
            (result, scanned)
        }
        None => read_query(registry, scope, caller, record, spec, engine).await?,
    };
    ensure_running(record)?;
    let csv = if is_unload {
        QueryResult {
            columns: result.columns.clone(),
            rows: result.rows.iter().skip(1).cloned().collect(),
        }
        .csv()
    } else {
        result.csv()
    };
    if csv.len() > MAX_RESULT_BYTES {
        return Err(WorkerFailure::failed(
            "Query exceeded the 64 MiB result limit",
            scanned,
        ));
    }
    let publication_started_at = now_epoch()
        .map_err(|_| WorkerFailure::failed("Athena query clock is unavailable", scanned))?;
    let result_receipt = if !spec.managed_results {
        Some(
            put_object(
                registry,
                scope,
                caller,
                &effective_output_location.bucket,
                &effective_output_location.key,
                Bytes::from(csv.into_bytes()),
                scanned,
            )
            .await?,
        )
    } else {
        None
    };

    let mut completed_mutation = QueryMutation::None;
    if let Some(prepared) = mutation {
        let modified_rows = prepared.updated;
        let intent = prepared
            .intent()
            .map(|(database, table, metadata_location)| IcebergPublication {
                database: database.to_owned(),
                table: table.to_owned(),
                metadata_location: metadata_location.to_owned(),
                updated: modified_rows,
                scanned,
                receipt_required: true,
            });
        let publishing = commit_query_async(
            record,
            |query| query.state == QueryState::Running,
            move |query| query.mutation = QueryMutation::Publishing(intent),
        )
        .await;
        let publication = match publishing {
            Ok(true) => prepared.publish(access()).await,
            Ok(false) => Err(WorkerFailure::Cancelled),
            Err(_) => Err(WorkerFailure::failed(QUERY_STORAGE_FAILURE, scanned)),
        };
        if let Err(error) = publication {
            if let Some(receipt) = &result_receipt {
                remove_failed_query_result(access(), effective_output_location, receipt, scanned)
                    .await;
            }
            return Err(error);
        }
        completed_mutation = QueryMutation::Committed(modified_rows);
    }
    let completed = now_epoch().unwrap_or(publication_started_at);
    // A published Iceberg version cannot be rolled back if Athena history fails afterward.
    let catalog_result = completed_mutation.update_count().map(|_| result.clone());
    let history_mutation = completed_mutation.clone();
    let committed = commit_query_async(
        record,
        |query| query.state == QueryState::Running,
        move |query| {
            query.state = QueryState::Succeeded;
            query.mutation = history_mutation;
            query.completion_time = Some(completed);
            query.scanned_bytes = scanned;
            query.result = Some(result);
            query.lazy_result = false;
        },
    )
    .await;
    if !matches!(committed, Ok(true)) {
        if let Some(result) = catalog_result {
            if let Ok(mut query) = record.lock() {
                query.state = QueryState::Succeeded;
                query.mutation = completed_mutation;
                query.completion_time = Some(completed);
                query.scanned_bytes = scanned;
                query.result = Some(result);
                query.lazy_result = false;
                locallycloud_core::observability::log_service_error(
                    "athena",
                    Some("StartQueryExecution"),
                    &query.id,
                    "query_history_write_failed_after_iceberg_commit",
                    500,
                );
            }
            return Ok(());
        }
        if let Some(receipt) = result_receipt
            .as_ref()
            .filter(|_| !matches!(committed, Err(QueryCommitError::Unavailable)))
        {
            remove_failed_query_result(access(), effective_output_location, receipt, scanned).await;
        }
        return match committed {
            Ok(_) => Err(WorkerFailure::Cancelled),
            Err(_) => Err(WorkerFailure::failed(QUERY_STORAGE_FAILURE, scanned)),
        };
    }
    Ok(())
}

async fn remove_failed_query_result(
    access: duckdb::QueryAccess<'_>,
    output: &S3Location,
    receipt: &S3WriteReceipt,
    scanned: u64,
) {
    if let Err(error) = delete_object(&access, output, receipt, scanned).await {
        log_cleanup_failure(&access, &error, CleanupTarget::QueryResult);
    }
}

enum CleanupTarget {
    QueryResult,
    IcebergObjects,
}

fn log_cleanup_failure(
    access: &duckdb::QueryAccess<'_>,
    error: &WorkerFailure,
    target: CleanupTarget,
) {
    let Ok(query) = access.record.lock() else {
        return;
    };
    let denied = matches!(
        error,
        WorkerFailure::Failed {
            kind: Some(QueryFailureKind::AccessDenied),
            ..
        }
    );
    let (cause, status) = match (target, denied) {
        (CleanupTarget::QueryResult, true) => ("query_result_cleanup_access_denied", 403),
        (CleanupTarget::QueryResult, false) => ("failed_query_result_cleanup", 500),
        (CleanupTarget::IcebergObjects, true) => ("iceberg_cleanup_access_denied", 403),
        (CleanupTarget::IcebergObjects, false) => ("failed_iceberg_cleanup", 500),
    };
    locallycloud_core::observability::log_service_error(
        "athena",
        Some("StartQueryExecution"),
        &query.id,
        cause,
        status,
    );
}

async fn read_query(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    record: &Arc<Mutex<QueryRecord>>,
    spec: &QuerySpec,
    engine: Option<&dyn IcebergQueryEngine>,
) -> Result<(QueryResult, u64), WorkerFailure> {
    let keyword = sql::statement_keyword(&spec.query_string);
    if matches!(
        keyword.as_str(),
        "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "CREATE" | "ALTER" | "DROP" | "TRUNCATE"
    ) {
        return Err(WorkerFailure::failed(
            format!("{keyword} is not supported in this Athena query context"),
            0,
        ));
    }
    if spec.engine == workgroups::Engine::DuckDB {
        return match engine {
            Some(engine) => {
                engine
                    .query_sql(
                        duckdb::QueryAccess {
                            registry,
                            scope,
                            caller,
                            record,
                        },
                        &spec.query_string,
                        spec.context
                            .as_ref()
                            .and_then(|context| context.database.as_deref()),
                    )
                    .await
            }
            None => Err(WorkerFailure::failed(
                "DuckDB engine is not configured; run locallycloud runtime install duckdb",
                0,
            )),
        };
    }
    if let Ok(Some(result)) = SqlParser::new(&spec.query_string).constant() {
        return Ok((result, 0));
    }
    let parsed = match SqlParser::new(&spec.query_string).parse() {
        Ok(parsed) => parsed,
        Err(_) => {
            return match engine {
                Some(engine) => engine.query_sql(
                    duckdb::QueryAccess { registry, scope, caller, record },
                    &spec.query_string,
                    spec.context.as_ref().and_then(|c| c.database.as_deref()),
                ).await,
                None => Err(WorkerFailure::failed("The built-in Athena engine could not parse this query. For broader SELECT queries, run locallycloud runtime install duckdb", 0)),
            };
        }
    };
    let limit = parsed.limit;
    let (mut result, scanned) =
        read_table_query(registry, scope, caller, record, spec, engine, parsed).await?;
    apply_limit(&mut result, limit);
    Ok((result, scanned))
}

async fn read_table_query(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    record: &Arc<Mutex<QueryRecord>>,
    spec: &QuerySpec,
    engine: Option<&dyn IcebergQueryEngine>,
    mut parsed: sql::ParsedQuery,
) -> Result<(QueryResult, u64), WorkerFailure> {
    let database = parsed
        .database
        .clone()
        .or_else(|| {
            spec.context
                .as_ref()
                .and_then(|context| context.database.clone())
        })
        .ok_or_else(|| {
            WorkerFailure::failed(
                "Query database is required in QueryExecutionContext or the FROM clause",
                0,
            )
        })?;
    let table = glue_table_snapshot(registry, scope, caller, &database, &parsed.table).await?;
    if !is_iceberg_table(&table) {
        if let Projection::Count(alias) = &parsed.projection {
            let serde = table
                .storage_descriptor
                .as_ref()
                .and_then(|v| v["SerdeInfo"]["SerializationLibrary"].as_str());
            if parsed.predicates.is_empty() && serde == Some(JSON_SERDE) {
                let (count, scanned) = jsonl_count(registry, scope, caller, record, &table).await?;
                return Ok((QueryResult::count(alias.clone(), count), scanned));
            }
        }
        return flat::query(registry, scope, caller, record, &table, &parsed).await;
    }
    if matches!(parsed.projection, Projection::All) {
        let (metadata, _, _, _) =
            iceberg_snapshot_objects(registry, scope, caller, record, &table, 0).await?;
        let id = metadata["current-schema-id"].as_i64();
        let fields = metadata["schemas"]
            .as_array()
            .and_then(|schemas| {
                schemas
                    .iter()
                    .find(|schema| schema["schema-id"].as_i64() == id)
            })
            .and_then(|schema| schema["fields"].as_array())
            .ok_or_else(|| WorkerFailure::failed("Iceberg schema fields are missing", 0))?;
        let names = fields
            .iter()
            .map(|field| {
                field["name"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| WorkerFailure::failed("Invalid Iceberg column name", 0))
            })
            .collect::<Result<Vec<_>, _>>()?;
        parsed.projection = Projection::Columns(names);
    }
    let result = if let Some(engine) = engine.filter(|_| is_iceberg_table(&table)) {
        engine
            .query(
                duckdb::QueryAccess {
                    registry,
                    scope,
                    caller,
                    record,
                },
                &table,
                &parsed,
            )
            .await?
    } else if !parsed.predicates.is_empty() || matches!(parsed.projection, Projection::Sum { .. }) {
        if !is_iceberg_table(&table) {
            return Err(WorkerFailure::failed(
                "Predicates require an Iceberg table",
                0,
            ));
        }
        let mut names = match &parsed.projection {
            Projection::All => return Err(WorkerFailure::failed("Unresolved star projection", 0)),
            Projection::Columns(names) => names.clone(),
            Projection::Count(_) => Vec::new(),
            Projection::Sum { column, .. } => vec![column.clone()],
        };
        let projected = names.len();
        for predicate in &parsed.predicates {
            if !names.contains(&predicate.column) {
                names.push(predicate.column.clone());
            }
        }
        let (mut result, scanned) = iceberg_rows(
            registry,
            scope,
            caller,
            record,
            &table,
            &names,
            &parsed.predicates,
        )
        .await?;
        apply_predicates(&mut result, &parsed.predicates)
            .map_err(|reason| WorkerFailure::failed(reason, scanned))?;
        match &parsed.projection {
            Projection::All => return Err(WorkerFailure::failed("Unresolved star projection", 0)),
            Projection::Sum { alias, .. } => (
                sum_result(&result, alias)
                    .map_err(|reason| WorkerFailure::failed(reason, scanned))?,
                scanned,
            ),
            Projection::Count(alias) => (
                QueryResult::count(alias.clone(), result.rows.len().saturating_sub(1) as u64),
                scanned,
            ),
            Projection::Columns(_) => {
                result.columns.truncate(projected);
                for row in &mut result.rows {
                    row.truncate(projected);
                }
                (result, scanned)
            }
        }
    } else {
        match parsed.projection {
            Projection::All => return Err(WorkerFailure::failed("Unresolved star projection", 0)),
            Projection::Count(alias) => {
                let (count, scanned) = if is_iceberg_table(&table) {
                    iceberg_count(registry, scope, caller, record, &table).await?
                } else {
                    jsonl_count(registry, scope, caller, record, &table).await?
                };
                (QueryResult::count(alias, count), scanned)
            }
            Projection::Columns(columns) if is_iceberg_table(&table) => {
                iceberg_rows(registry, scope, caller, record, &table, &columns, &[]).await?
            }
            Projection::Sum { .. } => unreachable!("SUM takes the row reader path"),
            Projection::Columns(_) => {
                return Err(WorkerFailure::failed(
                    "Column projection requires an Iceberg table",
                    0,
                ))
            }
        }
    };
    Ok(result)
}

fn is_iceberg_table(table: &GlueTableOutput) -> bool {
    table
        .parameters
        .get("table_type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind.eq_ignore_ascii_case("ICEBERG"))
}

async fn iceberg_count(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    record: &Arc<Mutex<QueryRecord>>,
    table: &GlueTableOutput,
) -> Result<(u64, u64), WorkerFailure> {
    let (_, body, scanned) = iceberg_manifest_list(registry, scope, caller, record, table).await?;
    Ok((
        if body.is_empty() {
            0
        } else {
            count_manifest_list(&body, scanned)?
        },
        scanned,
    ))
}

async fn iceberg_manifest_list(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    record: &Arc<Mutex<QueryRecord>>,
    table: &GlueTableOutput,
) -> Result<(Value, Bytes, u64), WorkerFailure> {
    let (metadata, _, manifest_list, scanned) =
        iceberg_snapshot_objects(registry, scope, caller, record, table, 0).await?;
    Ok((metadata, manifest_list, scanned))
}

async fn iceberg_snapshot_objects(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    record: &Arc<Mutex<QueryRecord>>,
    table: &GlueTableOutput,
    initial_scanned: u64,
) -> Result<(Value, Bytes, Bytes, u64), WorkerFailure> {
    // Iceberg's current snapshot is the only source of truth. Listing all objects
    // under the table prefix would count old snapshots and uncommitted writes.
    let metadata_uri = table
        .parameters
        .get("metadata_location")
        .and_then(Value::as_str)
        .ok_or_else(|| WorkerFailure::failed("Iceberg table is missing metadata_location", 0))?;
    let metadata_location = parse_s3_location(metadata_uri).map_err(|reason| {
        WorkerFailure::failed(format!("Iceberg metadata_location is invalid: {reason}"), 0)
    })?;
    if metadata_location.key.is_empty() {
        return Err(WorkerFailure::failed(
            "Iceberg metadata_location must name an object",
            0,
        ));
    }
    ensure_running(record)?;
    let metadata_body = get_object(
        registry,
        scope,
        caller,
        &metadata_location.bucket,
        &metadata_location.key,
        initial_scanned,
    )
    .await?;
    let mut scanned = add_scan(record, initial_scanned, metadata_body.len())?;
    let metadata: Value = serde_json::from_slice(&metadata_body)
        .map_err(|_| WorkerFailure::failed("Iceberg metadata JSON is invalid", scanned))?;
    if metadata.get("format-version").and_then(Value::as_u64) != Some(2) {
        return Err(WorkerFailure::failed(
            "Only Iceberg format version 2 is supported",
            scanned,
        ));
    }
    let Some(snapshot_id) = metadata.get("current-snapshot-id").and_then(Value::as_i64) else {
        if metadata
            .get("current-snapshot-id")
            .is_none_or(Value::is_null)
        {
            return Ok((metadata, metadata_body, Bytes::new(), scanned));
        }
        return Err(WorkerFailure::failed(
            "Iceberg current-snapshot-id is invalid",
            scanned,
        ));
    };
    if snapshot_id == -1 {
        return Ok((metadata, metadata_body, Bytes::new(), scanned));
    }
    if snapshot_id < 0 {
        return Err(WorkerFailure::failed(
            "Iceberg current-snapshot-id is invalid",
            scanned,
        ));
    }
    let snapshots = metadata
        .get("snapshots")
        .and_then(Value::as_array)
        .ok_or_else(|| WorkerFailure::failed("Iceberg snapshots are missing", scanned))?;
    let snapshot = snapshots
        .iter()
        .find(|snapshot| snapshot.get("snapshot-id").and_then(Value::as_i64) == Some(snapshot_id))
        .ok_or_else(|| WorkerFailure::failed("Iceberg current snapshot was not found", scanned))?;
    let manifest_uri = snapshot
        .get("manifest-list")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WorkerFailure::failed("Iceberg current snapshot has no manifest list", scanned)
        })?;
    let manifest_location = parse_s3_location(manifest_uri).map_err(|reason| {
        WorkerFailure::failed(
            format!("Iceberg manifest list location is invalid: {reason}"),
            scanned,
        )
    })?;
    if manifest_location.key.is_empty() {
        return Err(WorkerFailure::failed(
            "Iceberg manifest list must name an object",
            scanned,
        ));
    }
    ensure_running(record)?;
    let manifest_body = get_object(
        registry,
        scope,
        caller,
        &manifest_location.bucket,
        &manifest_location.key,
        scanned,
    )
    .await?;
    scanned = scanned
        .checked_add(manifest_body.len() as u64)
        .ok_or_else(|| WorkerFailure::failed("Athena scan byte count overflowed", scanned))?;
    if scanned > SCAN_LIMIT {
        return Err(WorkerFailure::failed(
            "Query exceeded the 64 MiB scan limit",
            scanned,
        ));
    }
    update_scanned(record, scanned)?;
    Ok((metadata, metadata_body, manifest_body, scanned))
}

const MAX_RESULT_ROWS: usize = 100_000;
const MAX_RESULT_BYTES: usize = 64 * 1024 * 1024;
const ICEBERG_DELETE_ENGINE_REQUIRED: &str =
    "Iceberg delete manifests require DuckDB for row-level merge-on-read; run locallycloud runtime install duckdb";

async fn iceberg_rows(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    record: &Arc<Mutex<QueryRecord>>,
    table: &GlueTableOutput,
    names: &[String],
    predicates: &[Predicate],
) -> Result<(QueryResult, u64), WorkerFailure> {
    let (metadata, manifest_list, mut scanned) =
        iceberg_manifest_list(registry, scope, caller, record, table).await?;
    let columns = iceberg_columns(&metadata, names, scanned)?;
    let mut result = QueryResult {
        rows: vec![names.iter().cloned().map(Some).collect()],
        columns,
    };
    let mut result_bytes = names.iter().map(String::len).sum::<usize>();
    if manifest_list.is_empty() {
        return Ok((result, scanned));
    }
    let reader = AvroReader::new(&manifest_list[..])
        .map_err(|_| WorkerFailure::failed("Iceberg manifest list Avro is invalid", scanned))?;
    for item in reader {
        ensure_running(record)?;
        let item = item.map_err(|_| {
            WorkerFailure::failed("Iceberg manifest list record is invalid", scanned)
        })?;
        let content = avro_integer(avro_field(&item, "content", scanned)?, scanned)?;
        match content {
            0 => {}
            1 => {
                return Err(WorkerFailure::failed(
                    ICEBERG_DELETE_ENGINE_REQUIRED,
                    scanned,
                ))
            }
            _ => {
                return Err(WorkerFailure::failed(
                    "Iceberg manifest content is invalid",
                    scanned,
                ));
            }
        }
        let path = avro_string(avro_field(&item, "manifest_path", scanned)?, scanned)?;
        let location = parse_s3_location(path)
            .map_err(|_| WorkerFailure::failed("Iceberg manifest path is invalid", scanned))?;
        if location.key.is_empty() {
            return Err(WorkerFailure::failed(
                "Iceberg manifest path is empty",
                scanned,
            ));
        }
        let body = get_object(
            registry,
            scope,
            caller,
            &location.bucket,
            &location.key,
            scanned,
        )
        .await?;
        scanned = add_scan(record, scanned, body.len())?;
        let manifest = AvroReader::new(&body[..])
            .map_err(|_| WorkerFailure::failed("Iceberg manifest Avro is invalid", scanned))?;
        let spec_id = avro_integer(avro_field(&item, "partition_spec_id", scanned)?, scanned)?;
        let partition = iceberg_partition(&metadata, spec_id, scanned)?;
        for entry in manifest {
            ensure_running(record)?;
            let entry = entry.map_err(|_| {
                WorkerFailure::failed("Iceberg manifest record is invalid", scanned)
            })?;
            let status = avro_integer(avro_field(&entry, "status", scanned)?, scanned)?;
            if status == 2 {
                continue;
            }
            if status != 0 && status != 1 {
                return Err(WorkerFailure::failed(
                    "Iceberg manifest status is invalid",
                    scanned,
                ));
            }
            let file = avro_field(&entry, "data_file", scanned)?;
            if avro_integer(avro_field(file, "content", scanned)?, scanned)? != 0 {
                return Err(WorkerFailure::failed(
                    "Iceberg delete files are unsupported",
                    scanned,
                ));
            }
            if avro_string(avro_field(file, "file_format", scanned)?, scanned)? != "PARQUET" {
                return Err(WorkerFailure::failed(
                    "Only Parquet Iceberg data files are supported",
                    scanned,
                ));
            }
            if let Some(partition) = &partition {
                let tuple = avro_field(file, "partition", scanned)?;
                let value =
                    partition.value(avro_field(tuple, &partition.name, scanned)?, scanned)?;
                let source_name = &partition.source;
                let mut partition_result = QueryResult {
                    columns: vec![ResultColumn {
                        name: source_name.clone(),
                        kind: partition.kind,
                    }],
                    rows: vec![vec![Some(source_name.clone())], vec![value]],
                };
                let applicable = predicates
                    .iter()
                    .filter(|p| p.column == *source_name)
                    .map(|p| Predicate {
                        column: p.column.clone(),
                        operator: p.operator.clone(),
                        value: p.value.clone(),
                    })
                    .collect::<Vec<_>>();
                apply_predicates(&mut partition_result, &applicable)
                    .map_err(|reason| WorkerFailure::failed(reason, scanned))?;
                if partition_result.rows.len() == 1 {
                    continue;
                }
            }
            let path = avro_string(avro_field(file, "file_path", scanned)?, scanned)?;
            let location = parse_s3_location(path)
                .map_err(|_| WorkerFailure::failed("Iceberg data file path is invalid", scanned))?;
            if location.key.is_empty() {
                return Err(WorkerFailure::failed(
                    "Iceberg data file path is empty",
                    scanned,
                ));
            }
            let body = get_object(
                registry,
                scope,
                caller,
                &location.bucket,
                &location.key,
                scanned,
            )
            .await?;
            scanned = add_scan(record, scanned, body.len())?;
            let expected = result
                .columns
                .iter()
                .map(|column| column.kind)
                .collect::<Vec<_>>();
            let schema = metadata["schemas"]
                .as_array()
                .and_then(|schemas| {
                    schemas
                        .iter()
                        .find(|s| s["schema-id"] == metadata["current-schema-id"])
                })
                .and_then(|s| s["fields"].as_array())
                .ok_or_else(|| WorkerFailure::failed("Current schema missing", scanned))?;
            let definitions = names
                .iter()
                .map(|name| {
                    let field = schema
                        .iter()
                        .find(|f| f["name"] == *name)
                        .ok_or_else(|| WorkerFailure::failed("Projected field missing", scanned))?;
                    Ok((
                        field["id"]
                            .as_i64()
                            .and_then(|id| i32::try_from(id).ok())
                            .ok_or_else(|| WorkerFailure::failed("Field ID missing", scanned))?,
                        field["required"] == true,
                    ))
                })
                .collect::<Result<Vec<_>, WorkerFailure>>()?;
            let names = names.to_vec();
            let rows = tokio::task::spawn_blocking(move || {
                parquet_typed_rows(body, &names, &expected, Some(&definitions))
            })
            .await
            .map_err(|_| WorkerFailure::failed("Parquet reader task failed", scanned))?
            .map_err(|reason| WorkerFailure::failed(reason, scanned))?;
            result_bytes = result_bytes.saturating_add(
                rows.iter()
                    .flat_map(|row| row.iter())
                    .filter_map(|value| value.as_ref().map(String::len))
                    .sum::<usize>(),
            );
            if result_bytes > MAX_RESULT_BYTES {
                return Err(WorkerFailure::failed(
                    "Query exceeded the 64 MiB result limit",
                    scanned,
                ));
            }
            if result.rows.len().saturating_add(rows.len()) > MAX_RESULT_ROWS {
                return Err(WorkerFailure::failed(
                    "Query exceeded the 100000 row result limit",
                    scanned,
                ));
            }
            result.rows.extend(rows);
        }
    }
    Ok((result, scanned))
}

struct IcebergPartition {
    name: String,
    source: String,
    kind: &'static str,
    required: bool,
}

impl IcebergPartition {
    fn value(&self, value: &AvroValue, scanned: u64) -> Result<Option<String>, WorkerFailure> {
        let value = match value {
            AvroValue::Union(_, value) => value.as_ref(),
            value => value,
        };
        if matches!(value, AvroValue::Null) && !self.required {
            return Ok(None);
        }
        let value = match self.kind {
            "varchar" => avro_string(value, scanned)?.to_owned(),
            "date" => {
                let day = avro_date(value, scanned)?;
                i32::try_from(day)
                    .ok()
                    .and_then(|day| day.checked_add(2_440_588))
                    .and_then(|day| time::Date::from_julian_day(day).ok())
                    .ok_or_else(|| WorkerFailure::failed("Invalid date partition", scanned))?
                    .to_string()
            }
            _ => return Err(WorkerFailure::failed("Unsupported partition type", scanned)),
        };
        Ok(Some(value))
    }
}

fn iceberg_partition(
    metadata: &Value,
    spec_id: i64,
    scanned: u64,
) -> Result<Option<IcebergPartition>, WorkerFailure> {
    let specs = metadata["partition-specs"]
        .as_array()
        .ok_or_else(|| WorkerFailure::failed("Iceberg partition specs missing", scanned))?;
    let spec = specs
        .iter()
        .find(|s| s["spec-id"].as_i64() == Some(spec_id))
        .ok_or_else(|| WorkerFailure::failed("Iceberg partition spec missing", scanned))?;
    let fields = spec["fields"]
        .as_array()
        .ok_or_else(|| WorkerFailure::failed("Iceberg partition fields missing", scanned))?;
    if fields.is_empty() {
        return Ok(None);
    }
    if fields.len() != 1 || fields[0]["transform"] != "identity" {
        return Err(WorkerFailure::failed(
            "Only one identity partition is supported",
            scanned,
        ));
    }
    let source = metadata["schemas"]
        .as_array()
        .and_then(|schemas| {
            schemas
                .iter()
                .find(|s| s["schema-id"] == metadata["current-schema-id"])
        })
        .and_then(|schema| schema["fields"].as_array())
        .and_then(|fields_| fields_.iter().find(|f| f["id"] == fields[0]["source-id"]))
        .ok_or_else(|| WorkerFailure::failed("Partition source missing", scanned))?;
    let kind = match source["type"].as_str() {
        Some("date") => "date",
        Some("string") => "varchar",
        _ => {
            return Err(WorkerFailure::failed(
                "Partition source must be date or string",
                scanned,
            ))
        }
    };
    Ok(Some(IcebergPartition {
        name: fields[0]["name"]
            .as_str()
            .ok_or_else(|| WorkerFailure::failed("Partition name missing", scanned))?
            .into(),
        source: source["name"]
            .as_str()
            .ok_or_else(|| WorkerFailure::failed("Partition source name missing", scanned))?
            .into(),
        kind,
        required: source["required"].as_bool().ok_or_else(|| {
            WorkerFailure::failed("Partition source required flag missing", scanned)
        })?,
    }))
}

fn iceberg_columns(
    metadata: &Value,
    names: &[String],
    scanned: u64,
) -> Result<Vec<ResultColumn>, WorkerFailure> {
    if let Some(specs) = metadata["partition-specs"].as_array() {
        for spec in specs {
            iceberg_partition(metadata, spec["spec-id"].as_i64().unwrap_or(-1), scanned)?;
        }
    }
    let schema_id = metadata
        .get("current-schema-id")
        .and_then(Value::as_i64)
        .ok_or_else(|| WorkerFailure::failed("Iceberg current schema is missing", scanned))?;
    let schema = metadata
        .get("schemas")
        .and_then(Value::as_array)
        .and_then(|schemas| {
            schemas
                .iter()
                .find(|schema| schema.get("schema-id").and_then(Value::as_i64) == Some(schema_id))
        })
        .ok_or_else(|| WorkerFailure::failed("Iceberg current schema was not found", scanned))?;
    let fields = schema
        .get("fields")
        .and_then(Value::as_array)
        .ok_or_else(|| WorkerFailure::failed("Iceberg schema fields are missing", scanned))?;
    let mut columns = Vec::new();
    for name in names {
        if columns
            .iter()
            .any(|column: &ResultColumn| column.name == *name)
        {
            return Err(WorkerFailure::failed("Duplicate projected column", scanned));
        }
        let field = fields
            .iter()
            .find(|field| field.get("name").and_then(Value::as_str) == Some(name))
            .ok_or_else(|| {
                WorkerFailure::failed(format!("Iceberg column {name} was not found"), scanned)
            })?;
        if field.get("initial-default").is_some_and(|v| !v.is_null())
            || field.get("write-default").is_some_and(|v| !v.is_null())
        {
            return Err(WorkerFailure::failed(
                "Iceberg field defaults are unsupported",
                scanned,
            ));
        }
        let kind = match field.get("type").and_then(Value::as_str) {
            Some("long") => "bigint",
            Some("string") => "varchar",
            Some("int") => "integer",
            Some("boolean") => "boolean",
            Some("date") => "date",
            Some("timestamp") => "timestamp",
            Some("timestamptz") => "timestamptz",
            Some("decimal(18,2)" | "decimal(18, 2)") => "decimal(18,2)",
            _ => {
                return Err(WorkerFailure::failed(
                    format!("Iceberg column {name} has unsupported type"),
                    scanned,
                ))
            }
        };
        columns.push(ResultColumn {
            name: name.clone(),
            kind,
        });
    }
    Ok(columns)
}

fn avro_string(value: &AvroValue, scanned: u64) -> Result<&str, WorkerFailure> {
    match value {
        AvroValue::String(value) => Ok(value),
        AvroValue::Union(_, value) => avro_string(value, scanned),
        _ => Err(WorkerFailure::failed(
            "Iceberg manifest string has invalid type",
            scanned,
        )),
    }
}

fn add_scan(
    record: &Arc<Mutex<QueryRecord>>,
    scanned: u64,
    added: usize,
) -> Result<u64, WorkerFailure> {
    let total = scanned
        .checked_add(added as u64)
        .ok_or_else(|| WorkerFailure::failed("Athena scan byte count overflowed", scanned))?;
    if total > SCAN_LIMIT {
        return Err(WorkerFailure::failed(
            "Query exceeded the 64 MiB scan limit",
            total,
        ));
    }
    update_scanned(record, total)?;
    Ok(total)
}

#[cfg(test)]
fn parquet_rows(
    body: Bytes,
    names: &[String],
    expected: &[&str],
) -> Result<Vec<Vec<Option<String>>>, String> {
    parquet_typed_rows(body, names, expected, None)
}

fn parquet_typed_rows(
    body: Bytes,
    names: &[String],
    expected: &[&str],
    definitions: Option<&[(i32, bool)]>,
) -> Result<Vec<Vec<Option<String>>>, String> {
    let reader =
        SerializedFileReader::new(body).map_err(|_| "Parquet data file is invalid".to_string())?;
    let physical_names = names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            match definitions {
                Some(definitions) => {
                    let columns = reader.metadata().file_metadata().schema_descr().columns();
                    let matching = columns.iter().find(|c| {
                        c.self_type().get_basic_info().has_id()
                            && c.self_type().get_basic_info().id() == definitions[index].0
                    });
                    if let Some(column) = matching {
                        return Ok(Some(column.self_type().name().to_owned()));
                    }
                    if columns
                        .iter()
                        .any(|c| c.self_type().get_basic_info().has_id())
                    {
                        return if definitions[index].1 {
                            Err(format!(
                                "Required field ID {} missing",
                                definitions[index].0
                            ))
                        } else {
                            Ok(None)
                        };
                    }
                    // Legacy unambiguous files without IDs remain readable by name.
                    Ok(Some(name.clone()))
                }
                None => Ok(Some(name.clone())),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let iter = reader
        .get_row_iter(None)
        .map_err(|_| "Parquet rows are invalid".to_string())?;
    let mut rows = Vec::new();
    let mut output_bytes = 0usize;
    for row in iter {
        let row = row.map_err(|_| "Parquet row is invalid".to_string())?;
        let mut values = Vec::new();
        for (index, ((name, expected), physical_name)) in
            names.iter().zip(expected).zip(&physical_names).enumerate()
        {
            let Some(physical_name) = physical_name else {
                values.push(None);
                continue;
            };
            let (_, value) = row
                .get_column_iter()
                .find(|(column, _)| *column == physical_name)
                .ok_or_else(|| format!("Parquet column {name} was not found"))?;
            values.push(match (expected, value) {
                (_, ParquetField::Null) => {
                    if definitions.is_some_and(|definitions| definitions[index].1) {
                        return Err(format!("Required column {name} contains null"));
                    }
                    None
                }
                (&"bigint", ParquetField::Long(value)) => Some(value.to_string()),
                (&"varchar", ParquetField::Str(value)) => Some(value.clone()),
                (&"integer", ParquetField::Int(value)) => Some(value.to_string()),
                (&"boolean", ParquetField::Bool(value)) => Some(value.to_string()),
                (&"double", ParquetField::Double(value)) if value.is_finite() => {
                    Some(value.to_string())
                }
                (&"float", ParquetField::Float(value)) if value.is_finite() => {
                    Some(value.to_string())
                }
                (&"date", ParquetField::Date(value)) => Some(
                    time::Date::from_julian_day(
                        value.checked_add(2_440_588).ok_or("date out of range")?,
                    )
                    .map_err(|_| "date out of range")?
                    .to_string(),
                ),
                (&"timestamp" | &"timestamptz", ParquetField::TimestampMicros(value)) => Some(
                    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(*value) * 1000)
                        .map_err(|_| "timestamp out of range")?
                        .format(&time::format_description::well_known::Rfc3339)
                        .map_err(|_| "timestamp formatting failed")?,
                ),
                (&"decimal(18,2)", ParquetField::Decimal(value))
                    if value.scale() == 2 && value.precision() == 18 && value.data().len() == 8 =>
                {
                    let cents =
                        i64::from_be_bytes(value.data().try_into().map_err(|_| "invalid decimal")?);
                    Some(format!(
                        "{}{}.{:02}",
                        if cents < 0 { "-" } else { "" },
                        cents.unsigned_abs() / 100,
                        cents.unsigned_abs() % 100
                    ))
                }
                _ => return Err(format!("Parquet column {name} has unsupported value type")),
            });
        }
        output_bytes = output_bytes.saturating_add(
            values
                .iter()
                .filter_map(|value: &Option<String>| value.as_ref().map(String::len))
                .sum::<usize>(),
        );
        if output_bytes > MAX_RESULT_BYTES {
            return Err("Query exceeded the 64 MiB result limit".into());
        }
        rows.push(values);
        if rows.len() > MAX_RESULT_ROWS {
            return Err("Query exceeded the 100000 row result limit".into());
        }
    }
    Ok(rows)
}

fn count_manifest_list(body: &[u8], scanned: u64) -> Result<u64, WorkerFailure> {
    let reader = AvroReader::new(body)
        .map_err(|_| WorkerFailure::failed("Iceberg manifest list Avro is invalid", scanned))?;
    let mut count = 0u64;
    for item in reader {
        let item = item.map_err(|_| {
            WorkerFailure::failed("Iceberg manifest list record is invalid", scanned)
        })?;
        let content = avro_integer(avro_field(&item, "content", scanned)?, scanned)?;
        match content {
            0 => {}
            1 => {
                return Err(WorkerFailure::failed(
                    ICEBERG_DELETE_ENGINE_REQUIRED,
                    scanned,
                ))
            }
            _ => {
                return Err(WorkerFailure::failed(
                    "Iceberg manifest content is invalid",
                    scanned,
                ))
            }
        }
        let added = avro_nonnegative(avro_field(&item, "added_rows_count", scanned)?, scanned)?;
        let existing =
            avro_nonnegative(avro_field(&item, "existing_rows_count", scanned)?, scanned)?;
        let deleted = avro_nonnegative(avro_field(&item, "deleted_rows_count", scanned)?, scanned)?;
        // deleted_rows_count records files removed from the manifest; those
        // rows are already excluded from the current snapshot's live count.
        let _ = deleted;
        count = count
            .checked_add(added)
            .and_then(|value| value.checked_add(existing))
            .ok_or_else(|| WorkerFailure::failed("Iceberg row count overflowed", scanned))?;
    }
    Ok(count)
}

fn avro_field<'a>(
    record: &'a AvroValue,
    name: &str,
    scanned: u64,
) -> Result<&'a AvroValue, WorkerFailure> {
    match record {
        AvroValue::Record(fields) => fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
            .ok_or_else(|| {
                WorkerFailure::failed(format!("Iceberg manifest list is missing {name}"), scanned)
            }),
        _ => Err(WorkerFailure::failed(
            "Iceberg manifest list record is not a record",
            scanned,
        )),
    }
}

fn avro_date(value: &AvroValue, scanned: u64) -> Result<i64, WorkerFailure> {
    match value {
        AvroValue::Date(day) | AvroValue::Int(day) => Ok(i64::from(*day)),
        AvroValue::Union(_, value) => avro_date(value, scanned),
        _ => Err(WorkerFailure::failed(
            "Iceberg date partition has invalid type",
            scanned,
        )),
    }
}

fn avro_integer(value: &AvroValue, scanned: u64) -> Result<i64, WorkerFailure> {
    match value {
        AvroValue::Int(value) => Ok(i64::from(*value)),
        AvroValue::Long(value) => Ok(*value),
        _ => Err(WorkerFailure::failed(
            "Iceberg manifest list count has invalid type",
            scanned,
        )),
    }
}

fn avro_nonnegative(value: &AvroValue, scanned: u64) -> Result<u64, WorkerFailure> {
    u64::try_from(avro_integer(value, scanned)?)
        .map_err(|_| WorkerFailure::failed("Iceberg manifest list count is negative", scanned))
}

async fn jsonl_count(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    record: &Arc<Mutex<QueryRecord>>,
    table: &GlueTableOutput,
) -> Result<(u64, u64), WorkerFailure> {
    let location = table_location(table)?;
    let keys = list_objects(registry, scope, caller, &location).await?;
    let mut count = 0u64;
    let mut scanned = 0u64;
    for key in keys {
        ensure_running(record)?;
        if !visible_table_object(&location, &key) {
            continue;
        }
        let body = get_object(registry, scope, caller, &location.bucket, &key, scanned).await?;
        scanned = scanned
            .checked_add(body.len() as u64)
            .ok_or_else(|| WorkerFailure::failed("Athena scan byte count overflowed", scanned))?;
        update_scanned(record, scanned)?;
        if scanned > SCAN_LIMIT {
            return Err(WorkerFailure::failed(
                "Query exceeded the 64 MiB scan limit",
                scanned,
            ));
        }
        for (index, line) in body.split(|byte| *byte == b'\n').enumerate() {
            let line = trim_ascii(line);
            if line.is_empty() {
                continue;
            }
            serde_json::from_slice::<Value>(line).map_err(|error| {
                WorkerFailure::failed(
                    format!(
                        "Object {key} contains invalid JSON on line {}: {error}",
                        index + 1
                    ),
                    scanned,
                )
            })?;
            count = count
                .checked_add(1)
                .ok_or_else(|| WorkerFailure::failed("COUNT(*) overflowed", scanned))?;
        }
    }
    Ok((count, scanned))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GlueGetDatabaseOutput {
    database: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GlueGetTableOutput {
    table: GlueTableOutput,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GlueTableOutput {
    storage_descriptor: Option<Value>,
    #[serde(default)]
    parameters: Value,
    #[serde(default)]
    partition_keys: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GlueGetPartitionsOutput {
    #[serde(default)]
    partitions: Vec<Value>,
    next_token: Option<String>,
}

async fn glue_table_snapshot(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    database: &str,
    table: &str,
) -> Result<GlueTableOutput, WorkerFailure> {
    let database_output: GlueGetDatabaseOutput = glue_json_request(
        registry,
        scope,
        caller,
        "GetDatabase",
        json!({ "CatalogId": scope.account_id(), "Name": database }),
    )
    .await?;
    if !database_output.database.is_object() {
        return Err(WorkerFailure::failed(
            "Glue GetDatabase returned malformed metadata",
            0,
        ));
    }

    let table_output: GlueGetTableOutput = glue_json_request(
        registry,
        scope,
        caller,
        "GetTable",
        json!({
            "CatalogId": scope.account_id(),
            "DatabaseName": database,
            "Name": table
        }),
    )
    .await?;
    if is_iceberg_table(&table_output.table) {
        return Ok(table_output.table);
    }
    if !table_output.table.partition_keys.is_empty() {
        return Err(WorkerFailure::failed(
            "Partitioned Glue tables are not supported by the COUNT JSONL milestone",
            0,
        ));
    }

    let mut next_token: Option<String> = None;
    loop {
        let mut request = json!({
            "CatalogId": scope.account_id(),
            "DatabaseName": database,
            "TableName": table,
            "MaxResults": 1000
        });
        if let Some(token) = next_token.as_ref() {
            request
                .as_object_mut()
                .expect("Glue request is an object")
                .insert("NextToken".into(), token.clone().into());
        }
        let output: GlueGetPartitionsOutput =
            glue_json_request(registry, scope, caller, "GetPartitions", request).await?;
        if !output.partitions.is_empty() {
            return Err(WorkerFailure::failed(
                "Glue partitions are not supported by the COUNT JSONL milestone",
                0,
            ));
        }
        match output.next_token {
            Some(token) if next_token.as_deref() == Some(&token) => {
                return Err(WorkerFailure::failed(
                    "Glue GetPartitions repeated its pagination token",
                    0,
                ));
            }
            Some(token) => next_token = Some(token),
            None => break,
        }
    }

    Ok(table_output.table)
}

fn table_location(table: &GlueTableOutput) -> Result<S3Location, WorkerFailure> {
    let descriptor = table
        .storage_descriptor
        .as_ref()
        .and_then(Value::as_object)
        .ok_or_else(|| WorkerFailure::failed("Glue table is missing StorageDescriptor", 0))?;
    flat::format(descriptor)?;
    let location = descriptor
        .get("Location")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WorkerFailure::failed("Glue table is missing StorageDescriptor.Location", 0)
        })?;
    parse_s3_location(location).map_err(|reason| {
        WorkerFailure::failed(format!("Glue table Location is invalid: {reason}"), 0)
    })
}

fn ensure_running(record: &Arc<Mutex<QueryRecord>>) -> Result<(), WorkerFailure> {
    let query = record
        .lock()
        .map_err(|_| WorkerFailure::failed("Athena query state is unavailable", 0))?;
    if query.state == QueryState::Running {
        Ok(())
    } else {
        Err(WorkerFailure::Cancelled)
    }
}

fn update_scanned(record: &Arc<Mutex<QueryRecord>>, scanned: u64) -> Result<(), WorkerFailure> {
    let mut query = record
        .lock()
        .map_err(|_| WorkerFailure::failed("Athena query state is unavailable", scanned))?;
    if query.state != QueryState::Running {
        return Err(WorkerFailure::Cancelled);
    }
    query.scanned_bytes = scanned;
    Ok(())
}

#[derive(Clone, Deserialize, Serialize)]
struct S3Location {
    bucket: String,
    key: String,
}

impl S3Location {
    fn uri(&self) -> String {
        format!("s3://{}/{}", self.bucket, self.key)
    }
}

fn parse_s3_location(value: &str) -> Result<S3Location, String> {
    let rest = value
        .strip_prefix("s3://")
        .ok_or_else(|| "location must start with s3://".to_string())?;
    let (bucket, key) = rest.split_once('/').unwrap_or((rest, ""));
    if !valid_bucket_name(bucket) || key.contains(['?', '#']) {
        return Err("location must contain a valid bucket and key prefix".into());
    }
    Ok(S3Location {
        bucket: bucket.into(),
        key: key.into(),
    })
}

/// S3 general purpose bucket naming rules.
const BUCKET_NAME_LENGTH: std::ops::RangeInclusive<usize> = 3..=63;
const RESERVED_BUCKET_PREFIXES: [&str; 3] = ["xn--", "sthree-", "amzn-s3-demo-"];
const RESERVED_BUCKET_SUFFIXES: [&str; 2] = ["-s3alias", "--ol-s3"];
const FORBIDDEN_BUCKET_SEQUENCES: [&str; 3] = ["..", ".-", "-."];

fn valid_bucket_name(name: &str) -> bool {
    let alphanumeric = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let bytes = name.as_bytes();
    BUCKET_NAME_LENGTH.contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| alphanumeric(byte) || matches!(byte, b'.' | b'-'))
        && bytes.first().is_some_and(alphanumeric)
        && bytes.last().is_some_and(alphanumeric)
        && !FORBIDDEN_BUCKET_SEQUENCES
            .iter()
            .any(|sequence| name.contains(sequence))
        && !looks_like_ipv4(name)
        && !RESERVED_BUCKET_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
        && !RESERVED_BUCKET_SUFFIXES
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

fn looks_like_ipv4(name: &str) -> bool {
    let mut parts = name.split('.');
    (0..4).all(|_| parts.next().is_some_and(|part| part.parse::<u8>().is_ok()))
        && parts.next().is_none()
}

fn output_key(prefix: &str, query_id: &str) -> String {
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() {
        format!("{query_id}.csv")
    } else {
        format!("{prefix}/{query_id}.csv")
    }
}

// https://docs.aws.amazon.com/athena/latest/ug/other-notable-limitations.html
fn visible_table_object(location: &S3Location, key: &str) -> bool {
    let Some(relative) = key.strip_prefix(&location.key) else {
        return false;
    };
    !key.ends_with('/')
        && !relative
            .split('/')
            .any(|name| name.starts_with('_') || name.starts_with('.'))
}

async fn list_objects(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    location: &S3Location,
) -> Result<Vec<String>, WorkerFailure> {
    let mut keys = Vec::new();
    let mut token: Option<String> = None;
    loop {
        let page =
            list_objects_page(registry, scope, caller, location, token.as_deref(), None).await?;
        keys.extend(
            page.keys
                .into_iter()
                .filter(|key| key.starts_with(&location.key)),
        );
        if !page.truncated {
            break;
        }
        let next = page.next_token.ok_or_else(|| {
            WorkerFailure::failed("S3 ListObjectsV2 omitted its continuation token", 0)
        })?;
        if token.as_deref() == Some(&next) {
            return Err(WorkerFailure::failed(
                "S3 ListObjectsV2 repeated its continuation token",
                0,
            ));
        }
        token = Some(next);
    }
    Ok(keys)
}

async fn list_objects_page(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    location: &S3Location,
    token: Option<&str>,
    max_keys: Option<usize>,
) -> Result<ListPage, WorkerFailure> {
    let mut uri = format!(
        "/{}?list-type=2&prefix={}",
        percent_encode(&location.bucket, false),
        percent_encode(&location.key, false)
    );
    if let Some(max_keys) = max_keys {
        uri.push_str(&format!("&max-keys={max_keys}"));
    }
    if let Some(token) = token {
        uri.push_str("&continuation-token=");
        uri.push_str(&percent_encode(token, false));
    }
    let uri: Uri = uri
        .parse()
        .map_err(|_| WorkerFailure::failed("S3 list URI is invalid", 0))?;
    let response = s3_request(
        registry,
        scope,
        caller,
        "s3:ListBucket",
        format!("arn:aws:s3:::{}", location.bucket),
        Method::GET,
        uri,
        HeaderMap::new(),
        Bytes::new(),
    )
    .await?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), MAX_S3_LIST_RESPONSE_BYTES)
        .await
        .map_err(|_| WorkerFailure::failed("Failed to read S3 ListObjectsV2 response", 0))?;
    if !status.is_success() {
        return Err(WorkerFailure::failed(
            format!("S3 ListObjectsV2 failed with status {status}"),
            0,
        ));
    }
    parse_list_objects(&body)
}

async fn destination_is_empty(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    location: &S3Location,
) -> Result<bool, WorkerFailure> {
    Ok(
        list_objects_page(registry, scope, caller, location, None, Some(1))
            .await?
            .keys
            .is_empty(),
    )
}

async fn get_object(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    bucket: &str,
    key: &str,
    scanned: u64,
) -> Result<Bytes, WorkerFailure> {
    let uri: Uri = format!(
        "/{}/{}",
        percent_encode(bucket, false),
        percent_encode(key, true)
    )
    .parse()
    .map_err(|_| WorkerFailure::failed("S3 object URI is invalid", scanned))?;
    let response = s3_request(
        registry,
        scope,
        caller,
        "s3:GetObject",
        format!("arn:aws:s3:::{bucket}/{key}"),
        Method::GET,
        uri,
        HeaderMap::new(),
        Bytes::new(),
    )
    .await?;
    let status = response.status();
    if !status.is_success() {
        return Err(WorkerFailure::failed(
            format!("S3 GetObject for {key} failed with status {status}"),
            scanned,
        ));
    }
    let remaining = SCAN_LIMIT.saturating_sub(scanned);
    let limit = usize::try_from(remaining.saturating_add(1)).unwrap_or(usize::MAX);
    axum::body::to_bytes(response.into_body(), limit)
        .await
        .map_err(|_| WorkerFailure::failed("Query exceeded the 64 MiB scan limit", SCAN_LIMIT + 1))
}

struct S3WriteReceipt {
    version: Option<HeaderValue>,
    etag: Option<HeaderValue>,
}

async fn put_object(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    bucket: &str,
    key: &str,
    body: Bytes,
    scanned: u64,
) -> Result<S3WriteReceipt, WorkerFailure> {
    let uri: Uri = format!(
        "/{}/{}",
        percent_encode(bucket, false),
        percent_encode(key, true)
    )
    .parse()
    .map_err(|_| WorkerFailure::failed("S3 result URI is invalid", scanned))?;
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        HeaderValue::from_static("application/octet-stream"),
    );
    let response = s3_request(
        registry,
        scope,
        caller,
        "s3:PutObject",
        format!("arn:aws:s3:::{bucket}/{key}"),
        Method::PUT,
        uri,
        headers,
        body,
    )
    .await?;
    if !response.status().is_success() {
        return Err(WorkerFailure::failed(
            format!(
                "S3 PutObject for the query result failed with status {}",
                response.status()
            ),
            scanned,
        ));
    }
    Ok(S3WriteReceipt {
        version: response.headers().get("x-amz-version-id").cloned(),
        etag: response.headers().get(http::header::ETAG).cloned(),
    })
}

async fn delete_object(
    access: &duckdb::QueryAccess<'_>,
    location: &S3Location,
    receipt: &S3WriteReceipt,
    scanned: u64,
) -> Result<(), WorkerFailure> {
    let S3Location { bucket, key } = location;
    let mut uri = format!(
        "/{}/{}",
        percent_encode(bucket, false),
        percent_encode(key, true)
    );
    let action = match &receipt.version {
        Some(version) => {
            let version = version
                .to_str()
                .ok()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    WorkerFailure::failed("S3 write returned an invalid version ID", scanned)
                })?;
            uri.push_str("?versionId=");
            uri.push_str(&percent_encode(version, false));
            "s3:DeleteObjectVersion"
        }
        None => "s3:DeleteObject",
    };
    let mut headers = HeaderMap::new();
    if receipt
        .version
        .as_ref()
        .is_none_or(|version| version == "null")
    {
        let etag = receipt.etag.clone().ok_or_else(|| {
            WorkerFailure::failed("S3 write did not return a cleanup precondition", scanned)
        })?;
        headers.insert(http::header::IF_MATCH, etag);
    }
    let uri: Uri = uri
        .parse()
        .map_err(|_| WorkerFailure::failed("S3 result URI is invalid", scanned))?;
    let response = s3_request(
        access.registry,
        access.scope,
        access.caller,
        action,
        format!("arn:aws:s3:::{bucket}/{key}"),
        Method::DELETE,
        uri,
        headers,
        Bytes::new(),
    )
    .await?;
    let status = response.status();
    if status.is_success() || status == http::StatusCode::NOT_FOUND {
        return Ok(());
    }
    Err(WorkerFailure::Failed {
        reason: format!("S3 {action} failed with status {status}"),
        scanned,
        kind: (status == http::StatusCode::FORBIDDEN).then_some(QueryFailureKind::AccessDenied),
    })
}

async fn glue_json_request<T: DeserializeOwned>(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    operation: &str,
    body: Value,
) -> Result<T, WorkerFailure> {
    let response =
        glue_json_response(registry, scope, caller, operation, &body, HeaderMap::new()).await?;
    let status = response.status();
    let response_body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .map_err(|_| WorkerFailure::failed("Glue response exceeded the supported limit", 0))?;
    if !status.is_success() {
        if operation == "GetTable"
            && serde_json::from_slice::<Value>(&response_body)
                .ok()
                .and_then(|error| {
                    error["__type"]
                        .as_str()
                        .map(|name| name.rsplit('#').next() == Some("EntityNotFoundException"))
                })
                == Some(true)
        {
            if let (Some(database), Some(table)) =
                (body["DatabaseName"].as_str(), body["Name"].as_str())
            {
                return Err(WorkerFailure::failed(
                    format!(
                        "TABLE_NOT_FOUND: Table 'awsdatacatalog.{database}.{table}' does not exist"
                    ),
                    0,
                ));
            }
        }
        return Err(WorkerFailure::failed(
            format!("Glue {operation} failed with status {status}"),
            0,
        ));
    }
    serde_json::from_slice(&response_body)
        .map_err(|_| WorkerFailure::failed(format!("Glue {operation} response is malformed"), 0))
}

fn authorize_glue_request(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    operation: &str,
    body: &Value,
) -> Result<(), WorkerFailure> {
    let root = format!("arn:aws:glue:{}:{}:", scope.region(), scope.account_id());
    let database = body
        .get("DatabaseName")
        .or_else(|| body.get("Name"))
        .and_then(Value::as_str);
    let table = body
        .get("TableName")
        .or_else(|| body.get("Name"))
        .or_else(|| body.get("TableInput").and_then(|input| input.get("Name")))
        .and_then(Value::as_str);
    require_iam(
        registry,
        scope,
        caller,
        &format!("glue:{operation}"),
        &format!("{root}catalog"),
        0,
    )?;
    match operation {
        "GetDatabase" => {
            let database = database
                .ok_or_else(|| WorkerFailure::failed("Glue database name is missing", 0))?;
            require_iam(
                registry,
                scope,
                caller,
                "glue:GetDatabase",
                &format!("{root}database/{database}"),
                0,
            )?;
        }
        "GetTable" | "GetPartitions" | "UpdateTable" => {
            let database = database
                .ok_or_else(|| WorkerFailure::failed("Glue database name is missing", 0))?;
            let table =
                table.ok_or_else(|| WorkerFailure::failed("Glue table name is missing", 0))?;
            require_iam(
                registry,
                scope,
                caller,
                &format!("glue:{operation}"),
                &format!("{root}database/{database}"),
                0,
            )?;
            require_iam(
                registry,
                scope,
                caller,
                &format!("glue:{operation}"),
                &format!("{root}table/{database}/{table}"),
                0,
            )?;
        }
        _ => {}
    }
    Ok(())
}

async fn glue_json_response(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    operation: &str,
    body: &Value,
    mut headers: HeaderMap,
) -> Result<Response, WorkerFailure> {
    authorize_glue_request(registry, scope, caller, operation, body)?;
    let registry = registry
        .upgrade()
        .ok_or_else(|| WorkerFailure::failed("Service registry is unavailable", 0))?;
    let dispatcher = registry
        .internal_dispatcher()
        .ok_or_else(|| WorkerFailure::failed("Internal dispatcher is unavailable", 0))?;
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-amz-json-1.1"),
    );
    headers.insert(
        "x-amz-target",
        HeaderValue::from_str(&format!("AWSGlue.{operation}"))
            .map_err(|_| WorkerFailure::failed("Glue operation target is invalid", 0))?,
    );
    attach_dispatch_identity(&mut headers, caller, scope.region(), "glue")
        .map_err(|_| WorkerFailure::failed("Invalid Glue dispatch scope", 0))?;
    let request_body = serde_json::to_vec(body)
        .map(Bytes::from)
        .map_err(|_| WorkerFailure::failed("Failed to serialize Glue request", 0))?;
    let uri: Uri = "/"
        .parse()
        .map_err(|_| WorkerFailure::failed("Glue request URI is invalid", 0))?;
    Ok(dispatcher
        .dispatch_scoped(
            &Method::POST,
            &uri,
            &headers,
            request_body,
            &Uuid::new_v4().to_string(),
            scope.account_id(),
            scope.region(),
        )
        .await)
}

#[allow(clippy::too_many_arguments)]
async fn s3_request(
    registry: &Weak<ServiceRegistry>,
    scope: &Scope,
    caller: Option<&AthenaCaller>,
    action: &str,
    resource: String,
    method: Method,
    uri: Uri,
    mut headers: HeaderMap,
    body: Bytes,
) -> Result<Response, WorkerFailure> {
    require_iam(registry, scope, caller, action, &resource, 0)?;
    let registry = registry
        .upgrade()
        .ok_or_else(|| WorkerFailure::failed("Service registry is unavailable", 0))?;
    let dispatcher = registry
        .internal_dispatcher()
        .ok_or_else(|| WorkerFailure::failed("Internal dispatcher is unavailable", 0))?;
    attach_dispatch_identity(&mut headers, caller, scope.region(), "s3")
        .map_err(|_| WorkerFailure::failed("Invalid S3 dispatch scope", 0))?;
    let request_id = Uuid::new_v4().to_string();
    Ok(dispatcher
        .dispatch_scoped(
            &method,
            &uri,
            &headers,
            body,
            &request_id,
            scope.account_id(),
            scope.region(),
        )
        .await)
}

struct ListPage {
    keys: Vec<String>,
    truncated: bool,
    next_token: Option<String>,
}

fn parse_list_objects(body: &[u8]) -> Result<ListPage, WorkerFailure> {
    enum Field {
        Key,
        Truncated,
        NextToken,
    }

    let mut reader = Reader::from_reader(body);
    reader.config_mut().trim_text(false);
    let mut buffer = Vec::new();
    let mut field = None;
    let mut value = String::new();
    let mut keys = Vec::new();
    let mut truncated = false;
    let mut next_token = None;
    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(element)) => {
                field = match element.local_name().as_ref() {
                    "Key" => Some(Field::Key),
                    "IsTruncated" => Some(Field::Truncated),
                    "NextContinuationToken" => Some(Field::NextToken),
                    _ => None,
                };
                if field.is_some() {
                    value.clear();
                }
            }
            Ok(Event::Text(text)) if field.is_some() => {
                value.push_str(
                    &quick_xml::escape::unescape(text.as_ref())
                        .map_err(|_| WorkerFailure::failed("S3 listing XML is malformed", 0))?,
                );
            }
            Ok(Event::End(element)) => {
                let closes = matches!(
                    (&field, element.local_name().as_ref()),
                    (Some(Field::Key), "Key")
                        | (Some(Field::Truncated), "IsTruncated")
                        | (Some(Field::NextToken), "NextContinuationToken")
                );
                if closes {
                    match field.take().expect("checked above") {
                        Field::Key => keys.push(value.clone()),
                        Field::Truncated => {
                            truncated = match value.as_str() {
                                "true" => true,
                                "false" => false,
                                _ => {
                                    return Err(WorkerFailure::failed(
                                        "S3 listing IsTruncated is invalid",
                                        0,
                                    ))
                                }
                            }
                        }
                        Field::NextToken => next_token = Some(value.clone()),
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(_) => return Err(WorkerFailure::failed("S3 listing XML is malformed", 0)),
        }
        buffer.clear();
    }
    Ok(ListPage {
        keys,
        truncated,
        next_token,
    })
}

fn percent_encode(value: &str, preserve_slash: bool) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (preserve_slash && byte == b'/')
        {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len() - 1];
    }
    value
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use locallycloud_core::integration::InternalDispatcher;
    use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
    use locallycloud_core::registry::{ServiceMetadata, ServiceName};

    use super::*;
    use crate::glue::{GlueHandler, TARGET_PREFIX as GLUE_TARGET_PREFIX};
    use crate::state::AnalyticsState;

    pub(super) const ACCOUNT_ID: &str = "000000000000";
    pub(super) const REGION: &str = "us-east-1";

    #[test]
    fn bucket_names_follow_s3_general_purpose_rules() {
        for name in ["abc", "my-bucket.logs", "1bucket9", &"a".repeat(63)] {
            assert!(valid_bucket_name(name), "{name} should be valid");
        }
        for name in [
            "",
            "ab",
            &"a".repeat(64),
            "My-bucket",
            "bucket_name",
            "-bucket",
            "bucket.",
            "a..b",
            "a.-b",
            "a-.b",
            "192.168.5.4",
            "xn--bucket",
            "sthree-bucket",
            "amzn-s3-demo-bucket",
            "bucket-s3alias",
            "bucket--ol-s3",
        ] {
            assert!(!valid_bucket_name(name), "{name} should be invalid");
        }
    }

    #[test]
    fn missing_iam_evaluator_does_not_downgrade_authenticated_query() {
        let registry = ServiceRegistry::with_known_services();
        let scope = Scope::new(ACCOUNT_ID, REGION);
        let caller = AthenaCaller {
            request_identity: RequestIdentity {
                account_id: ACCOUNT_ID.into(),
                access_key_id: Some("AKIATEST".into()),
                arn: None,
            },
            delegated_identity: None,
        };
        assert!(!iam_allows(
            &Arc::downgrade(&registry),
            &scope,
            Some(&caller),
            "s3:GetObject",
            "arn:aws:s3:::data/object"
        ));
        assert!(iam_allows(
            &Arc::downgrade(&registry),
            &scope,
            None,
            "s3:GetObject",
            "arn:aws:s3:::data/object"
        ));
    }

    pub(super) struct StrictAuthorization {
        calls: Mutex<Vec<AuthorizationRequest>>,
    }

    impl locallycloud_core::integration::authorization::AuthorizationEvaluator for StrictAuthorization {
        fn strict_sigv4_required(&self) -> bool {
            true
        }

        fn authorize_resource_policy(
            &self,
            request: AuthorizationRequest,
            _document: Option<&str>,
            _owner: &str,
        ) -> Result<(), AuthorizationError> {
            self.authorize(request)
        }

        fn authorize(
            &self,
            request: AuthorizationRequest,
        ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
            let allowed = match &request.delegated_identity {
                Some(CallerIdentity::AssumedRole { role_arn, .. }) => {
                    role_arn == "arn:aws:iam::000000000000:role/reader"
                }
                None => request.request_identity.access_key_id.as_deref() == Some("AKIAREADER"),
                _ => false,
            } && request.action != "s3:DeleteObject";
            self.calls.lock().unwrap().push(request);
            if allowed {
                Ok(())
            } else {
                Err(locallycloud_core::integration::authorization::AuthorizationError::Denied)
            }
        }
    }

    pub(super) fn strict_registry() -> (Arc<ServiceRegistry>, Arc<StrictAuthorization>) {
        let (registry, _) = analytics_registry();
        let evaluator = Arc::new(StrictAuthorization {
            calls: Mutex::new(Vec::new()),
        });
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(GlueHandler::new(Arc::new(AnalyticsState::new()))),
            evaluator.clone(),
        );
        (registry, evaluator)
    }

    #[tokio::test]
    async fn ingress_rejection_uses_the_requested_athena_protocol() {
        let (registry, evaluator) = strict_registry();
        registry.register_native(
            ServiceName::new("athena"),
            ServiceMetadata::new(AwsProtocol::Json11, Some(TARGET_PREFIX)),
            Arc::new(AthenaHandler::new(Arc::downgrade(&registry))),
        );
        let dispatcher = InternalDispatcher::new(
            registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(false),
            REGION.into(),
            ACCOUNT_ID.into(),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static(
                "AWS4-HMAC-SHA256 Credential=AKIATEST/20261228/us-east-1/athena/aws4_request",
            ),
        );
        for (method, path, content_type, rest_error) in [
            (Method::GET, "/query-executions", "application/json", true),
            (Method::POST, "/", CONTENT_TYPE, false),
        ] {
            let response = dispatcher
                .dispatch(
                    &method,
                    &path.parse().unwrap(),
                    &headers,
                    Bytes::new(),
                    "athena-ingress",
                )
                .await;
            assert_eq!(response.status(), 403);
            assert_eq!(response.headers()[http::header::CONTENT_TYPE], content_type);
            assert_eq!(response.headers()["x-amzn-requestid"], "athena-ingress");
            assert_eq!(
                response
                    .headers()
                    .get("x-amzn-errortype")
                    .map(|value| value.to_str().unwrap()),
                rest_error.then_some("SignatureDoesNotMatch")
            );
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                body["__type"].as_str(),
                (!rest_error).then_some("SignatureDoesNotMatch")
            );
        }
        assert!(evaluator.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn activity_attributes_athena_rest_requests_by_method_and_path() {
        let (registry, _) = analytics_registry();
        registry.register_native(
            ServiceName::new("athena"),
            ServiceMetadata::new(AwsProtocol::Json11, Some(TARGET_PREFIX)),
            Arc::new(AthenaHandler::new(Arc::downgrade(&registry))),
        );
        let dispatcher = registry.internal_dispatcher().unwrap();
        for (method, path, target, body, content_type, status, operation) in [
            (
                Method::GET,
                "/query-executions",
                None,
                "",
                "application/json",
                200,
                "ListQueryExecutions",
            ),
            (
                Method::POST,
                "/query-executions",
                Some("AmazonAthena.ListQueryExecutions"),
                "{}",
                "application/json",
                400,
                "StartQueryExecution",
            ),
            (
                Method::PATCH,
                "/query-executions",
                Some("AmazonAthena.ListQueryExecutions"),
                "",
                "application/json",
                400,
                "Unknown",
            ),
            (
                Method::POST,
                "/",
                Some("AmazonAthena.ListQueryExecutions"),
                "{}",
                CONTENT_TYPE,
                200,
                "ListQueryExecutions",
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_static(
                    "AWS4-HMAC-SHA256 Credential=AKIATEST/20261228/us-east-1/athena/aws4_request",
                ),
            );
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static(content_type),
            );
            if let Some(target) = target {
                headers.insert("x-amz-target", HeaderValue::from_static(target));
            }
            let response = dispatcher
                .dispatch(
                    &method,
                    &path.parse().unwrap(),
                    &headers,
                    Bytes::from_static(body.as_bytes()),
                    "athena-activity",
                )
                .await;
            assert_eq!(response.status(), status);
            let activity = serde_json::to_value(registry.activity.snapshot()).unwrap();
            let record = &activity["records"][0];
            assert_eq!(record["requestId"], "athena-activity");
            assert_eq!(record["operation"], operation, "{method} {path}");
            assert_eq!(record["httpStatus"], status);
        }
    }

    fn role_request() -> ServiceRequest {
        let mut headers = HeaderMap::new();
        IdentityPropagator::attach(
            &mut headers,
            &CallerIdentity::AssumedRole {
                role_arn: "arn:aws:iam::000000000000:role/reader".into(),
                session_name: "sfn".into(),
            },
        );
        headers.insert(
            "x-locallycloud-verified-internal-scope",
            HeaderValue::from_static("1"),
        );
        ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers,
            body: Bytes::new(),
            region: REGION.into(),
            account_id: ACCOUNT_ID.into(),
            request_id: "role-test".into(),
        }
    }

    #[test]
    fn delegated_query_authorization_requires_attested_matching_role() {
        let (registry, evaluator) = strict_registry();
        let handler = AthenaHandler::new(Arc::downgrade(&registry));
        let mut request = role_request();
        let caller = handler
            .authorize(&request, "GetQueryResults", &request.body)
            .unwrap()
            .unwrap();
        let calls = evaluator.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].delegated_identity, caller.delegated_identity);
        assert_eq!(
            calls[0].resource,
            "arn:aws:athena:us-east-1:000000000000:workgroup/primary"
        );
        drop(calls);
        request
            .headers
            .remove("x-locallycloud-verified-internal-scope");
        assert!(matches!(
            handler.authorize(&request, "GetQueryResults", &request.body),
            Err(AthenaError::AccessDenied)
        ));
        request.headers.insert(
            "x-locallycloud-verified-internal-scope",
            HeaderValue::from_static("1"),
        );
        request.account_id = "999999999999".into();
        assert!(matches!(
            handler.authorize(&request, "GetQueryResults", &request.body),
            Err(AthenaError::AccessDenied)
        ));
        request.account_id = ACCOUNT_ID.into();
        request.headers.insert(
            locallycloud_core::integration::identity::PRINCIPAL_HEADER,
            HeaderValue::from_static("arn:aws:iam::000000000000:role/denied/sfn"),
        );
        assert!(matches!(
            handler.authorize(&request, "GetQueryResults", &request.body),
            Err(AthenaError::AccessDenied)
        ));
    }

    #[test]
    fn delegated_query_worker_rechecks_permissions_and_scope() {
        let (registry, evaluator) = strict_registry();
        let handler = AthenaHandler::new(Arc::downgrade(&registry));
        let caller = handler
            .authorize(&role_request(), "StartQueryExecution", &[])
            .unwrap()
            .unwrap();
        let weak = Arc::downgrade(&registry);
        let scope = Scope::new(ACCOUNT_ID, REGION);
        assert!(iam_allows(
            &weak,
            &scope,
            Some(&caller),
            "glue:GetTable",
            "arn:aws:glue:us-east-1:000000000000:table/db/table"
        ));
        assert!(iam_allows(
            &weak,
            &scope,
            Some(&caller),
            "s3:GetObject",
            "arn:aws:s3:::data/result.csv"
        ));
        assert!(!iam_allows(
            &weak,
            &scope,
            Some(&caller),
            "s3:DeleteObject",
            "arn:aws:s3:::data/result.csv"
        ));
        assert!(!iam_allows(
            &weak,
            &Scope::new("999999999999", REGION),
            Some(&caller),
            "s3:GetObject",
            "arn:aws:s3:::data/result.csv"
        ));
        assert!(evaluator
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|call| call.delegated_identity == caller.delegated_identity));
        let mut headers = HeaderMap::new();
        attach_dispatch_identity(&mut headers, Some(&caller), scope.region(), "s3").unwrap();
        assert_eq!(
            headers[locallycloud_core::integration::identity::PRINCIPAL_HEADER],
            "arn:aws:iam::000000000000:role/reader/sfn"
        );
    }

    #[test]
    fn external_query_identity_requires_verification_and_ignores_spoofed_role() {
        let (registry, evaluator) = strict_registry();
        let handler = AthenaHandler::new(Arc::downgrade(&registry));
        let mut request = role_request();
        request
            .headers
            .remove("x-locallycloud-verified-internal-scope");
        request.headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static(
                "AWS4-HMAC-SHA256 Credential=AKIAREADER/20261006/us-east-1/athena/aws4_request",
            ),
        );
        assert!(matches!(
            handler.authorize(&request, "GetQueryResults", &request.body),
            Err(AthenaError::AccessDenied)
        ));
        request.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            HeaderValue::from_static("1"),
        );
        let caller = handler
            .authorize(&request, "GetQueryResults", &request.body)
            .unwrap()
            .unwrap();
        assert_eq!(
            caller.request_identity.access_key_id.as_deref(),
            Some("AKIAREADER")
        );
        assert_eq!(caller.delegated_identity, None);
        assert_eq!(evaluator.calls.lock().unwrap()[0].delegated_identity, None);
        for service in ["s3", "glue"] {
            let mut headers = HeaderMap::new();
            attach_dispatch_identity(&mut headers, Some(&caller), "eu-west-1", service).unwrap();
            assert_eq!(
                headers.get(locallycloud_core::integration::identity::PRINCIPAL_HEADER),
                None
            );
            assert_eq!(
                headers[http::header::AUTHORIZATION],
                format!("AWS4-HMAC-SHA256 Credential=AKIAREADER/19700101/eu-west-1/{service}/aws4_request")
            );
        }
    }

    #[test]
    fn permissive_query_forwards_only_an_authenticated_principal() {
        struct Permissive;
        impl AuthorizationEvaluator for Permissive {
            fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
                Ok(())
            }

            fn verify_sigv4(
                &self,
                account: &str,
                _: &Method,
                _: &Uri,
                _: &HeaderMap,
                body: &[u8],
                _: &str,
                service: &str,
            ) -> bool {
                account == ACCOUNT_ID && service == "athena" && body == b"verified fixture"
            }

            fn resolve_caller_arn(
                &self,
                identity: &RequestIdentity,
            ) -> Result<Option<String>, AuthorizationError> {
                assert_eq!(identity.access_key_id.as_deref(), Some("AKIAREADER"));
                Ok(Some(format!("arn:aws:iam::{ACCOUNT_ID}:user/reader")))
            }
        }
        let mut request = role_request();
        assert!(matches!(
            AthenaCaller::permissive(&Permissive, &request)
                .unwrap()
                .delegated_identity,
            Some(CallerIdentity::AssumedRole { .. })
        ));
        request
            .headers
            .remove("x-locallycloud-verified-internal-scope");
        request.headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static(
                "AWS4-HMAC-SHA256 Credential=AKIAREADER/20261006/us-east-1/athena/aws4_request",
            ),
        );
        assert!(AthenaCaller::permissive(&Permissive, &request).is_none());
        request.body = Bytes::from_static(b"verified fixture");
        let caller = AthenaCaller::permissive(&Permissive, &request).unwrap();
        let mut headers = HeaderMap::new();
        attach_dispatch_identity(&mut headers, Some(&caller), REGION, "s3").unwrap();
        assert_eq!(
            headers[PRINCIPAL_HEADER],
            format!("arn:aws:iam::{ACCOUNT_ID}:user/reader")
        );
        assert!(caller.delegated_identity.is_none());
    }

    #[test]
    fn execution_parameters_validate_request_lengths() {
        let valid: StartQueryExecutionRequest = serde_json::from_value(json!({
            "QueryString": "SELECT ?",
            "ExecutionParameters": ["'x'"]
        }))
        .unwrap();
        assert_eq!(valid.execution_parameters, Some(vec!["'x'".to_string()]));
        assert!(validate_start(&valid).is_ok());

        let empty: StartQueryExecutionRequest = serde_json::from_value(json!({
            "QueryString": "SELECT ?",
            "ExecutionParameters": [""]
        }))
        .unwrap();
        assert!(validate_start(&empty).is_err());
        for parameters in [
            json!([]),
            json!(["x".repeat(MAX_EXECUTION_PARAMETER_LENGTH + 1)]),
        ] {
            let invalid: StartQueryExecutionRequest = serde_json::from_value(json!({
                "QueryString": "SELECT ?", "ExecutionParameters": parameters
            }))
            .unwrap();
            assert!(validate_start(&invalid).is_err());
        }
        let boundary: StartQueryExecutionRequest = serde_json::from_value(json!({
            "QueryString": "SELECT ?",
            "ExecutionParameters": ["x".repeat(MAX_EXECUTION_PARAMETER_LENGTH)]
        }))
        .unwrap();
        assert!(validate_start(&boundary).is_ok());
    }

    #[test]
    fn query_length_is_bounded_before_engine_admission() {
        let mut request: StartQueryExecutionRequest = serde_json::from_value(json!({
            "QueryString":"é".repeat(131_072),
            "ResultConfiguration":{"OutputLocation":"s3://results/"}
        }))
        .unwrap();
        assert!(validate_start(&request).is_ok());
        request.query_string.push('é');
        assert!(validate_start(&request).is_err());
        request.query_string.clear();
        assert!(validate_start(&request).is_err());
    }

    #[tokio::test]
    async fn query_results_authorize_reader_instead_of_query_creator() {
        let (registry, evaluator) = strict_registry();
        let object = result_object(&registry, "\"marker\"\n\"before\"\n");
        let mut handler = AthenaHandler::new(Arc::downgrade(&registry));
        let request = role_request();
        let reader = handler
            .authorize(&request, "GetQueryResults", &request.body)
            .unwrap()
            .unwrap();
        handler.queries.insert(
            QueryKey {
                scope: Scope::new(ACCOUNT_ID, REGION),
                id: "result".into(),
            },
            Arc::new(Mutex::new(QueryRecord {
                lazy_result: false,
                mutation: QueryMutation::None,
                lifecycle: Arc::default(),
                persistence: None,
                id: "result".into(),
                spec: QuerySpec {
                    query_string: "SELECT id FROM data".into(),
                    context: None,
                    result_configuration: ResultConfiguration {
                        output_location: "s3://data/results/".into(),
                    },
                    work_group: None,
                    engine: workgroups::Engine::V3,
                    selected_engine: "Athena engine version 3".into(),
                    managed_results: false,
                },
                effective_output_location: S3Location {
                    bucket: "data".into(),
                    key: "results/result.csv".into(),
                },
                state: QueryState::Succeeded,
                submission_time: 0.0,
                completion_time: Some(1.0),
                reason: None,
                failure_kind: None,
                scanned_bytes: 0,
                result: Some(QueryResult {
                    columns: vec![ResultColumn {
                        name: "marker".into(),
                        kind: "varchar",
                    }],
                    rows: vec![vec![Some("marker".into())], vec![Some("before".into())]],
                }),
                result_token: "page".into(),
                caller: Some(AthenaCaller {
                    request_identity: RequestIdentity {
                        account_id: ACCOUNT_ID.into(),
                        access_key_id: None,
                        arn: None,
                    },
                    delegated_identity: Some(CallerIdentity::AssumedRole {
                        role_arn: "arn:aws:iam::000000000000:role/creator".into(),
                        session_name: "old".into(),
                    }),
                }),
            })),
        );
        let input = || GetQueryResultsRequest {
            query_result_type: None,
            query_execution_id: "result".into(),
            max_results: None,
            next_token: None,
        };
        assert!(handler
            .get_query_results(input(), &request, Some(&reader))
            .await
            .is_ok());
        let denied_reader = AthenaCaller {
            request_identity: reader.request_identity.clone(),
            delegated_identity: Some(CallerIdentity::AssumedRole {
                role_arn: "arn:aws:iam::000000000000:role/denied".into(),
                session_name: "sfn".into(),
            }),
        };
        assert!(matches!(
            handler
                .get_query_results(input(), &request, Some(&denied_reader))
                .await,
            Err(AthenaError::AccessDenied)
        ));
        {
            let calls = evaluator.calls.lock().unwrap();
            assert_eq!(calls[1].action, "s3:GetObject");
            assert_eq!(calls[1].resource, "arn:aws:s3:::data/results/result.csv");
            assert_eq!(calls[1].delegated_identity, reader.delegated_identity);
            assert_eq!(
                calls.last().unwrap().delegated_identity,
                denied_reader.delegated_identity
            );
        }
        {
            let reads = object.reads.lock().unwrap();
            assert_eq!(reads.len(), 1);
            assert_eq!(reads[0].uri.path(), "/data/results/result.csv");
            assert_eq!(trusted_role(&reads[0]), reader.delegated_identity);
        }
        *object.response.lock().unwrap() = (200, Bytes::from_static(b"\"marker\"\n\"after!\"\n"));
        let replaced = handler
            .get_query_results(input(), &request, Some(&reader))
            .await
            .unwrap();
        assert_eq!(
            replaced["ResultSet"]["Rows"][1]["Data"][0]["VarCharValue"],
            "after!"
        );
        assert!(matches!(
            handler
                .get_query_results(input(), &request, Some(&denied_reader))
                .await,
            Err(AthenaError::AccessDenied)
        ));
        *object.response.lock().unwrap() = (
            403,
            Bytes::from_static(b"<Error><Code>KMS.AccessDeniedException</Code></Error>"),
        );
        assert!(matches!(
            handler
                .get_query_results(input(), &request, Some(&reader))
                .await,
            Err(AthenaError::AccessDenied)
        ));
        *object.response.lock().unwrap() = (
            404,
            Bytes::from_static(b"<Error><Code>NoSuchKey</Code></Error>"),
        );
        assert!(matches!(
            handler
                .get_query_results(input(), &request, Some(&reader))
                .await,
            Err(AthenaError::ModeledInvalidRequest {
                code: "RESULT_NOT_FOUND",
                ..
            })
        ));
        *object.response.lock().unwrap() = (200, Bytes::from_static(b"\"unclosed"));
        assert!(matches!(
            handler
                .get_query_results(input(), &request, Some(&reader))
                .await,
            Err(AthenaError::InvalidRequest(_))
        ));
        handler.registry = Weak::new();
        assert!(matches!(
            handler
                .get_query_results(input(), &request, Some(&reader))
                .await,
            Err(AthenaError::Internal)
        ));
    }

    struct ResultObject {
        registry: Weak<ServiceRegistry>,
        response: Mutex<(u16, Bytes)>,
        reads: Mutex<Vec<ServiceRequest>>,
    }

    #[async_trait]
    impl NativeHandler for ResultObject {
        async fn handle(&self, request: ServiceRequest) -> Response {
            if let Some(evaluator) = self
                .registry
                .upgrade()
                .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
                .filter(|evaluator| evaluator.strict_sigv4_required())
            {
                let identity = RequestIdentity {
                    account_id: request.account_id.clone(),
                    access_key_id: request
                        .headers
                        .get(http::header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .and_then(RequestIdentity::access_key_from_authorization),
                    arn: None,
                };
                let resource = format!(
                    "arn:aws:s3:::{}",
                    request.uri.path().trim_start_matches('/')
                );
                if evaluator
                    .authorize_resource_policy(
                        AuthorizationRequest {
                            request_identity: identity,
                            delegated_identity: trusted_role(&request),
                            source_service: "s3".into(),
                            action: "s3:GetObject".into(),
                            resource,
                            context: Default::default(),
                        },
                        None,
                        &request.account_id,
                    )
                    .is_err()
                {
                    return Response::builder()
                        .status(403)
                        .body(Body::from("<Error><Code>AccessDenied</Code></Error>"))
                        .unwrap();
                }
            }
            self.reads.lock().unwrap().push(request);
            let (status, body) = self.response.lock().unwrap().clone();
            Response::builder()
                .status(status)
                .body(Body::from(body))
                .unwrap()
        }
    }

    fn result_object(registry: &Arc<ServiceRegistry>, csv: &str) -> Arc<ResultObject> {
        let handler = Arc::new(ResultObject {
            registry: Arc::downgrade(registry),
            response: Mutex::new((200, Bytes::copy_from_slice(csv.as_bytes()))),
            reads: Mutex::new(Vec::new()),
        });
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            handler.clone(),
        );
        handler
    }

    pub(super) struct GlueTraceEntry {
        operation: String,
        account_id: String,
        region: String,
        body: Value,
    }

    #[derive(Default)]
    pub(super) struct GlueTrace {
        entries: Mutex<Vec<GlueTraceEntry>>,
    }

    struct TracedGlueHandler {
        inner: GlueHandler,
        trace: Arc<GlueTrace>,
    }

    #[async_trait]
    impl NativeHandler for TracedGlueHandler {
        async fn handle(&self, request: ServiceRequest) -> Response {
            let operation = request
                .headers
                .get("x-amz-target")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("AWSGlue."))
                .unwrap_or_default()
                .to_string();
            let body = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            self.trace
                .entries
                .lock()
                .expect("Glue trace lock is available")
                .push(GlueTraceEntry {
                    operation,
                    account_id: request.account_id.clone(),
                    region: request.region.clone(),
                    body,
                });
            self.inner.handle(request).await
        }
    }

    pub(super) fn analytics_registry() -> (Arc<ServiceRegistry>, Arc<GlueTrace>) {
        let registry = ServiceRegistry::with_known_services();
        let trace = Arc::new(GlueTrace::default());
        let handler: Arc<dyn NativeHandler> = Arc::new(TracedGlueHandler {
            inner: GlueHandler::new(Arc::new(AnalyticsState::new())),
            trace: Arc::clone(&trace),
        });
        registry.register_native(
            ServiceName::new("glue"),
            ServiceMetadata::new(AwsProtocol::Json11, Some(GLUE_TARGET_PREFIX)),
            handler,
        );
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(true),
            REGION.into(),
            ACCOUNT_ID.into(),
        )));
        (registry, trace)
    }

    pub(super) async fn seed_glue_catalog(registry: &Arc<ServiceRegistry>, scope: &Scope) {
        let weak = Arc::downgrade(registry);
        let database: Result<Value, WorkerFailure> = glue_json_request(
            &weak,
            scope,
            None,
            "CreateDatabase",
            json!({
                "CatalogId": scope.account_id(),
                "DatabaseInput": { "Name": "analytics_db" }
            }),
        )
        .await;
        assert!(database.is_ok(), "public Glue CreateDatabase must succeed");

        let table: Result<Value, WorkerFailure> = glue_json_request(
            &weak,
            scope,
            None,
            "CreateTable",
            json!({
                "CatalogId": scope.account_id(),
                "DatabaseName": "analytics_db",
                "TableInput": {
                    "Name": "events",
                    "PartitionKeys": [],
                    "StorageDescriptor": {
                        "Location": "s3://analytics-data/events/",
                        "InputFormat": JSON_INPUT_FORMAT,
                        "SerdeInfo": { "SerializationLibrary": JSON_SERDE }
                    }
                }
            }),
        )
        .await;
        assert!(table.is_ok(), "public Glue CreateTable must succeed");
    }

    fn manifest_fixture(content: i32, added: i64, existing: i64, deleted: i64) -> Vec<u8> {
        use apache_avro::{Schema, Writer};
        let schema = Schema::parse_str(
            r#"{
            "type": "record", "name": "manifest_file", "fields": [
                {"name": "content", "type": "int"},
                {"name": "added_rows_count", "type": "long"},
                {"name": "existing_rows_count", "type": "long"},
                {"name": "deleted_rows_count", "type": "long"}
            ]
        }"#,
        )
        .expect("valid Avro fixture schema");
        let mut writer = Writer::new(&schema, Vec::new());
        writer
            .append(AvroValue::Record(vec![
                ("content".into(), AvroValue::Int(content)),
                ("added_rows_count".into(), AvroValue::Long(added)),
                ("existing_rows_count".into(), AvroValue::Long(existing)),
                ("deleted_rows_count".into(), AvroValue::Long(deleted)),
            ]))
            .expect("valid Avro fixture record");
        writer.into_inner().expect("valid Avro fixture output")
    }

    #[test]
    fn iceberg_manifest_counts_only_live_rows_and_rejects_deletes() {
        assert_eq!(
            count_manifest_list(&manifest_fixture(0, 3, 7, 11), 0).ok(),
            Some(10)
        );
        assert!(matches!(
            count_manifest_list(&manifest_fixture(1, 0, 0, 2), 0),
            Err(WorkerFailure::Failed { reason, .. }) if reason.contains("locallycloud runtime install duckdb")
        ));
        assert!(matches!(
            count_manifest_list(&manifest_fixture(-1, 0, 0, 0), 0),
            Err(WorkerFailure::Failed { reason, .. }) if reason.contains("content is invalid")
        ));
        assert!(matches!(
            count_manifest_list(&manifest_fixture(0, -1, 0, 0), 0),
            Err(WorkerFailure::Failed { reason, .. }) if reason.contains("negative")
        ));
        assert!(count_manifest_list(b"not-avro", 0).is_err());
    }

    #[test]
    fn iceberg_projection_reads_parquet_rows_and_rejects_unsupported_sql() {
        use parquet::data_type::{ByteArray, ByteArrayType, Int64Type};
        use parquet::file::properties::WriterProperties;
        use parquet::file::writer::SerializedFileWriter;
        use parquet::schema::parser::parse_message_type;

        let parsed = SqlParser::new("SELECT id, payload FROM analytics.events;")
            .parse()
            .unwrap();
        assert_eq!(parsed.database.as_deref(), Some("analytics"));
        assert_eq!(parsed.table, "events");
        assert!(
            matches!(parsed.projection, Projection::Columns(ref names) if names == &["id", "payload"])
        );
        assert!(SqlParser::new("SELECT id FROM events GROUP BY id")
            .parse()
            .is_err());

        let schema = Arc::new(
            parse_message_type(
                "message test { REQUIRED INT64 id; OPTIONAL BYTE_ARRAY payload (UTF8); }",
            )
            .unwrap(),
        );
        let props = Arc::new(WriterProperties::builder().build());
        let mut bytes = Vec::new();
        {
            let mut writer = SerializedFileWriter::new(&mut bytes, schema, props).unwrap();
            let mut group = writer.next_row_group().unwrap();
            let mut id = group.next_column().unwrap().unwrap();
            id.typed::<Int64Type>()
                .write_batch(&[1, 2], None, None)
                .unwrap();
            id.close().unwrap();
            let mut payload = group.next_column().unwrap().unwrap();
            payload
                .typed::<ByteArrayType>()
                .write_batch(&[ByteArray::from("first")], Some(&[1, 0]), None)
                .unwrap();
            payload.close().unwrap();
            group.close().unwrap();
            writer.close().unwrap();
        }
        let rows = parquet_rows(
            Bytes::from(bytes),
            &["id".into(), "payload".into()],
            &["bigint", "varchar"],
        )
        .unwrap();
        assert_eq!(
            rows,
            vec![
                vec![Some("1".into()), Some("first".into())],
                vec![Some("2".into()), None]
            ]
        );
    }

    #[tokio::test]
    async fn iceberg_result_pagination_preserves_null_cells() {
        let (registry, _) = analytics_registry();
        let object = result_object(&registry, "id,payload\n1,first\n2,\n");
        let handler = AthenaHandler::new(Arc::downgrade(&registry));
        let id = "page-query".to_string();
        handler.queries.insert(
            QueryKey {
                scope: Scope::new(ACCOUNT_ID, REGION),
                id: id.clone(),
            },
            Arc::new(Mutex::new(QueryRecord {
                lazy_result: false,
                mutation: QueryMutation::None,
                lifecycle: Arc::default(),
                persistence: None,
                id: id.clone(),
                spec: QuerySpec {
                    query_string: "SELECT id, payload FROM events".into(),
                    context: None,
                    result_configuration: ResultConfiguration {
                        output_location: "s3://analytics-data/results/".into(),
                    },
                    work_group: None,
                    engine: workgroups::Engine::V3,
                    selected_engine: "Athena engine version 3".into(),
                    managed_results: false,
                },
                effective_output_location: S3Location {
                    bucket: "analytics-data".into(),
                    key: "results/page-query.csv".into(),
                },
                state: QueryState::Succeeded,
                submission_time: 0.0,
                completion_time: Some(1.0),
                reason: None,
                failure_kind: None,
                scanned_bytes: 100,
                result: Some(QueryResult {
                    columns: vec![
                        ResultColumn {
                            name: "id".into(),
                            kind: "bigint",
                        },
                        ResultColumn {
                            name: "payload".into(),
                            kind: "varchar",
                        },
                    ],
                    rows: vec![
                        vec![Some("id".into()), Some("payload".into())],
                        vec![Some("1".into()), Some("first".into())],
                        vec![Some("2".into()), None],
                    ],
                }),
                result_token: "secret".into(),
                caller: None,
            })),
        );
        let request = ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            account_id: ACCOUNT_ID.into(),
            region: REGION.into(),
            request_id: "request".into(),
        };
        let first = handler
            .get_query_results(
                GetQueryResultsRequest {
                    query_result_type: None,
                    query_execution_id: id.clone(),
                    max_results: Some(2),
                    next_token: None,
                },
                &request,
                None,
            )
            .await
            .unwrap();
        assert_eq!(first["ResultSet"]["Rows"].as_array().unwrap().len(), 2);
        let token = first["NextToken"].as_str().unwrap();
        let second = handler
            .get_query_results(
                GetQueryResultsRequest {
                    query_result_type: None,
                    query_execution_id: id,
                    max_results: Some(1),
                    next_token: Some(token.into()),
                },
                &request,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            second["ResultSet"]["Rows"][0]["Data"],
            json!([{ "VarCharValue": "2" }, {}])
        );
        let terminal = handler
            .get_query_results(
                GetQueryResultsRequest {
                    query_result_type: None,
                    query_execution_id: "page-query".into(),
                    max_results: Some(2),
                    next_token: Some(second["NextToken"].as_str().unwrap().into()),
                },
                &request,
                None,
            )
            .await
            .unwrap();
        assert_eq!(terminal["ResultSet"]["Rows"], json!([]));
        assert!(terminal.get("NextToken").is_none());
        *object.response.lock().unwrap() =
            (200, Bytes::from_static(b"id,payload\n1,after\n2,\"\"\n"));
        let changed = handler
            .get_query_results(
                GetQueryResultsRequest {
                    query_result_type: None,
                    query_execution_id: "page-query".into(),
                    max_results: None,
                    next_token: None,
                },
                &request,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            changed["ResultSet"]["Rows"][1]["Data"][1],
            json!({"VarCharValue": "after"})
        );
        assert_eq!(
            changed["ResultSet"]["Rows"][2]["Data"][1],
            json!({"VarCharValue": ""})
        );
        assert!(changed.get("NextToken").is_none());
        assert_eq!(
            changed["ResultSet"]["ResultSetMetadata"],
            first["ResultSet"]["ResultSetMetadata"]
        );
    }

    #[tokio::test]
    async fn text_queries_read_native_s3_glue_and_write_exact_results() {
        let (registry, _) = analytics_registry();
        locallycloud_s3::register(&registry);
        let scope = Scope::new(ACCOUNT_ID, REGION);
        let weak = Arc::downgrade(&registry);
        s3_request(
            &weak,
            &scope,
            None,
            "s3:CreateBucket",
            "arn:aws:s3:::analytics-data".into(),
            Method::PUT,
            "/analytics-data".parse().unwrap(),
            HeaderMap::new(),
            Bytes::new(),
        )
        .await
        .unwrap();
        seed_glue_catalog(&registry, &scope).await;
        for (name, serde, body) in [
            ("csv_items", flat::LAZY_SERDE, "1,hello\n2,world\n"),
            (
                "json_items",
                JSON_SERDE,
                "{\"id\":1,\"value\":\"hello\"}\n{\"id\":2,\"value\":\"world\"}\n",
            ),
        ] {
            let _:Value=glue_json_request(&weak,&scope,None,"CreateTable",json!({"CatalogId":scope.account_id(),"DatabaseName":"analytics_db","TableInput":{"Name":name,"StorageDescriptor":{"Columns":[{"Name":"id","Type":"int"},{"Name":"value","Type":"string"}],"Location":format!("s3://analytics-data/{name}/"),"InputFormat":JSON_INPUT_FORMAT,"SerdeInfo":{"SerializationLibrary":serde,"Parameters":{"field.delim":","}}}}})).await.unwrap();
            put_object(
                &weak,
                &scope,
                None,
                "analytics-data",
                &format!("{name}/data"),
                Bytes::copy_from_slice(body.as_bytes()),
                0,
            )
            .await
            .unwrap();
        }
        let oversized_projection = format!(
            "SELECT {} FROM analytics_db.csv_items",
            vec!["value"; 32].join(",")
        );
        for (index, (query, expected)) in [
            (
                "SELECT 1 AS proof",
                vec![vec![Some("proof".into())], vec![Some("1".into())]],
            ),
            (
                "SELECT * FROM analytics_db.csv_items",
                vec![
                    vec![Some("id".into()), Some("value".into())],
                    vec![Some("1".into()), Some("hello".into())],
                    vec![Some("2".into()), Some("world".into())],
                ],
            ),
            (
                "SELECT value FROM analytics_db.json_items WHERE id >= 2",
                vec![vec![Some("value".into())], vec![Some("world".into())]],
            ),
            (
                "SELECT SUM(id) AS total FROM analytics_db.csv_items",
                vec![vec![Some("total".into())], vec![Some("3".into())]],
            ),
            // LIMIT constrains aggregate output, never the rows being aggregated.
            // https://docs.aws.amazon.com/athena/latest/ug/select.html
            (
                "SELECT COUNT(*) AS total FROM analytics_db.csv_items LIMIT 1",
                vec![vec![Some("total".into())], vec![Some("2".into())]],
            ),
            (
                "SELECT SUM(id) AS total FROM analytics_db.csv_items LIMIT 1",
                vec![vec![Some("total".into())], vec![Some("3".into())]],
            ),
            (
                "SELECT COUNT(*) AS total FROM analytics_db.csv_items LIMIT 0",
                vec![vec![Some("total".into())]],
            ),
            (
                "SELECT SUM(id) AS total FROM analytics_db.csv_items LIMIT 0",
                vec![vec![Some("total".into())]],
            ),
            (
                "SELECT COUNT(*) AS total FROM analytics_db.json_items LIMIT 0",
                vec![vec![Some("total".into())]],
            ),
            (
                "SELECT value FROM analytics_db.csv_items WHERE id BETWEEN 2 AND 2 LIMIT 1",
                vec![vec![Some("value".into())], vec![Some("world".into())]],
            ),
            (
                "SELECT value FROM analytics_db.csv_items WHERE id BETWEEN 2 AND 1",
                vec![vec![Some("value".into())]],
            ),
            (
                "SELECT 1 AS proof LIMIT 0",
                vec![vec![Some("proof".into())]],
            ),
            (
                "SELECT COUNT(*) AS total FROM analytics_db.csv_items LIMIT ALL",
                vec![vec![Some("total".into())], vec![Some("2".into())]],
            ),
            (oversized_projection.as_str(), Vec::new()),
        ]
        .into_iter()
        .enumerate()
        {
            let spec = QuerySpec {
                query_string: query.into(),
                context: None,
                result_configuration: ResultConfiguration {
                    output_location: "s3://analytics-data/results/".into(),
                },
                work_group: None,
                engine: workgroups::Engine::V3,
                selected_engine: "Athena engine version 3".into(),
                managed_results: false,
            };
            let output = S3Location {
                bucket: "analytics-data".into(),
                key: format!("results/text-{index}.csv"),
            };
            let record = Arc::new(Mutex::new(QueryRecord {
                lazy_result: false,
                mutation: QueryMutation::None,
                lifecycle: Arc::default(),
                persistence: None,
                id: format!("text-{index}"),
                spec: spec.clone(),
                effective_output_location: output.clone(),
                state: QueryState::Running,
                submission_time: 0.0,
                completion_time: None,
                reason: None,
                failure_kind: None,
                scanned_bytes: 0,
                result: None,
                result_token: "test".into(),
                caller: None,
            }));
            if expected.is_empty() {
                put_object(
                    &weak,
                    &scope,
                    None,
                    "analytics-data",
                    "csv_items/data",
                    Bytes::from(format!("1,{}\n", "x".repeat(3 * 1024 * 1024))),
                    0,
                )
                .await
                .unwrap();
                let failure = execute_query(&weak, &scope, None, &record, &spec, &output, None)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(failure, WorkerFailure::Failed { reason, .. } if reason.contains("result byte limit"))
                );
                continue;
            }
            execute_query(&weak, &scope, None, &record, &spec, &output, None)
                .await
                .unwrap_or_else(|_| panic!("query failed: {query}"));
            let body = get_object(&weak, &scope, None, "analytics-data", &output.key, 0)
                .await
                .unwrap();
            assert_eq!(
                sql::result_csv_rows(&body, expected[0].len()).unwrap(),
                expected
            );
        }
    }

    #[tokio::test]
    async fn iceberg_count_reads_current_snapshot_through_public_glue_and_s3() {
        let (registry, trace) = analytics_registry();
        locallycloud_s3::register(&registry);
        let scope = Scope::new(ACCOUNT_ID, REGION);
        let weak = Arc::downgrade(&registry);
        let create_bucket = s3_request(
            &weak,
            &scope,
            None,
            "s3:CreateBucket",
            "arn:aws:s3:::analytics-data".into(),
            Method::PUT,
            "/analytics-data".parse().unwrap(),
            HeaderMap::new(),
            Bytes::new(),
        )
        .await
        .expect("S3 CreateBucket dispatch");
        assert!(create_bucket.status().is_success());
        let metadata = json!({
            "format-version": 2,
            "current-snapshot-id": 77,
            "snapshots": [{
                "snapshot-id": 77,
                "manifest-list": "s3://analytics-data/iceberg/metadata/snap-77.avro"
            }]
        });
        put_object(
            &weak,
            &scope,
            None,
            "analytics-data",
            "iceberg/metadata/v1.metadata.json",
            Bytes::from(serde_json::to_vec(&metadata).unwrap()),
            0,
        )
        .await
        .unwrap_or_else(|_| panic!("S3 metadata put must succeed"));
        put_object(
            &weak,
            &scope,
            None,
            "analytics-data",
            "iceberg/metadata/snap-77.avro",
            Bytes::from(manifest_fixture(0, 3, 2, 4)),
            0,
        )
        .await
        .unwrap_or_else(|_| panic!("S3 manifest put must succeed"));
        seed_glue_catalog(&registry, &scope).await;
        let table: Result<Value, WorkerFailure> = glue_json_request(
            &weak,
            &scope,
            None,
            "CreateTable",
            json!({
                "DatabaseName": "analytics_db",
                "TableInput": {
                    "Name": "iceberg_events",
                    "Parameters": {
                        "table_type": "ICEBERG",
                        "metadata_location": "s3://analytics-data/iceberg/metadata/v1.metadata.json"
                    },
                    "StorageDescriptor": {"Location": "s3://analytics-data/iceberg/"}
                }
            }),
        )
        .await;
        assert!(
            table.is_ok(),
            "public Glue Iceberg CreateTable must succeed"
        );
        let record = Arc::new(Mutex::new(QueryRecord {
            lazy_result: false,
            mutation: QueryMutation::None,
            lifecycle: Arc::default(),
            persistence: None,
            id: "query-iceberg".into(),
            spec: QuerySpec {
                query_string: "SELECT COUNT(*) AS n FROM iceberg_events".into(),
                context: Some(QueryExecutionContext {
                    database: Some("analytics_db".into()),
                    catalog: None,
                }),
                result_configuration: ResultConfiguration {
                    output_location: "s3://analytics-data/results/".into(),
                },
                work_group: None,
                engine: workgroups::Engine::V3,
                selected_engine: "Athena engine version 3".into(),
                managed_results: false,
            },
            effective_output_location: S3Location {
                bucket: "analytics-data".into(),
                key: "results/query-iceberg.csv".into(),
            },
            state: QueryState::Running,
            submission_time: 0.0,
            completion_time: None,
            reason: None,
            failure_kind: None,
            scanned_bytes: 0,
            result: None,
            result_token: "token".into(),
            caller: None,
        }));
        let (spec, output) = {
            let query = record.lock().unwrap();
            (query.spec.clone(), query.effective_output_location.clone())
        };
        execute_query(&weak, &scope, None, &record, &spec, &output, None)
            .await
            .unwrap_or_else(|_| panic!("Iceberg COUNT must succeed"));
        let result = get_object(
            &weak,
            &scope,
            None,
            "analytics-data",
            "results/query-iceberg.csv",
            0,
        )
        .await
        .expect("public S3 result");
        assert_eq!(&result[..], b"\"n\"\n\"5\"\n");
        assert_eq!(record.lock().unwrap().state, QueryState::Succeeded);
        record.lock().unwrap().state = QueryState::Running;
        for (limit, expected_rows) in [(1, 2), (0, 1)] {
            let mut limited = spec.clone();
            limited.query_string.push_str(&format!(" LIMIT {limit}"));
            let (result, _) = read_query(&weak, &scope, None, &record, &limited, None)
                .await
                .unwrap();
            assert_eq!(result.rows.len(), expected_rows);
            if limit == 1 {
                assert_eq!(result.rows[1][0].as_deref(), Some("5"));
            }
        }
        record.lock().unwrap().state = QueryState::Succeeded;
        let handler = AthenaHandler::new(weak.clone());
        handler.queries.insert(
            QueryKey {
                scope: scope.clone(),
                id: "query-iceberg".into(),
            },
            record.clone(),
        );
        let request = ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            region: REGION.into(),
            account_id: ACCOUNT_ID.into(),
            request_id: "persisted-result".into(),
        };
        let input = || GetQueryResultsRequest {
            query_result_type: None,
            query_execution_id: "query-iceberg".into(),
            max_results: None,
            next_token: None,
        };
        let page = handler
            .get_query_results(input(), &request, None)
            .await
            .unwrap();
        assert_eq!(page["ResultSet"]["Rows"][1]["Data"][0]["VarCharValue"], "5");
        let data_rows: GetQueryResultsRequest = decode(
            &serde_json::to_vec(&json!({
                "QueryExecutionId": "query-iceberg",
                "QueryResultType": "DATA_ROWS"
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            handler
                .get_query_results(data_rows, &request, None)
                .await
                .unwrap(),
            page
        );
        let manifest: GetQueryResultsRequest = decode(
            &serde_json::to_vec(&json!({
                "QueryExecutionId": "query-iceberg",
                "QueryResultType": "DATA_MANIFEST"
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            handler.get_query_results(manifest, &request, None).await,
            Err(AthenaError::ModeledInvalidRequest {
                code: "RESULT_NOT_FOUND",
                ..
            })
        ));
        let invalid_type: GetQueryResultsRequest = decode(
            &serde_json::to_vec(&json!({
                "QueryExecutionId": "query-iceberg",
                "QueryResultType": "ROWS"
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            handler
                .get_query_results(invalid_type, &request, None)
                .await,
            Err(AthenaError::ModeledInvalidRequest {
                code: "INVALID_INPUT",
                ..
            })
        ));
        let cleared = s3_request(
            &weak,
            &scope,
            None,
            "s3:DeleteObject",
            "arn:aws:s3:::analytics-data/results/query-iceberg.csv".into(),
            Method::DELETE,
            Uri::from_static("/analytics-data/results/query-iceberg.csv"),
            HeaderMap::new(),
            Bytes::new(),
        )
        .await
        .unwrap();
        assert!(cleared.status().is_success());
        assert!(matches!(
            handler.get_query_results(input(), &request, None).await,
            Err(AthenaError::ModeledInvalidRequest {
                code: "RESULT_NOT_FOUND",
                ..
            })
        ));
        let ops = trace
            .entries
            .lock()
            .unwrap()
            .iter()
            .map(|entry| entry.operation.clone())
            .collect::<Vec<_>>();
        assert!(ops.ends_with(&["GetDatabase".into(), "GetTable".into()]));
    }

    #[tokio::test]
    async fn glue_snapshot_uses_public_operations_and_preserves_scope() {
        let (registry, trace) = analytics_registry();
        let scope = Scope::new(ACCOUNT_ID, REGION);
        seed_glue_catalog(&registry, &scope).await;
        trace
            .entries
            .lock()
            .expect("Glue trace lock is available")
            .clear();

        let snapshot = glue_table_snapshot(
            &Arc::downgrade(&registry),
            &scope,
            None,
            "analytics_db",
            "events",
        )
        .await;
        let snapshot = match snapshot {
            Ok(snapshot) => snapshot,
            Err(_) => panic!("same-scope Glue metadata must be visible to Athena"),
        };
        let location = match table_location(&snapshot) {
            Ok(location) => location,
            Err(_) => panic!("public Glue metadata must contain a valid table location"),
        };
        assert_eq!(location.uri(), "s3://analytics-data/events/");

        {
            let entries = trace.entries.lock().expect("Glue trace lock is available");
            assert_eq!(
                entries
                    .iter()
                    .map(|entry| entry.operation.as_str())
                    .collect::<Vec<_>>(),
                ["GetDatabase", "GetTable", "GetPartitions"]
            );
            assert!(entries.iter().all(|entry| {
                entry.account_id == ACCOUNT_ID
                    && entry.region == REGION
                    && entry.body["CatalogId"] == ACCOUNT_ID
            }));
            assert_eq!(entries[2].body["MaxResults"], 1000);
        }

        trace
            .entries
            .lock()
            .expect("Glue trace lock is available")
            .clear();
        let other_region = Scope::new(ACCOUNT_ID, "eu-west-1");
        assert!(
            glue_table_snapshot(
                &Arc::downgrade(&registry),
                &other_region,
                None,
                "analytics_db",
                "events",
            )
            .await
            .is_err(),
            "Glue metadata must be isolated by region"
        );
        let entries = trace.entries.lock().expect("Glue trace lock is available");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].operation, "GetDatabase");
        assert_eq!(entries[0].account_id, ACCOUNT_ID);
        assert_eq!(entries[0].region, "eu-west-1");
    }
}

#[cfg(test)]
mod preview_tests {
    use super::*;
    struct ServiceRoleFixture {
        exists: std::sync::atomic::AtomicBool,
        allowed: bool,
        creates: std::sync::atomic::AtomicUsize,
    }
    impl locallycloud_core::integration::authorization::AuthorizationEvaluator for ServiceRoleFixture {
        fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
            Ok(())
        }
        fn service_linked_role_exists(
            &self,
            account: &str,
            service: &str,
        ) -> Result<bool, AuthorizationError> {
            assert_eq!(account, tests::ACCOUNT_ID);
            assert_eq!(service, "ops.athena.amazonaws.com");
            Ok(self.exists.load(std::sync::atomic::Ordering::SeqCst))
        }
    }
    #[async_trait]
    impl NativeHandler for ServiceRoleFixture {
        async fn handle(&self, request: ServiceRequest) -> Response {
            assert_eq!(request.account_id, tests::ACCOUNT_ID);
            assert_eq!(request.body,Bytes::from_static(b"Action=CreateServiceLinkedRole&Version=2010-05-08&AWSServiceName=ops.athena.amazonaws.com"));
            assert!(request.headers[http::header::AUTHORIZATION]
                .to_str()
                .unwrap()
                .contains("Credential=AKIAREADER/"));
            self.creates
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.allowed {
                self.exists.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Response::builder()
                .status(if self.allowed { 200 } else { 403 })
                .body(Body::empty())
                .unwrap()
        }
    }
    #[tokio::test]
    async fn service_role_creation_preserves_caller_and_existing_role_needs_no_creation_grant() {
        // https://docs.aws.amazon.com/athena/latest/ug/duckdb-permissions.html
        for (exists, allowed, success, creates) in [
            (false, true, true, 1),
            (false, false, false, 1),
            (true, false, true, 0),
        ] {
            let (registry, _) = tests::analytics_registry();
            let fixture = Arc::new(ServiceRoleFixture {
                exists: std::sync::atomic::AtomicBool::new(exists),
                allowed,
                creates: std::sync::atomic::AtomicUsize::new(0),
            });
            registry.register_native_with_authorization_evaluator(
                ServiceName::new("iam"),
                locallycloud_core::registry::ServiceMetadata::new(AwsProtocol::Query, None),
                fixture.clone(),
                fixture.clone(),
            );
            let handler = AthenaHandler::new(Arc::downgrade(&registry));
            let caller = AthenaCaller {
                request_identity: RequestIdentity {
                    account_id: tests::ACCOUNT_ID.into(),
                    access_key_id: Some("AKIAREADER".into()),
                    arn: None,
                },
                delegated_identity: None,
            };
            let result = handler
                .ensure_service_linked_role(
                    &Scope::new(tests::ACCOUNT_ID, tests::REGION),
                    Some(&caller),
                )
                .await;
            assert_eq!(result.is_ok(), success, "exists={exists} allowed={allowed}");
            if !success {
                assert!(matches!(
                    result,
                    Err(AthenaError::ModeledInvalidRequest {
                        code: "SLR_CREATION_ACCESS_DENIED",
                        ..
                    })
                ));
            }
            assert_eq!(
                fixture.creates.load(std::sync::atomic::Ordering::SeqCst),
                creates
            );
            let bad = json!({"Name":"bad/name","Configuration":{"EngineVersion":{"SelectedEngineVersion":"DuckDB"}}});
            let mut request = ServiceRequest {
                method: Method::POST,
                uri: Uri::from_static("/"),
                headers: HeaderMap::new(),
                body: Bytes::from(bad.to_string()),
                region: tests::REGION.into(),
                account_id: tests::ACCOUNT_ID.into(),
                request_id: "invalid-before-side-effect".into(),
            };
            request.headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static(CONTENT_TYPE),
            );
            request.headers.insert(
                "x-amz-target",
                HeaderValue::from_static("AmazonAthena.CreateWorkGroup"),
            );
            assert!(handler.process(&request).await.is_err());
            assert_eq!(
                fixture.creates.load(std::sync::atomic::Ordering::SeqCst),
                creates
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocked_workgroup_persistence_does_not_block_async_preflight() {
        use std::future::{poll_fn, Future};
        use std::task::Poll;
        let (registry, _) = tests::analytics_registry();
        let handler = AthenaHandler::new(Arc::downgrade(&registry));
        let state = handler.state.clone();
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holding = tokio::task::spawn_blocking(move || {
            let _guard = state.workgroups.lock().unwrap();
            held_tx.send(()).unwrap();
            // The timeout bounds a regression; correctness depends on release ordering, not elapsed time.
            release_rx
                .recv_timeout(std::time::Duration::from_secs(3))
                .is_ok()
        });
        held_rx.await.unwrap();
        let mut request = ServiceRequest {
            method: Method::POST,
            uri: Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: Bytes::from(json!({"Name":"contended"}).to_string()),
            region: tests::REGION.into(),
            account_id: tests::ACCOUNT_ID.into(),
            request_id: "async-contention".into(),
        };
        request.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE),
        );
        request.headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonAthena.CreateWorkGroup"),
        );
        let mut operation = Box::pin(handler.process(&request));
        let pending = poll_fn(|cx| Poll::Ready(operation.as_mut().poll(cx).is_pending())).await;
        assert!(pending);
        assert!(
            release_tx.send(()).is_ok(),
            "preflight blocked the runtime until the lock-holder timed out"
        );
        assert!(holding.await.unwrap());
        operation.await.unwrap();
    }

    #[tokio::test]
    async fn duckdb_selection_cannot_silently_fall_back_to_builtin_constants() {
        let (registry, _) = tests::analytics_registry();
        let fixture = Arc::new(ServiceRoleFixture {
            exists: std::sync::atomic::AtomicBool::new(true),
            allowed: false,
            creates: std::sync::atomic::AtomicUsize::new(0),
        });
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            locallycloud_core::registry::ServiceMetadata::new(AwsProtocol::Query, None),
            fixture.clone(),
            fixture,
        );
        let handler = AthenaHandler::new(Arc::downgrade(&registry));
        let mut request=ServiceRequest {method:Method::POST,uri:Uri::from_static("/"),headers:HeaderMap::new(),body:Bytes::from(json!({"Name":"preview","Configuration":{"EngineVersion":{"SelectedEngineVersion":"DuckDB"}}}).to_string()),region:tests::REGION.into(),account_id:tests::ACCOUNT_ID.into(),request_id:"engine-selection".into()};
        request.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE),
        );
        request.headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonAthena.CreateWorkGroup"),
        );
        handler.process(&request).await.unwrap();
        request.headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonAthena.StartQueryExecution"),
        );
        request.body = Bytes::from(
            json!({"QueryString":"SELECT 42 AS proof","WorkGroup":"preview"}).to_string(),
        );
        let started = handler.process(&request).await.unwrap();
        let id = started["QueryExecutionId"].as_str().unwrap();
        for _ in 0..100 {
            let execution = handler
                .get_query_execution(
                    QueryExecutionRequest {
                        query_execution_id: id.into(),
                    },
                    &request,
                )
                .unwrap();
            if execution["QueryExecution"]["Status"]["State"] == "FAILED" {
                assert!(execution["QueryExecution"]["Status"]["StateChangeReason"]
                    .as_str()
                    .unwrap()
                    .contains("DuckDB engine is not configured"));
                assert_eq!(
                    execution["QueryExecution"]["EngineVersion"]["EffectiveEngineVersion"],
                    "DuckDB"
                );
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("DuckDB query did not terminate with the missing component error");
    }

    #[test]
    fn token_limits_and_unimplemented_result_fields_reject_before_effects() {
        for (length, valid) in [(31, false), (32, true), (128, true), (129, false)] {
            let input: StartQueryExecutionRequest = decode(
                json!({"QueryString":"SELECT 1","ClientRequestToken":"t".repeat(length)})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
            assert_eq!(validate_start(&input).is_ok(), valid);
        }
        for (field, setting) in [
            (
                "EncryptionConfiguration",
                json!({"EncryptionOption":"SSE_KMS","KmsKey":"key"}),
            ),
            (
                "AclConfiguration",
                json!({"S3AclOption":"BUCKET_OWNER_FULL_CONTROL"}),
            ),
            ("ExpectedBucketOwner", json!("111111111111")),
        ] {
            let error = decode::<StartQueryExecutionRequest>(
                json!({"QueryString":"SELECT 1","ResultConfiguration":{field:setting}})
                    .to_string()
                    .as_bytes(),
            );
            assert!(
                matches!(error,Err(AthenaError::Unsupported(message)) if message.contains(field))
            );
        }
        let error=decode::<Value>(json!({"Configuration":{"ManagedQueryResultsConfiguration":{"Enabled":true,"EncryptionConfiguration":{"KmsKey":"key"}}}}).to_string().as_bytes());
        assert!(
            matches!(error,Err(AthenaError::Unsupported(message)) if message.contains("EncryptionConfiguration"))
        );
    }

    #[tokio::test]
    async fn core_attested_non_role_calls_keep_identity_and_untrusted_headers_cannot_grant_access()
    {
        let (registry, _) = tests::strict_registry();
        let handler = Arc::new(AthenaHandler::new(Arc::downgrade(&registry)));
        registry.register_native(
            ServiceName::new("athena"),
            locallycloud_core::registry::ServiceMetadata::new(
                AwsProtocol::Json11,
                Some(TARGET_PREFIX),
            ),
            handler.clone(),
        );
        let dispatcher = registry.internal_dispatcher().unwrap();
        for (key, name, expected) in [
            ("AKIAREADER", "allowed", true),
            ("AKIADENIED", "denied", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static(CONTENT_TYPE),
            );
            headers.insert(
                "x-amz-target",
                HeaderValue::from_static("AmazonAthena.CreateWorkGroup"),
            );
            headers.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_str(&format!(
                    "AWS4-HMAC-SHA256 Credential={key}/19700101/us-east-1/athena/aws4_request"
                ))
                .unwrap(),
            );
            let response = dispatcher
                .dispatch_scoped(
                    &Method::POST,
                    &Uri::from_static("/"),
                    &headers,
                    Bytes::from(json!({"Name":name}).to_string()),
                    "internal-caller",
                    tests::ACCOUNT_ID,
                    tests::REGION,
                )
                .await;
            assert_eq!(response.status().is_success(), expected);
            assert_eq!(
                workgroups::resolve(
                    &handler.state,
                    &Scope::new(tests::ACCOUNT_ID, tests::REGION),
                    name
                )
                .is_ok(),
                expected
            );
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE),
        );
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonAthena.CreateWorkGroup"),
        );
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static(
                "AWS4-HMAC-SHA256 Credential=AKIADENIED/19700101/us-east-1/athena/aws4_request",
            ),
        );
        headers.insert(
            "x-locallycloud-verified-internal-scope",
            HeaderValue::from_static("1"),
        );
        let response = dispatcher
            .dispatch(
                &Method::POST,
                &Uri::from_static("/"),
                &headers,
                Bytes::from(json!({"Name":"forged"}).to_string()),
                "untrusted-caller",
            )
            .await;
        assert!(!response.status().is_success());
        assert!(workgroups::resolve(
            &handler.state,
            &Scope::new(tests::ACCOUNT_ID, tests::REGION),
            "forged"
        )
        .is_err());
    }

    #[tokio::test]
    async fn recursive_delete_removes_query_history_tokens_and_cancels_owned_work() {
        let (registry, _) = tests::analytics_registry();
        let handler = AthenaHandler::new(Arc::downgrade(&registry));
        let scope = Scope::new(tests::ACCOUNT_ID, tests::REGION);
        let mut request=ServiceRequest {method:Method::POST,uri:Uri::from_static("/"),headers:HeaderMap::new(),body:Bytes::from(json!({"Name":"cleanup","Configuration":{"ManagedQueryResultsConfiguration":{"Enabled":true}}}).to_string()),region:tests::REGION.into(),account_id:tests::ACCOUNT_ID.into(),request_id:"recursive-delete".into()};
        request.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE),
        );
        request.headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonAthena.CreateWorkGroup"),
        );
        handler.process(&request).await.unwrap();
        assert_eq!(
            handler.resource_regions(tests::ACCOUNT_ID).await.unwrap(),
            [tests::REGION]
        );
        assert!(handler
            .resource_regions("999999999999")
            .await
            .unwrap()
            .is_empty());
        let query = json!({"QueryString":"SELECT 42 AS proof","WorkGroup":"cleanup","ClientRequestToken":"t".repeat(MIN_CLIENT_REQUEST_TOKEN)});
        request.headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonAthena.StartQueryExecution"),
        );
        request.body = Bytes::from(query.to_string());
        let first = handler.process(&request).await.unwrap();
        let id = first["QueryExecutionId"].as_str().unwrap();
        let retired = handler.query(tests::ACCOUNT_ID, tests::REGION, id).unwrap();
        for _ in 0..100 {
            if retired.lock().unwrap().state == QueryState::Succeeded {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(retired.lock().unwrap().state, QueryState::Succeeded);
        request.headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonAthena.DeleteWorkGroup"),
        );
        request.body = Bytes::from(json!({"WorkGroup":"cleanup"}).to_string());
        assert!(handler.process(&request).await.is_err());
        assert!(handler.query(tests::ACCOUNT_ID, tests::REGION, id).is_ok());
        assert!(workgroups::resolve(&handler.state, &scope, "cleanup").is_ok());
        retired.lock().unwrap().state = QueryState::Running;
        request.body =
            Bytes::from(json!({"WorkGroup":"cleanup","RecursiveDeleteOption":true}).to_string());
        handler.process(&request).await.unwrap();
        assert_eq!(retired.lock().unwrap().state, QueryState::Cancelled);
        assert!(handler.query(tests::ACCOUNT_ID, tests::REGION, id).is_err());
        assert!(handler.tokens.is_empty());
        assert!(workgroups::resolve(&handler.state, &scope, "cleanup").is_err());
        request.headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonAthena.ListWorkGroups"),
        );
        request.body = Bytes::from_static(b"{}");
        handler.process(&request).await.unwrap();
        assert!(handler
            .resource_regions(tests::ACCOUNT_ID)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    #[ignore = "requires explicitly installed official DuckDB CLI and matching avro/iceberg extensions"]
    async fn duckdb_executes_flat_glue_sql_and_managed_results() {
        let executable = std::env::var_os("LOCALLYCLOUD_TEST_DUCKDB_BIN")
            .expect("set LOCALLYCLOUD_TEST_DUCKDB_BIN");
        let extensions = std::env::var_os("LOCALLYCLOUD_TEST_DUCKDB_EXTENSIONS_DIR")
            .expect("set LOCALLYCLOUD_TEST_DUCKDB_EXTENSIONS_DIR");
        let work = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-state")
            .join(format!("athena-preview-{}", Uuid::new_v4()));
        let (registry, _) = tests::analytics_registry();
        locallycloud_s3::register(&registry);
        let scope = Scope::new(tests::ACCOUNT_ID, tests::REGION);
        let weak = Arc::downgrade(&registry);
        let created = s3_request(
            &weak,
            &scope,
            None,
            "s3:CreateBucket",
            "arn:aws:s3:::analytics-data".into(),
            Method::PUT,
            "/analytics-data".parse().unwrap(),
            HeaderMap::new(),
            Bytes::new(),
        )
        .await
        .unwrap();
        assert!(created.status().is_success());
        tests::seed_glue_catalog(&registry, &scope).await;
        let _:Value=glue_json_request(&weak,&scope,None,"CreateTable",json!({"CatalogId":scope.account_id(),"DatabaseName":"analytics_db","TableInput":{"Name":"flat_items","StorageDescriptor":{"Columns":[{"Name":"id","Type":"int"},{"Name":"label","Type":"string"}],"Location":"s3://analytics-data/flat-items/","InputFormat":JSON_INPUT_FORMAT,"SerdeInfo":{"SerializationLibrary":JSON_SERDE}}}})).await.unwrap();
        put_object(&weak,&scope,None,"analytics-data","flat-items/data",Bytes::from_static(b"{\"id\":1,\"label\":\"a\"}\n{\"id\":2,\"label\":\"a\"}\n{\"id\":3,\"label\":\"b\"}\n{\"id\":4,\"label\":\"\"}\n{\"id\":5,\"label\":null}\n"),0).await.unwrap();
        let engine = Arc::new(DuckDbEngine::new(
            executable.into(),
            extensions.into(),
            work.clone(),
        ));
        let handler = AthenaHandler::with_query_engine(weak.clone(), Some(engine.clone()));
        let spec=QuerySpec { query_string:"SELECT label, SUM(id) AS total FROM analytics_db.flat_items GROUP BY ALL ORDER BY label".into(), context:None,result_configuration:ResultConfiguration{output_location:String::new()},work_group:Some("preview".into()),engine:workgroups::Engine::DuckDB,selected_engine:"DuckDB".into(),managed_results:true };
        let record = Arc::new(Mutex::new(QueryRecord {
            lazy_result: false,
            mutation: QueryMutation::None,
            lifecycle: Arc::default(),
            persistence: None,
            id: "preview-query".into(),
            spec: spec.clone(),
            effective_output_location: S3Location {
                bucket: String::new(),
                key: String::new(),
            },
            state: QueryState::Running,
            submission_time: 0.0,
            completion_time: None,
            reason: None,
            failure_kind: None,
            scanned_bytes: 0,
            result: None,
            result_token: "preview-results".into(),
            caller: None,
        }));
        execute_query(
            &weak,
            &scope,
            None,
            &record,
            &spec,
            &S3Location {
                bucket: String::new(),
                key: String::new(),
            },
            Some(engine.as_ref()),
        )
        .await
        .unwrap();
        let actual = record.lock().unwrap().result.as_ref().unwrap().rows.clone();
        assert_eq!(
            actual,
            vec![
                vec![Some("label".into()), Some("total".into())],
                vec![Some("".into()), Some("4".into())],
                vec![Some("a".into()), Some("3".into())],
                vec![Some("b".into()), Some("3".into())],
                vec![None, Some("5".into())]
            ]
        );
        handler.queries.insert(
            QueryKey {
                scope: scope.clone(),
                id: "preview-query".into(),
            },
            record,
        );
        let request = ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            region: scope.region().into(),
            account_id: scope.account_id().into(),
            request_id: "preview-request".into(),
        };
        let results = handler
            .get_query_results(
                GetQueryResultsRequest {
                    query_result_type: None,
                    query_execution_id: "preview-query".into(),
                    max_results: Some(10),
                    next_token: None,
                },
                &request,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            results["ResultSet"]["Rows"][1]["Data"][0]["VarCharValue"],
            ""
        );
        handler
            .query(&request.account_id, &request.region, "preview-query")
            .unwrap()
            .lock()
            .unwrap()
            .state = QueryState::Running;
        let cte = "WITH base AS (SELECT id, label, row_number() OVER (PARTITION BY label ORDER BY id DESC) AS rn FROM analytics_db.flat_items) SELECT id, label FROM base WHERE rn = 1 ORDER BY id";
        let access = duckdb::QueryAccess {
            registry: &weak,
            scope: &scope,
            caller: None,
            record: &handler
                .query(&request.account_id, &request.region, "preview-query")
                .unwrap(),
        };
        let (deduplicated, _) = engine.query_sql(access, cte, None).await.unwrap();
        assert_eq!(
            deduplicated.rows,
            vec![
                vec![Some("id".into()), Some("label".into())],
                vec![Some("2".into()), Some("a".into())],
                vec![Some("3".into()), Some("b".into())],
                vec![Some("4".into()), Some("".into())],
                vec![Some("5".into()), None],
            ]
        );
        let mut unload_spec = spec.clone();
        unload_spec.query_string = format!("UNLOAD ({cte}) TO 's3://analytics-data/dedup/' WITH (format='PARQUET', compression='SNAPPY')");
        let record = handler
            .query(&request.account_id, &request.region, "preview-query")
            .unwrap();
        record.lock().unwrap().spec = unload_spec.clone();
        execute_query(
            &weak,
            &scope,
            None,
            &record,
            &unload_spec,
            &S3Location {
                bucket: String::new(),
                key: String::new(),
            },
            Some(engine.as_ref()),
        )
        .await
        .unwrap();
        let uri = record.lock().unwrap().result.as_ref().unwrap().rows[1][0]
            .clone()
            .unwrap();
        let output = parse_s3_location(&uri).unwrap();
        let body = get_object(&weak, &scope, None, &output.bucket, &output.key, 0)
            .await
            .unwrap();
        let verification = work.join("verify.parquet");
        tokio::fs::write(&verification, body).await.unwrap();
        let inspected = tokio::process::Command::new(std::env::var_os("LOCALLYCLOUD_TEST_DUCKDB_BIN").unwrap())
            .args(["-no-init","-json","-c", &format!("SET autoinstall_known_extensions=false; SET autoload_known_extensions=false; SELECT * FROM read_parquet('{}') ORDER BY id;", verification.to_str().unwrap().replace('\'', "''"))])
            .output().await.unwrap();
        assert!(
            inspected.status.success(),
            "{}",
            String::from_utf8_lossy(&inspected.stderr)
        );
        let actual: Value = serde_json::from_slice(&inspected.stdout).unwrap();
        assert_eq!(
            actual,
            json!([{"id":2,"label":"a"},{"id":3,"label":"b"},{"id":4,"label":""},{"id":5,"label":null}])
        );
        let _: Value = glue_json_request(&weak,&scope,None,"CreateTable",json!({"CatalogId":scope.account_id(),"DatabaseName":"analytics_db","TableInput":{
            "Name":"dedup_hive","StorageDescriptor":{"Columns":[{"Name":"id","Type":"int"},{"Name":"label","Type":"string"}],"Location":"s3://analytics-data/dedup/",
            "InputFormat":flat::PARQUET_INPUT_FORMAT,"SerdeInfo":{"SerializationLibrary":flat::PARQUET_SERDE}}
        }})).await.unwrap();
        record.lock().unwrap().state = QueryState::Running;
        let (hive, _) = engine
            .query_sql(
                duckdb::QueryAccess {
                    registry: &weak,
                    scope: &scope,
                    caller: None,
                    record: &record,
                },
                &cte.replace("flat_items", "dedup_hive"),
                None,
            )
            .await
            .unwrap();
        assert_eq!(hive.rows, deduplicated.rows);
        let error = engine
            .query_sql(
                duckdb::QueryAccess {
                    registry: &weak,
                    scope: &scope,
                    caller: None,
                    record: &handler
                        .query(&request.account_id, &request.region, "preview-query")
                        .unwrap(),
                },
                "SELECT * FROM read_csv('/etc/passwd')",
                None,
            )
            .await;
        assert!(error.is_err());
        drop(handler);
        tokio::fs::remove_dir_all(work).await.unwrap();
    }
}
