use crate::error::FirehoseError;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use base64::Engine;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Uri};
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::{
    verified_caller, AuthorizationError, AuthorizationRequest, ServiceRoleAuthorizationRequest,
};
use locallycloud_core::integration::{
    iam::FIREHOSE_SERVICE_PRINCIPAL, identity::CallerIdentity, RequestIdentity,
};
use locallycloud_core::registry::{AwsProtocol, ServiceName, ServiceRegistry};
use locallycloud_state::StateDb;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::iceberg;
use crate::TARGET_PREFIX;

mod failure;
mod partitioning;
mod persistence;
mod routing;
mod s3_encryption;
mod timing;

use failure::{DeliveryPhase, ErrorBackup, FailureCode, LoggingOptions};

use timing::{IcebergDeliveryPolicy, StartedAt};

#[cfg(test)]
mod recovery_tests;

const CONTENT_TYPE: &str = "application/x-amz-json-1.1";
const MAX_REQUEST_BODY: usize = 2 * 1024 * 1024;
const MAX_BATCH_REQUEST_BODY: usize = 6 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 1_000 * 1024;
const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;
const MAX_BATCH_RECORDS: usize = 500;
const MAX_BUFFERED_BYTES: usize = 10 * 1024 * 1024;
const LEGACY_EXTENDED_S3_HINTS: (u32, u32) = (1, 60);
const MAX_DELIVERY_ATTEMPTS: u8 = 6;
const DESTINATION_ID: &str = "destinationId-000000000001";
const MAX_VERSION_ID_BYTES: usize = 50;
const MAX_EXTENDED_S3_PREFIX_BYTES: usize = 512;
const MAX_DESTINATION_FIELD_NAME_BYTES: usize = 64;

fn initial_version() -> u64 {
    1
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct Scope {
    account_id: String,
    region: String,
}

impl Scope {
    fn new(request: &ServiceRequest) -> Self {
        Self {
            account_id: request.account_id.clone(),
            region: request.region.clone(),
        }
    }

    fn stream_arn(&self, name: &str) -> String {
        format!(
            "arn:aws:firehose:{}:{}:deliverystream/{name}",
            self.region, self.account_id
        )
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct StreamKey {
    scope: Scope,
    name: String,
}

impl StreamKey {
    fn new(scope: &Scope, name: &str) -> Self {
        Self {
            scope: scope.clone(),
            name: name.to_owned(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct DestinationConfig {
    role_arn: String,
    s3_role_arn: String,
    bucket_arn: String,
    bucket: String,
    prefix: String,
    iceberg: Option<iceberg::Target>,
    #[serde(default)]
    routing: Option<routing::RoutingConfiguration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    s3_partitioning: Option<partitioning::Config>,
    #[serde(default)]
    s3_append_delimiter: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    s3_error_output_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    s3_kms_key: Option<String>,
    #[serde(default)]
    s3_buffering_hints: Option<BufferingHints>,
    #[serde(default)]
    iceberg_delivery: Option<IcebergDeliveryPolicy>,
    #[serde(default)]
    error_backup: Option<ErrorBackup>,
    #[serde(default)]
    logging: Option<LoggingOptions>,
}

#[derive(Clone, Serialize, Deserialize)]
struct KinesisSource {
    arn: String,
    name: String,
    role_arn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checkpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fetched: Option<String>,
    #[serde(default)]
    checkpoints: BTreeMap<String, String>,
    #[serde(default)]
    fetched_shards: BTreeMap<String, String>,
    #[serde(default)]
    next_shard: usize,
    ready: bool,
    failure: Option<String>,
    creation_timestamp: Option<f64>,
    stopped: bool,
}

#[derive(Clone)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct BufferedRecord {
    payload: Vec<u8>,
    arrival_ms: Option<u64>,
}

#[cfg(test)]
impl From<Vec<u8>> for BufferedRecord {
    fn from(payload: Vec<u8>) -> Self {
        Self {
            payload,
            arrival_ms: None,
        }
    }
}

#[derive(Clone)]
struct DeliveryStream {
    source: Option<KinesisSource>,
    generation: Uuid,
    version: u64,
    created_at: f64,
    destination: DestinationConfig,
    role_caller: Option<RequestIdentity>,
    pending: VecDeque<BufferedRecord>,
    retained: VecDeque<BufferedRecord>,
    /// Includes pending, retained, and records owned by an in-flight batch.
    buffered_bytes: usize,
    retry_token: Option<Uuid>,
    /// S3 object prefix for the claimed batch, including retries after a lost ACK.
    batch_s3_prefix: Option<String>,
    /// Complete key fixed before the first nonpartitioned S3 delivery.
    batch_s3_key: Option<String>,
    in_flight: Option<InFlight>,
    delivery_attempts: u8,
    primary_attempt_ended_ms: Option<u64>,
    retry_at: Option<Instant>,
    pending_since: Option<StartedAt>,
    retry_started: Option<StartedAt>,
    backup_retry_started: Option<StartedAt>,
    terminal_failure: bool,
    phase: DeliveryPhase,
    backup_attempts: u32,
    backed_up_records: u64,
    primary_failure: FailureCode,
    /// Server-side encryption key type; only `AWS_OWNED_CMK` is supported locally.
    encryption: Option<String>,
}

impl DeliveryStream {
    fn owns_batch(&self, generation: Uuid, token: Uuid) -> bool {
        self.generation == generation
            && self
                .in_flight
                .as_ref()
                .is_some_and(|batch| batch.token == token)
    }

    /// Called under the streams lock; failed persistence must return both queues to the original.
    fn take_for_update(&mut self) -> Self {
        let pending = std::mem::take(&mut self.pending);
        let retained = std::mem::take(&mut self.retained);
        Self {
            pending,
            retained,
            ..self.clone()
        }
    }
}

#[derive(Clone)]
struct InFlight {
    token: Uuid,
    records: usize,
    bytes: usize,
    cancelled: watch::Sender<bool>,
}

struct Batch {
    phase: DeliveryPhase,
    primary_failure: FailureCode,
    delivery_attempts: u8,
    primary_attempt_ended_ms: Option<u64>,
    replaying_retained: bool,
    key: StreamKey,
    generation: Uuid,
    version: u64,
    token: Uuid,
    cancelled: watch::Receiver<bool>,
    destination: DestinationConfig,
    s3_key: Option<String>,
    role_caller: Option<RequestIdentity>,
    records: Vec<Vec<u8>>,
    record_arrivals: Vec<Option<u64>>,
    legacy_kinesis_s3: bool,
    started_ms: Option<u64>,
}

impl Batch {
    fn take_buffered_records(&mut self) -> impl Iterator<Item = BufferedRecord> {
        debug_assert_eq!(self.records.len(), self.record_arrivals.len());
        std::mem::take(&mut self.records)
            .into_iter()
            .zip(std::mem::take(&mut self.record_arrivals))
            .map(|(payload, arrival_ms)| BufferedRecord {
                payload,
                arrival_ms,
            })
    }

    fn s3_object_key(&self) -> std::borrow::Cow<'_, str> {
        match &self.s3_key {
            Some(key) => std::borrow::Cow::Borrowed(key),
            None => object_key(&self.destination.prefix, &self.key.name, self.token).into(),
        }
    }
}

struct Inner {
    config: crate::FirehoseConfig,
    registry: Weak<ServiceRegistry>,
    streams: Mutex<HashMap<StreamKey, DeliveryStream>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    notify: Notify,
    shutting_down: AtomicBool,
    state: Option<Arc<StateDb>>,
    metadata_evaluator: Arc<dyn routing::MetadataEvaluator>,
    routing_plans: Mutex<HashMap<(StreamKey, Uuid), routing::Plan>>,
}

pub(crate) struct FirehoseHandler {
    inner: Arc<Inner>,
}

pub struct FirehoseHandle {
    inner: Arc<Inner>,
}

impl FirehoseHandler {
    pub(crate) fn new(registry: Weak<ServiceRegistry>) -> (Self, FirehoseHandle) {
        let config = crate::FirehoseConfig::default();
        Self::from_parts(
            registry,
            None,
            HashMap::new(),
            Arc::new(routing::JqEvaluator::with_config(&config)),
            config,
        )
    }

    fn from_parts(
        registry: Weak<ServiceRegistry>,
        state: Option<Arc<StateDb>>,
        streams: HashMap<StreamKey, DeliveryStream>,
        metadata_evaluator: Arc<dyn routing::MetadataEvaluator>,
        config: crate::FirehoseConfig,
    ) -> (Self, FirehoseHandle) {
        let inner = Arc::new(Inner {
            config,
            registry,
            streams: Mutex::new(streams),
            worker: Mutex::new(None),
            notify: Notify::new(),
            shutting_down: AtomicBool::new(false),
            state,
            metadata_evaluator,
            routing_plans: Mutex::new(HashMap::new()),
        });
        (
            Self {
                inner: Arc::clone(&inner),
            },
            FirehoseHandle { inner },
        )
    }

    pub(crate) fn with_state(
        registry: Weak<ServiceRegistry>,
        state: Arc<StateDb>,
    ) -> Result<(Self, FirehoseHandle), persistence::PersistError> {
        Self::with_state_and_config(registry, state, crate::FirehoseConfig::default())
    }

    pub(crate) fn with_state_and_config(
        registry: Weak<ServiceRegistry>,
        state: Arc<StateDb>,
        config: crate::FirehoseConfig,
    ) -> Result<(Self, FirehoseHandle), persistence::PersistError> {
        let streams = persistence::load(&state)?;
        Ok(Self::from_parts(
            registry,
            Some(state),
            streams,
            Arc::new(routing::JqEvaluator::with_config(&config)),
            config,
        ))
    }

    async fn process(&self, request: &ServiceRequest) -> Result<Success, FirehoseError> {
        if request.method != Method::POST
            || request.uri.path() != "/"
            || request.uri.query().is_some()
        {
            return Err(FirehoseError::UnknownOperation);
        }
        validate_content_type(&request.headers)?;
        let operation = operation(&request.headers)?;
        let request_limit = if operation == "PutRecordBatch" {
            MAX_BATCH_REQUEST_BODY
        } else {
            MAX_REQUEST_BODY
        };
        if request.body.len() > request_limit {
            return Err(FirehoseError::InvalidArgument(
                "The request body exceeds the supported limit".into(),
            ));
        }
        let scope = Scope::new(request);
        if crate::error::operation_name(operation).is_some() {
            self.authorize_public_operation(request, &scope, operation)?;
        }
        match operation {
            "CreateDeliveryStream" => {
                self.create_delivery_stream(decode(&request.body)?, &scope, request)
                    .await
            }
            "ListDeliveryStreams" => self.list_delivery_streams(decode(&request.body)?, &scope),
            "DescribeDeliveryStream" => {
                self.describe_delivery_stream(decode(&request.body)?, &scope)
            }
            "UpdateDestination" => self.update_destination(decode(&request.body)?, &scope),
            "PutRecord" => self.put_record(decode(&request.body)?, &scope),
            "PutRecordBatch" => self.put_record_batch(decode(&request.body)?, &scope),
            "DeleteDeliveryStream" => {
                self.delete_delivery_stream(decode(&request.body)?, &scope, &request.request_id)
            }
            "LocallyCloudRetryDeliveryStream" => {
                self.retry_delivery_stream(decode(&request.body)?, &scope)
            }
            _ => Err(FirehoseError::UnknownOperation),
        }
    }

    fn update_destination(
        &self,
        request: UpdateDestinationRequest,
        scope: &Scope,
    ) -> Result<Success, FirehoseError> {
        validate_stream_name(&request.delivery_stream_name)?;
        let version = &request.current_delivery_stream_version_id;
        if version.is_empty()
            || version.len() > MAX_VERSION_ID_BYTES
            || !version.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(FirehoseError::InvalidArgument(
                "Invalid delivery stream version ID".into(),
            ));
        }
        let key = StreamKey::new(scope, &request.delivery_stream_name);
        let mut streams = self.inner.lock_streams()?;
        let stream = streams
            .get_mut(&key)
            .ok_or_else(|| stream_not_found(scope))?;
        if *version != stream.version.to_string() {
            return Err(FirehoseError::ConcurrentModification);
        }
        if request.destination_id != DESTINATION_ID {
            return Err(FirehoseError::InvalidArgument(
                "DestinationId does not match the delivery stream destination".into(),
            ));
        }
        let mut destination = stream.destination.clone();
        match (
            request.iceberg_destination_update,
            request.extended_s3_destination_update,
            stream.iceberg_policy(),
        ) {
            (Some(update), None, Some(mut policy)) => {
                if let Some(hints) = update.buffering_hints.as_ref().filter(|hints| {
                    hints.size_in_m_bs.is_some() || hints.interval_in_seconds.is_some()
                }) {
                    let buffering = IcebergDeliveryPolicy::parse(Some(hints), None)?;
                    policy.size_mib = buffering.size_mib;
                    policy.interval_seconds = buffering.interval_seconds;
                }
                destination.iceberg_delivery = Some(policy);
            }
            (None, Some(update), None) => {
                if let Some(field) = update.unsupported_fields.keys().next() {
                    let field = field
                        .get(..field.len().min(MAX_DESTINATION_FIELD_NAME_BYTES))
                        .filter(|name| name.bytes().all(|byte| byte.is_ascii_alphanumeric()))
                        .unwrap_or("unknown field");
                    return Err(FirehoseError::UnsupportedOperation(format!(
                        "ExtendedS3DestinationUpdate does not support {field}"
                    )));
                }
                if let Some(prefix) = update.prefix {
                    destination.prefix = validate_extended_s3_prefix(prefix)?;
                    if destination.s3_partitioning.is_some() {
                        partitioning::validate_data_prefix(&destination.prefix)?;
                    } else {
                        partitioning::validate_static_prefix(&destination.prefix)?;
                    }
                }
                if let Some(encryption) = update.encryption_configuration {
                    encryption.apply_to(scope, &mut destination.s3_kms_key)?;
                }
            }
            (Some(_), None, None) | (None, Some(_), Some(_)) => {
                return Err(unsupported("Changing the delivery stream destination type"));
            }
            (None, None, _) | (Some(_), Some(_), _) => {
                return Err(FirehoseError::InvalidArgument(
                    "Specify exactly one destination update".into(),
                ));
            }
        }
        let next_version = stream
            .version
            .checked_add(1)
            .ok_or(FirehoseError::Internal)?;
        let previous_destination = std::mem::replace(&mut stream.destination, destination);
        let previous_version = std::mem::replace(&mut stream.version, next_version);
        if let Err(error) = self.inner.persist_create(&key, stream) {
            stream.destination = previous_destination;
            stream.version = previous_version;
            return Err(error);
        }
        drop(streams);
        self.inner.notify.notify_one();
        Ok(Success::Empty)
    }

    fn list_delivery_streams(
        &self,
        request: ListDeliveryStreamsRequest,
        scope: &Scope,
    ) -> Result<Success, FirehoseError> {
        let limit = request.limit.unwrap_or(10);
        if !(1..=10_000).contains(&limit) {
            return Err(FirehoseError::InvalidArgument(
                "Limit must be between 1 and 10000".into(),
            ));
        }
        if let Some(start) = &request.exclusive_start_delivery_stream_name {
            validate_stream_name(start)?;
        }
        if request.delivery_stream_type.as_deref().is_some_and(|kind| {
            !matches!(
                kind,
                "DirectPut" | "KinesisStreamAsSource" | "MSKAsSource" | "DatabaseAsSource"
            )
        }) {
            return Err(FirehoseError::InvalidArgument(
                "Invalid DeliveryStreamType".into(),
            ));
        }
        let mut names: Vec<_> = self
            .inner
            .lock_streams()?
            .iter()
            .filter(|(key, stream)| {
                key.scope == *scope
                    && request
                        .exclusive_start_delivery_stream_name
                        .as_ref()
                        .is_none_or(|start| key.name > *start)
                    && request.delivery_stream_type.as_deref().is_none_or(|kind| {
                        kind == if stream.source.is_some() {
                            "KinesisStreamAsSource"
                        } else {
                            "DirectPut"
                        }
                    })
            })
            .map(|(key, _)| key.name.clone())
            .collect();
        names.sort_unstable();
        let has_more = names.len() > limit as usize;
        names.truncate(limit as usize);
        Ok(Success::Json(
            json!({"DeliveryStreamNames": names, "HasMoreDeliveryStreams": has_more}),
        ))
    }

    async fn create_delivery_stream(
        &self,
        request: CreateDeliveryStreamRequest,
        scope: &Scope,
        service_request: &ServiceRequest,
    ) -> Result<Success, FirehoseError> {
        validate_stream_name(&request.delivery_stream_name)?;
        let encryption = match request.delivery_stream_encryption_configuration_input {
            None => None,
            Some(input) if input.key_type == "AWS_OWNED_CMK" && input.key_arn.is_none() => {
                Some(input.key_type)
            }
            Some(input) if input.key_type == "CUSTOMER_MANAGED_CMK" => {
                return Err(unsupported(
                    "DeliveryStreamEncryptionConfigurationInput supports only KeyType AWS_OWNED_CMK",
                ))
            }
            Some(_) => {
                return Err(FirehoseError::InvalidArgument(
                    "DeliveryStreamEncryptionConfigurationInput requires KeyType AWS_OWNED_CMK without KeyARN".into(),
                ))
            }
        };
        let source = match (
            request
                .delivery_stream_type
                .as_deref()
                .unwrap_or("DirectPut"),
            request.kinesis_stream_source_configuration,
        ) {
            ("DirectPut", None) => None,
            ("KinesisStreamAsSource", Some(config)) => {
                let expected = format!(
                    "arn:aws:kinesis:{}:{}:stream/",
                    scope.region, scope.account_id
                );
                let name = config
                    .kinesis_stream_arn
                    .strip_prefix(&expected)
                    .filter(|name| !name.is_empty() && !name.contains('/'))
                    .ok_or_else(|| {
                        unsupported("KinesisStreamARN must identify a same-scope stream")
                    })?;
                validate_role_arn(&config.role_arn, &scope.account_id)?;
                let registry = self
                    .inner
                    .registry
                    .upgrade()
                    .ok_or_else(|| unsupported("Kinesis is unavailable"))?;
                if registry
                    .native_handler(&ServiceName::new("kinesis"))
                    .is_none()
                    || registry.internal_dispatcher().is_none()
                {
                    return Err(unsupported("Kinesis is unavailable"));
                }
                Some(KinesisSource {
                    arn: config.kinesis_stream_arn.clone(),
                    name: name.to_owned(),
                    role_arn: config.role_arn,
                    checkpoint: None,
                    fetched: None,
                    checkpoints: BTreeMap::new(),
                    fetched_shards: BTreeMap::new(),
                    next_shard: 0,
                    ready: false,
                    failure: None,
                    creation_timestamp: None,
                    stopped: false,
                })
            }
            _ => {
                return Err(unsupported(
                    "DeliveryStreamType/source configuration is unsupported",
                ))
            }
        };
        let destination = match (
            request.extended_s3_destination_configuration,
            request.iceberg_destination_configuration,
        ) {
            (Some(config), None) => DestinationConfig::extended_s3(config, scope)?,
            (None, Some(config)) => validate_iceberg_configuration(config, scope)?,
            _ => {
                return Err(FirehoseError::InvalidArgument(
                    "Exactly one destination configuration is required".into(),
                ));
            }
        };

        if source.is_some() && destination.s3_partitioning.is_some() {
            return Err(unsupported(
                "DynamicPartitioningConfiguration currently requires DirectPut",
            ));
        }
        if let Some(query) = destination
            .routing
            .as_ref()
            .and_then(|routing| routing.query.as_deref())
            .or_else(|| {
                destination
                    .s3_partitioning
                    .as_ref()
                    .map(|config| config.query.as_str())
            })
        {
            self.inner.metadata_evaluator.validate(query).await.map_err(|error| match error {
                routing::ExtractionError::Unavailable => FirehoseError::ServiceUnavailable(
                    "MetadataExtraction requires the jq executable; install jq from your distribution".into()),
                routing::ExtractionError::Invalid => FirehoseError::InvalidArgument(
                    "MetadataExtractionQuery is invalid".into()),
                routing::ExtractionError::Limit => FirehoseError::ServiceUnavailable(
                    "Metadata extraction capacity or evaluation limit exceeded; retry the request".into()),
            })?;
        }
        if destination.iceberg.is_some() {
            if source.is_some() {
                return Err(unsupported(
                    "Iceberg destination currently requires DirectPut",
                ));
            }
            let registry = self
                .inner
                .registry
                .upgrade()
                .ok_or_else(|| unsupported("Glue and S3 are unavailable"))?;
            if registry.native_handler(&ServiceName::new("glue")).is_none()
                || registry.native_handler(&ServiceName::new("s3")).is_none()
                || registry.internal_dispatcher().is_none()
            {
                return Err(unsupported("Glue and S3 are unavailable"));
            }
        }
        let role_caller =
            self.authorize_service_roles(service_request, scope, source.as_ref(), &destination)?;
        for target in destination.iceberg_targets() {
            let registry = self.inner.registry.upgrade().ok_or_else(|| {
                FirehoseError::ServiceUnavailable("Glue and S3 are unavailable".into())
            })?;
            let dispatcher = registry.internal_dispatcher().ok_or_else(|| {
                FirehoseError::ServiceUnavailable("Glue and S3 are unavailable".into())
            })?;
            iceberg::preflight(
                iceberg::Context {
                    dispatcher: &dispatcher,
                    dispatch_timeout: Duration::from_secs(self.inner.config.s3_dispatch_timeout_secs),
                    account: &scope.account_id,
                    region: &scope.region,
                    bucket: &target.bucket,
                    role_arn: &destination.role_arn,
                },
                &target,
            )
            .await
            .map_err(|error| match error {
                iceberg::Error::SchemaFieldCount(count) => FirehoseError::InvalidArgument(format!(
                    "Local Iceberg writer supports between 1 and {} columns; table schema has {count}",
                    iceberg::MAX_SCHEMA_FIELDS
                )),
                iceberg::Error::Unsupported
                | iceberg::Error::NoSuchTable
                | iceberg::Error::MalformedField
                | iceberg::Error::RejectedRows(_) => {
                    FirehoseError::InvalidArgument(
                        "Iceberg table metadata is unsupported or unavailable".into(),
                    )
                }
                iceberg::Error::GlueAccessDenied | iceberg::Error::S3AccessDenied => {
                    FirehoseError::AccessDenied
                }
                iceberg::Error::Transient | iceberg::Error::CommitConflict => {
                    FirehoseError::ServiceUnavailable("Iceberg table metadata could not be read".into())
                }
            })?;
        }
        let key = StreamKey::new(scope, &request.delivery_stream_name);
        let mut streams = self.inner.lock_streams()?;
        if streams.contains_key(&key) {
            return Err(FirehoseError::ResourceInUse(format!(
                "Firehose {} under accountId {} already exists",
                request.delivery_stream_name, scope.account_id
            )));
        }
        let stream = DeliveryStream {
            source,
            generation: Uuid::new_v4(),
            version: initial_version(),
            created_at: now_epoch()?,
            destination,
            role_caller,
            pending: VecDeque::new(),
            retained: VecDeque::new(),
            buffered_bytes: 0,
            retry_token: None,
            batch_s3_prefix: None,
            batch_s3_key: None,
            in_flight: None,
            delivery_attempts: 0,
            primary_attempt_ended_ms: None,
            retry_at: None,
            pending_since: None,
            retry_started: None,
            terminal_failure: false,
            phase: DeliveryPhase::Primary,
            backup_attempts: 0,
            backup_retry_started: None,
            backed_up_records: 0,
            primary_failure: FailureCode::InternalError,
            encryption,
        };
        self.inner.persist_create(&key, &stream)?;
        streams.insert(key, stream);
        if request.delivery_stream_type.as_deref() == Some("KinesisStreamAsSource") {
            self.inner.ensure_worker()?;
            self.inner.notify.notify_one();
        }
        Ok(Success::Json(json!({
            "DeliveryStreamARN": scope.stream_arn(&request.delivery_stream_name)
        })))
    }

    fn authorize_public_operation(
        &self,
        request: &ServiceRequest,
        scope: &Scope,
        operation: &str,
    ) -> Result<(), FirehoseError> {
        let Some(registry) = self.inner.registry.upgrade() else {
            return Ok(());
        };
        let Some(evaluator) = registry.authorization_evaluator(&ServiceName::new("iam")) else {
            return Ok(());
        };
        if !evaluator.strict_sigv4_required() {
            return Ok(());
        }
        let (request_identity, delegated_identity) = verified_caller(evaluator.as_ref(), request)
            .map_err(|_| FirehoseError::AccessDenied)?;
        let body: Value = serde_json::from_slice(&request.body)
            .map_err(|error| FirehoseError::Serialization(error.to_string()))?;
        let resource = if operation == "ListDeliveryStreams" {
            "*".to_owned()
        } else {
            let name = body
                .get("DeliveryStreamName")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    FirehoseError::InvalidArgument("DeliveryStreamName is required".into())
                })?;
            validate_stream_name(name)?;
            scope.stream_arn(name)
        };
        evaluator
            .authorize(AuthorizationRequest {
                request_identity,
                delegated_identity,
                source_service: "firehose".into(),
                action: format!(
                    "firehose:{}",
                    if operation == "LocallyCloudRetryDeliveryStream" {
                        "UpdateDestination"
                    } else {
                        operation
                    }
                ),
                resource,
                context: locallycloud_core::integration::request_context::verified_request_context(
                    request,
                ),
            })
            .map_err(|_| FirehoseError::AccessDenied)
    }

    fn authorize_service_roles(
        &self,
        request: &ServiceRequest,
        scope: &Scope,
        source: Option<&KinesisSource>,
        destination: &DestinationConfig,
    ) -> Result<Option<RequestIdentity>, FirehoseError> {
        let Some(registry) = self.inner.registry.upgrade() else {
            return Ok(None);
        };
        let Some(evaluator) = registry.authorization_evaluator(&ServiceName::new("iam")) else {
            return Ok(None);
        };
        if !evaluator.strict_sigv4_required() {
            return Ok(None);
        }
        let (caller, delegated_caller) = verified_caller(evaluator.as_ref(), request)
            .map_err(|_| FirehoseError::AccessDenied)?;
        authorize_roles(
            &registry,
            scope,
            &caller,
            delegated_caller,
            source,
            destination,
            Some(
                &locallycloud_core::integration::request_context::verified_request_context(request),
            ),
        )
        .map_err(|_| FirehoseError::AccessDenied)?;
        Ok(Some(caller))
    }

    fn describe_delivery_stream(
        &self,
        request: StreamNameRequest,
        scope: &Scope,
    ) -> Result<Success, FirehoseError> {
        validate_stream_name(&request.delivery_stream_name)?;
        let streams = self.inner.lock_streams()?;
        let stream = streams
            .get(&StreamKey::new(scope, &request.delivery_stream_name))
            .ok_or_else(|| stream_not_found(scope))?;
        let (s3_size_mib, s3_interval_seconds) = stream.destination.extended_s3_hints();
        let mut description = json!({
            "DeliveryStreamDescription": {
                "DeliveryStreamName": request.delivery_stream_name,
                "DeliveryStreamARN": scope.stream_arn(&request.delivery_stream_name),
                "DeliveryStreamStatus": "ACTIVE",
                "DeliveryStreamType": "DirectPut",
                "VersionId": stream.version.to_string(),
                "CreateTimestamp": stream.created_at,
                "Destinations": [{
                    "DestinationId": DESTINATION_ID,
                    "ExtendedS3DestinationDescription": {
                        "RoleARN": stream.destination.role_arn,
                        "BucketARN": stream.destination.bucket_arn,
                        "Prefix": stream.destination.prefix,
                        "BufferingHints": {"SizeInMBs": s3_size_mib, "IntervalInSeconds": s3_interval_seconds},
                        "CompressionFormat": "UNCOMPRESSED",
                        "EncryptionConfiguration": match &stream.destination.s3_kms_key {
                            Some(key) => json!({"KMSEncryptionConfig": {"AWSKMSKeyARN": key}}),
                            None => json!({"NoEncryptionConfig": "NoEncryption"}),
                        },
                        "CloudWatchLoggingOptions": stream.destination.logging.as_ref()
                            .map_or_else(|| json!({"Enabled": false}), |options| json!(options)),
                        "S3BackupMode": "Disabled"
                    }
                }],
                "HasMoreDestinations": false
            }
        });
        let extended_s3 = &mut description["DeliveryStreamDescription"]["Destinations"][0]
            ["ExtendedS3DestinationDescription"];
        if let Some(prefix) = &stream.destination.s3_error_output_prefix {
            extended_s3["ErrorOutputPrefix"] = json!(prefix);
        }
        if let Some(partitioning) = &stream.destination.s3_partitioning {
            extended_s3["DynamicPartitioningConfiguration"] = json!({
                "Enabled": true,
                "RetryOptions": {"DurationInSeconds": partitioning.retry_seconds}
            });
        }
        if let Some(processing) = routing::s3_processing_description(
            stream
                .destination
                .s3_partitioning
                .as_ref()
                .map(|config| config.query.as_str()),
            stream.destination.s3_append_delimiter,
        ) {
            extended_s3["ProcessingConfiguration"] = json!(processing);
        }
        if let Some(target) = &stream.destination.iceberg {
            description["DeliveryStreamDescription"]["Destinations"][0] = json!({
                "DestinationId": DESTINATION_ID,
                "IcebergDestinationDescription": {
                    "CatalogConfiguration": {"CatalogARN": format!("arn:aws:glue:{}:{}:catalog", scope.region, scope.account_id)},
                    "RoleARN": stream.destination.role_arn,
                    "BufferingHints": {"SizeInMBs": stream.iceberg_policy().unwrap_or_default().size_mib, "IntervalInSeconds": stream.iceberg_policy().unwrap_or_default().interval_seconds},
                    "RetryOptions": {"DurationInSeconds": stream.iceberg_policy().unwrap_or_default().retry_seconds},
                    "S3DestinationDescription": {
                        "RoleARN": stream.destination.s3_role_arn,
                        "BucketARN": stream.destination.bucket_arn,
                        "Prefix": stream.destination.prefix,
                    },
                    "DestinationTableConfigurationList": [{
                        "DestinationDatabaseName": target.database,
                        "DestinationTableName": target.table,
                    }],
                },
            });
        }
        if stream.destination.iceberg.is_some() {
            let destination = &mut description["DeliveryStreamDescription"]["Destinations"][0]
                ["IcebergDestinationDescription"];
            destination["AppendOnly"] = json!(stream
                .destination
                .routing
                .as_ref()
                .is_none_or(|routing| routing.append_only));
            if let Some(routing) = &stream.destination.routing {
                destination["DestinationTableConfigurationList"] = json!(routing.tables);
                if let Some(processing) = routing.description() {
                    destination["ProcessingConfiguration"] = json!(processing);
                }
            }
            if let Some(hints) = &stream.destination.s3_buffering_hints {
                destination["S3DestinationDescription"]["BufferingHints"] = json!(hints);
            }
            if let Some(backup) = &stream.destination.error_backup {
                destination["S3BackupMode"] = json!("FailedDataOnly");
                if let Some(prefix) = &backup.table_prefix {
                    destination["DestinationTableConfigurationList"][0]["S3ErrorOutputPrefix"] =
                        json!(prefix);
                }
                if let Some(prefix) = &backup.global_prefix {
                    destination["S3DestinationDescription"]["ErrorOutputPrefix"] = json!(prefix);
                }
                if let Some(options) = &backup.logging {
                    destination["S3DestinationDescription"]["CloudWatchLoggingOptions"] =
                        json!(options);
                }
            }
            if let Some(options) = &stream.destination.logging {
                destination["CloudWatchLoggingOptions"] = json!(options);
            }
            description["DeliveryStreamDescription"]["LocallyCloudBackup"] = json!({
                "Phase": stream.phase, "Attempts": stream.backup_attempts, "BackedUpRecordCount": stream.backed_up_records
            });
        }
        if let Some(source) = &stream.source {
            description["DeliveryStreamDescription"]["DeliveryStreamType"] =
                json!("KinesisStreamAsSource");
            description["DeliveryStreamDescription"]["DeliveryStreamStatus"] =
                json!(if source.stopped {
                    "CREATING_FAILED"
                } else if source.ready {
                    "ACTIVE"
                } else {
                    "CREATING"
                });
            description["DeliveryStreamDescription"]["Source"] = json!({
                "KinesisStreamSourceDescription": {"KinesisStreamARN": source.arn, "RoleARN": source.role_arn}
            });
            if let Some(failure) = &source.failure {
                description["DeliveryStreamDescription"]["LocallyCloudSourceFailure"] =
                    json!(failure);
            }
        }
        if let Some(key_type) = &stream.encryption {
            description["DeliveryStreamDescription"]["DeliveryStreamEncryptionConfiguration"] =
                json!({"KeyType": key_type, "Status": "ENABLED"});
        }
        if stream.terminal_failure || (stream.is_direct_s3() && stream.delivery_attempts > 0) {
            description["DeliveryStreamDescription"]["LocallyCloudDeliveryFailure"] = json!({
                "State": if stream.terminal_failure { "RETRY_EXHAUSTED" } else { "RETRYING" },
                "ErrorCode": stream.primary_failure.code(),
                "Attempts": stream.delivery_attempts,
                "RetainedRecordCount": stream.retained.len(),
                "PendingRecordCount": stream.pending.len(),
                "Durable": self.inner.state.is_some()
            });
        }
        Ok(Success::Json(description))
    }

    fn put_record(
        &self,
        request: PutRecordRequest,
        scope: &Scope,
    ) -> Result<Success, FirehoseError> {
        validate_stream_name(&request.delivery_stream_name)?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(request.record.data)
            .map_err(|_| {
                FirehoseError::InvalidArgument("Record.Data is not valid Base64".into())
            })?;
        if data.len() > MAX_RECORD_BYTES {
            return Err(FirehoseError::InvalidArgument(format!(
                "Record.Data must decode to 0-{MAX_RECORD_BYTES} bytes"
            )));
        }
        let key = StreamKey::new(scope, &request.delivery_stream_name);
        let mut streams = self.inner.lock_streams()?;
        let stream = streams
            .get_mut(&key)
            .ok_or_else(|| stream_not_found(scope))?;
        if stream.source.is_some() {
            return Err(unsupported(
                "PutRecord is unavailable for KinesisStreamAsSource",
            ));
        }
        if stream.terminal_failure {
            return Err(delivery_exhausted(stream));
        }
        self.inner.authorize_stream_runtime(scope, stream)?;
        if stream.destination.iceberg.is_some() && !iceberg::valid_record(&data) {
            return Err(FirehoseError::InvalidArgument(
                "Iceberg Record.Data must contain a flat JSON object; destination schema validation applies during delivery".into(),
            ));
        }
        let (buffered_records, buffered_bytes) = buffered_usage(stream);
        if buffered_records >= self.inner.config.max_buffered_records as usize
            || buffered_bytes.saturating_add(data.len()) > MAX_BUFFERED_BYTES
        {
            return Err(FirehoseError::ServiceUnavailable(
                "The local delivery queue is full".into(),
            ));
        }
        self.inner.ensure_worker()?;
        let encrypted = stream.encryption.is_some();
        let billed_bytes = stream
            .destination
            .iceberg
            .is_none()
            .then(|| direct_put_billed_bytes(data.len()));
        self.inner.append_pending(&key, stream, vec![data])?;
        drop(streams);
        self.inner.notify.notify_one();
        Ok(Success::ingestion(
            json!({
                "RecordId": Uuid::new_v4().to_string(),
                "Encrypted": encrypted
            }),
            request.delivery_stream_name,
            billed_bytes,
        ))
    }

    fn put_record_batch(
        &self,
        request: PutRecordBatchRequest,
        scope: &Scope,
    ) -> Result<Success, FirehoseError> {
        validate_stream_name(&request.delivery_stream_name)?;
        if request.records.is_empty() || request.records.len() > MAX_BATCH_RECORDS {
            return Err(FirehoseError::InvalidArgument(
                "Records must contain 1-500 entries".into(),
            ));
        }
        let mut total_bytes = 0usize;
        let mut records = Vec::with_capacity(request.records.len());
        for record in request.records {
            let data = base64::engine::general_purpose::STANDARD
                .decode(record.data)
                .map_err(|_| {
                    FirehoseError::InvalidArgument("Record.Data is not valid Base64".into())
                })?;
            if data.len() > MAX_RECORD_BYTES {
                return Err(FirehoseError::InvalidArgument(format!(
                    "Record.Data must decode to 0-{MAX_RECORD_BYTES} bytes"
                )));
            }
            total_bytes += data.len();
            if total_bytes > MAX_BATCH_BYTES {
                return Err(FirehoseError::InvalidArgument(
                    "Records exceed the 4 MiB batch limit".into(),
                ));
            }
            records.push(data);
        }

        let key = StreamKey::new(scope, &request.delivery_stream_name);
        let mut streams = self.inner.lock_streams()?;
        let stream = streams
            .get_mut(&key)
            .ok_or_else(|| stream_not_found(scope))?;
        if stream.source.is_some() {
            return Err(unsupported(
                "PutRecordBatch is unavailable for KinesisStreamAsSource",
            ));
        }
        if stream.terminal_failure {
            return Err(delivery_exhausted(stream));
        }
        self.inner.authorize_stream_runtime(scope, stream)?;
        self.inner.ensure_worker()?;
        let (mut buffered_records, mut buffered_bytes) = buffered_usage(stream);
        let mut failed = 0usize;
        let mut accepted = false;
        let mut responses = Vec::with_capacity(records.len());
        let mut accepted_data = Vec::new();
        for data in records {
            if stream.destination.iceberg.is_some() && !iceberg::valid_record(&data) {
                failed += 1;
                responses.push(json!({
                    "ErrorCode": "InvalidArgumentException",
                    "ErrorMessage": "Iceberg Record.Data must contain a flat JSON object; destination schema validation applies during delivery"
                }));
                continue;
            }
            if buffered_records >= self.inner.config.max_buffered_records as usize
                || buffered_bytes.saturating_add(data.len()) > MAX_BUFFERED_BYTES
            {
                failed += 1;
                responses.push(json!({
                    "ErrorCode": "ServiceUnavailableException",
                    "ErrorMessage": "The local delivery queue is full"
                }));
                continue;
            }
            buffered_records += 1;
            buffered_bytes += data.len();
            responses.push(json!({ "RecordId": Uuid::new_v4().to_string() }));
            accepted_data.push(data);
            accepted = true;
        }
        let encrypted = stream.encryption.is_some();
        let billed_bytes = stream.destination.iceberg.is_none().then(|| {
            accepted_data
                .iter()
                .map(|record| direct_put_billed_bytes(record.len()))
                .sum()
        });
        self.inner.append_pending(&key, stream, accepted_data)?;
        drop(streams);
        if accepted {
            self.inner.notify.notify_one();
        }
        Ok(Success::ingestion(
            json!({
                "Encrypted": encrypted,
                "FailedPutCount": failed,
                "RequestResponses": responses
            }),
            request.delivery_stream_name,
            billed_bytes,
        ))
    }

    fn delete_delivery_stream(
        &self,
        request: DeleteDeliveryStreamRequest,
        scope: &Scope,
        request_id: &str,
    ) -> Result<Success, FirehoseError> {
        validate_stream_name(&request.delivery_stream_name)?;
        let key = StreamKey::new(scope, &request.delivery_stream_name);
        let mut streams = self.inner.lock_streams()?;
        let stream = streams.get(&key).ok_or_else(|| stream_not_found(scope))?;
        let mut plans = self
            .inner
            .routing_plans
            .lock()
            .map_err(|_| FirehoseError::Internal)?;
        let (discarded_records, discarded_bytes) = buffered_usage(stream);
        self.inner.persist_delete(&key)?;
        if let Some(flight) = &stream.in_flight {
            flight.cancelled.send_replace(true);
        }
        streams.remove(&key);
        plans.retain(|(stream, _), _| stream != &key);
        if discarded_records != 0 {
            tracing::warn!(
                service = "firehose",
                operation = "DeleteDeliveryStream",
                request_id,
                cause_code = "buffered_records_discarded",
                discarded_records,
                discarded_bytes,
                "Deleted Firehose stream with buffered records"
            );
        }
        Ok(Success::Empty)
    }

    fn retry_delivery_stream(
        &self,
        request: StreamNameRequest,
        scope: &Scope,
    ) -> Result<Success, FirehoseError> {
        validate_stream_name(&request.delivery_stream_name)?;
        let key = StreamKey::new(scope, &request.delivery_stream_name);
        let mut streams = self.inner.lock_streams()?;
        let stream = streams
            .get_mut(&key)
            .ok_or_else(|| stream_not_found(scope))?;
        if !stream.terminal_failure || stream.in_flight.is_some() || stream.retained.is_empty() {
            return Err(FirehoseError::ResourceInUse(
                "The delivery stream has no exhausted batch to retry".into(),
            ));
        }
        self.inner.ensure_worker()?;
        let backup_retry_started = if stream.phase == DeliveryPhase::Backup {
            Some(StartedAt::now()?)
        } else {
            None
        };
        let mut updated = stream.take_for_update();
        updated.terminal_failure = false;
        if updated.phase == DeliveryPhase::Primary {
            updated.delivery_attempts = 0;
            updated.retry_started = None;
        }
        updated.backup_attempts = 0;
        updated.backup_retry_started = backup_retry_started;
        updated.retry_at = None;
        // Keep retry_token and retained bytes: Iceberg checks the same token after a lost ACK.
        if let Err(error) = self.inner.persist_create(&key, &updated) {
            stream.pending = updated.pending;
            stream.retained = updated.retained;
            return Err(error);
        }
        *stream = updated;
        drop(streams);
        self.inner.notify.notify_one();
        Ok(Success::Json(json!({})))
    }
}

fn authorize_roles(
    registry: &ServiceRegistry,
    scope: &Scope,
    caller: &RequestIdentity,
    delegated_caller: Option<CallerIdentity>,
    source: Option<&KinesisSource>,
    destination: &DestinationConfig,
    caller_context: Option<&std::collections::BTreeMap<String, Vec<String>>>,
) -> Result<(), FailureCode> {
    let evaluator = registry
        .authorization_evaluator(&ServiceName::new("iam"))
        .ok_or(FailureCode::InternalError)?;
    let request = |role_arn: &str, action: &str, resource: &str| ServiceRoleAuthorizationRequest {
        execution_region: Some(scope.region.clone()),
        delegated_caller: delegated_caller.clone(),
        caller_context: caller_context.cloned().unwrap_or_default(),
        source_arn: None,
        caller: caller.clone(),
        role_arn: role_arn.to_owned(),
        service_principal: FIREHOSE_SERVICE_PRINCIPAL.into(),
        action: action.into(),
        resource: resource.into(),
    };
    let authorize = |role_arn: &str, action: &str, resource: &str, denied: FailureCode| {
        let request = request(role_arn, action, resource);
        if caller_context.is_some() {
            evaluator.authorize_service_role(request)
        } else {
            evaluator.authorize_service_role_execution(request)
        }
        .map_err(|error| failure::role_failure(error, denied))
    };
    if let Some(source) = source {
        for action in [
            "kinesis:DescribeStream",
            "kinesis:ListShards",
            "kinesis:GetShardIterator",
            "kinesis:GetRecords",
        ] {
            authorize(
                &source.role_arn,
                action,
                &source.arn,
                FailureCode::KinesisAccessDenied,
            )?;
        }
    }
    // S3 evaluates each resolved object key against both the role and bucket policies.
    // Iceberg locations, partition values, and backup keys are resolved at delivery.
    let authorize_s3_role = |role_arn: &str| {
        let request = request(role_arn, "s3:PutObject", &destination.bucket_arn);
        if caller_context.is_some() {
            evaluator.authorize_service_role_assignment(request)
        } else {
            evaluator.authorize_service_role_trust(request)
        }
        .map_err(|error| failure::role_failure(error, FailureCode::S3AccessDenied))
    };
    if caller_context.is_some() && destination.error_backup.is_some() {
        authorize_s3_role(&destination.s3_role_arn)?;
    }
    authorize_s3_role(&destination.role_arn)?;
    for target in destination.iceberg_targets() {
        let table = format!(
            "arn:aws:glue:{}:{}:table/{}/{}",
            scope.region, scope.account_id, target.database, target.table
        );
        for action in ["glue:GetTable", "glue:UpdateTable"] {
            authorize(
                &destination.role_arn,
                action,
                &table,
                FailureCode::GlueAccessDenied,
            )?;
        }
    }
    Ok(())
}

impl FirehoseHandle {
    pub(crate) fn resume(&self) -> Result<(), persistence::PersistError> {
        let needs_worker = self
            .inner
            .lock_streams()
            .map_err(|_| std::io::Error::other("Firehose stream lock is poisoned"))?
            .values()
            .any(|stream| {
                !stream.terminal_failure
                    && (!stream.pending.is_empty()
                        || !stream.retained.is_empty()
                        || stream.source.as_ref().is_some_and(|source| !source.stopped))
            });
        if needs_worker {
            self.inner
                .ensure_worker()
                .map_err(|_| std::io::Error::other("Firehose worker could not start"))?;
            self.inner.notify.notify_one();
        }
        Ok(())
    }

    pub async fn shutdown(self) {
        self.inner.shutting_down.store(true, Ordering::Release);
        self.inner.notify.notify_one();
        let worker = self
            .inner
            .worker
            .lock()
            .ok()
            .and_then(|mut worker| worker.take());
        if let Some(worker) = worker {
            if worker.await.is_err() {
                locallycloud_core::observability::log_service_error(
                    "firehose",
                    Some("DeliveryWorker"),
                    "shutdown",
                    "worker_join_failed",
                    500,
                );
            }
        }
    }
}

impl Inner {
    fn authorize_stream_runtime(
        &self,
        scope: &Scope,
        stream: &DeliveryStream,
    ) -> Result<(), FirehoseError> {
        let Some(caller) = &stream.role_caller else {
            return Ok(());
        };
        let registry = self.registry.upgrade().ok_or(FirehoseError::AccessDenied)?;
        authorize_roles(
            &registry,
            scope,
            caller,
            None,
            stream.source.as_ref(),
            &stream.destination,
            None,
        )
        .map_err(|failure| match failure {
            FailureCode::S3AccessDenied
            | FailureCode::GlueAccessDenied
            | FailureCode::KinesisAccessDenied => FirehoseError::DeliveryRoleDenied,
            _ => FirehoseError::ServiceUnavailable(
                "Firehose role authorization is unavailable".into(),
            ),
        })
    }

    fn lock_streams(
        &self,
    ) -> Result<MutexGuard<'_, HashMap<StreamKey, DeliveryStream>>, FirehoseError> {
        self.streams.lock().map_err(|_| FirehoseError::Internal)
    }

    fn ensure_worker(self: &Arc<Self>) -> Result<(), FirehoseError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(FirehoseError::ServiceUnavailable(
                "Firehose is shutting down".into(),
            ));
        }
        let mut worker = self.worker.lock().map_err(|_| FirehoseError::Internal)?;
        if worker.as_ref().is_none_or(JoinHandle::is_finished) {
            let inner = Arc::clone(self);
            *worker = Some(tokio::spawn(async move {
                inner.worker_loop().await;
            }));
        }
        Ok(())
    }

    async fn worker_loop(self: Arc<Self>) {
        loop {
            let Ok(delay) = self.next_retry_delay().await else {
                return;
            };
            match delay {
                Some(delay) => {
                    tokio::select! {
                        _ = self.notify.notified() => {},
                        _ = tokio::time::sleep(delay) => {},
                    }
                }
                None => self.notify.notified().await,
            }
            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }
            self.poll_sources().await;
            loop {
                if self.shutting_down.load(Ordering::Acquire) {
                    return;
                }
                let inner = self.clone();
                let Ok(batches) = tokio::task::spawn_blocking(move || inner.take_batches()).await
                else {
                    locallycloud_core::observability::log_service_error(
                        "firehose",
                        Some("DeliveryWorker"),
                        "background",
                        "queue_claim_task_failed",
                        500,
                    );
                    return;
                };
                if batches.is_empty() {
                    break;
                }
                for batch in batches {
                    if *batch.cancelled.borrow() {
                        continue;
                    }
                    let authorization = match &batch.role_caller {
                        None => Ok(()),
                        Some(caller) if batch.phase == DeliveryPhase::Backup => {
                            self.authorize_backup(&batch, caller)
                        }
                        Some(caller) => self
                            .registry
                            .upgrade()
                            .ok_or(FailureCode::InternalError)
                            .and_then(|registry| {
                                authorize_roles(
                                    &registry,
                                    &batch.key.scope,
                                    caller,
                                    None,
                                    None,
                                    &batch.destination,
                                    None,
                                )
                            }),
                    };
                    let authorization_failed = authorization.is_err();
                    let mut cancelled = batch.cancelled.clone();
                    let outcome = tokio::select! {
                        biased;
                        _ = cancelled.wait_for(|value| *value) => continue,
                        outcome = async {
                            authorization?;
                            match batch.phase {
                                DeliveryPhase::Primary => self.deliver_batch(&batch).await.map(|()| 0),
                                DeliveryPhase::Backup => self.deliver_error_backup(&batch).await,
                            }
                        } => outcome,
                    };
                    if batch.legacy_kinesis_s3
                        && (authorization_failed
                            || matches!(outcome, Err(FailureCode::S3AccessDenied)))
                    {
                        if self.defer_unauthorized_batch(batch).await.is_err() {
                            return;
                        }
                        continue;
                    }
                    let observed_at = Instant::now();
                    if let Err(failure) = outcome {
                        let (cause, status) = failure.diagnostic();
                        let direct_s3 =
                            batch.destination.iceberg.is_none() && !batch.legacy_kinesis_s3;
                        let new_failure =
                            batch.delivery_attempts == 0 || batch.primary_failure != failure;
                        if direct_s3 && new_failure {
                            tracing::warn!(service = "firehose", operation = "DeliverBatch",
                                request_id = %batch.token, cause_code = cause, status,
                                "Firehose could not deliver the retained S3 batch");
                        } else if !direct_s3 {
                            locallycloud_core::observability::log_service_error(
                                "firehose",
                                Some("DeliverBatch"),
                                &batch.token.to_string(),
                                cause,
                                status,
                            );
                        }
                        if !direct_s3 || new_failure {
                            self.log_delivery_error(&batch, failure).await;
                        }
                    }
                    let inner = self.clone();
                    if tokio::task::spawn_blocking(move || {
                        inner.complete_delivery_at(batch, outcome, observed_at)
                    })
                    .await
                    .is_err()
                    {
                        locallycloud_core::observability::log_service_error(
                            "firehose",
                            Some("DeliveryWorker"),
                            "background",
                            "completion_task_failed",
                            500,
                        );
                        return;
                    }
                }
            }
        }
    }

    async fn next_retry_delay(self: &Arc<Self>) -> Result<Option<Duration>, ()> {
        let inner = self.clone();
        tokio::task::spawn_blocking(move || {
            let streams = inner.streams.lock().ok()?;
            let now = Instant::now();
            let due = streams
                .values()
                .filter_map(|stream| stream.delivery_delay(now, &inner.config))
                .min();
            if streams.values().any(|stream| {
                stream.source.as_ref().is_some_and(|source| !source.stopped)
                    && !stream.terminal_failure
            }) {
                Some(
                    due.unwrap_or(Duration::from_millis(inner.config.source_poll_interval_ms))
                        .min(Duration::from_millis(inner.config.source_poll_interval_ms)),
                )
            } else {
                due
            }
        })
        .await
        .map_err(|_| {
            locallycloud_core::observability::log_service_error(
                "firehose",
                Some("DeliveryWorker"),
                "background",
                "retry_clock_task_failed",
                500,
            );
        })
    }

    fn append_pending(
        &self,
        key: &StreamKey,
        stream: &mut DeliveryStream,
        records: Vec<Vec<u8>>,
    ) -> Result<(), FirehoseError> {
        let buffered_bytes = records
            .iter()
            .try_fold(stream.buffered_bytes, |total, record| {
                total
                    .checked_add(record.len())
                    .ok_or(FirehoseError::Internal)
            })?;
        let previous = stream.pending_since;
        let accepted = (!records.is_empty()).then(StartedAt::now).transpose()?;
        if stream.pending.is_empty() {
            stream.pending_since = accepted.or(previous);
        }
        let records = records
            .into_iter()
            .map(|payload| BufferedRecord {
                payload,
                arrival_ms: accepted.map(|start| start.unix_ms),
            })
            .collect::<Vec<_>>();
        if let Err(error) = self.persist_append(key, stream, &records) {
            stream.pending_since = previous;
            return Err(error);
        }
        stream.pending.extend(records);
        stream.buffered_bytes = buffered_bytes;
        Ok(())
    }

    async fn poll_sources(self: &Arc<Self>) {
        let inner = self.clone();
        let candidates = match tokio::task::spawn_blocking(move || {
            let streams = inner.lock_streams().ok()?;
            Some(
                streams
                    .iter()
                    .filter(|(_, stream)| {
                        stream.source.is_some()
                            && !stream.terminal_failure
                            && stream.pending.is_empty()
                            && stream.retained.is_empty()
                            && stream.in_flight.is_none()
                            && !stream.source.as_ref().is_some_and(|source| source.stopped)
                    })
                    .map(|(key, stream)| {
                        (
                            key.clone(),
                            stream.generation,
                            stream
                                .source
                                .as_ref()
                                .expect("filtered source")
                                .name
                                .clone(),
                            stream
                                .source
                                .as_ref()
                                .expect("filtered source")
                                .checkpoints
                                .clone(),
                            stream
                                .source
                                .as_ref()
                                .expect("filtered source")
                                .creation_timestamp,
                            stream.source.as_ref().expect("filtered source").clone(),
                            stream.destination.clone(),
                            stream.role_caller.clone(),
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .await
        {
            Ok(Some(candidates)) => candidates,
            Ok(None) => return,
            Err(_) => {
                locallycloud_core::observability::log_service_error(
                    "firehose",
                    Some("PollKinesisSource"),
                    "background",
                    "source_candidates_task_failed",
                    500,
                );
                return;
            }
        };
        for (
            key,
            generation,
            name,
            checkpoint,
            creation_timestamp,
            source,
            destination,
            role_caller,
        ) in candidates
        {
            let authorized = role_caller.as_ref().is_none_or(|caller| {
                self.registry.upgrade().is_some_and(|registry| {
                    authorize_roles(
                        &registry,
                        &key.scope,
                        caller,
                        None,
                        Some(&source),
                        &destination,
                        None,
                    )
                    .is_ok()
                })
            });
            let result = if authorized {
                self.fetch_source_record(
                    &key,
                    &name,
                    &checkpoint,
                    creation_timestamp,
                    source.next_shard,
                )
                .await
            } else {
                Err("SOURCE_ACCESS_DENIED")
            };
            let Ok((observed_creation, records, next_shard)) = result else {
                let reason = result.err().unwrap_or("SOURCE_UNAVAILABLE");
                let inner = self.clone();
                if tokio::task::spawn_blocking(move || {
                    if let Ok(mut streams) = inner.lock_streams() {
                        if let Some(stream) = streams
                            .get_mut(&key)
                            .filter(|stream| stream.generation == generation)
                        {
                            if let Some(source) = stream.source.as_mut() {
                                source.failure = Some(reason.to_string());
                                source.stopped = reason == "SOURCE_REPLACED";
                            }
                        }
                    }
                })
                .await
                .is_err()
                {
                    locallycloud_core::observability::log_service_error(
                        "firehose",
                        Some("PollKinesisSource"),
                        "background",
                        "source_failure_task_failed",
                        500,
                    );
                    return;
                }
                locallycloud_core::observability::log_service_error(
                    "firehose",
                    Some("PollKinesisSource"),
                    "background",
                    reason,
                    if reason == "SOURCE_ACCESS_DENIED" {
                        403
                    } else {
                        503
                    },
                );
                continue;
            };
            if self
                .append_source_page(key, generation, observed_creation, records, next_shard)
                .await
                .is_err()
            {
                return;
            }
        }
    }

    async fn append_source_page(
        self: &Arc<Self>,
        key: StreamKey,
        generation: Uuid,
        observed_creation: f64,
        records: Vec<(String, String, Vec<u8>)>,
        next_shard: usize,
    ) -> Result<(), ()> {
        let inner = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut streams = inner.lock_streams().map_err(|_| ())?;
            let Some(stream) = streams.get_mut(&key) else {
                return Ok(());
            };
            if stream.generation != generation
                || stream.terminal_failure
                || !stream.pending.is_empty()
                || !stream.retained.is_empty()
                || stream.in_flight.is_some()
            {
                return Ok(());
            }
            let previous = stream.clone();
            let Some(source) = stream.source.as_mut() else {
                return Ok(());
            };
            source.ready = true;
            source.creation_timestamp = Some(observed_creation);
            if records
                .iter()
                .any(|(_, _, data)| data.len() > MAX_RECORD_BYTES)
                || records.iter().map(|(_, _, data)| data.len()).sum::<usize>() > MAX_BUFFERED_BYTES
            {
                source.failure = Some("SOURCE_BATCH_TOO_LARGE".to_string());
                locallycloud_core::observability::log_service_error(
                    "firehose",
                    Some("PollKinesisSource"),
                    "background",
                    "source_page_exceeds_limit",
                    400,
                );
                return Ok(());
            }
            source.failure = None;
            for (shard, sequence, _) in &records {
                source
                    .fetched_shards
                    .insert(shard.clone(), sequence.clone());
            }
            source.next_shard = next_shard;
            let data = records
                .into_iter()
                .map(|(_, _, data)| data)
                .collect::<Vec<_>>();
            if inner.append_pending(&key, stream, data).is_err() {
                *stream = previous;
                locallycloud_core::observability::log_service_error(
                    "firehose",
                    Some("PollKinesisSource"),
                    "background",
                    "source_checkpoint_failed",
                    500,
                );
                return Ok(());
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            locallycloud_core::observability::log_service_error(
                "firehose",
                Some("PollKinesisSource"),
                "background",
                "source_checkpoint_task_failed",
                500,
            );
        })?
    }

    async fn fetch_source_record(
        &self,
        key: &StreamKey,
        name: &str,
        checkpoints: &BTreeMap<String, String>,
        creation_timestamp: Option<f64>,
        next_shard: usize,
    ) -> Result<(f64, Vec<(String, String, Vec<u8>)>, usize), &'static str> {
        let description = self
            .call_kinesis(key, "DescribeStream", json!({"StreamName": name}))
            .await
            .map_err(|_| "SOURCE_UNAVAILABLE")?;
        let observed_creation = description["StreamDescription"]["StreamCreationTimestamp"]
            .as_f64()
            .ok_or("SOURCE_UNAVAILABLE")?;
        if creation_timestamp.is_some_and(|expected| expected != observed_creation) {
            return Err("SOURCE_REPLACED");
        }
        let shards = self
            .call_kinesis(key, "ListShards", json!({"StreamName": name}))
            .await
            .map_err(|_| "SOURCE_UNAVAILABLE")?;
        let shards = shards["Shards"]
            .as_array()
            .filter(|shards| !shards.is_empty())
            .ok_or("SOURCE_UNAVAILABLE")?;
        let mut records = Vec::new();
        let mut bytes = 0;
        let record_limit = self.config.max_buffered_records as usize;
        let mut cursor = next_shard % shards.len();
        for offset in 0..shards.len() {
            let index = (next_shard + offset) % shards.len();
            let shard = shards[index]["ShardId"]
                .as_str()
                .ok_or("SOURCE_UNAVAILABLE")?;
            let mut request =
                json!({"StreamName":name,"ShardId":shard,"ShardIteratorType":"TRIM_HORIZON"});
            if let Some(sequence) = checkpoints.get(shard) {
                request["ShardIteratorType"] = json!("AFTER_SEQUENCE_NUMBER");
                request["StartingSequenceNumber"] = json!(sequence);
            }
            let iterator = self
                .call_kinesis(key, "GetShardIterator", request)
                .await
                .map_err(|_| "SOURCE_UNAVAILABLE")?;
            let iterator = iterator["ShardIterator"]
                .as_str()
                .ok_or("SOURCE_UNAVAILABLE")?;
            let page = self
                .call_kinesis(
                    key,
                    "GetRecords",
                    json!({"ShardIterator":iterator,"Limit":(record_limit / shards.len()).max(1)}),
                )
                .await
                .map_err(|_| "SOURCE_UNAVAILABLE")?;
            let mut full = false;
            for record in page["Records"].as_array().ok_or("SOURCE_UNAVAILABLE")? {
                let sequence = record["SequenceNumber"]
                    .as_str()
                    .ok_or("SOURCE_UNAVAILABLE")?;
                let data = record["Data"].as_str().ok_or("SOURCE_UNAVAILABLE")?;
                let data = base64::engine::general_purpose::STANDARD
                    .decode(data)
                    .map_err(|_| "SOURCE_UNAVAILABLE")?;
                if bytes + data.len() > MAX_BUFFERED_BYTES || records.len() >= record_limit {
                    full = true;
                    break;
                }
                bytes += data.len();
                records.push((shard.to_string(), sequence.to_string(), data));
            }
            cursor = (index + 1) % shards.len();
            if full || bytes >= MAX_BUFFERED_BYTES || records.len() >= record_limit {
                break;
            }
        }
        let current = self
            .call_kinesis(key, "DescribeStream", json!({"StreamName":name}))
            .await
            .map_err(|_| "SOURCE_UNAVAILABLE")?;
        if current["StreamDescription"]["StreamCreationTimestamp"].as_f64()
            != Some(observed_creation)
        {
            return Err("SOURCE_REPLACED");
        }
        Ok((observed_creation, records, cursor))
    }

    async fn call_kinesis(
        &self,
        key: &StreamKey,
        operation: &str,
        body: Value,
    ) -> Result<Value, ()> {
        let registry = self.registry.upgrade().ok_or(())?;
        let dispatcher = registry.internal_dispatcher().ok_or(())?;
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE),
        );
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("Kinesis_20131202.{operation}")).map_err(|_| ())?,
        );
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential=local/19700101/{}/kinesis/aws4_request",
            key.scope.region
        );
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&authorization).map_err(|_| ())?,
        );
        let uri: Uri = "/".parse().map_err(|_| ())?;
        let response = tokio::time::timeout(
            Duration::from_secs(self.config.s3_dispatch_timeout_secs),
            dispatcher.dispatch_scoped(
                &Method::POST,
                &uri,
                &headers,
                Bytes::from(body.to_string()),
                &Uuid::new_v4().to_string(),
                &key.scope.account_id,
                &key.scope.region,
            ),
        )
        .await
        .map_err(|_| ())?;
        if !response.status().is_success() {
            return Err(());
        }
        let body = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
            .await
            .map_err(|_| ())?;
        serde_json::from_slice(&body).map_err(|_| ())
    }

    fn take_batches(&self) -> Vec<Batch> {
        self.take_batches_at(Instant::now())
    }

    fn take_batches_at(&self, now: Instant) -> Vec<Batch> {
        let Ok(mut streams) = self.streams.lock() else {
            locallycloud_core::observability::log_service_error(
                "firehose",
                Some("DeliveryWorker"),
                "background",
                "stream_store_unavailable",
                500,
            );
            return Vec::new();
        };
        streams
            .iter_mut()
            .filter_map(|(key, stream)| {
                if stream
                    .delivery_delay(now, &self.config)
                    .is_none_or(|delay| !delay.is_zero())
                {
                    return None;
                }
                let retry_expired = match stream.phase {
                    DeliveryPhase::Primary => stream.retry_expired(now),
                    DeliveryPhase::Backup => stream.backup_retry_remaining(now).is_zero(),
                };
                if !stream.retained.is_empty() && retry_expired {
                    if stream.phase == DeliveryPhase::Primary && stream.is_direct_s3() {
                        self.expire_direct_s3_batch(key, stream, now);
                        return None;
                    }
                    let mut updated = stream.take_for_update();
                    match updated.phase {
                        DeliveryPhase::Primary => {
                            let backup_bytes = self.pending_backup_bytes(key, &updated);
                            updated.exhaust_primary_at(now, backup_bytes);
                        }
                        DeliveryPhase::Backup => {
                            updated.terminal_failure = true;
                            updated.retry_at = None;
                        }
                    }
                    match self.persist_create(key, &updated) {
                        Ok(()) => {
                            if stream.phase == DeliveryPhase::Backup {
                                tracing::warn!(
                                    service = "firehose",
                                    operation = "ExpireBackup",
                                    request_id = %updated.retry_token.unwrap_or_default(),
                                    cause_code = "backup_retention_expired",
                                    "Firehose retained a failed backup for manual recovery after its retry window expired"
                                );
                            }
                            *stream = updated;
                        }
                        Err(_) => {
                            stream.pending = updated.pending;
                            stream.retained = updated.retained;
                            stream.retry_at = Some(
                                now + Duration::from_millis(self.config.source_poll_interval_ms),
                            )
                        }
                    }
                    return None;
                }
                let queue = if !stream.retained.is_empty() {
                    if stream.retry_at.is_some_and(|due| due > now) {
                        return None;
                    }
                    "retained"
                } else if !stream.pending.is_empty() {
                    "pending"
                } else {
                    return None;
                };
                let count = if queue == "retained" {
                    stream.retained.len()
                } else {
                    stream.pending.len()
                };
                let token = stream.retry_token.unwrap_or_else(Uuid::new_v4);
                let previous_pending = stream.pending_since;
                let previous_retry_started = stream.retry_started;
                let mut destination = stream.destination.clone();
                let pin_prefix =
                    stream.iceberg_policy().is_none() && stream.batch_s3_prefix.is_none();
                if pin_prefix {
                    if destination.s3_partitioning.is_none()
                        && queue == "pending"
                        && stream.retry_token.is_none()
                    {
                        let started = stream.pending_since.or_else(|| StartedAt::at(now).ok())?;
                        if let Some((prefix, object)) = partitioning::render_static_destination(
                            &destination.prefix,
                            &key.name,
                            stream.version,
                            started.unix_ms,
                            token,
                        ) {
                            destination.prefix = prefix;
                            stream.batch_s3_key = Some(object);
                        }
                    }
                    stream.batch_s3_prefix = Some(destination.prefix.clone());
                } else if let Some(prefix) = &stream.batch_s3_prefix {
                    destination.prefix.clone_from(prefix);
                }
                if destination.s3_partitioning.is_some() && stream.retry_started.is_none() {
                    stream.retry_started = stream.pending_since.or_else(|| StartedAt::at(now).ok());
                }
                if queue == "pending" {
                    stream.pending_since = None;
                }
                if self.persist_take(key, queue, count, token, stream).is_err() {
                    stream.pending_since = previous_pending;
                    stream.retry_started = previous_retry_started;
                    if pin_prefix {
                        stream.batch_s3_prefix = None;
                        stream.batch_s3_key = None;
                    }
                    stream.retry_at = Some(
                        Instant::now() + Duration::from_millis(self.config.source_poll_interval_ms),
                    );
                    locallycloud_core::observability::log_service_error(
                        "firehose",
                        Some("ClaimBatch"),
                        &token.to_string(),
                        "batch_journal_failed",
                        500,
                    );
                    return None;
                }
                stream.retry_token = None;
                stream.retry_at = None;
                let records = if queue == "retained" {
                    stream.retained.drain(..)
                } else {
                    stream.pending.drain(..)
                };
                let (records, record_arrivals): (Vec<_>, Vec<_>) = records
                    .map(|record| (record.payload, record.arrival_ms))
                    .unzip();
                let (cancel, cancelled) = watch::channel(false);
                stream.in_flight = Some(InFlight {
                    token,
                    records: records.len(),
                    bytes: records.iter().map(Vec::len).sum(),
                    cancelled: cancel,
                });
                let legacy_kinesis_s3 = stream.source.is_some()
                    && stream.iceberg_policy().is_none()
                    && destination.s3_partitioning.is_none();
                Some(Batch {
                    phase: stream.phase,
                    primary_failure: stream.primary_failure,
                    delivery_attempts: stream.delivery_attempts,
                    primary_attempt_ended_ms: stream.primary_attempt_ended_ms,
                    replaying_retained: queue == "retained",
                    key: key.clone(),
                    generation: stream.generation,
                    version: stream.version,
                    token,
                    cancelled,
                    destination,
                    s3_key: stream.batch_s3_key.clone(),
                    role_caller: stream.role_caller.clone(),
                    records,
                    record_arrivals,
                    started_ms: stream.retry_started.map(|started| started.unix_ms),
                    legacy_kinesis_s3,
                })
            })
            .collect()
    }

    fn expire_direct_s3_batch(&self, key: &StreamKey, stream: &mut DeliveryStream, now: Instant) {
        let Some(token) = stream.retry_token else {
            return;
        };
        let mut updated = stream.take_for_update();
        let count = updated.retained.len();
        let discarded_bytes: usize = updated
            .retained
            .iter()
            .map(|record| record.payload.len())
            .sum();
        updated.buffered_bytes = updated.buffered_bytes.saturating_sub(discarded_bytes);
        updated.reset_batch();
        if self.persist_expiry(key, &updated, token, count).is_err() {
            stream.pending = updated.pending;
            stream.retained = updated.retained;
            stream.retry_at =
                Some(now + Duration::from_millis(self.config.source_poll_interval_ms));
            locallycloud_core::observability::log_service_error(
                "firehose",
                Some("ExpireBatch"),
                &token.to_string(),
                "delivery_checkpoint_failed",
                500,
            );
            return;
        }
        updated.retained.clear();
        *stream = updated;
        if let Ok(mut plans) = self.routing_plans.lock() {
            plans.remove(&(key.clone(), token));
        }
        tracing::warn!(
            service = "firehose",
            operation = "ExpireBatch",
            request_id = %token,
            cause_code = "delivery_retention_expired",
            expired_records = count,
            expired_bytes = discarded_bytes,
            "Removed a Firehose batch after S3 delivery retention expired"
        );
    }

    async fn defer_unauthorized_batch(self: &Arc<Self>, batch: Batch) -> Result<(), ()> {
        let inner = self.clone();
        tokio::task::spawn_blocking(move || inner.requeue_unauthorized_batch(batch))
            .await
            .map_err(|_| {
                locallycloud_core::observability::log_service_error(
                    "firehose",
                    Some("DeliveryWorker"),
                    "background",
                    "denied_batch_checkpoint_task_failed",
                    500,
                );
            })
    }

    fn requeue_unauthorized_batch(&self, mut batch: Batch) {
        let Ok(mut streams) = self.streams.lock() else {
            return;
        };
        let Some(stream) = streams.get_mut(&batch.key) else {
            return;
        };
        if !stream.owns_batch(batch.generation, batch.token) {
            return;
        }
        let count = batch.records.len();
        let mut updated = stream.take_for_update();
        updated.in_flight = None;
        updated.retry_token = Some(batch.token);
        updated.retained.extend(batch.take_buffered_records());
        updated.retry_at =
            Some(Instant::now() + Duration::from_millis(self.config.source_poll_interval_ms));
        if let Err(_error) = self.persist_complete(&batch.key, &updated, batch.token, count, false)
        {
            stream.pending = updated.pending;
            stream.retained = updated.retained;
            stream.in_flight = None;
            stream.retry_token = Some(batch.token);
            stream.retry_at =
                Some(Instant::now() + Duration::from_millis(self.config.source_poll_interval_ms));
            locallycloud_core::observability::log_service_error(
                "firehose",
                Some("DeliverBatch"),
                &batch.token.to_string(),
                "denied_batch_checkpoint_failed",
                500,
            );
            self.notify.notify_one();
            return;
        }
        *stream = updated;
        locallycloud_core::observability::log_service_error(
            "firehose",
            Some("DeliverBatch"),
            &batch.token.to_string(),
            "delivery_role_denied",
            403,
        );
    }

    async fn deliver_batch(self: &Arc<Self>, batch: &Batch) -> Result<(), FailureCode> {
        let Some(registry) = self.registry.upgrade() else {
            return Err(FailureCode::RegistryUnavailable);
        };
        let Some(dispatcher) = registry.internal_dispatcher() else {
            return Err(FailureCode::DispatcherUnavailable);
        };
        if let Some(config) = &batch.destination.s3_partitioning {
            return self.deliver_partitioned_s3(batch, config).await;
        }
        if let Some(target) = &batch.destination.iceberg {
            return self.deliver_iceberg_batch(batch, target, &dispatcher).await;
        }
        let key = batch.s3_object_key();
        let mut body = Vec::new();
        for record in &batch.records {
            body.extend(record);
            if batch.destination.s3_append_delimiter {
                body.push(b'\n');
            }
        }
        self.put_s3(batch, &key, Bytes::from(body)).await
    }

    async fn put_s3(&self, batch: &Batch, key: &str, body: Bytes) -> Result<(), FailureCode> {
        let Some(registry) = self.registry.upgrade() else {
            return Err(FailureCode::InternalError);
        };
        let Some(dispatcher) = registry.internal_dispatcher() else {
            return Err(FailureCode::InternalError);
        };
        let uri: Uri = match format!(
            "/{}/{}",
            percent_encode(&batch.destination.bucket, false),
            percent_encode(key, true)
        )
        .parse()
        {
            Ok(uri) => uri,
            Err(_) => return Err(FailureCode::InvalidS3Uri),
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential=locallycloud/19700101/{}/s3/aws4_request",
            batch.key.scope.region
        );
        let Ok(authorization) = HeaderValue::from_str(&authorization) else {
            return Err(FailureCode::InternalError);
        };
        headers.insert(http::header::AUTHORIZATION, authorization);
        if let Some(key_arn) = &batch.destination.s3_kms_key {
            let key_arn = HeaderValue::from_str(key_arn).map_err(|_| FailureCode::InternalError)?;
            headers.insert(
                "x-amz-server-side-encryption",
                HeaderValue::from_static("aws:kms"),
            );
            headers.insert("x-amz-server-side-encryption-aws-kms-key-id", key_arn);
        }
        locallycloud_core::integration::identity::IdentityPropagator::attach(
            &mut headers,
            &locallycloud_core::integration::identity::CallerIdentity::AssumedRole {
                role_arn: batch.destination.s3_role_arn.clone(),
                session_name: batch.token.to_string(),
            },
        );
        let request_id = Uuid::new_v4().to_string();
        let response = tokio::time::timeout(
            Duration::from_secs(self.config.s3_dispatch_timeout_secs),
            dispatcher.dispatch_scoped(
                &Method::PUT,
                &uri,
                &headers,
                body,
                &request_id,
                &batch.key.scope.account_id,
                &batch.key.scope.region,
            ),
        )
        .await;
        let Ok(response) = response else {
            return Err(FailureCode::S3Timeout);
        };
        let has_etag = response
            .headers()
            .get("etag")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| !value.is_empty());
        if matches!(
            response.status(),
            http::StatusCode::BAD_REQUEST | http::StatusCode::FORBIDDEN
        ) {
            use iceberg::S3ErrorCode;
            let status = response.status();
            let body = tokio::time::timeout(
                Duration::from_secs(self.config.s3_dispatch_timeout_secs),
                axum::body::to_bytes(response.into_body(), iceberg::MAX_S3_ERROR_BODY),
            )
            .await
            .map_err(|_| FailureCode::InternalError)?
            .map_err(|_| FailureCode::InternalError)?;
            return Err(match (status, iceberg::s3_error_code(&body)) {
                (http::StatusCode::FORBIDDEN, Some(S3ErrorCode::AccessDenied)) => {
                    FailureCode::S3AccessDenied
                }
                (http::StatusCode::BAD_REQUEST, Some(S3ErrorCode::KmsDisabled)) => {
                    FailureCode::S3KmsDisabled
                }
                (http::StatusCode::BAD_REQUEST, Some(S3ErrorCode::KmsInvalidState)) => {
                    FailureCode::S3KmsInvalidState
                }
                (http::StatusCode::BAD_REQUEST, Some(S3ErrorCode::KmsNotFound)) => {
                    FailureCode::S3KmsNotFound
                }
                _ => FailureCode::S3NotAcknowledged,
            });
        }
        if !response.status().is_success() || !has_etag {
            return Err(FailureCode::S3NotAcknowledged);
        }
        Ok(())
    }

    #[cfg(test)]
    fn complete_batch(&self, batch: Batch, delivered: bool) {
        self.complete_batch_at(batch, delivered, Instant::now());
    }

    #[cfg(test)]
    fn complete_batch_at(&self, batch: Batch, delivered: bool, now: Instant) {
        let backed_up = if batch.phase == DeliveryPhase::Backup {
            batch.records.len()
        } else {
            0
        };
        self.complete_delivery_at(
            batch,
            delivered
                .then_some(backed_up)
                .ok_or(FailureCode::InternalError),
            now,
        );
    }

    fn complete_delivery_at(
        &self,
        mut batch: Batch,
        result: Result<usize, FailureCode>,
        now: Instant,
    ) {
        let delivered = result.is_ok();
        let Ok(mut streams) = self.streams.lock() else {
            locallycloud_core::observability::log_service_error(
                "firehose",
                Some("CompleteBatch"),
                &batch.token.to_string(),
                "stream_store_unavailable",
                500,
            );
            return;
        };
        let Some(stream) = streams.get_mut(&batch.key) else {
            return;
        };
        if !stream.owns_batch(batch.generation, batch.token) {
            return;
        }
        let count = batch.records.len();
        let delivered_bytes = stream.in_flight.as_ref().map_or(0, |flight| flight.bytes);
        let mut updated = stream.take_for_update();
        updated.in_flight = None;
        let backed_up = result.unwrap_or_default();
        if delivered {
            updated.buffered_bytes = updated.buffered_bytes.saturating_sub(delivered_bytes);
            if let Some(source) = updated
                .source
                .as_mut()
                .filter(|_| batch.phase == DeliveryPhase::Primary)
            {
                source.checkpoints.append(&mut source.fetched_shards);
            }
            updated.backed_up_records = updated.backed_up_records.saturating_add(backed_up as u64);
            updated.reset_batch();
        } else {
            updated.retry_token = Some(batch.token);
            updated.retained.extend(batch.take_buffered_records());
            match batch.phase {
                DeliveryPhase::Backup => {
                    updated.backup_attempts = updated.backup_attempts.saturating_add(1);
                    let delay = failure::backoff(
                        updated.backup_attempts,
                        Duration::from_secs(self.config.max_retry_delay_secs),
                    );
                    updated.retry_at = Some(now + delay.min(updated.backup_retry_remaining(now)));
                }
                DeliveryPhase::Primary => {
                    updated.primary_failure = result.err().unwrap_or_default();
                    updated.delivery_attempts = updated.delivery_attempts.saturating_add(1);
                    let backup_time = updated.destination.error_backup.as_ref().map(|_| {
                        let ended = StartedAt::at(now);
                        updated.primary_attempt_ended_ms = ended.as_ref().ok().map(|at| at.unix_ms);
                        ended
                    });
                    if (updated.is_direct_s3() || updated.iceberg_policy().is_some())
                        && updated.retry_started.is_none()
                    {
                        match backup_time.unwrap_or_else(|| StartedAt::at(now)) {
                            Ok(started) => updated.retry_started = Some(started),
                            Err(_) => {
                                updated.terminal_failure = !updated.is_direct_s3();
                                locallycloud_core::observability::log_service_error(
                                    "firehose",
                                    Some("CompleteBatch"),
                                    &batch.token.to_string(),
                                    "retry_clock_unavailable",
                                    500,
                                );
                            }
                        }
                    }
                    let immediate_backup = updated.primary_failure.backup_immediately()
                        && updated.destination.error_backup.is_some();
                    if updated.terminal_failure
                        || immediate_backup
                        || (!updated.is_direct_s3() && updated.retry_expired(now))
                        || (batch.legacy_kinesis_s3
                            && updated.delivery_attempts >= MAX_DELIVERY_ATTEMPTS)
                    {
                        let backup_bytes = self.pending_backup_bytes(&batch.key, &updated);
                        updated.exhaust_primary_at(now, backup_bytes);
                        let failure = updated.primary_failure;
                        let (_, status) = failure.diagnostic();
                        locallycloud_core::observability::log_service_error(
                            "firehose",
                            Some("CompleteBatch"),
                            &batch.token.to_string(),
                            "delivery_exhausted",
                            status,
                        );
                    } else {
                        let seconds = 1_u64 << updated.delivery_attempts.saturating_sub(1).min(5);
                        let delay = Duration::from_secs(seconds)
                            .min(Duration::from_secs(self.config.max_retry_delay_secs));
                        let remaining = updated.retry_remaining(now).unwrap_or(delay);
                        updated.retry_at = Some(now + delay.min(remaining));
                    }
                }
            }
        }
        if let Err(_error) =
            self.persist_complete(&batch.key, &updated, batch.token, count, delivered)
        {
            // SQLite still owns the in-flight rows. Keep the bytes and token in memory too;
            // persist_take reconciles the rows once SQLite becomes available again.
            stream.pending = updated.pending;
            stream.retained = updated.retained;
            stream.in_flight = None;
            stream.retry_token = Some(batch.token);
            stream.retained.extend(batch.take_buffered_records());
            stream.retry_at =
                Some(Instant::now() + Duration::from_millis(self.config.source_poll_interval_ms));
            locallycloud_core::observability::log_service_error(
                "firehose",
                Some("CompleteBatch"),
                &batch.token.to_string(),
                "delivery_checkpoint_failed",
                500,
            );
            self.notify.notify_one();
            return;
        }
        *stream = updated;
        if delivered {
            if let Ok(mut plans) = self.routing_plans.lock() {
                plans.remove(&(batch.key.clone(), batch.token));
            }
        }
        drop(streams);
        if backed_up > 0 {
            self.emit_failed_row_count(&batch, backed_up, now);
        }
    }
}

#[async_trait]
impl NativeHandler for FirehoseHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let inner = self.inner.clone();
        let account = account.to_owned();
        tokio::task::spawn_blocking(move || {
            let streams = inner
                .streams
                .lock()
                .map_err(|_| "Firehose inventory unavailable")?;
            Ok(streams
                .keys()
                .filter(|k| k.scope.account_id == account)
                .map(|k| k.scope.region.clone())
                .collect())
        })
        .await
        .map_err(|_| "Firehose inventory unavailable")?
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let operation = operation(&request.headers)
            .ok()
            .and_then(crate::error::operation_name);
        let inner = self.inner.clone();
        let owned = request.clone();
        let runtime = tokio::runtime::Handle::current();
        let result =
            tokio::task::spawn_blocking(move || runtime.block_on(Self { inner }.process(&owned)))
                .await
                .unwrap_or(Err(FirehoseError::Worker));
        match result {
            Ok(success) => {
                let (body, usage) = match success {
                    Success::Json(value) => (Body::from(value.to_string()), None),
                    Success::Ingestion {
                        value,
                        stream,
                        bytes,
                    } => (Body::from(value.to_string()), Some((stream, bytes))),
                    Success::Empty => (Body::empty(), None),
                };
                let mut response = Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_TYPE, CONTENT_TYPE)
                    .header("x-amzn-RequestId", &request.request_id)
                    .body(body)
                    .expect("Firehose JSON response is valid");
                if let Some((stream, bytes)) = usage {
                    response
                        .extensions_mut()
                        .insert(locallycloud_core::metering::UsageResource(stream));
                    response
                        .extensions_mut()
                        .insert(locallycloud_core::metering::BillableUnits(bytes));
                }
                response
            }
            Err(error) => {
                let cause = match &error {
                    FirehoseError::Persistence => Some("persistence_failed"),
                    FirehoseError::Worker => Some("operation_task_failed"),
                    FirehoseError::DeliveryRoleDenied => Some("delivery_role_denied"),
                    _ => None,
                };
                let expected_rejection = matches!(error, FirehoseError::DeliveryRoleDenied);
                let error = AwsError::from(error);
                let log = if expected_rejection {
                    locallycloud_core::observability::log_service_rejection
                } else {
                    locallycloud_core::observability::log_service_error
                };
                log(
                    "firehose",
                    operation,
                    &request.request_id,
                    cause.unwrap_or(&error.code),
                    error.http_status,
                );
                error
                    .with_request_id(request.request_id)
                    .render(AwsProtocol::Json11)
                    .into_response()
            }
        }
    }
}

enum Success {
    Json(Value),
    Ingestion {
        value: Value,
        stream: String,
        bytes: u64,
    },
    Empty,
}

impl Success {
    fn ingestion(value: Value, stream: String, bytes: Option<u64>) -> Self {
        match bytes {
            Some(bytes) => Self::Ingestion {
                value,
                stream,
                bytes,
            },
            None => Self::Json(value),
        }
    }

    #[cfg(test)]
    fn into_value(self) -> Value {
        match self {
            Self::Json(value) | Self::Ingestion { value, .. } => value,
            Self::Empty => Value::Null,
        }
    }
}

fn direct_put_billed_bytes(bytes: usize) -> u64 {
    const RECORD_BILLING_INCREMENT: usize = 5 * 1024;
    (bytes.div_ceil(RECORD_BILLING_INCREMENT).max(1) * RECORD_BILLING_INCREMENT) as u64
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct ListDeliveryStreamsRequest {
    limit: Option<i64>,
    delivery_stream_type: Option<String>,
    exclusive_start_delivery_stream_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct CreateDeliveryStreamRequest {
    delivery_stream_name: String,
    delivery_stream_type: Option<String>,
    extended_s3_destination_configuration: Option<ExtendedS3DestinationConfiguration>,
    iceberg_destination_configuration: Option<IcebergDestinationConfiguration>,
    kinesis_stream_source_configuration: Option<KinesisStreamSourceConfiguration>,
    delivery_stream_encryption_configuration_input: Option<EncryptionConfigurationInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct EncryptionConfigurationInput {
    key_type: String,
    #[serde(rename = "KeyARN")]
    key_arn: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct KinesisStreamSourceConfiguration {
    #[serde(rename = "KinesisStreamARN")]
    kinesis_stream_arn: String,
    #[serde(rename = "RoleARN")]
    role_arn: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct IcebergDestinationConfiguration {
    catalog_configuration: CatalogConfiguration,
    #[serde(rename = "RoleARN")]
    role_arn: String,
    #[serde(rename = "S3Configuration")]
    s3_configuration: IcebergS3Configuration,
    #[serde(default)]
    append_only: bool,
    #[serde(default)]
    destination_table_configuration_list: Vec<DestinationTableConfiguration>,
    #[serde(default)]
    processing_configuration: Option<routing::ProcessingConfiguration>,
    #[serde(default)]
    buffering_hints: Option<BufferingHints>,
    #[serde(default)]
    retry_options: Option<RetryOptions>,
    #[serde(default)]
    s3_backup_mode: Option<String>,
    #[serde(default)]
    cloud_watch_logging_options: Option<LoggingOptions>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct RetryOptions {
    duration_in_seconds: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct CatalogConfiguration {
    #[serde(rename = "CatalogARN")]
    catalog_arn: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct IcebergS3Configuration {
    #[serde(rename = "RoleARN")]
    role_arn: String,
    #[serde(rename = "BucketARN")]
    bucket_arn: String,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    error_output_prefix: Option<String>,
    #[serde(default)]
    cloud_watch_logging_options: Option<LoggingOptions>,
    #[serde(default)]
    compression_format: Option<String>,
    #[serde(default)]
    buffering_hints: Option<BufferingHints>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct DestinationTableConfiguration {
    destination_database_name: String,
    destination_table_name: String,
    #[serde(default)]
    unique_keys: Vec<String>,
    #[serde(default)]
    s3_error_output_prefix: Option<String>,
    #[serde(default)]
    partition_spec: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct ExtendedS3DestinationConfiguration {
    #[serde(rename = "RoleARN")]
    role_arn: String,
    #[serde(rename = "BucketARN")]
    bucket_arn: String,
    prefix: Option<String>,
    buffering_hints: Option<BufferingHints>,
    compression_format: Option<String>,
    dynamic_partitioning_configuration: Option<partitioning::Settings>,
    processing_configuration: Option<routing::ProcessingConfiguration>,
    error_output_prefix: Option<String>,
    encryption_configuration: Option<s3_encryption::S3EncryptionConfiguration>,
    cloud_watch_logging_options: Option<LoggingOptions>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct BufferingHints {
    #[serde(rename = "SizeInMBs")]
    size_in_m_bs: Option<i64>,
    interval_in_seconds: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct StreamNameRequest {
    delivery_stream_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct UpdateDestinationRequest {
    delivery_stream_name: String,
    current_delivery_stream_version_id: String,
    destination_id: String,
    iceberg_destination_update: Option<IcebergBufferingUpdate>,
    extended_s3_destination_update: Option<ExtendedS3Update>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ExtendedS3Update {
    prefix: Option<String>,
    encryption_configuration: Option<s3_encryption::S3EncryptionConfiguration>,
    #[serde(flatten)]
    unsupported_fields: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct IcebergBufferingUpdate {
    buffering_hints: Option<BufferingHints>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct PutRecordRequest {
    delivery_stream_name: String,
    record: RecordInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct PutRecordBatchRequest {
    delivery_stream_name: String,
    records: Vec<RecordInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct RecordInput {
    data: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct DeleteDeliveryStreamRequest {
    delivery_stream_name: String,
    // This option controls customer-managed KMS grants for stream encryption,
    // which the service doesn't create.
    #[serde(rename = "AllowForceDelete")]
    _allow_force_delete: Option<bool>,
}

impl DestinationConfig {
    fn extended_s3_hints(&self) -> (u32, u32) {
        self.s3_buffering_hints
            .as_ref()
            .map_or(LEGACY_EXTENDED_S3_HINTS, |hints| {
                BufferingHints::policy(Some(hints)).unwrap_or(LEGACY_EXTENDED_S3_HINTS)
            })
    }

    fn iceberg_targets(&self) -> Vec<iceberg::Target> {
        match &self.routing {
            Some(routing) => routing
                .tables
                .iter()
                .map(|table| iceberg::Target {
                    database: table.destination_database_name.clone(),
                    table: table.destination_table_name.clone(),
                    bucket: self.bucket.clone(),
                })
                .collect(),
            None => self.iceberg.clone().into_iter().collect(),
        }
    }

    fn extended_s3(
        config: ExtendedS3DestinationConfiguration,
        scope: &Scope,
    ) -> Result<Self, FirehoseError> {
        let (size_mib, interval_seconds) = BufferingHints::policy(config.buffering_hints.as_ref())?;
        if config
            .compression_format
            .as_deref()
            .unwrap_or("UNCOMPRESSED")
            != "UNCOMPRESSED"
        {
            return Err(unsupported("CompressionFormat must be UNCOMPRESSED"));
        }
        let prefix = validate_extended_s3_prefix(config.prefix.unwrap_or_default())?;
        let processors = routing::parse_processors(config.processing_configuration.as_ref(), true)?;
        let s3_partitioning = partitioning::Config::parse(
            &prefix,
            config.error_output_prefix.as_deref(),
            config.dynamic_partitioning_configuration.as_ref(),
            processors.query,
        )?;
        let bucket = validate_bucket_arn(&config.bucket_arn)?;
        validate_role_arn(&config.role_arn, &scope.account_id)?;
        let mut s3_kms_key = None;
        if let Some(encryption) = config.encryption_configuration {
            encryption.apply_to(scope, &mut s3_kms_key)?;
        }
        let logging = config.cloud_watch_logging_options;
        if let Some(options) = &logging {
            options.validate()?;
        }
        Ok(Self {
            s3_role_arn: config.role_arn.clone(),
            role_arn: config.role_arn,
            bucket_arn: config.bucket_arn,
            bucket,
            prefix,
            iceberg: None,
            routing: None,
            s3_partitioning,
            s3_append_delimiter: processors.append_delimiter,
            s3_error_output_prefix: config.error_output_prefix,
            s3_kms_key,
            s3_buffering_hints: Some(BufferingHints {
                size_in_m_bs: Some(i64::from(size_mib)),
                interval_in_seconds: Some(i64::from(interval_seconds)),
            }),
            iceberg_delivery: None,
            error_backup: None,
            logging,
        })
    }
}

fn validate_extended_s3_prefix(prefix: String) -> Result<String, FirehoseError> {
    if prefix.is_empty() {
        return Err(unsupported(
            "The automatic AWS UTC time Prefix is not supported; provide an explicit nonempty Prefix",
        ));
    }
    if prefix.len() > MAX_EXTENDED_S3_PREFIX_BYTES {
        return Err(FirehoseError::InvalidArgument(format!(
            "Prefix must contain 1-{MAX_EXTENDED_S3_PREFIX_BYTES} bytes"
        )));
    }
    Ok(prefix)
}

fn validate_iceberg_configuration(
    config: IcebergDestinationConfiguration,
    scope: &Scope,
) -> Result<DestinationConfig, FirehoseError> {
    let policy = IcebergDeliveryPolicy::parse(
        config.buffering_hints.as_ref(),
        config.retry_options.as_ref(),
    )?;
    if config.destination_table_configuration_list.is_empty()
        || config.destination_table_configuration_list.len() > 100
    {
        return Err(FirehoseError::InvalidArgument(
            "Iceberg requires between 1 and 100 destination table configurations".into(),
        ));
    }
    let mut destinations = std::collections::BTreeSet::new();
    for table in &config.destination_table_configuration_list {
        validate_iceberg_name(&table.destination_database_name, "DestinationDatabaseName")?;
        validate_iceberg_name(&table.destination_table_name, "DestinationTableName")?;
        if !destinations.insert((
            &table.destination_database_name,
            &table.destination_table_name,
        )) {
            return Err(FirehoseError::InvalidArgument(
                "Iceberg destination table configurations must be unique".into(),
            ));
        }
        if table.partition_spec.is_some() {
            return Err(unsupported("Iceberg partition spec is not supported"));
        }
        if table.unique_keys.len() > 100
            || table
                .unique_keys
                .iter()
                .any(|key| key.is_empty() || key.len() > 255)
        {
            return Err(FirehoseError::InvalidArgument(
                "UniqueKeys must contain nonempty names with at most 255 bytes".into(),
            ));
        }
        if table
            .unique_keys
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != table.unique_keys.len()
        {
            return Err(FirehoseError::InvalidArgument(
                "UniqueKeys must be unique".into(),
            ));
        }
    }
    for table in &config.destination_table_configuration_list {
        failure::backup_configuration(
            config.s3_backup_mode.as_deref(),
            table.s3_error_output_prefix.as_deref(),
            &config.s3_configuration,
        )?;
    }
    let table = config
        .destination_table_configuration_list
        .first()
        .ok_or(FirehoseError::Internal)?
        .clone();
    let routing = routing::RoutingConfiguration::parse(
        config.processing_configuration.as_ref(),
        config.append_only,
        config.destination_table_configuration_list.clone(),
    )?;
    if let Some(hints) = &config.s3_configuration.buffering_hints {
        hints.validate_iceberg_backup()?;
    }
    let error_backup = failure::backup_configuration(
        config.s3_backup_mode.as_deref(),
        table.s3_error_output_prefix.as_deref(),
        &config.s3_configuration,
    )?;
    let logging = config.cloud_watch_logging_options;
    if let Some(options) = &logging {
        options.validate()?;
    }
    let expected_catalog_arn =
        format!("arn:aws:glue:{}:{}:catalog", scope.region, scope.account_id);
    if config.catalog_configuration.catalog_arn != expected_catalog_arn {
        return Err(unsupported(
            "CatalogARN must identify the same-account, same-region Glue catalog",
        ));
    }
    validate_role_arn(&config.role_arn, &scope.account_id)?;
    validate_role_arn(&config.s3_configuration.role_arn, &scope.account_id)?;
    let bucket = validate_bucket_arn(&config.s3_configuration.bucket_arn)?;
    if config.s3_configuration.prefix.len() > 512 {
        return Err(FirehoseError::InvalidArgument(
            "S3Configuration.Prefix exceeds 512 bytes".into(),
        ));
    }
    Ok(DestinationConfig {
        role_arn: config.role_arn,
        s3_role_arn: config.s3_configuration.role_arn,
        bucket_arn: config.s3_configuration.bucket_arn,
        bucket: bucket.clone(),
        prefix: config.s3_configuration.prefix,
        iceberg_delivery: Some(policy),
        routing,
        s3_partitioning: None,
        s3_append_delimiter: false,
        s3_error_output_prefix: None,
        s3_kms_key: None,
        s3_buffering_hints: config.s3_configuration.buffering_hints,
        error_backup,
        logging,
        iceberg: Some(iceberg::Target {
            database: table.destination_database_name,
            table: table.destination_table_name,
            bucket,
        }),
    })
}

fn validate_iceberg_name(value: &str, field: &str) -> Result<(), FirehoseError> {
    if value.is_empty()
        || value.len() > 255
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_'))
    {
        return Err(FirehoseError::InvalidArgument(format!(
            "{field} must contain 1-255 alphanumeric, period, or underscore characters"
        )));
    }
    Ok(())
}

fn validate_content_type(headers: &HeaderMap) -> Result<(), FirehoseError> {
    let media_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .ok_or_else(|| FirehoseError::InvalidArgument("Content-Type is required".into()))?;
    if media_type.eq_ignore_ascii_case(CONTENT_TYPE) {
        Ok(())
    } else {
        Err(FirehoseError::InvalidArgument(
            "Content-Type must be application/x-amz-json-1.1".into(),
        ))
    }
}

fn operation(headers: &HeaderMap) -> Result<&str, FirehoseError> {
    headers
        .get("x-amz-target")
        .and_then(|value| value.to_str().ok())
        .and_then(|target| target.strip_prefix(TARGET_PREFIX))
        .and_then(|suffix| suffix.strip_prefix('.'))
        .filter(|operation| !operation.is_empty() && !operation.contains('.'))
        .ok_or(FirehoseError::UnknownOperation)
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, FirehoseError> {
    serde_json::from_slice(body)
        .map_err(|_| FirehoseError::Serialization("The request could not be deserialized".into()))
}

fn validate_stream_name(name: &str) -> Result<(), FirehoseError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(FirehoseError::InvalidArgument(
            "DeliveryStreamName must contain 1-64 alphanumeric, underscore, hyphen, or period characters"
                .into(),
        ));
    }
    Ok(())
}

fn validate_bucket_arn(arn: &str) -> Result<String, FirehoseError> {
    let bucket = arn
        .strip_prefix("arn:aws:s3:::")
        .filter(|bucket| !bucket.is_empty() && !bucket.contains('/'))
        .ok_or_else(|| FirehoseError::InvalidArgument("BucketARN is invalid".into()))?;
    Ok(bucket.to_owned())
}

fn validate_role_arn(arn: &str, account_id: &str) -> Result<(), FirehoseError> {
    let prefix = format!("arn:aws:iam::{account_id}:role/");
    if arn
        .strip_prefix(&prefix)
        .is_some_and(|role| !role.is_empty())
    {
        Ok(())
    } else {
        Err(FirehoseError::InvalidArgument(
            "RoleARN must reference a role in the request account".into(),
        ))
    }
}

fn now_epoch() -> Result<f64, FirehoseError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .map_err(|_| FirehoseError::Internal)
}

fn buffered_usage(stream: &DeliveryStream) -> (usize, usize) {
    let in_flight_records = stream.in_flight.as_ref().map_or(0, |value| value.records);
    let records = stream.pending.len() + stream.retained.len() + in_flight_records;
    (records, stream.buffered_bytes)
}

fn object_key(prefix: &str, stream_name: &str, token: Uuid) -> String {
    format!("{prefix}{stream_name}/{token}")
}

fn percent_encode(value: &str, preserve_slash: bool) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (preserve_slash && byte == b'/')
        {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn stream_not_found(scope: &Scope) -> FirehoseError {
    FirehoseError::ResourceNotFound(format!(
        "Firehose not found under account {}.",
        scope.account_id
    ))
}

fn delivery_exhausted(stream: &DeliveryStream) -> FirehoseError {
    FirehoseError::ServiceUnavailable(format!(
        "Delivery failed after {} attempts; {} records remain in memory and this stream no longer accepts records",
        stream.delivery_attempts,
        stream.retained.len() + stream.pending.len()
    ))
}

fn unsupported(message: &str) -> FirehoseError {
    FirehoseError::InvalidArgument(format!(
        "{message}; unsupported local Firehose configuration"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(operation: &str, body: Value) -> ServiceRequest {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE),
        );
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("{TARGET_PREFIX}.{operation}")).unwrap(),
        );
        ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers,
            body: Bytes::from(body.to_string()),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "request-1".into(),
        }
    }

    fn iceberg_configuration(table_name: &str) -> Value {
        json!({
            "DeliveryStreamName": "lake-events",
            "DeliveryStreamType": "DirectPut",
            "IcebergDestinationConfiguration": {
                "CatalogConfiguration": {
                    "CatalogARN": "arn:aws:glue:us-east-1:000000000000:catalog"
                },
                "RoleARN": "arn:aws:iam::000000000000:role/firehose",
                "S3Configuration": {
                    "BucketARN": "arn:aws:s3:::lake-errors",
                    "RoleARN": "arn:aws:iam::000000000000:role/firehose"
                },
                "AppendOnly": true,
                "DestinationTableConfigurationList": [{
                    "DestinationDatabaseName": "lake",
                    "DestinationTableName": table_name
                }]
            }
        })
    }

    #[tokio::test]
    async fn restart_replays_inflight_batch_and_commits_checkpoint() {
        let root = std::env::temp_dir().join(format!(
            "locallycloud-firehose-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let scope = Scope {
            account_id: "000000000000".into(),
            region: "us-east-1".into(),
        };
        let key = StreamKey::new(&scope, "events");
        let (handler, handle) = FirehoseHandler::with_state(Weak::new(), state.clone()).unwrap();
        let stream = DeliveryStream {
            source: Some(KinesisSource {
                arn: "arn:aws:kinesis:us-east-1:000000000000:stream/source".into(),
                name: "source".into(),
                role_arn: String::new(),
                checkpoint: Some("12".into()),
                fetched: Some("13".into()),
                checkpoints: BTreeMap::new(),
                fetched_shards: BTreeMap::new(),
                next_shard: 0,
                ready: true,
                failure: None,
                creation_timestamp: Some(1.0),
                stopped: false,
            }),
            generation: Uuid::new_v4(),
            version: initial_version(),
            created_at: 1.0,
            destination: DestinationConfig {
                role_arn: String::new(),
                s3_role_arn: String::new(),
                bucket_arn: String::new(),
                bucket: "output".into(),
                prefix: "events/".into(),
                iceberg: None,
                routing: None,
                s3_partitioning: None,
                s3_append_delimiter: false,
                s3_error_output_prefix: None,
                s3_kms_key: None,
                s3_buffering_hints: None,
                iceberg_delivery: None,
                error_backup: None,
                logging: None,
            },
            role_caller: None,
            pending: VecDeque::new(),
            retained: VecDeque::new(),
            buffered_bytes: 0,
            retry_token: None,
            batch_s3_prefix: None,
            batch_s3_key: None,
            in_flight: None,
            delivery_attempts: 0,
            primary_attempt_ended_ms: None,
            retry_at: None,
            pending_since: None,
            retry_started: None,
            terminal_failure: false,
            phase: DeliveryPhase::Primary,
            backup_attempts: 0,
            backup_retry_started: None,
            backed_up_records: 0,
            primary_failure: FailureCode::InternalError,
            encryption: None,
        };
        handler.inner.persist_create(&key, &stream).unwrap();
        handler
            .inner
            .persist_append(&key, &stream, &[b"record".to_vec().into()])
            .unwrap();
        handler
            .inner
            .lock_streams()
            .unwrap()
            .insert(key.clone(), stream);
        handler
            .inner
            .lock_streams()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .pending
            .push_back(b"record".to_vec().into());
        handler
            .inner
            .lock_streams()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .buffered_bytes += b"record".len();
        let first = handler.inner.take_batches().pop().unwrap();
        assert_eq!(first.records, [b"record".to_vec()]);
        let token = first.token;
        let first_key = first.s3_object_key();
        assert_eq!(first_key.split('/').count(), 6);
        assert!(first_key.starts_with("events/"));
        assert!(first_key.contains("/events-1-"));
        assert!(first_key.ends_with(&token.to_string()));
        {
            let mut streams = handler.inner.lock_streams().unwrap();
            let stream = streams.get_mut(&key).unwrap();
            stream.in_flight = None;
            stream.retry_token = Some(token);
            stream
                .retained
                .extend(first.records.iter().cloned().map(BufferedRecord::from));
        }
        let reclaimed = handler.inner.take_batches().pop().unwrap();
        assert_eq!(reclaimed.token, token);
        assert_eq!(reclaimed.records, first.records);
        assert_eq!(reclaimed.s3_object_key(), first_key);
        {
            // Simulate the stored metadata of a batch claimed before full keys were journaled.
            let mut streams = handler.inner.lock_streams().unwrap();
            let stream = streams.get_mut(&key).unwrap();
            stream.batch_s3_prefix = Some("events/".into());
            stream.batch_s3_key = None;
            handler.inner.persist_create(&key, stream).unwrap();
        }
        drop(reclaimed);
        drop(first);
        drop(handler);
        drop(handle);

        let (handler, handle) = FirehoseHandler::with_state(Weak::new(), state.clone()).unwrap();
        let replay = handler.inner.take_batches().pop().unwrap();
        assert_eq!(replay.token, token);
        assert_eq!(replay.records, [b"record".to_vec()]);
        assert_eq!(replay.s3_object_key(), format!("events/events/{token}"));
        handler.inner.complete_batch(replay, true);
        drop(handler);
        drop(handle);

        let (handler, handle) = FirehoseHandler::with_state(Weak::new(), state).unwrap();
        let streams = handler.inner.lock_streams().unwrap();
        let restored = streams.get(&key).unwrap();
        assert!(restored.pending.is_empty() && restored.retained.is_empty());
        assert_eq!(
            restored
                .source
                .as_ref()
                .unwrap()
                .checkpoints
                .get("shardId-000000000000")
                .map(String::as_str),
            Some("13")
        );
        drop(streams);
        drop(handler);
        drop(handle);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn iceberg_rejects_before_create_when_dependencies_unavailable() {
        let (handler, _) = FirehoseHandler::new(Weak::new());
        let result = handler
            .process(&request(
                "CreateDeliveryStream",
                iceberg_configuration("events"),
            ))
            .await;
        assert!(
            matches!(result, Err(FirehoseError::InvalidArgument(message)) if message.contains("unavailable"))
        );
        assert!(handler.inner.lock_streams().unwrap().is_empty());
    }

    #[tokio::test]
    async fn iceberg_rejects_bad_table_name_before_activation() {
        let (handler, _) = FirehoseHandler::new(Weak::new());
        let result = handler
            .process(&request(
                "CreateDeliveryStream",
                iceberg_configuration("events;DROP"),
            ))
            .await;
        assert!(matches!(
            result,
            Err(FirehoseError::InvalidArgument(message))
                if message.contains("DestinationTableName")
        ));
        assert!(handler.inner.lock_streams().unwrap().is_empty());
    }

    #[tokio::test]
    async fn iceberg_public_handler_rejects_without_dependencies() {
        let (handler, _) = FirehoseHandler::new(Weak::new());
        let response = handler
            .handle(request(
                "CreateDeliveryStream",
                iceberg_configuration("events"),
            ))
            .await;
        assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert!(body["__type"]
            .as_str()
            .unwrap()
            .contains("InvalidArgumentException"));
        assert!(handler.inner.lock_streams().unwrap().is_empty());
    }

    #[tokio::test]
    async fn expired_direct_s3_batch_does_not_block_later_records_after_restart() {
        let root = std::env::temp_dir().join(format!("firehose-expiry-{}", Uuid::new_v4()));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let (handler, handle) = FirehoseHandler::with_state(Weak::new(), state.clone()).unwrap();
        handler
            .process(&request(
                "CreateDeliveryStream",
                json!({
                    "DeliveryStreamName": "events",
                    "ExtendedS3DestinationConfiguration": {
                        "BucketARN": "arn:aws:s3:::events",
                        "RoleARN": "arn:aws:iam::000000000000:role/firehose",
                        "Prefix": "raw/",
                        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60}
                    }
                }),
            ))
            .await
            .unwrap();
        let key = StreamKey::new(
            &Scope {
                account_id: "000000000000".into(),
                region: "us-east-1".into(),
            },
            "events",
        );
        {
            let mut streams = handler.inner.lock_streams().unwrap();
            let stream = streams.get_mut(&key).unwrap();
            handler
                .inner
                .append_pending(&key, stream, vec![b"first".to_vec()])
                .unwrap();
        }
        let now = Instant::now() + Duration::from_secs(60);
        let first = handler.inner.take_batches_at(now).pop().unwrap();
        let token = first.token;
        handler.inner.complete_batch_at(first, false, now);
        {
            let mut streams = handler.inner.lock_streams().unwrap();
            let stream = streams.get_mut(&key).unwrap();
            assert!(stream.retry_started.is_some());
            // Simulate the durable format written by the older, attempt-limited worker.
            stream.delivery_attempts = MAX_DELIVERY_ATTEMPTS;
            stream.terminal_failure = true;
            stream.retry_started = None;
            stream.retry_at = None;
            handler
                .inner
                .append_pending(&key, stream, vec![b"later".to_vec()])
                .unwrap();
        }
        drop(handler);
        drop(handle);

        let (handler, handle) = FirehoseHandler::with_state(Weak::new(), state.clone()).unwrap();
        let retry_at = Instant::now();
        let retry = handler.inner.take_batches_at(retry_at).pop().unwrap();
        assert_eq!(retry.token, token);
        assert_eq!(retry.records, [b"first".to_vec()]);
        handler.inner.complete_batch_at(retry, false, retry_at);
        let almost_expired = retry_at + Duration::from_secs(23 * 60 * 60);
        let retry = handler.inner.take_batches_at(almost_expired).pop().unwrap();
        assert_eq!(retry.records, [b"first".to_vec()]);
        handler
            .inner
            .complete_batch_at(retry, false, almost_expired);
        // AWS bounds retries for DirectPut S3 delivery to 24 hours.
        // https://docs.aws.amazon.com/firehose/latest/dev/retry.html
        let expired = retry_at + Duration::from_secs(24 * 60 * 60 + 1);
        assert!(handler.inner.take_batches_at(expired).is_empty());
        drop(handler);
        drop(handle);

        let (handler, handle) = FirehoseHandler::with_state(Weak::new(), state.clone()).unwrap();
        let next = handler.inner.take_batches_at(expired).pop().unwrap();
        assert_ne!(next.token, token);
        assert_eq!(next.records, [b"later".to_vec()]);
        handler.inner.complete_batch_at(next, true, expired);
        handler
            .process(&request(
                "DeleteDeliveryStream",
                json!({"DeliveryStreamName": "events"}),
            ))
            .await
            .unwrap();
        drop(handler);
        drop(handle);
        drop(state);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn terminal_delivery_does_not_block_stream_deletion() {
        let (handler, _) = FirehoseHandler::new(Weak::new());
        let scope = Scope {
            account_id: "000000000000".into(),
            region: "us-east-1".into(),
        };
        let key = StreamKey::new(&scope, "events");
        handler.inner.lock_streams().unwrap().insert(
            key.clone(),
            DeliveryStream {
                source: None,
                generation: Uuid::new_v4(),
                version: initial_version(),
                created_at: 0.0,
                role_caller: None,
                destination: DestinationConfig {
                    role_arn: String::new(),
                    s3_role_arn: String::new(),
                    bucket_arn: String::new(),
                    bucket: "events".into(),
                    prefix: String::new(),
                    iceberg: None,
                    routing: None,
                    s3_partitioning: None,
                    s3_append_delimiter: false,
                    s3_error_output_prefix: None,
                    s3_kms_key: None,
                    s3_buffering_hints: None,
                    iceberg_delivery: None,
                    error_backup: None,
                    logging: None,
                },
                pending: VecDeque::from([b"later".to_vec().into()]),
                retained: VecDeque::from([b"failed".to_vec().into()]),
                buffered_bytes: b"later".len() + b"failed".len(),
                retry_token: None,
                batch_s3_prefix: None,
                batch_s3_key: None,
                in_flight: None,
                delivery_attempts: MAX_DELIVERY_ATTEMPTS,
                primary_attempt_ended_ms: None,
                retry_at: None,
                pending_since: None,
                retry_started: None,
                terminal_failure: true,
                phase: DeliveryPhase::Primary,
                backup_attempts: 0,
                backup_retry_started: None,
                backed_up_records: 0,
                primary_failure: FailureCode::InternalError,
                encryption: None,
            },
        );
        let deleted = handler
            .process(&request(
                "DeleteDeliveryStream",
                json!({"DeliveryStreamName":"events"}),
            ))
            .await
            .unwrap();
        assert!(matches!(deleted, Success::Empty));
        assert!(!handler.inner.lock_streams().unwrap().contains_key(&key));
    }

    #[test]
    fn successful_retry_unblocks_later_batch_in_order() {
        let (handler, _) = FirehoseHandler::new(Weak::new());
        let scope = Scope {
            account_id: "000000000000".into(),
            region: "us-east-1".into(),
        };
        let key = StreamKey::new(&scope, "events");
        handler.inner.lock_streams().unwrap().insert(
            key.clone(),
            DeliveryStream {
                source: None,
                generation: Uuid::new_v4(),
                version: initial_version(),
                created_at: 0.0,
                role_caller: None,
                destination: DestinationConfig {
                    role_arn: String::new(),
                    s3_role_arn: String::new(),
                    bucket_arn: String::new(),
                    bucket: "events".into(),
                    prefix: String::new(),
                    iceberg: None,
                    routing: None,
                    s3_partitioning: None,
                    s3_append_delimiter: false,
                    s3_error_output_prefix: None,
                    s3_kms_key: None,
                    s3_buffering_hints: None,
                    iceberg_delivery: None,
                    error_backup: None,
                    logging: None,
                },
                pending: VecDeque::from([b"first".to_vec().into()]),
                retained: VecDeque::new(),
                buffered_bytes: b"first".len(),
                retry_token: None,
                batch_s3_prefix: None,
                batch_s3_key: None,
                in_flight: None,
                delivery_attempts: 0,
                primary_attempt_ended_ms: None,
                retry_at: None,
                pending_since: None,
                retry_started: None,
                terminal_failure: false,
                phase: DeliveryPhase::Primary,
                backup_attempts: 0,
                backup_retry_started: None,
                backed_up_records: 0,
                primary_failure: FailureCode::InternalError,
                encryption: None,
            },
        );
        let first = handler.inner.take_batches().pop().unwrap();
        handler.inner.complete_batch(first, false);
        {
            let mut streams = handler.inner.lock_streams().unwrap();
            let stream = streams.get_mut(&key).unwrap();
            stream.pending.push_back(b"second".to_vec().into());
            stream.buffered_bytes += b"second".len();
            stream.retry_at = Some(Instant::now());
        }
        let retry = handler.inner.take_batches().pop().unwrap();
        assert_eq!(retry.records, [b"first".to_vec()]);
        handler.inner.complete_batch(retry, true);
        let next = handler.inner.take_batches().pop().unwrap();
        assert_eq!(next.records, [b"second".to_vec()]);
    }

    #[tokio::test]
    async fn extended_s3_stream_remains_describable() {
        let (handler, _) = FirehoseHandler::new(Weak::new());
        let create = json!({
            "DeliveryStreamName": "s3-events",
            "DeliveryStreamType": "DirectPut",
            "ExtendedS3DestinationConfiguration": {
                "RoleARN": "arn:aws:iam::000000000000:role/firehose",
                "BucketARN": "arn:aws:s3:::events",
                "Prefix": "delivery/",
                "BufferingHints": {"SizeInMBs": 64, "IntervalInSeconds": 60},
                "CompressionFormat": "UNCOMPRESSED"
            }
        });
        let mut create = create;
        create.as_object_mut().unwrap().remove("DeliveryStreamType");
        for hints in [
            None,
            Some(json!({})),
            Some(json!({"SizeInMBs": 5, "IntervalInSeconds": 300})),
        ] {
            let mut omitted = create.clone();
            let destination = omitted["ExtendedS3DestinationConfiguration"]
                .as_object_mut()
                .unwrap();
            destination.remove("CompressionFormat");
            match hints {
                Some(hints) => {
                    destination.insert("BufferingHints".into(), hints);
                }
                None => {
                    destination.remove("BufferingHints");
                }
            }
            handler
                .process(&request("CreateDeliveryStream", omitted))
                .await
                .unwrap();
            let stream_name = json!({"DeliveryStreamName": "s3-events"});
            let description = handler
                .process(&request("DescribeDeliveryStream", stream_name.clone()))
                .await
                .unwrap()
                .into_value();
            let destination = &description["DeliveryStreamDescription"]["Destinations"][0]
                ["ExtendedS3DestinationDescription"];
            assert_eq!(
                destination["BufferingHints"],
                json!({"SizeInMBs": 5, "IntervalInSeconds": 300})
            );
            handler
                .process(&request("DeleteDeliveryStream", stream_name))
                .await
                .unwrap();
        }
        for field in ["SizeInMBs", "IntervalInSeconds"] {
            let mut partial = create.clone();
            partial["ExtendedS3DestinationConfiguration"]["BufferingHints"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(
                matches!(handler.process(&request("CreateDeliveryStream", partial)).await,
                Err(FirehoseError::InvalidArgument(message)) if message.contains("requires both"))
            );
        }
        for prefix in [None, Some(json!(""))] {
            let mut omitted = create.clone();
            let destination = omitted["ExtendedS3DestinationConfiguration"]
                .as_object_mut()
                .unwrap();
            match prefix {
                Some(prefix) => {
                    destination.insert("Prefix".into(), prefix);
                }
                None => {
                    destination.remove("Prefix");
                }
            }
            assert!(
                matches!(handler.process(&request("CreateDeliveryStream", omitted)).await,
                Err(FirehoseError::InvalidArgument(message)) if message.contains("automatic AWS UTC time Prefix"))
            );
        }
        assert_eq!(
            handler
                .process(&request("ListDeliveryStreams", json!({})))
                .await
                .unwrap()
                .into_value(),
            json!({"DeliveryStreamNames": [], "HasMoreDeliveryStreams": false})
        );
        assert!(handler.inner.lock_streams().unwrap().is_empty());
        create["ExtendedS3DestinationConfiguration"]
            .as_object_mut()
            .unwrap()
            .remove("CompressionFormat");
        assert!(handler
            .process(&request("CreateDeliveryStream", create))
            .await
            .is_ok());
        let description = handler
            .process(&request(
                "DescribeDeliveryStream",
                json!({"DeliveryStreamName": "s3-events"}),
            ))
            .await
            .unwrap_or_else(|_| panic!("S3 stream should be present"))
            .into_value();
        assert_eq!(
            description["DeliveryStreamDescription"]["Destinations"][0]
                ["ExtendedS3DestinationDescription"]["BucketARN"],
            "arn:aws:s3:::events"
        );
        assert_eq!(
            description["DeliveryStreamDescription"]["Destinations"][0]
                ["ExtendedS3DestinationDescription"]["BufferingHints"],
            json!({"SizeInMBs": 64, "IntervalInSeconds": 60})
        );
        assert!(description["DeliveryStreamDescription"]["Destinations"][0]
            .get("IcebergDestinationDescription")
            .is_none());
        for (name, account, region) in [
            ("z-events", "000000000000", "us-east-1"),
            ("a-events", "000000000000", "us-east-1"),
            ("other-account", "111111111111", "us-east-1"),
            ("other-region", "000000000000", "eu-west-1"),
        ] {
            let mut create = request(
                "CreateDeliveryStream",
                json!({"DeliveryStreamName":name,"ExtendedS3DestinationConfiguration":{
                "RoleARN":format!("arn:aws:iam::{account}:role/firehose"),"BucketARN":"arn:aws:s3:::events","Prefix":"delivery/","BufferingHints":{"SizeInMBs":1,"IntervalInSeconds":60}}}),
            );
            create.account_id = account.into();
            create.region = region.into();
            handler.process(&create).await.unwrap();
        }
        assert_eq!(
            handler
                .process(&request("ListDeliveryStreams", json!({"Limit":2})))
                .await
                .unwrap()
                .into_value(),
            json!({"DeliveryStreamNames":["a-events","s3-events"],"HasMoreDeliveryStreams":true})
        );
        assert_eq!(handler.process(&request("ListDeliveryStreams", json!({"Limit":2,"ExclusiveStartDeliveryStreamName":"s3-events","DeliveryStreamType":"DirectPut"}))).await.unwrap().into_value(),
            json!({"DeliveryStreamNames":["z-events"],"HasMoreDeliveryStreams":false}));
        assert_eq!(
            handler
                .process(&request(
                    "ListDeliveryStreams",
                    json!({"DeliveryStreamType":"KinesisStreamAsSource"})
                ))
                .await
                .unwrap()
                .into_value(),
            json!({"DeliveryStreamNames":[],"HasMoreDeliveryStreams":false})
        );
        for body in [
            json!({"Limit":0}),
            json!({"Limit":10001}),
            json!({"Limit":-1}),
            json!({"ExclusiveStartDeliveryStreamName":"bad name"}),
            json!({"DeliveryStreamType":"wrong"}),
        ] {
            assert!(matches!(
                handler.process(&request("ListDeliveryStreams", body)).await,
                Err(FirehoseError::InvalidArgument(_))
            ));
        }
    }
}
