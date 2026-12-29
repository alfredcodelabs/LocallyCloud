//! Explicit failure legs: S3 backup acknowledgement is distinct from an Iceberg commit.
use super::*;
use locallycloud_core::integration::correlation::CorrelationContext;
use locallycloud_core::integration::identity::CallerIdentity;
use locallycloud_core::integration::logs::{
    LogScope, ProducerContext, ProducerLogEvent, StreamRef,
};
use locallycloud_core::integration::metrics::{
    EmitOutcome, MetricObservation, MetricOrigin, MetricUnit,
};

const FIREHOSE_METRICS_NAMESPACE: &str = "AWS/Firehose";
const ICEBERG_FAILED_ROW_COUNT: &str = "DeliveryToIceberg.FailedRowCount";
const DELIVERY_STREAM_DIMENSION: &str = "DeliveryStreamName";
const STANDARD_METRIC_RESOLUTION_SECONDS: u16 = 60;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum DeliveryPhase {
    #[default]
    Primary,
    Backup,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(super) enum FailureCode {
    #[default]
    InternalError,
    KinesisAccessDenied,
    RegistryUnavailable,
    DispatcherUnavailable,
    InvalidS3Uri,
    S3Timeout,
    S3NotAcknowledged,
    #[serde(rename = "MetadataExtraction.Failed")]
    MetadataExtractionFailed,
    #[serde(rename = "Iceberg.MalformedFieldWithinRecord")]
    MalformedIcebergField,
    #[serde(rename = "Iceberg.NoSuchTable")]
    NoSuchTable,
    #[serde(rename = "Glue.AccessDenied")]
    GlueAccessDenied,
    #[serde(rename = "S3.AccessDenied")]
    S3AccessDenied,
    S3KmsDisabled,
    S3KmsInvalidState,
    S3KmsNotFound,
}

impl FailureCode {
    pub(super) fn backup_immediately(self) -> bool {
        // The routing journal has confirmed delivery of every valid group.
        matches!(self, Self::MalformedIcebergField)
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::InternalError
            | Self::KinesisAccessDenied
            | Self::RegistryUnavailable
            | Self::DispatcherUnavailable
            | Self::InvalidS3Uri
            | Self::S3Timeout
            | Self::S3NotAcknowledged => "InternalError",
            Self::MetadataExtractionFailed => "MetadataExtraction.Failed",
            Self::MalformedIcebergField => "Iceberg.MalformedFieldWithinRecord",
            Self::NoSuchTable => "Iceberg.NoSuchTable",
            Self::GlueAccessDenied => "Glue.AccessDenied",
            Self::S3AccessDenied => "S3.AccessDenied",
            Self::S3KmsDisabled => "S3.KMS.DisabledException",
            Self::S3KmsInvalidState => "S3.KMS.KMSInvalidStateException",
            Self::S3KmsNotFound => "S3.KMS.NotFoundException",
        }
    }

    pub fn diagnostic(self) -> (&'static str, u16) {
        match self {
            Self::RegistryUnavailable => ("registry_unavailable", 500),
            Self::DispatcherUnavailable => ("dispatcher_unavailable", 500),
            Self::InvalidS3Uri => ("s3_uri_invalid", 500),
            Self::S3Timeout => ("s3_dispatch_timeout", 504),
            Self::S3NotAcknowledged => ("s3_write_not_acknowledged", 503),
            Self::KinesisAccessDenied => ("kinesis_access_denied", 403),
            Self::GlueAccessDenied | Self::S3AccessDenied => (self.code(), 403),
            Self::MetadataExtractionFailed
            | Self::MalformedIcebergField
            | Self::NoSuchTable
            | Self::S3KmsDisabled
            | Self::S3KmsInvalidState
            | Self::S3KmsNotFound => (self.code(), 400),
            Self::InternalError => ("delivery_internal_failure", 500),
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::InternalError
            | Self::KinesisAccessDenied
            | Self::RegistryUnavailable
            | Self::DispatcherUnavailable
            | Self::InvalidS3Uri
            | Self::S3Timeout
            | Self::S3NotAcknowledged => {
                "Local Iceberg delivery failed after the configured retry duration"
            }
            Self::MetadataExtractionFailed => {
                "Metadata extraction did not produce one valid Iceberg route for each record"
            }
            Self::MalformedIcebergField => {
                "Firehose is unable to convert column data in your record to the column type specified within the schema."
            }
            Self::NoSuchTable => "The configured Iceberg destination table does not exist",
            Self::GlueAccessDenied => "Access to the configured Glue catalog was denied",
            Self::S3AccessDenied => "Access to the configured S3 destination was denied",
            Self::S3KmsDisabled => "The configured S3 encryption key is disabled",
            Self::S3KmsInvalidState => "The configured S3 encryption key cannot be used",
            Self::S3KmsNotFound => "The configured S3 encryption key does not exist",
        }
    }
}

impl From<iceberg::Error> for FailureCode {
    fn from(error: iceberg::Error) -> Self {
        match error {
            iceberg::Error::NoSuchTable => Self::NoSuchTable,
            iceberg::Error::GlueAccessDenied => Self::GlueAccessDenied,
            iceberg::Error::S3AccessDenied => Self::S3AccessDenied,
            iceberg::Error::Unsupported
            | iceberg::Error::MalformedField
            | iceberg::Error::RejectedRows(_)
            | iceberg::Error::SchemaFieldCount(_)
            | iceberg::Error::CommitConflict
            | iceberg::Error::Transient => Self::InternalError,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct LoggingOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_group_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_stream_name: Option<String>,
}

impl LoggingOptions {
    pub fn validate(&self) -> Result<(), FirehoseError> {
        if self.enabled
            && (self.log_group_name.as_deref().is_none_or(str::is_empty)
                || self.log_stream_name.as_deref().is_none_or(str::is_empty))
        {
            return Err(FirehoseError::InvalidArgument(
                "Enabled CloudWatchLoggingOptions requires LogGroupName and LogStreamName".into(),
            ));
        }
        if self.log_group_name.as_ref().is_some_and(|name| {
            name.len() > 512
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_/#".contains(&b))
        }) || self
            .log_stream_name
            .as_ref()
            .is_some_and(|name| name.len() > 512 || name.contains([':', '*']))
        {
            return Err(FirehoseError::InvalidArgument(
                "CloudWatchLoggingOptions contains an invalid log name".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct ErrorBackup {
    pub prefix: String,
    pub global_prefix: Option<String>,
    pub table_prefix: Option<String>,
    pub logging: Option<LoggingOptions>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FailedRecord {
    raw_data: String,
    error_code: &'static str,
    error_message: &'static str,
    attempts_made: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    arrival_timestamp: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt_ending_timestamp: Option<u64>,
}

const MAX_TABLE_ERROR_PREFIX_BYTES: usize = 1024;

pub(super) fn backup_configuration(
    mode: Option<&str>,
    table_prefix: Option<&str>,
    config: &IcebergS3Configuration,
) -> Result<Option<ErrorBackup>, FirehoseError> {
    if config
        .compression_format
        .as_deref()
        .is_some_and(|v| v != "UNCOMPRESSED")
    {
        return Err(unsupported("Iceberg S3 backup only supports UNCOMPRESSED"));
    }
    if let Some(options) = &config.cloud_watch_logging_options {
        options.validate()?;
    }
    let global_prefix = config.error_output_prefix.as_deref();
    match mode {
        None if table_prefix.is_none()
            && global_prefix.is_none()
            && config.cloud_watch_logging_options.as_ref().is_none_or(|options| !options.enabled) =>
        {
            Ok(None)
        }
        Some("FailedDataOnly") => {
            if table_prefix.is_some_and(|prefix| prefix.len() > MAX_TABLE_ERROR_PREFIX_BYTES) {
                return Err(FirehoseError::InvalidArgument(format!(
                    "S3ErrorOutputPrefix must contain at most {MAX_TABLE_ERROR_PREFIX_BYTES} bytes"
                )));
            }
            let prefix = table_prefix.or(global_prefix).ok_or_else(|| {
                unsupported("FailedDataOnly requires ErrorOutputPrefix or S3ErrorOutputPrefix")
            })?;
            if [table_prefix, global_prefix].into_iter().flatten().any(|prefix| {
                prefix.is_empty()
                    || prefix.starts_with('/')
                    || prefix.contains(['\0', '\\', '%'])
                    || prefix.split('/').any(|part| part == "..")
            }) {
                return Err(unsupported("S3 error output prefix must identify a safe object path"));
            }
            if table_prefix.is_some_and(|prefix| prefix.contains("!{")) {
                return Err(unsupported("S3ErrorOutputPrefix requires a literal prefix"));
            }
            if let Some(template) = global_prefix {
                partitioning::validate_error_prefix(template)?;
            }
            Ok(Some(ErrorBackup {
                prefix: prefix.into(),
                global_prefix: config.error_output_prefix.clone(),
                table_prefix: table_prefix.map(str::to_owned),
                logging: config.cloud_watch_logging_options.clone(),
            }))
        },
        _ => Err(unsupported("Iceberg error backup requires explicit S3BackupMode=FailedDataOnly; AllData is not supported")),
    }
}

pub(super) fn backoff(attempt: u32, maximum: Duration) -> Duration {
    Duration::from_secs(
        1_u64
            .checked_shl(attempt.saturating_sub(1))
            .unwrap_or(u64::MAX),
    )
    .min(maximum)
}

impl DeliveryStream {
    pub(super) fn reset_batch(&mut self) {
        self.phase = DeliveryPhase::Primary;
        self.primary_failure = FailureCode::InternalError;
        self.backup_attempts = 0;
        self.delivery_attempts = 0;
        self.primary_attempt_ended_ms = None;
        self.retry_started = None;
        self.backup_retry_started = None;
        self.retry_at = None;
        self.retry_token = None;
        self.batch_s3_prefix = None;
        self.batch_s3_key = None;
    }

    pub(super) fn exhaust_primary_at(&mut self, now: Instant, buffered_bytes: usize) {
        self.phase = if self.destination.error_backup.is_some() {
            DeliveryPhase::Backup
        } else {
            DeliveryPhase::Primary
        };
        self.terminal_failure = self.destination.error_backup.is_none();
        self.backup_attempts = 0;
        if self.phase == DeliveryPhase::Backup {
            self.start_backup_retry_window(now);
        }
        self.retry_at = self
            .destination
            .s3_buffering_hints
            .as_ref()
            .filter(|_| {
                self.phase == DeliveryPhase::Backup && !self.primary_failure.backup_immediately()
            })
            .and_then(|hints| {
                let size = hints.size_in_m_bs.unwrap_or(5) as usize * 1024 * 1024;
                let seconds = hints.interval_in_seconds.unwrap_or(300) as u64;
                (buffered_bytes < size && seconds > 0).then(|| {
                    now + Duration::from_secs(seconds).min(self.backup_retry_remaining(now))
                })
            });
    }
}

// Only an explicit evaluator denial identifies a service access failure.
pub(super) fn role_failure(error: AuthorizationError, denied: FailureCode) -> FailureCode {
    match error {
        AuthorizationError::Denied => denied,
        AuthorizationError::Unavailable
        | AuthorizationError::InvalidRequest
        | AuthorizationError::Internal => FailureCode::InternalError,
    }
}

impl Inner {
    pub(super) fn emit_failed_row_count(&self, batch: &Batch, rows: usize, now: Instant) {
        if batch.destination.iceberg.is_none() {
            return;
        }
        let Some(sink) = self
            .registry
            .upgrade()
            .and_then(|registry| registry.metric_sink(&ServiceName::new("monitoring")))
        else {
            return;
        };
        let Ok(completed) = StartedAt::at(now) else {
            return;
        };
        let Ok(timestamp_ms) = i64::try_from(completed.unix_ms) else {
            return;
        };
        let correlation_id = batch.token.to_string();
        let outcome = sink.try_emit(vec![MetricObservation {
            account_id: batch.key.scope.account_id.clone(),
            region: batch.key.scope.region.clone(),
            namespace: FIREHOSE_METRICS_NAMESPACE.into(),
            metric_name: ICEBERG_FAILED_ROW_COUNT.into(),
            dimensions: BTreeMap::from([(
                DELIVERY_STREAM_DIMENSION.into(),
                batch.key.name.clone(),
            )]),
            timestamp_ms,
            value: rows as f64,
            unit: Some(MetricUnit::Count),
            storage_resolution: STANDARD_METRIC_RESOLUTION_SECONDS,
            origin: MetricOrigin::AwsService,
            correlation_id: correlation_id.clone(),
        }]);
        if outcome != EmitOutcome::Accepted {
            locallycloud_core::observability::log_service_error(
                "firehose",
                Some("FailedRowCount"),
                &correlation_id,
                "metric_sink_rejected",
                503,
            );
        }
    }

    pub(super) fn authorize_backup(
        &self,
        batch: &Batch,
        caller: &RequestIdentity,
    ) -> Result<(), FailureCode> {
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|r| r.authorization_evaluator(&ServiceName::new("iam")))
            .ok_or(FailureCode::InternalError)?;
        evaluator
            .authorize_service_role_trust(ServiceRoleAuthorizationRequest {
                execution_region: Some(batch.key.scope.region.clone()),
                delegated_caller: None,
                caller_context: Default::default(),
                source_arn: None,
                caller: caller.clone(),
                role_arn: batch.destination.s3_role_arn.clone(),
                service_principal: FIREHOSE_SERVICE_PRINCIPAL.into(),
                action: "s3:PutObject".into(),
                resource: batch.destination.bucket_arn.clone(),
            })
            .map_err(|error| role_failure(error, FailureCode::S3AccessDenied))
    }

    pub(super) async fn deliver_error_backup(
        self: &Arc<Self>,
        batch: &Batch,
    ) -> Result<usize, FailureCode> {
        if batch.destination.error_backup.is_none() {
            return Err(FailureCode::InternalError);
        }
        let groups = self.backup_groups(batch).await?;
        let mut backed_up = 0;
        for (template, rows) in groups {
            if rows.is_empty() {
                continue;
            }
            let indices: Vec<_> = rows.iter().map(|(index, _)| *index).collect();
            let prefix = partitioning::render_backup_prefix(&template, batch, &indices)?;
            let mut body = Vec::new();
            let row_count = rows.len();
            for (index, failure) in rows {
                let record = batch.records.get(index).ok_or(FailureCode::InternalError)?;
                let envelope = FailedRecord {
                    raw_data: base64::engine::general_purpose::STANDARD.encode(record),
                    error_code: failure.code(),
                    error_message: failure.message(),
                    attempts_made: batch.delivery_attempts,
                    arrival_timestamp: batch.record_arrivals.get(index).copied().flatten(),
                    attempt_ending_timestamp: batch.primary_attempt_ended_ms,
                };
                serde_json::to_writer(&mut body, &envelope)
                    .map_err(|_| FailureCode::InternalError)?;
                body.push(b'\n');
            }
            let token = if batch.destination.routing.is_some() {
                // Different templates can render to the same prefix.
                routing::prefix_token(batch.token, &template)
            } else {
                batch.token
            };
            let key = object_key(&prefix, &batch.key.name, token);
            self.put_s3(batch, &key, Bytes::from(body)).await?;
            backed_up += row_count;
        }
        Ok(backed_up)
    }

    pub(super) async fn log_delivery_error(&self, batch: &Batch, failure: FailureCode) {
        // FailedDataOnly routes both failure legs to DestinationDelivery.
        let options = batch.destination.logging.as_ref();
        let message = match (batch.phase, batch.destination.iceberg.is_some()) {
            (DeliveryPhase::Primary, true) => "Local Iceberg delivery failed; the batch remains owned until delivery or backup acknowledgement",
            (DeliveryPhase::Primary, false) => "Local S3 delivery failed; the batch remains available for delivery retries",
            (DeliveryPhase::Backup, _) => "Local S3 error backup failed; the batch remains retained",
        };
        let Some(options) = options.filter(|o| o.enabled) else {
            return;
        };
        let (Some(group), Some(stream)) = (&options.log_group_name, &options.log_stream_name)
        else {
            return;
        };
        let Some(sink) = self
            .registry
            .upgrade()
            .and_then(|r| r.log_sink(&ServiceName::new("logs")))
        else {
            locallycloud_core::observability::log_service_error(
                "firehose",
                Some("DeliveryErrorLog"),
                &batch.token.to_string(),
                "log_sink_unavailable",
                503,
            );
            return;
        };
        let Ok(now) = StartedAt::now() else {
            return;
        };
        let Ok(timestamp_ms) = i64::try_from(now.unix_ms) else {
            return;
        };
        let message=json!({"deliveryStreamARN":batch.key.scope.stream_arn(&batch.key.name),
            "deliveryStreamVersionId":batch.version,"destination":batch.destination.bucket_arn,"errorCode":failure.code(),"message":message}).to_string();
        let context = ProducerContext {
            source_arn: None,
            source_service: "firehose".into(),
            identity: CallerIdentity::AssumedRole {
                role_arn: batch.destination.role_arn.clone(),
                session_name: batch.token.to_string(),
            },
            correlation: CorrelationContext::root(),
            loop_depth: 0,
        };
        let result = tokio::time::timeout(
            Duration::from_secs(self.config.error_log_timeout_secs),
            sink.append(
                LogScope::new(&batch.key.scope.account_id, &batch.key.scope.region),
                StreamRef {
                    group_name: group.clone(),
                    stream_name: stream.clone(),
                },
                vec![ProducerLogEvent {
                    timestamp_ms,
                    message,
                }],
                context,
            ),
        )
        .await;
        if !matches!(result, Ok(Ok(_))) {
            locallycloud_core::observability::log_service_error(
                "firehose",
                Some("DeliveryErrorLog"),
                &batch.token.to_string(),
                "log_write_not_acknowledged",
                503,
            );
        }
    }
}

#[cfg(test)]
mod backoff_budget_tests {
    use super::*;
    #[test]
    fn retry_growth_obeys_configured_cap_without_overflow() {
        for (attempt, maximum, expected) in [
            (1, 30, 1),
            (5, 30, 16),
            (6, 30, 30),
            (7, 120, 64),
            (8, 120, 120),
            (255, 3600, 3600),
        ] {
            assert_eq!(
                backoff(attempt, Duration::from_secs(maximum)),
                Duration::from_secs(expected)
            );
        }
    }
}
