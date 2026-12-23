//! Extended S3 jq partitioning. Persist the object keys and group acknowledgements before retrying.
use super::*;

const ERROR_TYPE: &str = "processing-failed";
const METADATA_ERROR: &str = "DynamicPartitioning.MetadataExtractionFailed";

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Settings {
    #[serde(default)]
    enabled: bool,
    retry_options: Option<RetryOptions>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Config {
    pub query: String,
    #[serde(default = "default_retry_seconds")]
    pub retry_seconds: u32,
}

const MAX_RETRY_SECONDS: i64 = 7200;

fn default_retry_seconds() -> u32 {
    300
}

enum Part<'a> {
    Text(&'a str),
    Key(&'a str),
    Date(DatePattern),
    ErrorType,
}

#[derive(Clone, Copy)]
enum DatePattern {
    Day,
    HourPath,
}

impl DatePattern {
    fn render(self, instant: time::OffsetDateTime) -> String {
        let (year, month, day) = instant.to_calendar_date();
        let month = month as u8;
        match self {
            Self::Day => format!("{year:04}-{month:02}-{day:02}"),
            Self::HourPath => format!("{year:04}/{month:02}/{day:02}/{:02}/", instant.hour()),
        }
    }
}

impl Config {
    pub(super) fn parse(
        prefix: &str,
        error_prefix: Option<&str>,
        settings: Option<&Settings>,
        query: Option<String>,
    ) -> Result<Option<Self>, FirehoseError> {
        let retry_seconds = match settings
            .and_then(|settings| settings.retry_options.as_ref())
            .and_then(|options| options.duration_in_seconds)
        {
            None => default_retry_seconds(),
            Some(seconds) if (0..=MAX_RETRY_SECONDS).contains(&seconds) => seconds as u32,
            Some(_) => {
                return Err(FirehoseError::InvalidArgument(format!(
                    "DynamicPartitioningConfiguration.RetryOptions.DurationInSeconds must be 0-{MAX_RETRY_SECONDS}"
                )));
            }
        };
        if let Some(error_prefix) = error_prefix {
            parse_prefix(error_prefix, true)?;
        }
        match (settings.is_some_and(|settings| settings.enabled), query) {
            (false, None) => {
                validate_static_prefix(prefix)?;
                Ok(None)
            }
            (true, Some(query)) if error_prefix.is_some() => {
                validate_data_prefix(prefix)?;
                Ok(Some(Self { query, retry_seconds }))
            }
            (true, _) => Err(FirehoseError::InvalidArgument(
                "DynamicPartitioningConfiguration requires MetadataExtraction and ErrorOutputPrefix"
                    .into(),
            )),
            (false, _) => Err(unsupported(
                "MetadataExtraction requires DynamicPartitioningConfiguration",
            )),
        }
    }
}

pub(super) fn validate_static_prefix(prefix: &str) -> Result<(), FirehoseError> {
    let parts = parse_prefix(prefix, false)?;
    if parts.iter().any(|part| matches!(part, Part::Key(_))) {
        return Err(unsupported(
            "partitionKeyFromQuery requires DynamicPartitioningConfiguration",
        ));
    }
    if render_prefix(&parts, &[], time::OffsetDateTime::UNIX_EPOCH).is_none() {
        return Err(FirehoseError::InvalidArgument(format!(
            "The evaluated S3 prefix must contain at most {MAX_EXTENDED_S3_PREFIX_BYTES} bytes and identify a safe object path"
        )));
    }
    Ok(())
}

pub(super) fn render_static_destination(
    prefix: &str,
    stream: &str,
    version: u64,
    timestamp_ms: u64,
    token: Uuid,
) -> Option<(String, String)> {
    let parts = parse_prefix(prefix, false).ok()?;
    let arrival =
        time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(timestamp_ms) * 1_000_000)
            .ok()?;
    let prefix = render_prefix(&parts, &[], arrival)?;
    let key = object_key(&prefix, stream, version, arrival, token);
    Some((prefix, key))
}

pub(super) fn validate_data_prefix(prefix: &str) -> Result<(), FirehoseError> {
    if !parse_prefix(prefix, false)?
        .iter()
        .any(|part| matches!(part, Part::Key(_)))
    {
        return Err(FirehoseError::InvalidArgument(
            "DynamicPartitioningConfiguration requires a partitionKeyFromQuery expression in Prefix".into(),
        ));
    }
    Ok(())
}

// https://docs.aws.amazon.com/firehose/latest/dev/s3-prefixes.html
fn parse_prefix(mut template: &str, error_prefix: bool) -> Result<Vec<Part<'_>>, FirehoseError> {
    if template.is_empty() || template.len() > MAX_EXTENDED_S3_PREFIX_BYTES || !safe_key(template) {
        return Err(FirehoseError::InvalidArgument(format!(
            "S3 prefix must contain 1-{MAX_EXTENDED_S3_PREFIX_BYTES} bytes and identify a safe object path"
        )));
    }
    let mut parts = Vec::new();
    let mut has_expression = false;
    while let Some((literal, after_open)) = template.split_once("!{") {
        has_expression = true;
        parts.push(Part::Text(literal));
        let (expression, rest) = after_open.split_once('}').ok_or_else(|| {
            FirehoseError::InvalidArgument("S3 prefix contains an unterminated expression".into())
        })?;
        let part = match expression.split_once(':') {
            Some(("partitionKeyFromQuery", name)) if !error_prefix && !name.is_empty() => {
                Part::Key(name)
            }
            Some(("timestamp", "yyyy-MM-dd")) => Part::Date(DatePattern::Day),
            Some(("timestamp", "yyyy/MM/dd/HH/")) => Part::Date(DatePattern::HourPath),
            Some(("firehose", "error-output-type")) if error_prefix => Part::ErrorType,
            _ => return Err(unsupported("S3 prefix expression")),
        };
        parts.push(part);
        template = rest;
    }
    if error_prefix && has_expression && !parts.iter().any(|part| matches!(part, Part::ErrorType)) {
        return Err(FirehoseError::InvalidArgument(
            "ErrorOutputPrefix expressions require !{firehose:error-output-type}".into(),
        ));
    }
    parts.push(Part::Text(template));
    if !error_prefix && !parts.iter().any(|part| matches!(part, Part::Date(_))) {
        parts.push(Part::Date(DatePattern::HourPath));
    }
    Ok(parts)
}

fn safe_key(key: &str) -> bool {
    !key.starts_with('/')
        && !key.contains(['\0', '\\'])
        && !key.split('/').any(|part| matches!(part, "." | ".."))
}

fn render_prefix(
    parts: &[Part<'_>],
    keys: &[Value],
    arrival: time::OffsetDateTime,
) -> Option<String> {
    let mut prefix = String::new();
    let mut keys = keys.iter();
    for part in parts {
        match part {
            Part::Text(text) => prefix.push_str(text),
            Part::Date(pattern) => prefix.push_str(&pattern.render(arrival)),
            Part::ErrorType => prefix.push_str(ERROR_TYPE),
            Part::Key(_) => match keys.next()? {
                Value::String(value) if !value.is_empty() => prefix.push_str(value),
                Value::Number(value) => prefix.push_str(&value.to_string()),
                _ => return None,
            },
        }
        if prefix.len() > MAX_EXTENDED_S3_PREFIX_BYTES {
            return None;
        }
    }
    safe_key(&prefix).then_some(prefix)
}

// https://docs.aws.amazon.com/firehose/latest/dev/s3-object-name.html
pub(super) fn object_key(
    prefix: &str,
    stream: &str,
    version: u64,
    arrival: time::OffsetDateTime,
    token: Uuid,
) -> String {
    let (year, month, day) = arrival.to_calendar_date();
    let (hour, minute, second) = arrival.to_hms();
    let month = month as u8;
    format!("{prefix}{stream}-{version}-{year:04}-{month:02}-{day:02}-{hour:02}-{minute:02}-{second:02}-{token}")
}

#[derive(Clone, Serialize, Deserialize)]
struct Object {
    key: String,
    records: Vec<usize>,
    failed: bool,
    acknowledged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry: Option<PartitionRetry>,
}

#[derive(Clone, Serialize, Deserialize)]
enum PartitionRetry {
    Retrying {
        started_ms: u64,
        failure: FailureCode,
    },
    ErrorOutput {
        key: String,
        failure: FailureCode,
    },
}

impl PartitionRetry {
    fn expired(&self, now_ms: u64, retry_seconds: u32) -> Option<FailureCode> {
        match self {
            Self::Retrying {
                started_ms,
                failure,
            } if now_ms.saturating_sub(*started_ms) >= u64::from(retry_seconds) * 1_000 => {
                Some(*failure)
            }
            Self::Retrying { .. } | Self::ErrorOutput { .. } => None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Plan {
    objects: Vec<Object>,
    started_ms: u64,
}

impl Plan {
    fn validate(&self, count: usize) -> bool {
        let mut indices = Vec::with_capacity(count);
        let mut keys = std::collections::BTreeSet::new();
        for object in &self.objects {
            if object.records.is_empty()
                || object.records.len() > count.saturating_sub(indices.len())
                || !safe_key(&object.key)
                || object.key.len() > 1024
                || !keys.insert(&object.key)
                || matches!(
                    &object.retry,
                    Some(PartitionRetry::ErrorOutput { key, .. })
                        if !safe_key(key) || key.len() > 1024 || !keys.insert(key)
                )
            {
                return false;
            }
            indices.extend_from_slice(&object.records);
        }
        indices.sort_unstable();
        indices.into_iter().eq(0..count)
    }
}

impl Inner {
    async fn build_partition_plan(
        &self,
        batch: &Batch,
        config: &Config,
    ) -> Result<Plan, FailureCode> {
        let started_ms = batch.started_ms.ok_or(FailureCode::InternalError)?;
        let arrival =
            time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(started_ms) * 1_000_000)
                .map_err(|_| FailureCode::InternalError)?;
        let prefix = parse_prefix(&batch.destination.prefix, false)
            .map_err(|_| FailureCode::InternalError)?;
        let error_prefix = error_prefix(batch, arrival)?;

        // Exclude malformed JSON before passing the batch to jq so one bad record
        // cannot prevent the other records from being partitioned.
        let mut indices = Vec::new();
        let mut input = Vec::new();
        let mut failed = Vec::new();
        for (index, record) in batch.records.iter().enumerate() {
            if serde_json::from_slice::<Value>(record).is_ok() {
                indices.push(index);
                input.push(record.clone());
            } else {
                failed.push(index);
            }
        }
        let key_names: Vec<_> = prefix
            .iter()
            .filter_map(|part| match part {
                Part::Key(name) => Some(*name),
                Part::Text(_) | Part::Date(_) | Part::ErrorType => None,
            })
            .collect();
        let metadata = if input.is_empty() {
            Vec::new()
        } else {
            self.metadata_evaluator
                .extract_partition_keys(&config.query, &key_names, &input)
                .await
                .map_err(|_| FailureCode::MetadataExtractionFailed)?
        };
        if metadata.len() != indices.len() {
            return Err(FailureCode::InternalError);
        }
        let mut grouped: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        // https://docs.aws.amazon.com/firehose/latest/dev/limits.html
        const MAX_ACTIVE_PARTITIONS: usize = 500;
        for (index, metadata) in indices.into_iter().zip(metadata) {
            match metadata
                .as_deref()
                .and_then(|keys| render_prefix(&prefix, keys, arrival))
            {
                Some(prefix)
                    if grouped.len() < MAX_ACTIVE_PARTITIONS || grouped.contains_key(&prefix) =>
                {
                    grouped.entry(prefix).or_default().push(index);
                }
                _ => failed.push(index),
            }
        }
        let mut objects = grouped
            .into_iter()
            .map(|(prefix, records)| Object {
                key: object_key(
                    &prefix,
                    &batch.key.name,
                    batch.version,
                    arrival,
                    routing::prefix_token(batch.token, &prefix),
                ),
                records,
                failed: false,
                acknowledged: false,
                retry: None,
            })
            .collect::<Vec<_>>();
        if !failed.is_empty() {
            failed.sort_unstable();
            // The error group uses a different token from successful records even if the prefixes coincide.
            objects.push(Object {
                key: object_key(
                    &error_prefix,
                    &batch.key.name,
                    batch.version,
                    arrival,
                    batch.token,
                ),
                records: failed,
                failed: true,
                acknowledged: false,
                retry: None,
            });
        }
        Ok(Plan {
            objects,
            started_ms,
        })
    }

    pub(super) async fn deliver_partitioned_s3(
        self: &Arc<Self>,
        batch: &Batch,
        config: &Config,
    ) -> Result<(), FailureCode> {
        let inner = self.clone();
        let key = batch.key.clone();
        let token = batch.token;
        let saved = tokio::task::spawn_blocking(move || inner.load_routing_plan(&key, token))
            .await
            .map_err(|_| FailureCode::InternalError)??;
        let mut journal = match saved {
            Some(plan) => plan,
            None => {
                let plan = self.build_partition_plan(batch, config).await?;
                let journal = routing::Plan {
                    groups: Vec::new(),
                    failed: Vec::new(),
                    record_count: batch.records.len(),
                    partitioned_s3: Some(plan),
                };
                self.remember_routing_plan(batch, journal.clone()).await?;
                journal
            }
        };
        let object_count = journal
            .partitioned_s3
            .as_ref()
            .filter(|plan| plan.validate(batch.records.len()))
            .ok_or(FailureCode::InternalError)?
            .objects
            .len();
        let mut first_failure = None;
        for group in 0..object_count {
            let now_ms = StartedAt::at(Instant::now())
                .map_err(|_| FailureCode::InternalError)?
                .unix_ms;
            let plan = journal
                .partitioned_s3
                .as_mut()
                .ok_or(FailureCode::InternalError)?;
            let object = &mut plan.objects[group];
            if object.acknowledged {
                continue;
            }
            if let Some(failure) = object
                .retry
                .as_ref()
                .and_then(|retry| retry.expired(now_ms, config.retry_seconds))
            {
                let arrival = time::OffsetDateTime::from_unix_timestamp_nanos(
                    i128::from(plan.started_ms) * 1_000_000,
                )
                .map_err(|_| FailureCode::InternalError)?;
                let key = object_key(
                    &error_prefix(batch, arrival)?,
                    &batch.key.name,
                    batch.version,
                    arrival,
                    routing::prefix_token(batch.token, &object.key),
                );
                object.retry = Some(PartitionRetry::ErrorOutput { key, failure });
                self.remember_routing_plan(batch, journal.clone()).await?;
            }
            let plan = journal
                .partitioned_s3
                .as_mut()
                .ok_or(FailureCode::InternalError)?;
            let object = &mut plan.objects[group];
            let (key, error) = match &object.retry {
                Some(PartitionRetry::ErrorOutput { key, failure }) => (
                    key.as_str(),
                    Some((
                        failure.code(),
                        "The record could not be delivered to its S3 partition",
                    )),
                ),
                Some(PartitionRetry::Retrying { .. }) | None => (
                    object.key.as_str(),
                    object.failed.then_some((
                        METADATA_ERROR,
                        "The record could not be assigned to an S3 partition",
                    )),
                ),
            };
            let mut body = Vec::new();
            for index in &object.records {
                let record = &batch.records[*index];
                if let Some((code, message)) = error {
                    serde_json::to_writer(
                        &mut body,
                        &json!({
                            "approximateArrivalTimestamp": plan.started_ms,
                            "errorCode": code,
                            "errorMessage": message,
                            "rawData": base64::engine::general_purpose::STANDARD.encode(record),
                        }),
                    )
                    .map_err(|_| FailureCode::InternalError)?;
                    body.push(b'\n');
                } else {
                    body.extend(record);
                    if batch.destination.s3_append_delimiter {
                        body.push(b'\n');
                    }
                }
            }
            match self.put_s3(batch, key, Bytes::from(body)).await {
                Ok(()) => object.acknowledged = true,
                Err(failure) => {
                    first_failure.get_or_insert(failure);
                    if error.is_some() || object.retry.is_some() {
                        continue;
                    }
                    object.retry = Some(PartitionRetry::Retrying {
                        started_ms: StartedAt::at(Instant::now())
                            .map_err(|_| FailureCode::InternalError)?
                            .unix_ms,
                        failure,
                    });
                }
            }
            self.remember_routing_plan(batch, journal.clone()).await?;
        }
        first_failure.map_or(Ok(()), Err)
    }
}

fn error_prefix(batch: &Batch, arrival: time::OffsetDateTime) -> Result<String, FailureCode> {
    let template = batch
        .destination
        .s3_error_output_prefix
        .as_deref()
        .ok_or(FailureCode::InternalError)?;
    let parts = parse_prefix(template, true).map_err(|_| FailureCode::InternalError)?;
    render_prefix(&parts, &[], arrival).ok_or(FailureCode::InternalError)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_prefix_only_adds_default_hour_without_an_explicit_timestamp() {
        let arrival = time::Date::from_calendar_date(2026, time::Month::December, 22)
            .unwrap()
            .with_hms(22, 0, 0)
            .unwrap()
            .assume_utc();
        let partition = [Value::String("2026-12-18".into())];
        for (template, expected) in [
            (
                "raw/date=!{partitionKeyFromQuery:date}/!{timestamp:yyyy-MM-dd}/",
                "raw/date=2026-12-18/2026-12-22/",
            ),
            (
                "raw/date=!{partitionKeyFromQuery:date}/",
                "raw/date=2026-12-18/2026/12/22/22/",
            ),
        ] {
            let parts = parse_prefix(template, false).unwrap();
            assert_eq!(
                render_prefix(&parts, &partition, arrival).as_deref(),
                Some(expected)
            );
        }
    }

    #[test]
    fn partition_retry_deadline_survives_journal_reload() {
        let retry = PartitionRetry::Retrying {
            started_ms: 500,
            failure: FailureCode::S3NotAcknowledged,
        };
        let restored: PartitionRetry =
            serde_json::from_slice(&serde_json::to_vec(&retry).unwrap()).unwrap();
        assert_eq!(restored.expired(1_499, 1), None);
        assert_eq!(
            restored.expired(1_500, 1),
            Some(FailureCode::S3NotAcknowledged)
        );
        assert_eq!(
            restored.expired(500, 0),
            Some(FailureCode::S3NotAcknowledged)
        );
    }
}
