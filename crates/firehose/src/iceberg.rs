//! Iceberg v2 data and equality-delete delivery through the trusted service dispatcher.
mod mutation;
mod replay;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Uri};
use iceberg::io::FileIO;
use iceberg::spec::{
    DataContentType, DataFileBuilder, DataFileFormat, FormatVersion, Literal, Manifest,
    ManifestContentType, ManifestEntry, ManifestList, ManifestListWriter, ManifestStatus,
    ManifestWriterBuilder, Operation, Snapshot, SnapshotReference, SnapshotRetention, Struct,
    Summary, TableMetadata,
};
use locallycloud_core::integration::identity::{CallerIdentity, IdentityPropagator};
use locallycloud_core::integration::InternalDispatcher;
use parquet::data_type::{BoolType, ByteArray, ByteArrayType, Int32Type, Int64Type};
use parquet::file::properties::WriterProperties;
use parquet::file::writer::SerializedFileWriter;
use parquet::schema::parser::parse_message_type;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

// ponytail: bounded in-memory snapshot objects; stream S3 bodies if larger tables need support.
const MAX_BODY: usize = 12 * 1024 * 1024;
pub(super) const MAX_S3_ERROR_BODY: usize = 8192;
const MAX_SNAPSHOTS: usize = 32;
const MAX_MANIFESTS: usize = 256;
const MAX_COMMIT_ATTEMPTS: usize = 3;
const MAX_HISTORY_BYTES: usize = 64 * 1024 * 1024;
const RETENTION_ENABLED: &str = "locallycloud.firehose.snapshot-retention-enabled";
const COMMITTED_TOKENS: &str = "locallycloud.firehose.committed-batch-tokens";
const MAX_REPLAY_TOKENS: usize = 256;
const MERGE_MANIFEST_COUNT: usize = 16;
const MAX_COMPACTED_FILES: usize = 4096;
/// Local bound on flat writer schemas, independent of AWS service quotas.
pub(super) const MAX_SCHEMA_FIELDS: usize = 1000;

// Only opted-in maintenance rewrites current manifests; historical objects remain immutable.
async fn compacted_entries(
    ctx: &Context<'_>,
    metadata: &TableMetadata,
    manifests: &[iceberg::spec::ManifestFile],
) -> Result<Option<Vec<ManifestEntry>>> {
    if metadata
        .properties()
        .get(RETENTION_ENABLED)
        .map(String::as_str)
        != Some("true")
        || manifests.len() < MERGE_MANIFEST_COUNT
    {
        return Ok(None);
    }
    let mut entries = Vec::new();
    let mut paths = HashSet::new();
    let mut bytes_read = 0usize;
    for descriptor in manifests {
        if descriptor.content != ManifestContentType::Data
            || descriptor.partition_spec_id != metadata.default_partition_spec_id()
        {
            return Err(Error::Unsupported);
        }
        let bytes = ctx.get(&descriptor.manifest_path).await?;
        bytes_read = bytes_read.saturating_add(bytes.len());
        if bytes_read > MAX_HISTORY_BYTES {
            return Err(Error::Unsupported);
        }
        let manifest = Manifest::parse_avro(&bytes).map_err(|_| Error::Unsupported)?;
        if manifest.metadata().content != ManifestContentType::Data
            || manifest.metadata().partition_spec.spec_id() != descriptor.partition_spec_id
        {
            return Err(Error::Unsupported);
        }
        for entry in manifest.entries() {
            if !entry.is_alive()
                || entry.content_type() != DataContentType::Data
                || !paths.insert(entry.file_path().to_owned())
                || entries.len() >= MAX_COMPACTED_FILES
            {
                return Err(Error::Unsupported);
            }
            s3_uri(entry.file_path(), ctx.bucket)?;
            let mut entry = entry.as_ref().clone();
            // Null tracking fields inherit from the original descriptor only for ADDED files.
            if entry.status == ManifestStatus::Added {
                entry
                    .snapshot_id
                    .get_or_insert(descriptor.added_snapshot_id);
                entry
                    .sequence_number
                    .get_or_insert(descriptor.sequence_number);
                entry
                    .file_sequence_number
                    .get_or_insert(descriptor.sequence_number);
            }
            if entry.snapshot_id.is_none()
                || !entry
                    .sequence_number
                    .is_some_and(|n| n >= 0 && n <= metadata.last_sequence_number())
                || !entry
                    .file_sequence_number
                    .is_some_and(|n| n >= 0 && n <= metadata.last_sequence_number())
            {
                return Err(Error::Unsupported);
            }
            entries.push(entry);
        }
    }
    Ok(Some(entries))
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Target {
    pub database: String,
    pub table: String,
    pub bucket: String,
}

pub(super) struct Context<'a> {
    pub dispatcher: &'a InternalDispatcher,
    pub dispatch_timeout: std::time::Duration,
    pub account: &'a str,
    pub region: &'a str,
    pub bucket: &'a str,
    pub role_arn: &'a str,
}

#[derive(Debug)]
pub(super) enum Error {
    Unsupported,
    SchemaFieldCount(usize),
    Transient,
    CommitConflict,
    NoSuchTable,
    GlueAccessDenied,
    S3AccessDenied,
    MalformedField,
    RejectedRows(Vec<usize>),
}

type Result<T> = std::result::Result<T, Error>;

pub(super) fn s3_access_denied(status: http::StatusCode, body: &[u8]) -> bool {
    status == http::StatusCode::FORBIDDEN && s3_error_code(body) == Some(S3ErrorCode::AccessDenied)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum S3ErrorCode {
    AccessDenied,
    KmsDisabled,
    KmsInvalidState,
    KmsNotFound,
    Other,
}

pub(super) fn s3_error_code(body: &[u8]) -> Option<S3ErrorCode> {
    use quick_xml::events::Event;
    if body.len() > MAX_S3_ERROR_BODY {
        return None;
    }
    let mut reader = quick_xml::Reader::from_reader(body);
    let mut depth = 0_u8;
    let mut root_seen = false;
    let mut in_code = false;
    let mut code = None;
    loop {
        match reader.read_event() {
            Ok(Event::Start(tag)) => {
                if in_code || depth >= 8 {
                    return None;
                }
                if depth == 0 {
                    if root_seen || tag.local_name().as_ref() != "Error" {
                        return None;
                    }
                    root_seen = true;
                }
                depth += 1;
                if depth == 2 && tag.local_name().as_ref() == "Code" {
                    if code.is_some() {
                        return None;
                    }
                    in_code = true;
                }
            }
            Ok(Event::Text(text)) if in_code => {
                if code.is_some() {
                    return None;
                }
                code = Some(match text.as_ref() {
                    "AccessDenied" => S3ErrorCode::AccessDenied,
                    "KMS.DisabledException" => S3ErrorCode::KmsDisabled,
                    "KMS.KMSInvalidStateException" => S3ErrorCode::KmsInvalidState,
                    "KMS.NotFoundException" => S3ErrorCode::KmsNotFound,
                    _ => S3ErrorCode::Other,
                });
            }
            Ok(Event::Text(text))
                if depth == 0 && !text.as_ref().bytes().all(|b| b.is_ascii_whitespace()) =>
            {
                return None
            }
            Ok(Event::End(_)) => {
                if depth == 0 || (in_code && code.is_none()) {
                    return None;
                }
                in_code = false;
                depth -= 1;
            }
            Ok(Event::Empty(tag))
                if depth == 0
                    || depth >= 8
                    || in_code
                    || (depth == 1 && tag.local_name().as_ref() == "Code") =>
            {
                return None
            }
            Ok(Event::DocType(_)) | Err(_) => return None,
            Ok(Event::CData(_) | Event::GeneralRef(_)) if in_code || depth == 0 => return None,
            Ok(Event::Decl(_)) if root_seen => return None,
            Ok(Event::Eof) => return code.filter(|_| root_seen && depth == 0),
            _ => {}
        }
    }
}

impl Context<'_> {
    async fn call(
        &self,
        method: Method,
        uri: Uri,
        target: Option<&str>,
        body: Bytes,
    ) -> Result<(http::StatusCode, Bytes)> {
        self.call_limited(method, uri, target, body, MAX_BODY).await
    }

    async fn call_limited(
        &self,
        method: Method,
        uri: Uri,
        target: Option<&str>,
        body: Bytes,
        limit: usize,
    ) -> Result<(http::StatusCode, Bytes)> {
        let mut headers = HeaderMap::new();
        if let Some(target) = target {
            headers.insert(
                "x-amz-target",
                HeaderValue::from_str(target).map_err(|_| Error::Unsupported)?,
            );
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-amz-json-1.1"),
            );
        }
        let service = if target.is_some() { "glue" } else { "s3" };
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "AWS4-HMAC-SHA256 Credential=local/19700101/{}/{service}/aws4_request",
                self.region
            ))
            .map_err(|_| Error::Unsupported)?,
        );
        IdentityPropagator::attach(
            &mut headers,
            &CallerIdentity::AssumedRole {
                role_arn: self.role_arn.to_owned(),
                session_name: "firehose".into(),
            },
        );
        let response = tokio::time::timeout(
            self.dispatch_timeout,
            self.dispatcher.dispatch_scoped(
                &method,
                &uri,
                &headers,
                body,
                &Uuid::new_v4().to_string(),
                self.account,
                self.region,
            ),
        )
        .await
        .map_err(|_| Error::Transient)?;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), limit)
            .await
            .map_err(|_| Error::Transient)?;
        Ok((status, bytes))
    }

    async fn glue(&self, operation: &str, body: Value) -> Result<(http::StatusCode, Value)> {
        let (status, body) = self
            .call(
                Method::POST,
                "/".parse().map_err(|_| Error::Unsupported)?,
                Some(&format!("AWSGlue.{operation}")),
                Bytes::from(body.to_string()),
            )
            .await?;
        let value: Value = serde_json::from_slice(&body).map_err(|_| Error::Transient)?;
        let code = value["__type"]
            .as_str()
            .unwrap_or_default()
            .rsplit('#')
            .next();
        match (operation, status, code) {
            (
                _,
                http::StatusCode::BAD_REQUEST | http::StatusCode::FORBIDDEN,
                Some("AccessDeniedException"),
            ) => Err(Error::GlueAccessDenied),
            ("GetTable", http::StatusCode::BAD_REQUEST, Some("EntityNotFoundException")) => {
                Err(Error::NoSuchTable)
            }
            (
                "UpdateTable",
                http::StatusCode::BAD_REQUEST,
                Some("ConcurrentModificationException"),
            ) => Err(Error::CommitConflict),
            _ => Ok((status, value)),
        }
    }

    async fn get(&self, location: &str) -> Result<Bytes> {
        self.get_limited(location, MAX_BODY).await
    }

    async fn get_limited(&self, location: &str, limit: usize) -> Result<Bytes> {
        let uri = s3_uri(location, self.bucket)?;
        let (status, body) = self
            .call_limited(Method::GET, uri, None, Bytes::new(), limit)
            .await?;
        match status {
            status if status.is_success() => Ok(body),
            http::StatusCode::FORBIDDEN if s3_access_denied(status, &body) => {
                Err(Error::S3AccessDenied)
            }
            http::StatusCode::NOT_FOUND => Err(Error::Unsupported),
            _ => Err(Error::Transient),
        }
    }

    async fn put(&self, location: &str, body: Bytes) -> Result<()> {
        let uri = s3_uri(location, self.bucket)?;
        let (status, body) = self.call(Method::PUT, uri, None, body).await?;
        match status {
            status if status.is_success() => Ok(()),
            http::StatusCode::FORBIDDEN if s3_access_denied(status, &body) => {
                Err(Error::S3AccessDenied)
            }
            _ => Err(Error::Transient),
        }
    }
}

fn s3_uri(location: &str, allowed_bucket: &str) -> Result<Uri> {
    let path = location.strip_prefix("s3://").ok_or(Error::Unsupported)?;
    let (bucket, key) = path.split_once('/').ok_or(Error::Unsupported)?;
    if bucket != allowed_bucket
        || bucket.is_empty()
        || key.is_empty()
        || bucket.contains('/')
        || key.contains('?')
        || key.contains('#')
    {
        return Err(Error::Unsupported);
    }
    format!("/{bucket}/{key}")
        .parse()
        .map_err(|_| Error::Unsupported)
}

// Destination metadata is authoritative; admission only checks the flat JSON envelope.
pub(super) fn valid_record(record: &[u8]) -> bool {
    serde_json::from_slice::<Value>(record)
        .ok()
        .is_some_and(|v| v.as_object().is_some_and(|object| !object.is_empty()))
}

fn schema_fields(raw: &Value) -> Result<&Vec<Value>> {
    raw["schemas"]
        .as_array()
        .and_then(|schemas| {
            schemas
                .iter()
                .find(|schema| schema["schema-id"] == raw["current-schema-id"])
        })
        .and_then(|schema| schema["fields"].as_array())
        .ok_or(Error::Unsupported)
}

fn parquet_type(kind: &str) -> Result<&'static str> {
    match kind {
        "long" => Ok("INT64"),
        "int" => Ok("INT32"),
        "string" => Ok("BYTE_ARRAY (UTF8)"),
        "boolean" => Ok("BOOLEAN"),
        "date" => Ok("INT32 (DATE)"),
        "timestamp" => Ok("INT64 (TIMESTAMP(MICROS,false))"),
        "timestamptz" => Ok("INT64 (TIMESTAMP(MICROS,true))"),
        "decimal(18, 2)" | "decimal(18,2)" => Ok("INT64 (DECIMAL(18,2))"),
        _ => Err(Error::Unsupported),
    }
}

fn exact_cents(value: &str) -> Result<i64> {
    let negative = value.starts_with('-');
    let value = value.strip_prefix('-').unwrap_or(value);
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || fraction.len() > 2
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Unsupported);
    }
    let whole: i64 = whole.parse().map_err(|_| Error::Unsupported)?;
    let fraction: i64 = format!("{fraction:0<2}")
        .parse()
        .map_err(|_| Error::Unsupported)?;
    let cents = whole
        .checked_mul(100)
        .and_then(|w| w.checked_add(fraction))
        .ok_or(Error::Unsupported)?;
    if cents >= 1_000_000_000_000_000_000 {
        return Err(Error::Unsupported);
    }
    Ok(if negative { -cents } else { cents })
}

fn field_string(value: &Value) -> Result<&str> {
    value.as_str().ok_or(Error::MalformedField)
}

fn field_bool(value: &Value) -> Result<bool> {
    value.as_bool().ok_or(Error::MalformedField)
}

fn field_i32(kind: &str, value: &Value) -> Result<i32> {
    if kind == "int" {
        return value
            .as_i64()
            .and_then(|value| i32::try_from(value).ok())
            .ok_or(Error::MalformedField);
    }
    let format = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]")
        .map_err(|_| Error::Unsupported)?;
    let date =
        time::Date::parse(field_string(value)?, &format).map_err(|_| Error::MalformedField)?;
    Ok(date.to_julian_day() - 2_440_588)
}

fn field_i64(kind: &str, value: &Value) -> Result<i64> {
    match kind {
        "long" => value.as_i64().ok_or(Error::MalformedField),
        "decimal(18,2)" | "decimal(18, 2)" => {
            exact_cents(field_string(value)?).map_err(|_| Error::MalformedField)
        }
        "timestamp" | "timestamptz" => {
            let date = time::OffsetDateTime::parse(
                field_string(value)?,
                &time::format_description::well_known::Rfc3339,
            )
            .map_err(|_| Error::MalformedField)?;
            if date.unix_timestamp_nanos() % 1000 != 0
                || (kind == "timestamp" && date.offset() != time::UtcOffset::UTC)
            {
                return Err(Error::MalformedField);
            }
            i64::try_from(date.unix_timestamp_nanos() / 1000).map_err(|_| Error::MalformedField)
        }
        _ => Err(Error::Unsupported),
    }
}

fn parquet_rows(records: &[Vec<u8>], fields: &[Value]) -> Result<Vec<u8>> {
    let rows = records
        .iter()
        .map(|record| serde_json::from_slice::<Value>(record).map_err(|_| Error::Unsupported))
        .collect::<Result<Vec<_>>>()?;
    for row in &rows {
        row.as_object().ok_or(Error::Unsupported)?;
    }
    let mut schema = String::from("message events {");
    for field in fields {
        let name = field["name"].as_str().ok_or(Error::Unsupported)?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(Error::Unsupported);
        }
        let kind = parquet_type(field["type"].as_str().ok_or(Error::Unsupported)?)?;
        // Parquet grammar puts logical annotation after the field name.
        let (physical, logical) = kind.split_once(' ').unwrap_or((kind, ""));
        schema.push_str(&format!(
            " {} {physical} {name} {logical} = {};",
            if field["required"] == true {
                "REQUIRED"
            } else {
                "OPTIONAL"
            },
            field["id"].as_i64().ok_or(Error::Unsupported)?
        ));
    }
    schema.push('}');
    let schema = Arc::new(parse_message_type(&schema).map_err(|_| Error::Unsupported)?);
    let mut bytes = Vec::new();
    let mut writer = SerializedFileWriter::new(
        &mut bytes,
        schema,
        Arc::new(WriterProperties::builder().build()),
    )
    .map_err(|_| Error::Transient)?;
    let mut group = writer.next_row_group().map_err(|_| Error::Transient)?;
    for field in fields {
        let name = field["name"].as_str().ok_or(Error::Unsupported)?;
        let kind = field["type"].as_str().ok_or(Error::Unsupported)?;
        let required = field["required"] == true;
        let mut levels = Vec::new();
        let mut values = Vec::new();
        for row in &rows {
            let value = &row[name];
            if value.is_null() {
                if required {
                    return Err(Error::Unsupported);
                }
                levels.push(0);
            } else {
                levels.push(1);
                values.push(value);
            }
        }
        let levels = if required {
            None
        } else {
            Some(levels.as_slice())
        };
        let mut column = group
            .next_column()
            .map_err(|_| Error::Transient)?
            .ok_or(Error::Transient)?;
        match kind {
            "string" => {
                let values = values
                    .iter()
                    .map(|value| field_string(value).map(ByteArray::from))
                    .collect::<Result<Vec<_>>>()?;
                column
                    .typed::<ByteArrayType>()
                    .write_batch(&values, levels, None)
                    .map_err(|_| Error::Transient)?;
            }
            "boolean" => {
                let values = values
                    .iter()
                    .map(|value| field_bool(value))
                    .collect::<Result<Vec<_>>>()?;
                column
                    .typed::<BoolType>()
                    .write_batch(&values, levels, None)
                    .map_err(|_| Error::Transient)?;
            }
            "int" | "date" => {
                let values = values
                    .iter()
                    .map(|value| field_i32(kind, value))
                    .collect::<Result<Vec<_>>>()?;
                column
                    .typed::<Int32Type>()
                    .write_batch(&values, levels, None)
                    .map_err(|_| Error::Transient)?;
            }
            _ => {
                let values = values
                    .iter()
                    .map(|value| field_i64(kind, value))
                    .collect::<Result<Vec<_>>>()?;
                column
                    .typed::<Int64Type>()
                    .write_batch(&values, levels, None)
                    .map_err(|_| Error::Transient)?;
            }
        }
        column.close().map_err(|_| Error::Transient)?;
    }
    group.close().map_err(|_| Error::Transient)?;
    writer.close().map_err(|_| Error::Transient)?;
    Ok(bytes)
}

#[derive(Clone, Copy)]
enum PartitionKind {
    Date,
    String,
}

struct PartitionColumn<'a> {
    name: &'a str,
    kind: PartitionKind,
    required: bool,
}

impl PartitionColumn<'_> {
    fn value(&self, row: &Value) -> Result<Option<String>> {
        match row.get(self.name) {
            None | Some(Value::Null) if !self.required => Ok(None),
            Some(Value::String(value)) => {
                if matches!(self.kind, PartitionKind::Date) {
                    Literal::date_from_str(value).map_err(|_| Error::MalformedField)?;
                }
                Ok(Some(value.clone()))
            }
            None | Some(Value::Null) => Err(Error::Unsupported),
            Some(_) => Err(Error::MalformedField),
        }
    }

    fn tuple(&self, value: Option<&str>) -> Result<Struct> {
        let literal = value
            .map(|value| match self.kind {
                PartitionKind::Date => {
                    Literal::date_from_str(value).map_err(|_| Error::Unsupported)
                }
                PartitionKind::String => Ok(Literal::string(value)),
            })
            .transpose()?;
        Ok(Struct::from_iter([literal]))
    }
}

fn partition_column(raw: &Value) -> Result<Option<PartitionColumn<'_>>> {
    let spec = raw["partition-specs"]
        .as_array()
        .and_then(|specs| {
            specs
                .iter()
                .find(|spec| spec["spec-id"] == raw["default-spec-id"])
        })
        .ok_or(Error::Unsupported)?;
    let partitions = spec["fields"].as_array().ok_or(Error::Unsupported)?;
    if partitions.is_empty() {
        return Ok(None);
    }
    if partitions.len() != 1 || partitions[0]["transform"] != "identity" {
        return Err(Error::Unsupported);
    }
    let field = schema_fields(raw)?
        .iter()
        .find(|f| f["id"] == partitions[0]["source-id"])
        .ok_or(Error::Unsupported)?;
    let kind = match field["type"].as_str() {
        Some("date") => PartitionKind::Date,
        Some("string") => PartitionKind::String,
        _ => return Err(Error::Unsupported),
    };
    Ok(Some(PartitionColumn {
        name: field["name"].as_str().ok_or(Error::Unsupported)?,
        kind,
        required: field["required"].as_bool().ok_or(Error::Unsupported)?,
    }))
}

fn validate_metadata(raw: &Value, metadata: &TableMetadata, bucket: &str) -> Result<()> {
    if metadata.format_version() != FormatVersion::V2 {
        return Err(Error::Unsupported);
    }
    for entry in metadata.metadata_log() {
        s3_uri(&entry.metadata_file, bucket)?;
    }
    for entry in metadata.statistics_iter() {
        s3_uri(&entry.statistics_path, bucket)?;
    }
    for entry in metadata.partition_statistics_iter() {
        s3_uri(&entry.statistics_path, bucket)?;
    }
    partition_column(raw)?;
    let fields = schema_fields(raw)?;
    if fields.is_empty() || fields.len() > MAX_SCHEMA_FIELDS {
        return Err(Error::SchemaFieldCount(fields.len()));
    }
    for field in fields {
        if field.get("initial-default").is_some_and(|v| !v.is_null())
            || field.get("write-default").is_some_and(|v| !v.is_null())
        {
            return Err(Error::Unsupported);
        }
        let name = field["name"].as_str().ok_or(Error::Unsupported)?;
        if !name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(Error::Unsupported);
        }
        parquet_type(field["type"].as_str().ok_or(Error::Unsupported)?)?;
    }
    Ok(())
}

fn committed_tokens(metadata: &TableMetadata) -> Result<BTreeSet<String>> {
    let Some(value) = metadata.properties().get(COMMITTED_TOKENS) else {
        return Ok(BTreeSet::new());
    };
    if value.len() > MAX_REPLAY_TOKENS * 40 {
        return Err(Error::Unsupported);
    }
    let tokens: Vec<String> = serde_json::from_str(value).map_err(|_| Error::Unsupported)?;
    if tokens.len() > MAX_REPLAY_TOKENS {
        return Err(Error::Unsupported);
    }
    let mut receipts = BTreeSet::new();
    for token in tokens {
        let parsed = Uuid::parse_str(&token).map_err(|_| Error::Unsupported)?;
        if parsed.to_string() != token || !receipts.insert(token) {
            return Err(Error::Unsupported);
        }
    }
    Ok(receipts)
}

fn retain_lineage(
    metadata: &TableMetadata,
    head: i64,
    minimum: usize,
    cutoff: i64,
    retained: &mut HashSet<i64>,
) -> Result<HashSet<i64>> {
    let mut next = Some(head);
    let mut visited = HashSet::new();
    while let Some(id) = next {
        let Some(snapshot) = metadata.snapshot_by_id(id) else {
            break;
        };
        if !visited.insert(id) || visited.len() > MAX_SNAPSHOTS {
            return Err(Error::Unsupported);
        }
        if visited.len() <= minimum || snapshot.timestamp_ms() >= cutoff {
            retained.insert(id);
        }
        next = snapshot.parent_snapshot_id();
    }
    Ok(visited)
}

fn retention_plan(
    metadata: &TableMetadata,
    raw: &Value,
    mut receipts: BTreeSet<String>,
) -> Result<(Vec<i64>, BTreeSet<String>)> {
    let enabled = metadata
        .properties()
        .get(RETENTION_ENABLED)
        .map(|value| value.parse::<bool>())
        .transpose()
        .map_err(|_| Error::Unsupported)?
        .unwrap_or(false);
    if !enabled {
        return Ok((Vec::new(), receipts));
    }
    let properties = metadata.table_properties();
    if !properties.gc_enabled().map_err(|_| Error::Unsupported)? {
        return Err(Error::Unsupported);
    }
    let default_age = properties
        .max_snapshot_age_ms()
        .map_err(|_| Error::Unsupported)?;
    let mut age = default_age;
    let mut minimum = properties
        .min_snapshots_to_keep()
        .map_err(|_| Error::Unsupported)?;
    if default_age <= 0 || !(1..=MAX_SNAPSHOTS).contains(&minimum) {
        return Err(Error::Unsupported);
    }
    let references = raw
        .get("refs")
        .map(|refs| refs.as_object().ok_or(Error::Unsupported))
        .transpose()?;
    if references.is_some_and(|refs| refs.len() > MAX_SNAPSHOTS) {
        return Err(Error::Unsupported);
    }
    let mut protected = HashSet::new();
    for (name, value) in references.into_iter().flat_map(|refs| refs.iter()) {
        let reference: SnapshotReference =
            serde_json::from_value(value.clone()).map_err(|_| Error::Unsupported)?;
        if metadata.snapshot_by_id(reference.snapshot_id).is_none() {
            return Err(Error::Unsupported);
        }
        match (name.as_str(), reference.retention) {
            (
                "main",
                SnapshotRetention::Branch {
                    min_snapshots_to_keep,
                    max_snapshot_age_ms,
                    ..
                },
            ) => {
                if Some(reference.snapshot_id) != metadata.current_snapshot_id() {
                    return Err(Error::Unsupported);
                }
                if let Some(value) = min_snapshots_to_keep {
                    minimum = usize::try_from(value).map_err(|_| Error::Unsupported)?;
                }
                if let Some(value) = max_snapshot_age_ms {
                    age = value;
                }
            }
            ("main", SnapshotRetention::Tag { .. }) => return Err(Error::Unsupported),
            (_, SnapshotRetention::Tag { .. }) => {
                protected.insert(reference.snapshot_id);
            }
            (_, SnapshotRetention::Branch { .. }) => {
                // Conservative local policy: never age out another branch or its retained ancestry.
                retain_lineage(
                    metadata,
                    reference.snapshot_id,
                    MAX_SNAPSHOTS,
                    i64::MIN,
                    &mut protected,
                )?;
            }
        }
    }
    if age <= 0 || !(1..=MAX_SNAPSHOTS).contains(&minimum) {
        return Err(Error::Unsupported);
    }
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Transient)?
            .as_millis(),
    )
    .map_err(|_| Error::Transient)?;
    let cutoff = now.saturating_sub(age);
    let main_lineage = if let Some(head) = metadata.current_snapshot_id() {
        // The new snapshot counts toward the minimum; retain its predecessor as well.
        retain_lineage(
            metadata,
            head,
            minimum.saturating_sub(1).max(1),
            cutoff,
            &mut protected,
        )?
    } else {
        HashSet::new()
    };
    let mut remove = Vec::new();
    for snapshot in metadata.snapshots() {
        let cutoff = if main_lineage.contains(&snapshot.snapshot_id()) {
            cutoff
        } else {
            now.saturating_sub(default_age)
        };
        if snapshot.timestamp_ms() >= cutoff || protected.contains(&snapshot.snapshot_id()) {
            continue;
        }
        remove.push(snapshot.snapshot_id());
        if let Some(token) = snapshot
            .summary()
            .additional_properties
            .get("locallycloud.batch-token")
        {
            let token = Uuid::parse_str(token)
                .map_err(|_| Error::Unsupported)?
                .to_string();
            receipts.insert(token);
        }
    }
    remove.sort_unstable();
    Ok((remove, receipts))
}

async fn inspect(
    ctx: &Context<'_>,
    target: &Target,
) -> Result<(
    Value,
    String,
    TableMetadata,
    Vec<iceberg::spec::ManifestFile>,
    usize,
)> {
    let (status, response) = ctx
        .glue(
            "GetTable",
            json!({"DatabaseName":target.database,"Name":target.table}),
        )
        .await?;
    if !status.is_success() {
        return Err(Error::Unsupported);
    }
    let table = response["Table"].clone();
    table["VersionId"].as_str().ok_or(Error::Unsupported)?;
    let metadata_uri = table["Parameters"]["metadata_location"]
        .as_str()
        .ok_or(Error::Unsupported)?
        .to_owned();
    let raw = ctx.get(&metadata_uri).await?;
    let raw_value: Value = serde_json::from_slice(&raw).map_err(|_| Error::Unsupported)?;
    let metadata: TableMetadata = serde_json::from_slice(&raw).map_err(|_| Error::Unsupported)?;
    validate_metadata(&raw_value, &metadata, ctx.bucket)?;
    if !metadata
        .location()
        .trim_end_matches('/')
        .starts_with(&format!("s3://{}/", target.bucket))
        || metadata.snapshots().len() > MAX_SNAPSHOTS
    {
        return Err(Error::Unsupported);
    }
    let mut manifests = Vec::new();
    let mut history_bytes = 0usize;
    let mut seen_manifests = HashSet::new();
    // Retain time travel and replay history; immutable manifests are shared by snapshots.
    for snapshot in metadata.snapshots() {
        let previous = ctx.get(snapshot.manifest_list()).await?;
        history_bytes = history_bytes.saturating_add(previous.len());
        if history_bytes > MAX_HISTORY_BYTES {
            return Err(Error::Unsupported);
        }
        let previous_manifests: Vec<_> =
            ManifestList::parse_with_version(&previous, FormatVersion::V2)
                .map_err(|_| Error::Unsupported)?
                .consume_entries()
                .into_iter()
                .collect();
        if previous_manifests.len() > MAX_MANIFESTS {
            return Err(Error::Unsupported);
        }
        for manifest in previous_manifests {
            if seen_manifests.insert(manifest.manifest_path.clone()) {
                if seen_manifests.len() > MAX_MANIFESTS {
                    return Err(Error::Unsupported);
                }
                let bytes = ctx.get(&manifest.manifest_path).await?;
                history_bytes = history_bytes.saturating_add(bytes.len());
                if history_bytes > MAX_HISTORY_BYTES {
                    return Err(Error::Unsupported);
                }
                let parsed = Manifest::parse_avro(&bytes).map_err(|_| Error::Unsupported)?;
                for entry in parsed.entries() {
                    s3_uri(entry.file_path(), ctx.bucket)?;
                }
            }
            if Some(snapshot.snapshot_id()) == metadata.current_snapshot_id() {
                manifests.push(manifest);
            }
        }
    }
    Ok((
        table,
        metadata_uri,
        metadata,
        manifests,
        seen_manifests.len(),
    ))
}

pub(super) async fn preflight(ctx: Context<'_>, target: &Target) -> Result<()> {
    let (_, _, metadata, manifests, manifest_count) = inspect(&ctx, target).await?;
    let raw = serde_json::to_value(&metadata).map_err(|_| Error::Unsupported)?;
    let (remove, receipts) = retention_plan(&metadata, &raw, committed_tokens(&metadata)?)?;
    replay::Index::load(&metadata)?
        .prepare(&ctx, receipts)
        .await?;
    if metadata.snapshots().len().saturating_sub(remove.len()) >= MAX_SNAPSHOTS
        || manifest_count >= MAX_MANIFESTS
        || manifests.len() >= MAX_MANIFESTS
    {
        return Err(Error::Unsupported);
    }
    compacted_entries(&ctx, &metadata, &manifests).await?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum WriteOperation {
    Insert,
    Update,
    Delete,
}

#[cfg(test)]
pub(super) async fn append(
    ctx: Context<'_>,
    target: &Target,
    token: Uuid,
    records: &[Vec<u8>],
) -> Result<()> {
    write(ctx, target, token, records, WriteOperation::Insert, &[]).await
}

fn prepare_groups(
    records: &[Vec<u8>],
    fields: &[Value],
    equality_fields: &[Value],
    partition: Option<&PartitionColumn<'_>>,
    operation: WriteOperation,
) -> Result<Vec<mutation::Group>> {
    let mut groups: BTreeMap<Option<String>, Vec<Vec<u8>>> = BTreeMap::new();
    for record in records {
        let value: Value = serde_json::from_slice(record).map_err(|_| Error::Unsupported)?;
        let partition = partition
            .map(|column| column.value(&value))
            .transpose()?
            .flatten();
        groups.entry(partition).or_default().push(record.clone());
    }
    // Validate every partition before writing any object.
    groups
        .into_iter()
        .map(|(partition, records)| {
            mutation::prepare_group(partition, records, fields, equality_fields, operation)
        })
        .collect()
}

fn rejected_rows(
    records: &[Vec<u8>],
    fields: &[Value],
    partition: Option<&PartitionColumn<'_>>,
) -> Result<Vec<usize>> {
    let fields = fields
        .iter()
        .map(|field| {
            let name = field["name"].as_str().ok_or(Error::Unsupported)?;
            let kind = field["type"].as_str().ok_or(Error::Unsupported)?;
            parquet_type(kind)?;
            Ok((name, kind, field["required"] == true))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut rejected = Vec::new();
    for (index, record) in records.iter().enumerate() {
        let row: Value = serde_json::from_slice(record).map_err(|_| Error::Unsupported)?;
        if let Some(column) = partition {
            match column.value(&row) {
                Ok(_) => {}
                Err(Error::MalformedField) => {
                    rejected.push(index);
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        let row = row.as_object().ok_or(Error::Unsupported)?;
        for &(name, kind, required) in &fields {
            let value = row.get(name).filter(|value| !value.is_null());
            let result = match value {
                None if required => return Err(Error::Unsupported),
                None => continue,
                Some(value) => match kind {
                    "string" => field_string(value).map(|_| ()),
                    "boolean" => field_bool(value).map(|_| ()),
                    "int" | "date" => field_i32(kind, value).map(|_| ()),
                    _ => field_i64(kind, value).map(|_| ()),
                },
            };
            match result {
                Ok(()) => {}
                Err(Error::MalformedField) => {
                    rejected.push(index);
                    break;
                }
                Err(error) => return Err(error),
            }
        }
    }
    if rejected.is_empty() {
        return Err(Error::MalformedField);
    }
    Ok(rejected)
}

pub(super) async fn write(
    ctx: Context<'_>,
    target: &Target,
    token: Uuid,
    records: &[Vec<u8>],
    operation: WriteOperation,
    unique_keys: &[String],
) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    // A replay receipt is checked before generating objects for a new commit attempt.
    let batch = token.to_string();
    for _ in 0..MAX_COMMIT_ATTEMPTS {
        let (table, metadata_uri, metadata, mut manifests, manifest_count) =
            inspect(&ctx, target).await?;
        let raw = serde_json::to_value(&metadata).map_err(|_| Error::Unsupported)?;
        let version = table["VersionId"].as_str().ok_or(Error::Unsupported)?;
        let root = metadata.location().trim_end_matches('/');
        let receipts = committed_tokens(&metadata)?;
        let index = replay::Index::load(&metadata)?;
        if receipts.contains(&batch)
            || metadata.snapshots().any(|snapshot| {
                snapshot
                    .summary()
                    .additional_properties
                    .get("locallycloud.batch-token")
                    == Some(&batch)
            })
            || index.contains(&ctx, &batch).await?
        {
            return Ok(());
        }
        let (remove, receipts) = retention_plan(&metadata, &raw, receipts)?;
        let receipt_plan = index.prepare(&ctx, receipts).await?;
        let equality_fields = match operation {
            WriteOperation::Insert => Vec::new(),
            WriteOperation::Update | WriteOperation::Delete => {
                mutation::key_fields(&raw, unique_keys)?
            }
        };
        let partition_column = partition_column(&raw)?;
        let fields = schema_fields(&raw)?;
        let groups = match prepare_groups(
            records,
            fields,
            &equality_fields,
            partition_column.as_ref(),
            operation,
        ) {
            Err(Error::MalformedField) if operation == WriteOperation::Insert => {
                return Err(Error::RejectedRows(rejected_rows(
                    records,
                    fields,
                    partition_column.as_ref(),
                )?));
            }
            groups => groups?,
        };
        // An update publishes separate data and equality-delete manifests.
        let additional_manifests = if operation == WriteOperation::Update {
            2
        } else {
            1
        };
        if metadata.snapshots().len().saturating_sub(remove.len()) >= MAX_SNAPSHOTS
            || manifest_count.saturating_add(additional_manifests) > MAX_MANIFESTS
            || manifests.len().saturating_add(additional_manifests) > MAX_MANIFESTS
        {
            return Err(Error::Unsupported);
        }
        let compacted = match operation {
            WriteOperation::Insert => compacted_entries(&ctx, &metadata, &manifests).await?,
            // Delete-aware manifest maintenance requires a separate live-row gate.
            // Never compact away equality deletes or change their sequence inheritance.
            WriteOperation::Update | WriteOperation::Delete => None,
        };
        if compacted
            .as_ref()
            .is_some_and(|entries| entries.len().saturating_add(groups.len()) > MAX_COMPACTED_FILES)
        {
            return Err(Error::Unsupported);
        }
        let snapshot_id = (Uuid::new_v4().as_u128() & i64::MAX as u128) as i64;
        let seq = metadata
            .last_sequence_number()
            .checked_add(1)
            .ok_or(Error::Unsupported)?;
        let manifest_uri = format!("{root}/metadata/{batch}-{snapshot_id}.avro");
        let list_uri = format!("{root}/metadata/{batch}-{snapshot_id}-list.avro");
        let new_meta_uri = format!("{root}/metadata/{batch}-{snapshot_id}.metadata.json");
        let mut files = Vec::new();
        let mut delete_files = Vec::new();
        let equality_ids = equality_fields
            .iter()
            .map(|field| {
                field["id"]
                    .as_i64()
                    .and_then(|id| i32::try_from(id).ok())
                    .ok_or(Error::Unsupported)
            })
            .collect::<Result<Vec<_>>>()?;
        for (index, group) in groups.into_iter().enumerate() {
            let mutation::Group {
                partition,
                count,
                data,
                deletes,
            } = group;
            // Partition values are data, never object path fragments.
            let data_uri = match operation {
                WriteOperation::Insert => format!("{root}/data/{batch}-{index}.parquet"),
                // A CAS retry may read a newer base image. Never replace an object
                // another attempt has already published in a committed snapshot.
                WriteOperation::Update | WriteOperation::Delete => {
                    format!("{root}/data/{batch}-{snapshot_id}-{index}.parquet")
                }
            };
            let partition = match &partition_column {
                Some(column) => column.tuple(partition.as_deref())?,
                None => Struct::empty(),
            };
            if let Some(parquet) = data {
                let size = parquet.len();
                ctx.put(&data_uri, Bytes::from(parquet)).await?;
                files.push(
                    DataFileBuilder::default()
                        .content(DataContentType::Data)
                        .file_path(data_uri)
                        .file_format(DataFileFormat::Parquet)
                        .record_count(count as u64)
                        .file_size_in_bytes(size as u64)
                        .partition(partition.clone())
                        .partition_spec_id(metadata.default_partition_spec_id())
                        .build()
                        .map_err(|_| Error::Unsupported)?,
                );
            }
            if let Some(parquet) = deletes {
                let delete_uri =
                    format!("{root}/data/{batch}-{snapshot_id}-{index}-eq-delete.parquet");
                let size = parquet.len();
                ctx.put(&delete_uri, Bytes::from(parquet)).await?;
                delete_files.push(
                    DataFileBuilder::default()
                        .content(DataContentType::EqualityDeletes)
                        .file_path(delete_uri)
                        .file_format(DataFileFormat::Parquet)
                        .record_count(count as u64)
                        .file_size_in_bytes(size as u64)
                        .partition(partition)
                        .partition_spec_id(metadata.default_partition_spec_id())
                        .equality_ids(Some(equality_ids.clone()))
                        .build()
                        .map_err(|_| Error::Unsupported)?,
                );
            }
        }
        let io = FileIO::new_with_memory();
        if !files.is_empty()
            || compacted
                .as_ref()
                .is_some_and(|entries| !entries.is_empty())
        {
            let manifest_mem = format!("memory:///{batch}-{snapshot_id}.avro");
            let output = io.new_output(&manifest_mem).map_err(|_| Error::Transient)?;
            let mut writer = ManifestWriterBuilder::new(
                output,
                Some(snapshot_id),
                metadata.current_schema().clone(),
                metadata.default_partition_spec().as_ref().clone(),
            )
            .build_v2_data();
            if let Some(entries) = compacted {
                for entry in entries {
                    writer
                        .add_existing_file(
                            entry.data_file,
                            entry.snapshot_id.ok_or(Error::Unsupported)?,
                            entry.sequence_number.ok_or(Error::Unsupported)?,
                            entry.file_sequence_number,
                        )
                        .map_err(|_| Error::Unsupported)?;
                }
                manifests.clear();
            }
            for file in files {
                writer.add_file(file, seq).map_err(|_| Error::Transient)?;
            }
            let mut manifest = writer
                .write_manifest_file()
                .await
                .map_err(|_| Error::Transient)?;
            let manifest_bytes = io
                .new_input(&manifest_mem)
                .map_err(|_| Error::Transient)?
                .read()
                .await
                .map_err(|_| Error::Transient)?;
            manifest.manifest_path = manifest_uri.clone();
            if manifest_bytes.len() > MAX_BODY {
                return Err(Error::Unsupported);
            }
            ctx.put(&manifest_uri, manifest_bytes).await?;
            manifests.push(manifest);
        }
        if !delete_files.is_empty() {
            let delete_manifest = mutation::write_delete_manifest(
                &ctx,
                &metadata,
                &io,
                &batch,
                snapshot_id,
                seq,
                delete_files,
            )
            .await?;
            manifests.push(delete_manifest);
        }
        let list_mem = format!("memory:///{batch}-{snapshot_id}-list.avro");
        let mut list_writer = ManifestListWriter::v2(
            io.new_output(&list_mem)
                .map_err(|_| Error::Transient)?
                .writer()
                .await
                .map_err(|_| Error::Transient)?,
            snapshot_id,
            metadata.current_snapshot_id(),
            seq,
        );
        list_writer
            .add_manifests(manifests.into_iter())
            .map_err(|_| Error::Transient)?;
        list_writer.close().await.map_err(|_| Error::Transient)?;
        let list_bytes = io
            .new_input(&list_mem)
            .map_err(|_| Error::Transient)?
            .read()
            .await
            .map_err(|_| Error::Transient)?;
        ctx.put(&list_uri, list_bytes).await?;
        let snapshot = Snapshot::builder()
            .with_snapshot_id(snapshot_id)
            .with_parent_snapshot_id(metadata.current_snapshot_id())
            .with_sequence_number(seq)
            .with_timestamp_ms(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| Error::Transient)?
                    .as_millis() as i64,
            )
            .with_manifest_list(list_uri)
            .with_summary(Summary {
                operation: match operation {
                    WriteOperation::Insert => Operation::Append,
                    WriteOperation::Update | WriteOperation::Delete => Operation::Overwrite,
                },
                additional_properties: HashMap::from([(
                    "locallycloud.batch-token".into(),
                    batch.clone(),
                )]),
            })
            .with_schema_id(metadata.current_schema_id())
            .build();
        let mut builder = metadata
            .into_builder(Some(metadata_uri))
            .remove_snapshots(&remove);
        for id in remove {
            builder = builder
                .remove_statistics(id)
                .remove_partition_statistics(id);
        }
        if receipt_plan.remove_inline {
            builder = builder
                .remove_properties(&[COMMITTED_TOKENS.into()])
                .map_err(|_| Error::Transient)?;
        }
        if !receipt_plan.properties.is_empty() {
            builder = builder
                .set_properties(receipt_plan.properties.clone())
                .map_err(|_| Error::Transient)?;
        }
        let updated = builder
            .set_branch_snapshot(snapshot, "main")
            .map_err(|_| Error::Transient)?
            .build()
            .map_err(|_| Error::Transient)?
            .metadata;
        let updated_bytes = serde_json::to_vec(&updated).map_err(|_| Error::Transient)?;
        if updated_bytes.len() > MAX_BODY {
            return Err(Error::Unsupported);
        }
        receipt_plan.publish(&ctx).await?;
        ctx.put(&new_meta_uri, Bytes::from(updated_bytes)).await?;
        let mut input = table.as_object().ok_or(Error::Unsupported)?.clone();
        for key in [
            "CatalogId",
            "DatabaseName",
            "CreateTime",
            "UpdateTime",
            "VersionId",
        ] {
            input.remove(key);
        }
        input.entry("Parameters").or_insert_with(|| json!({}))["metadata_location"] =
            json!(new_meta_uri);
        let update = json!({
            "DatabaseName": target.database,
            "TableInput": input,
            "VersionId": version,
            "SkipArchive": true
        });
        match ctx.glue("UpdateTable", update).await {
            Ok((status, _)) if status.is_success() => return Ok(()),
            Ok(_) => return Err(Error::Transient),
            Err(Error::CommitConflict) => continue,
            Err(error) => return Err(error),
        }
    }
    Err(Error::CommitConflict)
}

#[cfg(test)]
mod tests {
    use super::s3_uri;

    #[test]
    fn s3_denial_requires_bounded_structured_error_and_matching_status() {
        use super::s3_access_denied;
        use http::StatusCode;
        let valid = b"<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code><Message>hidden</Message></Error>";
        assert!(s3_access_denied(StatusCode::FORBIDDEN, valid));
        assert!(!s3_access_denied(StatusCode::INTERNAL_SERVER_ERROR, valid));
        for body in [
            "<Error><Code>SignatureDoesNotMatch</Code></Error>",
            "<Error><Message>AccessDenied</Message></Error>",
            "<Error><Code>AccessDenied</Code>",
            "<Other><Code>AccessDenied</Code></Other>",
            "<Error><Code>AccessDenied</Code><Code>Other</Code></Error>",
            "<Error><Code><Nested>AccessDenied</Nested></Code></Error>",
            "<Error><Code>AccessDenied</Code></Error><![CDATA[trailing]]>",
            "<!DOCTYPE Error><Error><Code>AccessDenied</Code></Error>",
        ] {
            assert!(
                !s3_access_denied(StatusCode::FORBIDDEN, body.as_bytes()),
                "{body}"
            );
        }
        assert!(!s3_access_denied(StatusCode::FORBIDDEN, &vec![b'x'; 8193]));
        let deep = format!(
            "<Error>{}<Code>AccessDenied</Code>{}</Error>",
            "<x>".repeat(8),
            "</x>".repeat(8)
        );
        assert!(!s3_access_denied(StatusCode::FORBIDDEN, deep.as_bytes()));
        let deep_empty = format!(
            "<Error>{}<leaf/>{}<Code>AccessDenied</Code></Error>",
            "<x>".repeat(7),
            "</x>".repeat(7)
        );
        assert!(!s3_access_denied(
            StatusCode::FORBIDDEN,
            deep_empty.as_bytes()
        ));
    }

    #[test]
    fn iceberg_parquet_skips_extra_routing_fields_but_validates_schema_columns() {
        use super::parquet_rows;
        use bytes::Bytes;
        use parquet::file::reader::{FileReader, SerializedFileReader};
        use parquet::record::RowAccessor;
        use serde_json::json;
        let fields = vec![
            json!({"id":1,"name":"id","required":true,"type":"long"}),
            json!({"id":2,"name":"payload","required":false,"type":"string"}),
        ];
        let records = vec![
            br#"{"id":7,"payload":"kept","projection_type":"sap","extra":{"nested":true}}"#
                .to_vec(),
        ];
        assert!(super::valid_record(&records[0]));
        let bytes = parquet_rows(&records, &fields).unwrap();
        let reader = SerializedFileReader::new(Bytes::from(bytes)).unwrap();
        assert_eq!(
            reader
                .metadata()
                .file_metadata()
                .schema_descr()
                .num_columns(),
            2
        );
        let row = reader.get_row_iter(None).unwrap().next().unwrap().unwrap();
        assert_eq!(row.len(), 2);
        assert_eq!(row.get_long(0).unwrap(), 7);
        assert_eq!(row.get_string(1).unwrap(), "kept");
        assert!(parquet_rows(&[br#"{"projection_type":"sap"}"#.to_vec()], &fields).is_err());
        assert!(parquet_rows(
            &[br#"{"id":"bad","projection_type":"sap"}"#.to_vec()],
            &fields
        )
        .is_err());
        assert!(parquet_rows(&[br#"[7,"bad"]"#.to_vec()], &fields).is_err());
    }

    #[test]
    fn iceberg_s3_access_stays_in_authorized_bucket() {
        assert!(s3_uri("s3://lake/table/metadata.json", "lake").is_ok());
        assert!(s3_uri("s3://other/table/metadata.json", "lake").is_err());
        assert!(s3_uri("s3://lake-other/table/metadata.json", "lake").is_err());
    }

    #[test]
    fn parquet_writer_preserves_the_last_column_at_the_schema_limit() {
        use super::{parquet_rows, MAX_SCHEMA_FIELDS};
        use bytes::Bytes;
        use parquet::file::reader::{FileReader, SerializedFileReader};
        use parquet::record::RowAccessor;
        use serde_json::json;

        let fields = (1..=MAX_SCHEMA_FIELDS)
            .map(|id| json!({"id":id,"name":format!("column_{id}"),"type":"string","required":false}))
            .collect::<Vec<_>>();
        let record = json!({format!("column_{MAX_SCHEMA_FIELDS}"):"last"});
        let parquet = parquet_rows(&[record.to_string().into_bytes()], &fields).unwrap();
        let reader = SerializedFileReader::new(Bytes::from(parquet)).unwrap();
        assert_eq!(
            reader
                .metadata()
                .file_metadata()
                .schema_descr()
                .num_columns(),
            MAX_SCHEMA_FIELDS
        );
        let row = reader.get_row_iter(None).unwrap().next().unwrap().unwrap();
        assert_eq!(row.len(), MAX_SCHEMA_FIELDS);
        assert_eq!(row.get_string(MAX_SCHEMA_FIELDS - 1).unwrap(), "last");
    }
}

#[cfg(test)]
mod dispatch_config_tests {
    use super::*;
    use async_trait::async_trait;
    use axum::response::Response;
    use locallycloud_core::handler::{NativeHandler, ServiceRequest};
    use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
    use std::time::Duration;

    struct Stalled(std::sync::Mutex<Vec<String>>);
    #[async_trait]
    impl NativeHandler for Stalled {
        async fn handle(&self, request: ServiceRequest) -> Response {
            self.0.lock().unwrap().push(
                request.headers[http::header::AUTHORIZATION]
                    .to_str()
                    .unwrap()
                    .to_owned(),
            );
            std::future::pending().await
        }
    }
    #[tokio::test]
    async fn iceberg_dispatch_uses_injected_scope_and_deadline() {
        let registry = ServiceRegistry::with_known_services();
        InternalDispatcher::ensure_standalone(&registry);
        let handler = Arc::new(Stalled(std::sync::Mutex::new(Vec::new())));
        for (service, protocol) in [("s3", AwsProtocol::RestXml), ("glue", AwsProtocol::Json11)] {
            registry.register_native(
                ServiceName::new(service),
                ServiceMetadata::new(protocol, None),
                handler.clone(),
            );
        }
        let dispatcher = registry.internal_dispatcher().unwrap();
        let context = Context {
            dispatcher: &dispatcher,
            dispatch_timeout: Duration::from_millis(20),
            account: "123456789012",
            region: "eu-west-1",
            bucket: "deadline-test",
            role_arn: "arn:aws:iam::123456789012:role/firehose",
        };
        for (target, service) in [(None, "s3"), (Some("AWSGlue.GetTable"), "glue")] {
            let result = tokio::time::timeout(
                Duration::from_millis(500),
                context.call(Method::POST, "/".parse().unwrap(), target, Bytes::new()),
            )
            .await
            .expect("injected deadline must precede the former ten-second limit");
            assert!(matches!(result, Err(Error::Transient)));
            assert!(handler
                .0
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .contains(&format!("/eu-west-1/{service}/aws4_request")));
        }
    }
}
