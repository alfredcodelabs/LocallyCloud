//! Metadata extraction is an injected host capability; routing decisions are journaled before writes.
use super::*;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

const MAX_QUERY_BYTES: usize = 4096;
const MAX_ROUTING_BYTES: usize = 2 * 1024 * 1024;
const MAX_JSON_ESCAPE_BYTES: usize = 6;
const JSON_ITEM_OVERHEAD_BYTES: usize = 3;
const JSON_ARRAY_OVERHEAD_BYTES: usize = 3;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct RoutingConfiguration {
    pub query: Option<String>,
    pub append_only: bool,
    pub tables: Vec<DestinationTableConfiguration>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct ProcessingConfiguration {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub processors: Vec<Processor>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Processor {
    #[serde(rename = "Type")]
    pub kind: String,
    #[serde(default)]
    pub parameters: Vec<ProcessorParameter>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct ProcessorParameter {
    pub parameter_name: String,
    pub parameter_value: String,
}

impl RoutingConfiguration {
    pub fn parse(
        processing: Option<&ProcessingConfiguration>,
        append_only: bool,
        tables: Vec<DestinationTableConfiguration>,
    ) -> Result<Option<Self>, FirehoseError> {
        let query = metadata_query(processing)?;
        if query.is_none() && tables.len() != 1 {
            return Err(FirehoseError::InvalidArgument(
                "Multiple Iceberg tables require MetadataExtraction routing".into(),
            ));
        }
        if query.is_none()
            && append_only
            && tables
                .first()
                .is_some_and(|table| table.unique_keys.is_empty())
        {
            return Ok(None);
        }
        Ok(Some(Self {
            query,
            append_only,
            tables,
        }))
    }

    pub fn description(&self) -> Option<ProcessingConfiguration> {
        self.query.as_deref().map(processing_description)
    }
}

pub(super) fn metadata_query(
    processing: Option<&ProcessingConfiguration>,
) -> Result<Option<String>, FirehoseError> {
    if processing.is_some_and(|config| config.enabled && config.processors.len() != 1) {
        return Err(unsupported(
            "ProcessingConfiguration supports one MetadataExtraction processor",
        ));
    }
    Ok(parse_processors(processing, false)?.query)
}

#[derive(Default)]
pub(super) struct S3Processors {
    pub query: Option<String>,
    pub append_delimiter: bool,
}

pub(super) fn parse_processors(
    processing: Option<&ProcessingConfiguration>,
    allow_delimiter: bool,
) -> Result<S3Processors, FirehoseError> {
    let mut parsed = S3Processors::default();
    let Some(config) = processing.filter(|config| config.enabled) else {
        return Ok(parsed);
    };
    for processor in &config.processors {
        match processor.kind.as_str() {
            "MetadataExtraction" if parsed.query.is_none() => {
                parsed.query = Some(parse_metadata_processor(processor)?);
            }
            "AppendDelimiterToRecord" if allow_delimiter && !parsed.append_delimiter => {
                if !processor.parameters.is_empty() {
                    return Err(unsupported("AppendDelimiterToRecord parameters"));
                }
                parsed.append_delimiter = true;
            }
            "MetadataExtraction" | "AppendDelimiterToRecord" if allow_delimiter => {
                return Err(FirehoseError::InvalidArgument(format!(
                    "ProcessingConfiguration repeats {}",
                    processor.kind
                )));
            }
            _ => return Err(unsupported("ProcessingConfiguration.Processors.Type")),
        }
    }
    Ok(parsed)
}

fn parse_metadata_processor(processor: &Processor) -> Result<String, FirehoseError> {
    let mut parameters = BTreeMap::new();
    for parameter in &processor.parameters {
        if !matches!(
            parameter.parameter_name.as_str(),
            "MetadataExtractionQuery" | "JsonParsingEngine"
        ) || parameters
            .insert(
                parameter.parameter_name.as_str(),
                parameter.parameter_value.as_str(),
            )
            .is_some()
        {
            return Err(FirehoseError::InvalidArgument(
                "MetadataExtraction parameters must be unique and supported".into(),
            ));
        }
    }
    if parameters.get("JsonParsingEngine") != Some(&"JQ-1.6") {
        return Err(FirehoseError::InvalidArgument(
            "MetadataExtraction requires JsonParsingEngine=JQ-1.6".into(),
        ));
    }
    let query = parameters.get("MetadataExtractionQuery").ok_or_else(|| {
        FirehoseError::InvalidArgument("MetadataExtractionQuery is required".into())
    })?;
    validate_query(query)?;
    Ok((*query).to_owned())
}

pub(super) fn processing_description(query: &str) -> ProcessingConfiguration {
    ProcessingConfiguration {
        enabled: true,
        processors: vec![Processor {
            kind: "MetadataExtraction".into(),
            parameters: vec![
                ProcessorParameter {
                    parameter_name: "MetadataExtractionQuery".into(),
                    parameter_value: query.to_owned(),
                },
                ProcessorParameter {
                    parameter_name: "JsonParsingEngine".into(),
                    parameter_value: "JQ-1.6".into(),
                },
            ],
        }],
    }
}

pub(super) fn s3_processing_description(
    query: Option<&str>,
    append_delimiter: bool,
) -> Option<ProcessingConfiguration> {
    let mut config = query
        .map(processing_description)
        .unwrap_or(ProcessingConfiguration {
            enabled: true,
            processors: Vec::new(),
        });
    if append_delimiter {
        config.processors.push(Processor {
            kind: "AppendDelimiterToRecord".into(),
            parameters: Vec::new(),
        });
    }
    (!config.processors.is_empty()).then_some(config)
}

fn validate_query(query: &str) -> Result<(), FirehoseError> {
    if query.is_empty() || query.len() > MAX_QUERY_BYTES || query.contains('\0') {
        return Err(FirehoseError::InvalidArgument(
            "MetadataExtractionQuery must contain 1-4096 bytes".into(),
        ));
    }
    // Capability validation is separate from jq parsing. Strings and comments do not
    // load modules, but interpolation switches back into executable jq expressions.
    if loads_host_module(query) {
        return Err(FirehoseError::InvalidArgument(
            "MetadataExtractionQuery cannot load host modules".into(),
        ));
    }
    Ok(())
}

fn loads_host_module(query: &str) -> bool {
    enum Context {
        Code(usize),
        String,
    }
    let bytes = query.as_bytes();
    let mut contexts = vec![Context::Code(0)];
    let mut index = 0;
    while index < bytes.len() {
        match contexts.last_mut() {
            Some(Context::String) => match bytes[index] {
                b'"' => {
                    contexts.pop();
                    index += 1;
                }
                b'\\' if bytes.get(index + 1) == Some(&b'(') => {
                    contexts.push(Context::Code(1));
                    index += 2;
                }
                b'\\' => index = (index + 2).min(bytes.len()),
                _ => index += 1,
            },
            Some(Context::Code(depth)) => match bytes[index] {
                b'#' => {
                    while index < bytes.len() && bytes[index] != b'\n' {
                        index += 1;
                    }
                }
                b'"' => {
                    contexts.push(Context::String);
                    index += 1;
                }
                b'(' if *depth > 0 => {
                    *depth += 1;
                    index += 1;
                }
                b')' if *depth > 0 => {
                    *depth -= 1;
                    if *depth == 0 {
                        contexts.pop();
                    }
                    index += 1;
                }
                byte if byte.is_ascii_alphabetic() || byte == b'_' => {
                    let start = index;
                    index += 1;
                    while bytes
                        .get(index)
                        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    {
                        index += 1;
                    }
                    if matches!(&query[start..index], "import" | "include" | "modulemeta") {
                        return true;
                    }
                }
                _ => index += 1,
            },
            None => return true,
        }
    }
    false
}

#[derive(Debug)]
pub(super) enum ExtractionError {
    Unavailable,
    Invalid,
    Limit,
}

#[async_trait]
pub(super) trait MetadataEvaluator: Send + Sync {
    async fn validate(&self, query: &str) -> Result<(), ExtractionError>;
    async fn extract(
        &self,
        query: &str,
        records: &[Vec<u8>],
    ) -> Result<Vec<Value>, ExtractionError>;
    async fn extract_partition_keys(
        &self,
        query: &str,
        keys: &[&str],
        records: &[Vec<u8>],
    ) -> Result<Vec<Option<Vec<Value>>>, ExtractionError>;
}

pub(super) struct JqEvaluator {
    executable: PathBuf,
    timeout: Duration,
    capacity: Arc<tokio::sync::Semaphore>,
}

impl JqEvaluator {
    pub fn with_config(config: &crate::FirehoseConfig) -> Self {
        Self {
            executable: config.metadata_jq_path.clone(),
            timeout: Duration::from_secs(config.metadata_query_timeout_secs),
            capacity: Arc::new(tokio::sync::Semaphore::new(
                config.metadata_max_concurrency as usize,
            )),
        }
    }

    #[cfg(test)]
    pub fn new(executable: PathBuf) -> Self {
        Self::with_config(&crate::FirehoseConfig {
            metadata_jq_path: executable,
            ..Default::default()
        })
    }

    async fn execute(
        &self,
        program: &str,
        args: &[&str],
        input: Vec<u8>,
    ) -> Result<Vec<u8>, ExtractionError> {
        let _permit = tokio::time::timeout(self.timeout, self.capacity.acquire())
            .await
            .map_err(|_| ExtractionError::Limit)?
            .map_err(|_| ExtractionError::Unavailable)?;
        let mut command = tokio::process::Command::new(&self.executable);
        command
            .args(["--compact-output", "--slurp", "-L", "/dev/null"])
            .args(args)
            .args(["--", program])
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // SAFETY: only async-signal-safe setrlimit calls execute between fork and exec.
        unsafe {
            command.pre_exec(|| {
                for (resource, limit) in [
                    (libc::RLIMIT_AS, 256_u64 * 1024 * 1024),
                    (libc::RLIMIT_CPU, 2),
                    (libc::RLIMIT_FSIZE, 0),
                    (libc::RLIMIT_CORE, 0),
                    (libc::RLIMIT_NOFILE, 32),
                ] {
                    let limit = libc::rlimit {
                        rlim_cur: limit,
                        rlim_max: limit,
                    };
                    if libc::setrlimit(resource, &limit) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut child = command.spawn().map_err(|_| ExtractionError::Unavailable)?;
        let mut stdin = child.stdin.take().ok_or(ExtractionError::Unavailable)?;
        let stdout = child.stdout.take().ok_or(ExtractionError::Unavailable)?;
        let stderr = child.stderr.take().ok_or(ExtractionError::Unavailable)?;
        let result = tokio::time::timeout(self.timeout, async {
            tokio::try_join!(
                async move {
                    stdin.write_all(&input).await?;
                    stdin.shutdown().await
                },
                bounded_output(stdout, MAX_ROUTING_BYTES),
                bounded_output(stderr, 8192),
                child.wait(),
            )
        })
        .await;
        match result {
            Ok(Ok(((), output, _, status))) if status.success() => Ok(output),
            outcome => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                match outcome {
                    Ok(Ok(_)) => Err(ExtractionError::Invalid),
                    _ => Err(ExtractionError::Limit),
                }
            }
        }
    }

    async fn extract_results<T: serde::de::DeserializeOwned>(
        &self,
        program: &str,
        args: &[&str],
        records: &[Vec<u8>],
    ) -> Result<Vec<T>, ExtractionError> {
        let mut input = Vec::new();
        for record in records {
            input.extend(record);
            input.push(b'\n');
        }
        let output = self.execute(program, args, input).await?;
        let results: Vec<T> =
            serde_json::from_slice(&output).map_err(|_| ExtractionError::Invalid)?;
        if results.len() != records.len() {
            return Err(ExtractionError::Invalid);
        }
        Ok(results)
    }
}

async fn bounded_output(reader: impl AsyncRead + Unpin, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut bytes = vec![];
    reader
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > limit {
        return Err(std::io::Error::other("jq output limit exceeded"));
    }
    Ok(bytes)
}

#[async_trait]
impl MetadataEvaluator for JqEvaluator {
    async fn validate(&self, query: &str) -> Result<(), ExtractionError> {
        validate_query(query).map_err(|_| ExtractionError::Invalid)?;
        self.execute(
            &format!("if false then ({query}) else null end"),
            &[],
            vec![],
        )
        .await
        .map(|_| ())
    }

    async fn extract(
        &self,
        query: &str,
        records: &[Vec<u8>],
    ) -> Result<Vec<Value>, ExtractionError> {
        validate_query(query).map_err(|_| ExtractionError::Invalid)?;
        self.extract_results(
            &format!("map(try ([({query})] | if length == 1 then .[0] else null end) catch null)"),
            &[],
            records,
        )
        .await
    }

    async fn extract_partition_keys(
        &self,
        query: &str,
        keys: &[&str],
        records: &[Vec<u8>],
    ) -> Result<Vec<Option<Vec<Value>>>, ExtractionError> {
        validate_query(query).map_err(|_| ExtractionError::Invalid)?;
        let key_names = serde_json::to_string(keys).map_err(|_| ExtractionError::Invalid)?;
        let prefix_limit = MAX_EXTENDED_S3_PREFIX_BYTES.to_string();
        let args = [
            "--argjson",
            "lc_keys",
            &key_names,
            "--argjson",
            "lc_prefix_limit",
            &prefix_limit,
        ];
        let program = format!(
            "map(try ([limit(2; (\n{query}\n))]
                      | if length == 1 and (.[0] | type == \"object\") then
                          .[0] as $metadata
                          | [$lc_keys[] | $metadata[.]]
                          | if any(.[]; type != \"string\" and type != \"number\")
                               or (map(tostring | utf8bytelength) | add) > $lc_prefix_limit
                            then null else . end
                        else null end) catch null)"
        );
        // The selected values occupy at most one prefix before JSON escaping.
        // Bound each invocation's output even when every value needs escaping.
        let row_bound = MAX_EXTENDED_S3_PREFIX_BYTES * MAX_JSON_ESCAPE_BYTES
            + keys.len() * JSON_ITEM_OVERHEAD_BYTES
            + JSON_ARRAY_OVERHEAD_BYTES;
        let chunk_size = (MAX_ROUTING_BYTES - JSON_ARRAY_OVERHEAD_BYTES) / row_bound;
        let mut results = Vec::with_capacity(records.len());
        for chunk in records.chunks(chunk_size.max(1)) {
            results.extend(
                self.extract_results::<Option<Vec<Value>>>(&program, &args, chunk)
                    .await?,
            );
        }
        Ok(results)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Operation {
    Insert,
    Update,
    Delete,
}
impl Operation {
    fn parse(value: &Value) -> Option<Self> {
        match value.as_str().unwrap_or("insert") {
            "insert" if value.is_null() || value.is_string() => Some(Self::Insert),
            "update" => Some(Self::Update),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }
    pub fn iceberg(self) -> iceberg::WriteOperation {
        match self {
            Self::Insert => iceberg::WriteOperation::Insert,
            Self::Update => iceberg::WriteOperation::Update,
            Self::Delete => iceberg::WriteOperation::Delete,
        }
    }
}

pub(super) fn prefix_token(token: Uuid, prefix: &str) -> Uuid {
    let mut hash = Sha256::new();
    hash.update(token.as_bytes());
    hash.update(b"backup\0");
    hash.update(prefix.as_bytes());
    let digest = hash.finalize();
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(id)
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Group {
    pub table: usize,
    pub operation: Operation,
    pub token: Uuid,
    pub records: Vec<usize>,
    pub delivered: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rejected: Vec<usize>,
}

impl Group {
    fn reject_rows(&mut self, positions: &[usize]) -> Result<(), FailureCode> {
        if positions
            .last()
            .is_none_or(|last| *last >= self.records.len())
            || positions.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(FailureCode::InternalError);
        }
        let mut positions = positions.iter().copied().peekable();
        let mut position = 0;
        self.records.retain(|index| {
            let rejected = positions.next_if_eq(&position).is_some();
            position += 1;
            if rejected {
                self.rejected.push(*index);
            }
            !rejected
        });
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Plan {
    pub groups: Vec<Group>,
    pub failed: Vec<usize>,
    pub record_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partitioned_s3: Option<partitioning::Plan>,
}

impl Plan {
    pub fn build(
        config: &RoutingConfiguration,
        metadata: Vec<Value>,
        token: Uuid,
        record_count: usize,
    ) -> Self {
        let mut groups: BTreeMap<(usize, Operation), Vec<usize>> = BTreeMap::new();
        let mut failed = vec![];
        for (index, value) in metadata.into_iter().enumerate() {
            let selected = config.tables.iter().position(|table| {
                value.get("destinationDatabaseName").and_then(Value::as_str)
                    == Some(table.destination_database_name.as_str())
                    && value.get("destinationTableName").and_then(Value::as_str)
                        == Some(table.destination_table_name.as_str())
            });
            let operation = Operation::parse(&value["operation"]);
            match (selected, operation) {
                (Some(table), Some(operation)) if value.is_object() => {
                    groups.entry((table, operation)).or_default().push(index);
                }
                _ => failed.push(index),
            }
        }
        Self {
            groups: groups
                .into_iter()
                .map(|((table, operation), records)| {
                    let mut hash = Sha256::new();
                    hash.update(token.as_bytes());
                    hash.update(config.tables[table].destination_database_name.as_bytes());
                    hash.update([0]);
                    hash.update(config.tables[table].destination_table_name.as_bytes());
                    hash.update([0, operation as u8]);
                    let digest = hash.finalize();
                    let mut id = [0_u8; 16];
                    id.copy_from_slice(&digest[..16]);
                    Group {
                        table,
                        operation,
                        token: Uuid::from_bytes(id),
                        records,
                        delivered: false,
                        rejected: Vec::new(),
                    }
                })
                .collect(),
            failed,
            record_count,
            partitioned_s3: None,
        }
    }

    pub fn undelivered(&self) -> Vec<usize> {
        let mut records = self.failed.clone();
        records.extend(
            self.groups
                .iter()
                .flat_map(|group| group.rejected.iter().copied()),
        );
        records.extend(
            self.groups
                .iter()
                .filter(|group| !group.delivered)
                .flat_map(|group| group.records.iter().copied()),
        );
        records.sort_unstable();
        records
    }
}

impl Plan {
    fn validate(&self, table_count: usize, count: usize) -> bool {
        if self.partitioned_s3.is_some()
            || self.record_count != count
            || self.groups.len() > count
            || self.failed.len() > count
        {
            return false;
        }
        let mut indices = self.failed.clone();
        let mut groups = std::collections::BTreeSet::new();
        for group in &self.groups {
            if group.table >= table_count
                || (group.records.is_empty() && group.rejected.is_empty())
                || (!group.rejected.is_empty() && group.operation != Operation::Insert)
                || !groups.insert((group.table, group.operation))
            {
                return false;
            }
            indices.extend(&group.records);
            indices.extend(&group.rejected);
        }
        indices.sort_unstable();
        indices.len() == count && indices.into_iter().eq(0..count)
    }
}

type BackupRows = BTreeMap<String, Vec<(usize, FailureCode)>>;

impl Inner {
    pub(super) fn load_routing_plan(
        &self,
        stream: &StreamKey,
        token: Uuid,
    ) -> Result<Option<Plan>, FailureCode> {
        let key = (stream.clone(), token);
        if let Some(plan) = self
            .routing_plans
            .lock()
            .map_err(|_| FailureCode::InternalError)?
            .get(&key)
            .cloned()
        {
            return Ok(Some(plan));
        }
        let Some(state) = &self.state else {
            return Ok(None);
        };
        let plan = {
            use rusqlite::OptionalExtension;
            let connection = state.connection().map_err(|_| FailureCode::InternalError)?;
            let bytes: Option<String> = connection.query_row(
                "SELECT plan FROM firehose_routing_plans WHERE account=?1 AND region=?2 AND name=?3 AND token=?4",
                rusqlite::params![stream.scope.account_id,stream.scope.region,stream.name,token.to_string()],
                |row| row.get(0),
            ).optional().map_err(|_| FailureCode::InternalError)?;
            bytes
                .map(|bytes| {
                    if bytes.len() > MAX_ROUTING_BYTES {
                        return Err(FailureCode::InternalError);
                    }
                    serde_json::from_str::<Plan>(&bytes).map_err(|_| FailureCode::InternalError)
                })
                .transpose()?
        };
        if let Some(plan) = &plan {
            self.routing_plans
                .lock()
                .map_err(|_| FailureCode::InternalError)?
                .insert(key, plan.clone());
        }
        Ok(plan)
    }

    pub(super) fn pending_backup_bytes(&self, key: &StreamKey, stream: &DeliveryStream) -> usize {
        let all_bytes = || {
            stream
                .retained
                .iter()
                .map(|record| record.payload.len())
                .sum()
        };
        if stream.destination.iceberg.is_none() {
            return all_bytes();
        }
        let table_count = stream
            .destination
            .routing
            .as_ref()
            .map_or(1, |config| config.tables.len());
        let Some(token) = stream.retry_token else {
            return all_bytes();
        };
        match self.load_routing_plan(key, token) {
            Ok(Some(plan)) if plan.validate(table_count, stream.retained.len()) => plan
                .undelivered()
                .into_iter()
                .filter_map(|index| stream.retained.get(index))
                .map(|record| record.payload.len())
                .sum(),
            Ok(None) => all_bytes(),
            // If the journal is unavailable/corrupt, never claim the size threshold was met.
            _ => 0,
        }
    }

    pub(super) async fn remember_routing_plan(
        self: &Arc<Self>,
        batch: &Batch,
        plan: Plan,
    ) -> Result<(), FailureCode> {
        let inner = self.clone();
        let key = batch.key.clone();
        let token = batch.token;
        let generation = batch.generation;
        tokio::task::spawn_blocking(move || {
            let streams = inner.streams.lock().map_err(|_| FailureCode::InternalError)?;
            if !streams.get(&key).is_some_and(|stream| stream.owns_batch(generation, token)) {
                return Err(FailureCode::InternalError);
            }
            if let Some(state) = &inner.state {
                let bytes = serde_json::to_string(&plan).map_err(|_| FailureCode::InternalError)?;
                if bytes.len() > MAX_ROUTING_BYTES { return Err(FailureCode::InternalError); }
                let connection = state.connection().map_err(|_| FailureCode::InternalError)?;
                connection.execute(
                    "INSERT INTO firehose_routing_plans(account,region,name,token,plan) VALUES(?1,?2,?3,?4,?5)
                     ON CONFLICT(account,region,name,token) DO UPDATE SET plan=excluded.plan",
                    rusqlite::params![key.scope.account_id,key.scope.region,key.name,token.to_string(),bytes],
                ).map_err(|_| FailureCode::InternalError)?;
            }
            inner.routing_plans.lock().map_err(|_| FailureCode::InternalError)?.insert((key,token),plan);
            Ok(())
        }).await.map_err(|_| FailureCode::InternalError)?
    }

    async fn load_batch_routing_plan(
        self: &Arc<Self>,
        batch: &Batch,
    ) -> Result<Option<Plan>, FailureCode> {
        let inner = self.clone();
        let key = batch.key.clone();
        let token = batch.token;
        let generation = batch.generation;
        tokio::task::spawn_blocking(move || {
            let streams = inner
                .streams
                .lock()
                .map_err(|_| FailureCode::InternalError)?;
            if !streams
                .get(&key)
                .is_some_and(|stream| stream.owns_batch(generation, token))
            {
                return Err(FailureCode::InternalError);
            }
            inner.load_routing_plan(&key, token)
        })
        .await
        .map_err(|_| FailureCode::InternalError)?
    }

    async fn routing_plan(self: &Arc<Self>, batch: &Batch) -> Result<Plan, FailureCode> {
        let config = batch.destination.routing.as_ref();
        let cached = if config.is_some() || batch.replaying_retained {
            self.load_batch_routing_plan(batch).await?
        } else {
            None
        };
        if let Some(plan) = cached {
            return if plan.validate(
                config.map_or(1, |config| config.tables.len()),
                batch.records.len(),
            ) {
                Ok(plan)
            } else {
                Err(FailureCode::InternalError)
            };
        }
        let Some(config) = config else {
            return Ok(Plan {
                groups: vec![Group {
                    table: 0,
                    operation: Operation::Insert,
                    token: batch.token,
                    records: (0..batch.records.len()).collect(),
                    delivered: false,
                    rejected: Vec::new(),
                }],
                failed: Vec::new(),
                record_count: batch.records.len(),
                partitioned_s3: None,
            });
        };
        let metadata = match &config.query {
            Some(query) => self
                .metadata_evaluator
                .extract(query, &batch.records)
                .await
                .map_err(|_| FailureCode::MetadataExtractionFailed)?,
            None => {
                let table = config.tables.first().ok_or(FailureCode::InternalError)?;
                vec![
                    json!({"destinationDatabaseName":table.destination_database_name,"destinationTableName":table.destination_table_name,"operation":"insert"});
                    batch.records.len()
                ]
            }
        };
        if metadata.len() != batch.records.len() {
            return Err(FailureCode::MetadataExtractionFailed);
        }
        let plan = Plan::build(config, metadata, batch.token, batch.records.len());
        self.remember_routing_plan(batch, plan.clone()).await?;
        Ok(plan)
    }

    pub(super) async fn deliver_iceberg_batch(
        self: &Arc<Self>,
        batch: &Batch,
        default_target: &iceberg::Target,
        dispatcher: &locallycloud_core::integration::InternalDispatcher,
    ) -> Result<(), FailureCode> {
        use std::borrow::Cow;
        let routing = batch.destination.routing.as_ref();
        let mut plan = self.routing_plan(batch).await?;
        for index in 0..plan.groups.len() {
            let mut group = plan
                .groups
                .get(index)
                .cloned()
                .ok_or(FailureCode::InternalError)?;
            if group.delivered {
                continue;
            }
            let (target, keys) = match routing {
                Some(config) => {
                    let table = config
                        .tables
                        .get(group.table)
                        .ok_or(FailureCode::InternalError)?;
                    (
                        Cow::Owned(iceberg::Target {
                            database: table.destination_database_name.clone(),
                            table: table.destination_table_name.clone(),
                            bucket: batch.destination.bucket.clone(),
                        }),
                        table.unique_keys.as_slice(),
                    )
                }
                None => (Cow::Borrowed(default_target), &[][..]),
            };
            while !group.records.is_empty() {
                let records = if group.records.iter().copied().eq(0..batch.records.len()) {
                    Cow::Borrowed(batch.records.as_slice())
                } else {
                    Cow::Owned(
                        group
                            .records
                            .iter()
                            .map(|index| {
                                batch
                                    .records
                                    .get(*index)
                                    .cloned()
                                    .ok_or(FailureCode::InternalError)
                            })
                            .collect::<Result<Vec<_>, _>>()?,
                    )
                };
                let result = iceberg::write(
                    iceberg::Context {
                        dispatcher,
                        dispatch_timeout: Duration::from_secs(self.config.s3_dispatch_timeout_secs),
                        account: &batch.key.scope.account_id,
                        region: &batch.key.scope.region,
                        bucket: &target.bucket,
                        role_arn: &batch.destination.role_arn,
                    },
                    &target,
                    group.token,
                    &records,
                    group.operation.iceberg(),
                    keys,
                )
                .await;
                match result {
                    Ok(()) => break,
                    Err(iceberg::Error::RejectedRows(positions)) if group.rejected.is_empty() => {
                        // Keep the rejected indices before the valid subset can commit.
                        // A replay receipt alone cannot recover the failed subset.
                        group.reject_rows(&positions)?;
                        plan.groups[index] = group.clone();
                        self.remember_routing_plan(batch, plan.clone()).await?;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            group.delivered = true;
            let journaled = routing.is_some() || !group.rejected.is_empty();
            plan.groups[index] = group;
            if journaled {
                self.remember_routing_plan(batch, plan.clone()).await?;
            }
        }
        if !plan.failed.is_empty() {
            return Err(FailureCode::MetadataExtractionFailed);
        }
        if plan.groups.iter().any(|group| !group.rejected.is_empty()) {
            return Err(FailureCode::MalformedIcebergField);
        }
        Ok(())
    }

    pub(super) async fn backup_groups(
        self: &Arc<Self>,
        batch: &Batch,
    ) -> Result<BackupRows, FailureCode> {
        let backup = batch
            .destination
            .error_backup
            .as_ref()
            .ok_or(FailureCode::InternalError)?;
        let config = batch.destination.routing.as_ref();
        let plan = self.load_batch_routing_plan(batch).await?;
        let Some(plan) = plan else {
            return Ok(BTreeMap::from([(
                if config.is_some() {
                    backup
                        .global_prefix
                        .as_ref()
                        .unwrap_or(&backup.prefix)
                        .clone()
                } else {
                    backup.prefix.clone()
                },
                (0..batch.records.len())
                    .map(|index| (index, batch.primary_failure))
                    .collect(),
            )]));
        };
        if !plan.validate(
            config.map_or(1, |config| config.tables.len()),
            batch.records.len(),
        ) {
            return Err(FailureCode::InternalError);
        }
        let mut groups = BackupRows::new();
        if !plan.failed.is_empty() {
            groups.insert(
                backup
                    .global_prefix
                    .clone()
                    .unwrap_or_else(|| backup.prefix.clone()),
                plan.failed
                    .into_iter()
                    .map(|index| (index, FailureCode::MetadataExtractionFailed))
                    .collect(),
            );
        }
        for group in plan.groups {
            if group.delivered && group.rejected.is_empty() {
                continue;
            }
            let prefix = config
                .and_then(|config| config.tables.get(group.table))
                .and_then(|table| {
                    table
                        .s3_error_output_prefix
                        .as_ref()
                        .or(backup.global_prefix.as_ref())
                })
                .unwrap_or(&backup.prefix);
            let records = groups.entry(prefix.clone()).or_default();
            records.extend(
                group
                    .rejected
                    .into_iter()
                    .map(|index| (index, FailureCode::MalformedIcebergField)),
            );
            if !group.delivered {
                records.extend(
                    group
                        .records
                        .into_iter()
                        .map(|index| (index, batch.primary_failure)),
                );
            }
        }
        for records in groups.values_mut() {
            records.sort_unstable_by_key(|(index, _)| *index);
        }
        Ok(groups)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configured_metadata_executable_and_deadline_bound_real_process() {
        use std::os::unix::fs::PermissionsExt;
        let directory =
            std::env::temp_dir().join(format!("firehose-jq-deadline-{}", Uuid::new_v4()));
        tokio::fs::create_dir(&directory).await.unwrap();
        let executable = directory.join("slow-jq");
        std::fs::write(&executable, "#!/bin/sh\nexec /usr/bin/sleep 5\n").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let evaluator = JqEvaluator::with_config(&crate::FirehoseConfig {
            metadata_jq_path: executable,
            metadata_query_timeout_secs: 1,
            ..Default::default()
        });
        let result = tokio::time::timeout(
            Duration::from_millis(1500),
            evaluator.execute(".", &[], Vec::new()),
        )
        .await
        .expect("configured deadline must precede the old three-second limit");
        assert!(matches!(result, Err(ExtractionError::Limit)));
        assert_eq!(evaluator.capacity.available_permits(), 2);
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }

    fn table(name: &str) -> DestinationTableConfiguration {
        DestinationTableConfiguration {
            destination_database_name: "ledger".into(),
            destination_table_name: name.into(),
            unique_keys: vec!["id".into()],
            s3_error_output_prefix: Some(format!("errors/{name}/")),
            partition_spec: None,
        }
    }

    fn config() -> RoutingConfiguration {
        RoutingConfiguration { query:Some("{destinationDatabaseName:\"ledger\",destinationTableName:(if has(\"sap_status\") then \"sap\" else \"present\" end),operation:\"update\"}".into()),
            append_only:false,tables:vec![table("present"),table("sap")] }
    }

    #[test]
    fn capability_guard_allows_literals_but_checks_interpolation_and_code() {
        for query in [
            "include \"/tmp/secret\"; .",
            "import \"x\" as x; .",
            ".|modulemeta",
            "\"prefix \\(include \"x\"; .)\"",
            "\"prefix \\(\"nested \\(modulemeta)\")\"",
            "# harmless comment\ninclude \"x\"; .",
        ] {
            assert!(validate_query(query).is_err(), "{query}");
        }
        for query in [
            "{destinationTableName:\"include\"}",
            "# include is only a comment\n.",
            "\"escaped \\\\(include)\"",
            ".foo // \"import\"",
        ] {
            assert!(validate_query(query).is_ok(), "{query}");
        }
    }

    #[tokio::test]
    async fn real_jq_routes_both_branches_clears_environment_and_rejects_multiple_outputs() {
        if tokio::fs::metadata("/usr/bin/jq").await.is_err() {
            eprintln!("jq integration not executed: optional jq capability is not installed");
            return;
        }
        let evaluator = JqEvaluator::with_config(&crate::FirehoseConfig::default());
        let config = config();
        let query = config.query.as_deref().unwrap();
        evaluator.validate(query).await.unwrap();
        let metadata = evaluator
            .extract(
                query,
                &[
                    br#"{"id":1}"#.to_vec(),
                    br#"{"id":2,"sap_status":"delivered"}"#.to_vec(),
                ],
            )
            .await
            .unwrap();
        assert_eq!(metadata[0]["destinationTableName"], "present");
        assert_eq!(metadata[1]["destinationTableName"], "sap");
        let environment = evaluator
            .extract("{environment:env}", &[b"{}".to_vec()])
            .await
            .unwrap();
        assert_eq!(environment, vec![json!({"environment":{}})]);
        let ambiguous = evaluator.extract("1,2", &[b"{}".to_vec()]).await.unwrap();
        assert_eq!(ambiguous, vec![Value::Null]);
        let failed = evaluator
            .extract("error(\"must remain private\")", &[b"{}".to_vec()])
            .await
            .unwrap();
        assert_eq!(failed, vec![Value::Null]);
        assert!(evaluator
            .extract("range(0;100000000)", &[b"{}".to_vec()])
            .await
            .is_err());
    }

    #[tokio::test]
    async fn missing_jq_is_a_typed_capability_error() {
        let evaluator = JqEvaluator::new(PathBuf::from("/locallycloud-does-not-exist/jq"));
        assert!(matches!(
            evaluator.validate(".").await,
            Err(ExtractionError::Unavailable)
        ));
    }

    #[tokio::test]
    async fn saturated_evaluator_waits_before_spawning_and_releases_cancelled_waiters() {
        let evaluator = JqEvaluator::new(PathBuf::from("/locallycloud-does-not-exist/jq"));
        let permits = evaluator.capacity.acquire_many(2).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), evaluator.validate("."))
                .await
                .is_err()
        );
        drop(permits);
        assert!(matches!(
            evaluator.validate(".").await,
            Err(ExtractionError::Unavailable)
        ));
        assert_eq!(evaluator.capacity.available_permits(), 2);
    }

    #[test]
    fn plans_keep_stable_group_tokens_and_partition_failures_without_duplicate_records() {
        let config = config();
        let token = Uuid::new_v4();
        let metadata = vec![
            json!({"destinationDatabaseName":"ledger","destinationTableName":"present","operation":"update"}),
            json!({"destinationDatabaseName":"ledger","destinationTableName":"sap","operation":"update"}),
            Value::Null,
        ];
        let mut append_hint = config.clone();
        append_hint.append_only = true;
        let hinted = Plan::build(&append_hint, metadata.clone(), token, 3);
        assert_eq!(hinted.failed, vec![2]);
        let mut plan = Plan::build(&config, metadata.clone(), token, 3);
        assert!(plan.validate(config.tables.len(), 3));
        assert_eq!(plan.failed, vec![2]);
        let repeated = Plan::build(&config, metadata, token, 3);
        assert_eq!(
            plan.groups.iter().map(|g| g.token).collect::<Vec<_>>(),
            repeated.groups.iter().map(|g| g.token).collect::<Vec<_>>()
        );
        assert_ne!(plan.groups[0].token, plan.groups[1].token);
        plan.groups[0].delivered = true;
        assert_eq!(plan.undelivered(), vec![1, 2]);
        plan.groups[1].records.push(0);
        assert!(!plan.validate(config.tables.len(), 3));
    }

    fn sample_stream(destination: DestinationConfig) -> DeliveryStream {
        DeliveryStream {
            source: None,
            generation: Uuid::new_v4(),
            version: initial_version(),
            created_at: 0.0,
            destination,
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
        }
    }

    fn destination() -> DestinationConfig {
        DestinationConfig {
            role_arn: "arn:aws:iam::000000000000:role/firehose".into(),
            s3_role_arn: "arn:aws:iam::000000000000:role/firehose".into(),
            bucket_arn: "arn:aws:s3:::ledger".into(),
            bucket: "ledger".into(),
            prefix: "errors/".into(),
            iceberg: Some(iceberg::Target {
                database: "ledger".into(),
                table: "present".into(),
                bucket: "ledger".into(),
            }),
            routing: Some(config()),
            s3_buffering_hints: Some(BufferingHints {
                size_in_m_bs: Some(64),
                interval_in_seconds: Some(300),
            }),
            s3_error_output_prefix: None,
            s3_kms_key: None,
            s3_partitioning: None,
            s3_append_delimiter: false,
            iceberg_delivery: Some(IcebergDeliveryPolicy::default()),
            error_backup: Some(ErrorBackup {
                prefix: "errors/present/".into(),
                global_prefix: Some("errors/global/".into()),
                table_prefix: Some("errors/present/".into()),
                logging: None,
            }),
            logging: None,
        }
    }

    #[tokio::test]
    async fn journal_survives_restart_and_backup_excludes_confirmed_table_groups() {
        let root =
            std::env::temp_dir().join(format!("locallycloud-firehose-routing-{}", Uuid::new_v4()));
        let path = root.join("state.sqlite3");
        let state = Arc::new(StateDb::open(path.clone()).unwrap());
        let (handler, _) = FirehoseHandler::with_state(Weak::new(), state.clone()).unwrap();
        let key = StreamKey {
            scope: Scope {
                account_id: "000000000000".into(),
                region: "us-east-1".into(),
            },
            name: "routing".into(),
        };
        let mut stream = sample_stream(destination());
        handler.inner.persist_create(&key, &stream).unwrap();
        handler
            .inner
            .append_pending(
                &key,
                &mut stream,
                vec![vec![0; 1024 * 1024], b"{}".to_vec(), b"{}".to_vec()],
            )
            .unwrap();
        handler.inner.streams.lock().unwrap().insert(key, stream);
        let now = Instant::now() + Duration::from_secs(900);
        let batch = handler.inner.take_batches_at(now).pop().unwrap();
        let mut plan = Plan::build(
            &config(),
            vec![
                json!({"destinationDatabaseName":"ledger","destinationTableName":"present","operation":"update"}),
                json!({"destinationDatabaseName":"ledger","destinationTableName":"sap","operation":"update"}),
                Value::Null,
            ],
            batch.token,
            3,
        );
        plan.groups[0].delivered = true;
        handler
            .inner
            .remember_routing_plan(&batch, plan)
            .await
            .unwrap();
        drop(handler);
        drop(state);
        let reopened = Arc::new(StateDb::open(path.clone()).unwrap());
        let (restored, _) = FirehoseHandler::with_state(Weak::new(), reopened).unwrap();
        let retry = restored.inner.take_batches_at(now).pop().unwrap();
        assert_eq!(retry.token, batch.token);
        let plan = restored
            .inner
            .load_routing_plan(&batch.key, batch.token)
            .unwrap()
            .unwrap();
        assert!(plan.groups[0].delivered);
        let groups = restored.inner.backup_groups(&retry).await.unwrap();
        assert_eq!(
            groups.get("errors/global/"),
            Some(&vec![(2, FailureCode::MetadataExtractionFailed)])
        );
        assert_eq!(
            groups.get("errors/sap/"),
            Some(&vec![(1, retry.primary_failure)])
        );
        assert!(!groups.contains_key("errors/present/"));
        let mut retained = sample_stream(batch.destination.clone());
        retained.retained = batch
            .records
            .iter()
            .cloned()
            .map(BufferedRecord::from)
            .collect();
        retained.buffered_bytes = batch.records.iter().map(Vec::len).sum();
        retained.retry_token = Some(batch.token);
        retained.destination.s3_buffering_hints = Some(BufferingHints {
            size_in_m_bs: Some(1),
            interval_in_seconds: Some(300),
        });
        let pending = restored.inner.pending_backup_bytes(&batch.key, &retained);
        assert_eq!(pending, 4);
        let now = Instant::now();
        retained.exhaust_primary_at(now, pending);
        assert_eq!(
            retained.delivery_delay(now, &crate::FirehoseConfig::default()),
            Some(Duration::from_secs(300))
        );
        drop(restored);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn deleting_inflight_stream_discards_journal_before_same_name_recreation() {
        let root =
            std::env::temp_dir().join(format!("locallycloud-firehose-routing-{}", Uuid::new_v4()));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let (handler, _) = FirehoseHandler::with_state(Weak::new(), state.clone()).unwrap();
        let key = StreamKey::new(
            &Scope {
                account_id: "000000000000".into(),
                region: "us-east-1".into(),
            },
            "routing",
        );
        let mut stream = sample_stream(destination());
        handler.inner.persist_create(&key, &stream).unwrap();
        handler
            .inner
            .append_pending(&key, &mut stream, vec![b"old".to_vec()])
            .unwrap();
        handler
            .inner
            .streams
            .lock()
            .unwrap()
            .insert(key.clone(), stream);
        let now = Instant::now() + Duration::from_secs(900);
        let old = handler.inner.take_batches_at(now).pop().unwrap();
        let token = old.token;
        let plan = Plan::build(&config(), vec![Value::Null], token, 1);
        handler
            .inner
            .remember_routing_plan(&old, plan.clone())
            .await
            .unwrap();
        handler
            .delete_delivery_stream(
                DeleteDeliveryStreamRequest {
                    delivery_stream_name: key.name.clone(),
                    _allow_force_delete: None,
                },
                &key.scope,
                "delete",
            )
            .unwrap();
        assert!(*old.cancelled.borrow());
        assert!(handler
            .inner
            .load_routing_plan(&key, token)
            .unwrap()
            .is_none());

        let mut replacement = sample_stream(destination());
        let generation = replacement.generation;
        handler.inner.persist_create(&key, &replacement).unwrap();
        handler
            .inner
            .append_pending(&key, &mut replacement, vec![b"new".to_vec()])
            .unwrap();
        handler
            .inner
            .streams
            .lock()
            .unwrap()
            .insert(key.clone(), replacement);
        assert!(handler
            .inner
            .remember_routing_plan(&old, plan)
            .await
            .is_err());
        handler.inner.complete_batch_at(old, false, now);
        drop(handler);
        let (restored, _) = FirehoseHandler::with_state(Weak::new(), state.clone()).unwrap();
        assert!(restored
            .inner
            .load_routing_plan(&key, token)
            .unwrap()
            .is_none());
        let new = restored.inner.take_batches_at(now).pop().unwrap();
        assert_eq!(new.generation, generation);
        assert_ne!(new.token, token);
        assert_eq!(new.records, [b"new".to_vec()]);
        drop(restored);
        drop(state);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[test]
    fn s3_backup_buffering_honors_interval_and_size_threshold() {
        let now = Instant::now();
        let mut stream = sample_stream(destination());
        stream.retained.push_back(b"{}".to_vec().into());
        stream.buffered_bytes += b"{}".len();
        let bytes = stream
            .retained
            .iter()
            .map(|record| record.payload.len())
            .sum();
        stream.exhaust_primary_at(now, bytes);
        assert_eq!(
            stream.delivery_delay(now, &crate::FirehoseConfig::default()),
            Some(Duration::from_secs(300))
        );
        assert_eq!(
            stream.delivery_delay(
                now + Duration::from_secs(300),
                &crate::FirehoseConfig::default()
            ),
            Some(Duration::ZERO)
        );
        stream.destination.s3_buffering_hints = Some(BufferingHints {
            size_in_m_bs: Some(1),
            interval_in_seconds: Some(300),
        });
        stream.retained = VecDeque::from([vec![0; 1024 * 1024].into()]);
        stream.buffered_bytes = 1024 * 1024;
        let bytes = stream
            .retained
            .iter()
            .map(|record| record.payload.len())
            .sum();
        stream.exhaust_primary_at(now, bytes);
        assert_eq!(
            stream.delivery_delay(now, &crate::FirehoseConfig::default()),
            Some(Duration::ZERO)
        );
    }
}
