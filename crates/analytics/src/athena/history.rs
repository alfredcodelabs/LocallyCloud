//! Per-query encrypted history. Startup and mutations run on blocking workers.
use super::*;
use crate::persistence::{PersistError, Persistence};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

const SNAPSHOT_VERSION: u32 = 1;
const ACCOUNT_ID_LENGTH: usize = 12;
const INTERRUPTED_REASON: &str = "The emulator restarted before the query completed";
// https://docs.aws.amazon.com/athena/latest/APIReference/API_ListQueryExecutions.html
const MAX_QUERY_EXECUTIONS_PER_PAGE: usize = 50;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct ListQueryExecutionsRequest {
    work_group: Option<String>,
    max_results: Option<usize>,
    next_token: Option<String>,
}

#[derive(Default)]
pub(crate) struct QueryHistory {
    pub(super) queries: Arc<DashMap<QueryKey, Arc<Mutex<QueryRecord>>>>,
    pub(super) tokens: Arc<DashMap<TokenKey, TokenEntry>>,
    pub(super) lifecycle: Arc<Mutex<()>>,
}

impl QueryHistory {
    pub(super) fn list(
        &self,
        state: &crate::state::AnalyticsState,
        scope: &Scope,
        input: ListQueryExecutionsRequest,
    ) -> Result<Value, AthenaError> {
        let max = input.max_results.unwrap_or(MAX_QUERY_EXECUTIONS_PER_PAGE);
        if !(1..=MAX_QUERY_EXECUTIONS_PER_PAGE).contains(&max) {
            return Err(AthenaError::InvalidRequest(format!(
                "MaxResults must be between 1 and {MAX_QUERY_EXECUTIONS_PER_PAGE}"
            )));
        }
        let group = input.work_group.as_deref().unwrap_or(workgroups::PRIMARY);
        let _gate = self.lifecycle.lock().map_err(|_| AthenaError::Internal)?;
        workgroups::resolve(state, scope, group)?;
        let after = input
            .next_token
            .map(|token| self.cursor(scope, group, token))
            .transpose()?;

        // Retain only the requested page and one lookahead, even with a large history.
        let mut page = BinaryHeap::with_capacity(max + 1);
        for entry in self
            .queries
            .iter()
            .filter(|entry| entry.key().scope == *scope)
        {
            let query = entry.value().lock().map_err(|_| AthenaError::Internal)?;
            if workgroup(&query) != group {
                continue;
            }
            let key = (query.submission_time.to_bits(), query.id.as_str());
            if after
                .as_ref()
                .is_some_and(|(time, id)| key >= (*time, id.as_str()))
            {
                continue;
            }
            page.push(Reverse((key.0, query.id.clone())));
            if page.len() > max + 1 {
                page.pop();
            }
        }
        let mut ids: Vec<_> = page
            .into_sorted_vec()
            .into_iter()
            .map(|Reverse((_, id))| id)
            .collect();
        let more = ids.len() > max;
        ids.truncate(max);
        let mut response = json!({"QueryExecutionIds": ids});
        if more {
            response["NextToken"] = json!(ids.last());
        }
        Ok(response)
    }

    fn cursor(
        &self,
        scope: &Scope,
        group: &str,
        token: String,
    ) -> Result<(u64, String), AthenaError> {
        let invalid = || AthenaError::InvalidRequest("Invalid NextToken".into());
        if Uuid::parse_str(&token).is_err() {
            return Err(invalid());
        }
        let entry = self
            .queries
            .get(&QueryKey {
                scope: scope.clone(),
                id: token,
            })
            .ok_or_else(invalid)?;
        let query = entry.value().lock().map_err(|_| AthenaError::Internal)?;
        if workgroup(&query) != group {
            return Err(invalid());
        }
        Ok((query.submission_time.to_bits(), query.id.clone()))
    }

    pub(crate) fn restore(
        &self,
        persistence: &Arc<Persistence>,
        state: &crate::state::AnalyticsState,
    ) -> Result<(), PersistError> {
        persistence.restore_queries(|scope, id, workgroup, payload, token_payload| {
            let stored: StoredQuery = serde_json::from_slice(payload)?;
            let context =
                QueryPersistence::new(persistence.clone(), scope.clone(), self.lifecycle.clone());
            let mut record = stored.into_record(&scope, &id, &workgroup, context.clone())?;
            let token = token_payload
                .map(serde_json::from_slice::<StoredToken>)
                .transpose()?;
            if let Some(token) = &token {
                token.validate(&record)?;
                if self.tokens.contains_key(&TokenKey {
                    scope: scope.clone(),
                    token: token.token.clone(),
                }) {
                    return Err(invalid_state());
                }
            }
            let key = QueryKey {
                scope: scope.clone(),
                id: id.clone(),
            };
            if self.queries.contains_key(&key) {
                return Err(invalid_state());
            }
            if record.state.is_active() {
                record.completion_time = Some(now_epoch().map_err(|_| invalid_state())?);
                let publication = record.mutation.intent().cloned();
                let confirmed = match &publication {
                    Some(intent) if intent.receipt_required => persistence.has_iceberg_commit(
                        &scope,
                        &id,
                        &intent.database,
                        &intent.table,
                        &intent.metadata_location,
                    )?,
                    Some(intent) => state.iceberg_publication_visible(
                        &scope,
                        &intent.database,
                        &intent.table,
                        &intent.metadata_location,
                    )?,
                    None => false,
                };
                if let Some(intent) = publication.filter(|_| confirmed) {
                    record.state = QueryState::Succeeded;
                    record.mutation = QueryMutation::Committed(intent.updated);
                    record.scanned_bytes = intent.scanned;
                    record.result = Some(QueryResult::count("rows".into(), intent.updated));
                } else {
                    record.state = QueryState::Failed;
                    record.reason = Some(if record.mutation.intent().is_some() {
                        "The emulator restarted before the Iceberg catalog update could be confirmed".into()
                    } else {
                        INTERRUPTED_REASON.into()
                    });
                    record.mutation = QueryMutation::None;
                }
                if !context.update(&record)? {
                    return Err(invalid_state());
                }
                if record.state == QueryState::Succeeded {
                    if let Some(result) = &mut record.result {
                        result.rows.truncate(1);
                    }
                    record.lazy_result = record.spec.managed_results;
                }
            }
            if let Some(token) = token {
                self.tokens.insert(
                    TokenKey {
                        scope,
                        token: token.token,
                    },
                    TokenEntry {
                        query_id: id,
                        spec: token.fingerprint,
                    },
                );
            }
            self.queries.insert(key, Arc::new(Mutex::new(record)));
            Ok(())
        })
    }
}

#[derive(Clone)]
pub(super) struct QueryPersistence {
    persistence: Arc<Persistence>,
    scope: Scope,
    pub(super) lifecycle: Arc<Mutex<()>>,
}

impl QueryPersistence {
    pub(super) fn new(
        persistence: Arc<Persistence>,
        scope: Scope,
        lifecycle: Arc<Mutex<()>>,
    ) -> Self {
        Self {
            persistence,
            scope,
            lifecycle,
        }
    }

    pub(super) fn insert(
        &self,
        record: &QueryRecord,
        token: Option<(&str, &str)>,
    ) -> Result<(), PersistError> {
        let query = self.snapshot(record)?;
        let token = token
            .map(|(token, fingerprint)| -> Result<Vec<u8>, PersistError> {
                let stored = StoredToken {
                    version: SNAPSHOT_VERSION,
                    token: token.into(),
                    fingerprint: fingerprint.into(),
                };
                stored.validate(record)?;
                serde_json::to_vec(&stored).map_err(Into::into)
            })
            .transpose()?;
        self.persistence.insert_query(
            &self.scope,
            &record.id,
            workgroup(record),
            &query,
            token.as_deref(),
        )
    }

    pub(super) fn update(&self, record: &QueryRecord) -> Result<bool, PersistError> {
        let snapshot = self.snapshot(record)?;
        if record.state == QueryState::Succeeded
            && record.spec.managed_results
            && !record.lazy_result
        {
            let result = record.result.as_ref().ok_or_else(invalid_state)?;
            return self.persistence.update_query_with_result(
                &self.scope,
                &record.id,
                workgroup(record),
                &snapshot,
                &serde_json::to_vec(result)?,
            );
        }
        self.persistence
            .update_query(&self.scope, &record.id, workgroup(record), &snapshot)
    }

    pub(super) fn load_result(
        &self,
        record: &QueryRecord,
    ) -> Result<Option<QueryResult>, PersistError> {
        if record.state != QueryState::Succeeded
            || !record.spec.managed_results
            || !record.lazy_result
        {
            return Err(invalid_state());
        }
        let Some(bytes) =
            self.persistence
                .load_query_result(&self.scope, &record.id, workgroup(record))?
        else {
            return Ok(None);
        };
        let result = serde_json::from_slice::<StoredResult>(&bytes)?.into_result()?;
        validate_result(&result)?;
        let metadata = record.result.as_ref().ok_or_else(invalid_state)?;
        if result.columns.len() != metadata.columns.len()
            || !result
                .columns
                .iter()
                .zip(&metadata.columns)
                .all(|(column, expected)| {
                    column.name == expected.name && column.kind == expected.kind
                })
            || result.rows.first() != metadata.rows.first()
        {
            return Err(invalid_state());
        }
        Ok(Some(result))
    }

    fn snapshot(&self, record: &QueryRecord) -> Result<Vec<u8>, PersistError> {
        validate_record(record)?;
        let result = record.result.as_ref().map(|result| ResultRef {
            columns: &result.columns,
            rows: &result.rows[..1],
        });
        serde_json::to_vec(&QueryRef {
            version: SNAPSHOT_VERSION,
            account: self.scope.account_id(),
            region: self.scope.region(),
            id: &record.id,
            spec: &record.spec,
            output: &record.effective_output_location,
            state: record.state,
            submitted_bits: record.submission_time.to_bits(),
            completed_bits: record.completion_time.map(f64::to_bits),
            reason: record.reason.as_deref(),
            failure_kind: record.failure_kind,
            scanned_bytes: record.scanned_bytes,
            update_count: record.mutation.update_count(),
            publication: record.mutation.intent(),
            result,
            result_token: &record.result_token,
        })
        .map_err(Into::into)
    }
}

fn workgroup(record: &QueryRecord) -> &str {
    record
        .spec
        .work_group
        .as_deref()
        .unwrap_or(workgroups::PRIMARY)
}

#[derive(Serialize)]
struct QueryRef<'a> {
    version: u32,
    account: &'a str,
    region: &'a str,
    id: &'a str,
    spec: &'a QuerySpec,
    output: &'a S3Location,
    state: QueryState,
    submitted_bits: u64,
    completed_bits: Option<u64>,
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_kind: Option<super::QueryFailureKind>,
    scanned_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    update_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    publication: Option<&'a IcebergPublication>,
    result: Option<ResultRef<'a>>,
    result_token: &'a str,
}

#[derive(Serialize)]
struct ResultRef<'a> {
    columns: &'a [ResultColumn],
    rows: &'a [Vec<Option<String>>],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredQuery {
    version: u32,
    account: String,
    region: String,
    id: String,
    spec: QuerySpec,
    output: S3Location,
    state: QueryState,
    submitted_bits: u64,
    completed_bits: Option<u64>,
    reason: Option<String>,
    #[serde(default)]
    failure_kind: Option<super::QueryFailureKind>,
    scanned_bytes: u64,
    #[serde(default)]
    update_count: Option<u64>,
    #[serde(default)]
    publication: Option<IcebergPublication>,
    result: Option<StoredResult>,
    result_token: String,
}

impl StoredQuery {
    fn into_record(
        self,
        scope: &Scope,
        id: &str,
        indexed_workgroup: &str,
        persistence: QueryPersistence,
    ) -> Result<QueryRecord, PersistError> {
        if self.version != SNAPSHOT_VERSION
            || self.account != scope.account_id()
            || self.region != scope.region()
            || self.id != id
            || self.account.len() != ACCOUNT_ID_LENGTH
            || !self.account.bytes().all(|byte| byte.is_ascii_digit())
            || self.region.is_empty()
        {
            return Err(invalid_state());
        }
        let lazy_result = self.state == QueryState::Succeeded && self.spec.managed_results;
        let record = QueryRecord {
            lazy_result,
            mutation: match (self.update_count, self.publication) {
                (Some(count), None) => QueryMutation::Committed(count),
                (None, Some(intent)) => QueryMutation::Publishing(Some(intent)),
                (None, None) => QueryMutation::None,
                (Some(_), Some(_)) => return Err(invalid_state()),
            },
            lifecycle: persistence.lifecycle.clone(),
            id: self.id,
            spec: self.spec,
            effective_output_location: self.output,
            state: self.state,
            submission_time: f64::from_bits(self.submitted_bits),
            completion_time: self.completed_bits.map(f64::from_bits),
            reason: self.reason,
            failure_kind: self.failure_kind,
            scanned_bytes: self.scanned_bytes,
            result: self.result.map(StoredResult::into_result).transpose()?,
            result_token: self.result_token,
            caller: None,
            persistence: Some(persistence),
        };
        if workgroup(&record) != indexed_workgroup {
            return Err(invalid_state());
        }
        validate_record(&record)?;
        Ok(record)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredResult {
    columns: Vec<StoredColumn>,
    rows: Vec<Vec<Option<String>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredColumn {
    name: String,
    kind: String,
}

impl StoredResult {
    fn into_result(self) -> Result<QueryResult, PersistError> {
        let columns = self
            .columns
            .into_iter()
            .map(|column| {
                Ok(ResultColumn {
                    name: column.name,
                    kind: stored_kind(&column.kind).ok_or_else(invalid_state)?,
                })
            })
            .collect::<Result<Vec<_>, PersistError>>()?;
        Ok(QueryResult {
            columns,
            rows: self.rows,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredToken {
    version: u32,
    token: String,
    fingerprint: String,
}

impl StoredToken {
    fn validate(&self, record: &QueryRecord) -> Result<(), PersistError> {
        if self.version != SNAPSHOT_VERSION
            || !(MIN_CLIENT_REQUEST_TOKEN..=MAX_CLIENT_REQUEST_TOKEN)
                .contains(&self.token.chars().count())
        {
            return Err(invalid_state());
        }
        let original: StartQueryExecutionRequest = serde_json::from_str(&self.fingerprint)?;
        if original.client_request_token.as_deref() != Some(&self.token)
            || original.query_execution_context.clone().unwrap_or_default()
                != record.spec.context.clone().unwrap_or_default()
            || original
                .work_group
                .as_deref()
                .unwrap_or(workgroups::PRIMARY)
                != workgroup(record)
        {
            return Err(invalid_state());
        }
        Ok(())
    }
}

fn stored_kind(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "bigint" => "bigint",
        "integer" => "integer",
        "smallint" => "smallint",
        "tinyint" => "tinyint",
        "varchar" => "varchar",
        "boolean" => "boolean",
        "date" => "date",
        "timestamp" => "timestamp",
        "timestamptz" => "timestamptz",
        "decimal(18,2)" => "decimal(18,2)",
        "decimal(38,2)" => "decimal(38,2)",
        "double" => "double",
        "float" => "float",
        "unknown" => "unknown",
        _ => return None,
    })
}

fn validate_record(record: &QueryRecord) -> Result<(), PersistError> {
    if Uuid::parse_str(&record.id).is_err()
        || Uuid::parse_str(&record.result_token).is_err()
        || record.spec.query_string.is_empty()
        || !valid_time(record.submission_time)
        || record.completion_time.is_some_and(|time| !valid_time(time))
        || workgroups::Engine::parse(&record.spec.selected_engine, true).ok()
            != Some(record.spec.engine)
    {
        return Err(invalid_state());
    }
    let terminal = !record.state.is_active();
    if terminal != record.completion_time.is_some()
        || (record.state == QueryState::Succeeded) != record.result.is_some()
        || (record.mutation.update_count().is_some() && record.state != QueryState::Succeeded)
        || (record.mutation.is_publishing() && record.state != QueryState::Running)
        || (record.state.is_active() && record.reason.is_some())
        || (record.lazy_result
            && (record.state != QueryState::Succeeded || !record.spec.managed_results))
    {
        return Err(invalid_state());
    }
    if record.spec.managed_results {
        if !record.effective_output_location.bucket.is_empty() {
            return Err(invalid_state());
        }
    } else if record.effective_output_location.bucket.is_empty()
        || record.effective_output_location.key.is_empty()
    {
        return Err(invalid_state());
    }
    if let Some(result) = &record.result {
        validate_result(result)?;
        if record.lazy_result && result.rows.len() != 1 {
            return Err(invalid_state());
        }
    }
    Ok(())
}

fn validate_result(result: &QueryResult) -> Result<(), PersistError> {
    if result.columns.is_empty()
        || result.rows.is_empty()
        || result.rows.len() > MAX_RESULT_ROWS.saturating_add(1)
        || result
            .columns
            .iter()
            .any(|column| stored_kind(column.kind).is_none())
        || result
            .rows
            .iter()
            .any(|row| row.len() != result.columns.len())
        || !result.rows[0]
            .iter()
            .zip(&result.columns)
            .all(|(cell, column)| cell.as_deref() == Some(&column.name))
    {
        return Err(invalid_state());
    }
    let mut bytes = 0usize;
    for row in &result.rows {
        bytes = bytes.checked_add(row.len()).ok_or_else(invalid_state)?;
        for value in row.iter().flatten() {
            bytes = bytes
                .checked_add(value.len())
                .and_then(|size| size.checked_add(value.bytes().filter(|b| *b == b'"').count()))
                .and_then(|size| size.checked_add(2))
                .ok_or_else(invalid_state)?;
        }
        if bytes > MAX_RESULT_BYTES {
            return Err(invalid_state());
        }
    }
    Ok(())
}

fn valid_time(time: f64) -> bool {
    time.is_finite() && time >= 0.0
}

fn invalid_state() -> PersistError {
    std::io::Error::other(
        "invalid or unsupported Athena query history; restore a consistent backup or use a compatible locallycloud binary",
    )
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use locallycloud_state::{StateCipher, StateDb};

    #[test]
    fn history_codec_preserves_values_and_rejects_inconsistent_metadata() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-state")
            .join(format!("athena-history-codec-{}", Uuid::new_v4()));
        let database = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let persistence =
            Arc::new(Persistence::new(database.clone(), StateCipher::with_key(&[9; 32])).unwrap());
        let scope = Scope::new("111111111111", "us-east-1");
        let group = "codec";
        let context =
            QueryPersistence::new(persistence.clone(), scope.clone(), Arc::new(Mutex::new(())));
        let record = QueryRecord {
            lazy_result: false,
            mutation: QueryMutation::None,
            lifecycle: context.lifecycle.clone(),
            id: Uuid::new_v4().to_string(),
            spec: QuerySpec {
                query_string: "SELECT 7 AS n".into(),
                context: None,
                result_configuration: ResultConfiguration {
                    output_location: String::new(),
                },
                work_group: Some(group.into()),
                engine: workgroups::Engine::V3,
                selected_engine: workgroups::Engine::V3.name().into(),
                managed_results: true,
            },
            effective_output_location: S3Location {
                bucket: String::new(),
                key: String::new(),
            },
            state: QueryState::Succeeded,
            submission_time: 1.234_567_890_123_456,
            completion_time: Some(2.345_678_901_234_567),
            reason: None,
            failure_kind: None,
            scanned_bytes: 0,
            result: Some(QueryResult {
                columns: vec![ResultColumn {
                    name: "n".into(),
                    kind: "integer",
                }],
                rows: vec![vec![Some("n".into())], vec![Some("7".into())]],
            }),
            result_token: Uuid::new_v4().to_string(),
            caller: Some(AthenaCaller {
                request_identity: RequestIdentity {
                    account_id: scope.account_id().into(),
                    access_key_id: Some("AKIACODECFIXTURE00000".into()),
                    arn: None,
                },
                delegated_identity: None,
            }),
            persistence: Some(context.clone()),
        };
        let mut queued = record.clone();
        queued.state = QueryState::Queued;
        queued.completion_time = None;
        queued.result = None;
        context.insert(&queued, None).unwrap();
        assert!(context.update(&record).unwrap());
        let payload = context.snapshot(&record).unwrap();
        let value: Value = serde_json::from_slice(&payload).unwrap();
        assert!(value.get("caller").is_none());
        assert!(value.get("persistence").is_none());
        assert!(!String::from_utf8_lossy(&payload).contains("AKIACODECFIXTURE00000"));
        let decode = |value| -> Result<QueryRecord, PersistError> {
            serde_json::from_value::<StoredQuery>(value)?.into_record(
                &scope,
                &record.id,
                group,
                context.clone(),
            )
        };
        let restored = decode(value.clone()).unwrap();
        assert_eq!(
            restored.submission_time.to_bits(),
            record.submission_time.to_bits()
        );
        assert_eq!(restored.completion_time, record.completion_time);
        assert_eq!(restored.result_token, record.result_token);
        assert!(restored.caller.is_none());
        assert!(restored.lazy_result);
        assert_eq!(restored.result.as_ref().unwrap().rows.len(), 1);
        let loaded = context.load_result(&restored).unwrap().unwrap();
        assert_eq!(loaded.rows[1][0].as_deref(), Some("7"));

        // Native Iceberg can return a wider zero-row schema than the flat/DuckDB cap.
        let mut wide = record.clone();
        wide.spec.query_string = "SELECT * FROM wide_table LIMIT 0".into();
        let columns = (0..1025)
            .map(|index| ResultColumn {
                name: format!("column_{index}"),
                kind: "integer",
            })
            .collect::<Vec<_>>();
        let header = columns
            .iter()
            .map(|column| Some(column.name.clone()))
            .collect();
        wide.result = Some(QueryResult {
            columns,
            rows: vec![header],
        });
        let wide_payload = context.snapshot(&wide).unwrap();
        let wide_restored = decode(serde_json::from_slice(&wide_payload).unwrap()).unwrap();
        assert_eq!(wide_restored.result.as_ref().unwrap().columns.len(), 1025);

        let mut variants = Vec::new();
        for (field, replacement) in [
            ("version", json!(SNAPSHOT_VERSION + 1)),
            ("account", json!("222222222222")),
            ("region", json!("us-west-2")),
            ("id", json!(Uuid::new_v4().to_string())),
            ("completed_bits", json!(f64::NAN.to_bits())),
        ] {
            let mut changed = value.clone();
            changed[field] = replacement;
            variants.push(changed);
        }
        let mut changed = value.clone();
        changed["result"]["columns"][0]["kind"] = json!("unsupported-kind");
        variants.push(changed);
        let mut changed = value.clone();
        changed["result"]["rows"][0] = json!([]);
        variants.push(changed);
        let mut changed = value.clone();
        changed["result"]["rows"][0][0] = json!("wrong-header");
        variants.push(changed);
        let mut changed = value;
        changed["caller"] = json!({"access_key_id":"unexpected"});
        variants.push(changed);
        for changed in variants {
            assert!(decode(changed).is_err());
        }

        let token = "t".repeat(MIN_CLIENT_REQUEST_TOKEN);
        let mut stored = StoredToken {
            version: SNAPSHOT_VERSION,
            fingerprint: json!({"QueryString":record.spec.query_string,"ClientRequestToken":token,"WorkGroup":group})
                .to_string(),
            token,
        };
        assert!(stored.validate(&record).is_ok());
        stored.token = "x".repeat(MIN_CLIENT_REQUEST_TOKEN);
        assert!(stored.validate(&record).is_err());
        persistence.delete_workgroup(&scope, group).unwrap();
        assert!(context.load_result(&restored).unwrap().is_none());

        drop(wide_restored);
        drop(wide);
        drop(restored);
        drop(queued);
        drop(record);
        drop(context);
        drop(persistence);
        drop(database);
        std::fs::remove_dir_all(root).unwrap();
    }
}
