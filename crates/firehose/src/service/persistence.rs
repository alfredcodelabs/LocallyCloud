//! Durable Firehose queue and delivery journal. The streams mutex is held by every caller.

use super::*;
use rusqlite::{params, Connection, TransactionBehavior};

pub(super) type PersistError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Serialize, Deserialize)]
struct SavedIdentity {
    account_id: String,
    access_key_id: Option<String>,
    arn: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct SavedStream {
    source: Option<KinesisSource>,
    generation: String,
    #[serde(default = "initial_version")]
    version: u64,
    created_at: f64,
    destination: DestinationConfig,
    role_caller: Option<SavedIdentity>,
    retry_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    batch_s3_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    batch_s3_key: Option<String>,
    delivery_attempts: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    primary_attempt_ended_ms: Option<u64>,
    terminal_failure: bool,
    #[serde(default)]
    pending_since_ms: Option<u64>,
    #[serde(default)]
    retry_started_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_retry_started_ms: Option<u64>,
    #[serde(default)]
    retry_due_ms: Option<u64>,
    #[serde(default)]
    phase: DeliveryPhase,
    #[serde(default)]
    backup_attempts: u32,
    #[serde(default)]
    backed_up_records: u64,
    #[serde(default)]
    primary_failure: FailureCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encryption: Option<String>,
}

impl SavedStream {
    fn from_stream(stream: &DeliveryStream) -> Result<Self, PersistError> {
        let now =
            StartedAt::now().map_err(|_| std::io::Error::other("Firehose clock unavailable"))?;
        Ok(Self {
            source: stream.source.clone(),
            generation: stream.generation.to_string(),
            version: stream.version,
            created_at: stream.created_at,
            destination: stream.destination.clone(),
            role_caller: stream.role_caller.as_ref().map(|caller| SavedIdentity {
                account_id: caller.account_id.clone(),
                access_key_id: caller.access_key_id.clone(),
                arn: caller.arn.clone(),
            }),
            retry_token: stream.retry_token.map(|token| token.to_string()),
            batch_s3_prefix: stream.batch_s3_prefix.clone(),
            batch_s3_key: stream.batch_s3_key.clone(),
            delivery_attempts: stream.delivery_attempts,
            primary_attempt_ended_ms: stream.primary_attempt_ended_ms,
            terminal_failure: stream.terminal_failure,
            phase: stream.phase,
            backup_attempts: stream.backup_attempts,
            backed_up_records: stream.backed_up_records,
            primary_failure: stream.primary_failure,
            encryption: stream.encryption.clone(),
            pending_since_ms: stream.pending_since.map(|start| start.unix_ms),
            retry_started_ms: stream.retry_started.map(|start| start.unix_ms),
            backup_retry_started_ms: stream.backup_retry_started.map(|start| start.unix_ms),
            retry_due_ms: stream.retry_at.map(|due| {
                now.unix_ms.saturating_add(
                        due.saturating_duration_since(Instant::now()).as_millis() as u64,
                    )
            }),
        })
    }

    fn into_stream(self) -> Result<DeliveryStream, PersistError> {
        if self.version == 0 {
            return Err(std::io::Error::other("invalid Firehose stream version").into());
        }
        if self.phase == DeliveryPhase::Backup && self.destination.error_backup.is_none() {
            return Err(
                std::io::Error::other("Firehose backup phase has no backup destination").into(),
            );
        }
        if self.destination.iceberg_delivery.is_some_and(|p| {
            !(1..=128).contains(&p.size_mib) || p.interval_seconds > 900 || p.retry_seconds > 7200
        }) {
            return Err(
                std::io::Error::other("unsupported persisted Firehose delivery policy").into(),
            );
        }
        if self
            .destination
            .s3_buffering_hints
            .as_ref()
            .is_some_and(|hints| IcebergDeliveryPolicy::parse(Some(hints), None).is_err())
        {
            return Err(std::io::Error::other(
                "unsupported persisted Firehose S3 buffering policy",
            )
            .into());
        }
        Ok(DeliveryStream {
            source: self.source.map(|mut source| {
                if let Some(sequence) = source.checkpoint.take() {
                    source
                        .checkpoints
                        .entry("shardId-000000000000".into())
                        .or_insert(sequence);
                }
                if let Some(sequence) = source.fetched.take() {
                    source
                        .fetched_shards
                        .entry("shardId-000000000000".into())
                        .or_insert(sequence);
                }
                source
            }),
            generation: Uuid::parse_str(&self.generation)?,
            version: self.version,
            created_at: self.created_at,
            destination: self.destination,
            role_caller: self.role_caller.map(|caller| RequestIdentity {
                account_id: caller.account_id,
                access_key_id: caller.access_key_id,
                arn: caller.arn,
            }),
            pending: VecDeque::new(),
            retained: VecDeque::new(),
            buffered_bytes: 0,
            retry_token: self
                .retry_token
                .map(|token| Uuid::parse_str(&token))
                .transpose()?,
            batch_s3_prefix: self.batch_s3_prefix,
            batch_s3_key: self.batch_s3_key,
            in_flight: None,
            delivery_attempts: self.delivery_attempts,
            primary_attempt_ended_ms: self.primary_attempt_ended_ms,
            retry_at: self.retry_due_ms.map(StartedAt::restore_deadline),
            terminal_failure: self.terminal_failure,
            phase: self.phase,
            backup_attempts: self.backup_attempts,
            backed_up_records: self.backed_up_records,
            primary_failure: self.primary_failure,
            encryption: self.encryption,
            pending_since: self.pending_since_ms.map(StartedAt::restore),
            retry_started: self.retry_started_ms.map(StartedAt::restore),
            backup_retry_started: self.backup_retry_started_ms.map(StartedAt::restore),
        })
    }
}

fn schema(connection: &mut Connection) -> Result<(), PersistError> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS firehose_streams (
            account TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL,
            config TEXT NOT NULL,
            PRIMARY KEY(account, region, name)
        );
        CREATE TABLE IF NOT EXISTS firehose_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','retained','inflight')),
            token TEXT, payload BLOB NOT NULL, arrival_ms INTEGER,
            FOREIGN KEY(account, region, name)
                REFERENCES firehose_streams(account, region, name) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS firehose_routing_plans (
            account TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL,
            token TEXT NOT NULL, plan TEXT NOT NULL,
            PRIMARY KEY(account,region,name,token),
            FOREIGN KEY(account,region,name) REFERENCES firehose_streams(account,region,name) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS firehose_queue_idx
            ON firehose_records(account, region, name, state, id);",
    )?;
    let has_arrival_ms: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('firehose_records') WHERE name='arrival_ms')",
        [],
        |row| row.get(0),
    )?;
    if !has_arrival_ms {
        tx.execute(
            "ALTER TABLE firehose_records ADD COLUMN arrival_ms INTEGER",
            [],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
#[test]
fn record_arrival_migration_preserves_existing_rows_and_is_repeatable() -> Result<(), PersistError>
{
    let mut connection = Connection::open_in_memory()?;
    connection.execute_batch(
        "CREATE TABLE firehose_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','retained','inflight')),
            token TEXT, payload BLOB NOT NULL
        );
        INSERT INTO firehose_records(account,region,name,state,payload)
            VALUES('000000000000','us-east-1','stream','pending',X'01');",
    )?;

    schema(&mut connection)?;
    connection.execute(
        "INSERT INTO firehose_records(account,region,name,state,payload,arrival_ms)
            VALUES('000000000000','us-east-1','stream','pending',X'02',?1)",
        [1_800_000_000_123_i64],
    )?;
    schema(&mut connection)?;

    let mut query =
        connection.prepare("SELECT payload,arrival_ms FROM firehose_records ORDER BY id")?;
    let rows = query.query_map([], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<i64>>(1)?))
    })?;
    let records = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(
        records,
        [(vec![1], None), (vec![2], Some(1_800_000_000_123))]
    );
    Ok(())
}

pub(super) fn load(state: &StateDb) -> Result<HashMap<StreamKey, DeliveryStream>, PersistError> {
    let mut connection = state.connection()?;
    schema(&mut connection)?;
    let mut streams = HashMap::new();
    {
        let mut query =
            connection.prepare("SELECT account,region,name,config FROM firehose_streams")?;
        let rows = query.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (account_id, region, name, config) = row?;
            let saved: SavedStream = serde_json::from_str(&config)?;
            streams.insert(
                StreamKey {
                    scope: Scope { account_id, region },
                    name,
                },
                saved.into_stream()?,
            );
        }
    }
    {
        let mut query = connection.prepare(
            "SELECT account,region,name,state,token,payload,arrival_ms FROM firehose_records ORDER BY id",
        )?;
        let rows = query.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, Option<i64>>(6)?,
            ))
        })?;
        for row in rows {
            let (account_id, region, name, record_state, token, payload, arrival_ms) = row?;
            let record = BufferedRecord {
                payload,
                arrival_ms: arrival_ms.map(u64::try_from).transpose()?,
            };
            let key = StreamKey {
                scope: Scope { account_id, region },
                name,
            };
            let Some(stream) = streams.get_mut(&key) else {
                continue;
            };
            stream.buffered_bytes = stream
                .buffered_bytes
                .checked_add(record.payload.len())
                .ok_or_else(|| std::io::Error::other("Firehose buffered byte count overflow"))?;
            match record_state.as_str() {
                "pending" => stream.pending.push_back(record),
                "retained" => stream.retained.push_back(record),
                "inflight" => {
                    stream.retained.push_back(record);
                    if let Some(token) = token {
                        stream.retry_token = Some(Uuid::parse_str(&token)?);
                    }
                }
                _ => unreachable!("SQLite CHECK restricts states"),
            }
        }
    }
    for (key, stream) in &mut streams {
        let mut migrated = false;
        if stream.is_direct_s3() && stream.terminal_failure {
            // Legacy DirectPut S3 streams stopped permanently after six attempts.
            // Preserve their retained rows and token so a repaired bucket can recover.
            migrated = true;
            stream.terminal_failure = false;
            stream.retry_at = None;
        }
        if !stream.retained.is_empty()
            && stream.iceberg_policy().is_none()
            && stream.batch_s3_prefix.is_none()
        {
            migrated = true;
            stream.batch_s3_prefix = Some(stream.destination.prefix.clone());
        }
        // Legacy state has no acceptance clock; start one conservative interval on restore.
        if !stream.pending.is_empty() && stream.pending_since.is_none() {
            migrated = true;
            stream.pending_since = Some(
                StartedAt::now()
                    .map_err(|_| std::io::Error::other("Firehose clock unavailable"))?,
            );
        }
        if !stream.retained.is_empty()
            && stream.retry_started.is_none()
            && stream.delivery_attempts > 0
            && (stream.is_direct_s3() || stream.iceberg_policy().is_some())
        {
            migrated = true;
            stream.retry_started = Some(
                StartedAt::now()
                    .map_err(|_| std::io::Error::other("Firehose clock unavailable"))?,
            );
        }
        if stream.phase == DeliveryPhase::Backup
            && !stream.retained.is_empty()
            && stream.backup_retry_started.is_none()
        {
            migrated = true;
            let now = Instant::now();
            stream.start_backup_retry_window(now);
            if stream.terminal_failure && !stream.backup_retry_remaining(now).is_zero() {
                // Older versions stopped backup after six attempts.
                stream.terminal_failure = false;
                stream.retry_at = None;
            }
        }
        if migrated {
            save_config(&connection, key, stream)?;
        }
    }
    // A process may stop after claiming a batch and before observing its destination ACK.
    // Requeue those rows with their original token so the same object key is retried.
    connection.execute(
        "UPDATE firehose_records SET state='retained' WHERE state='inflight'",
        [],
    )?;
    Ok(streams)
}

fn save_config(
    connection: &Connection,
    key: &StreamKey,
    stream: &DeliveryStream,
) -> Result<(), PersistError> {
    let config = serde_json::to_string(&SavedStream::from_stream(stream)?)?;
    connection.execute(
        "INSERT INTO firehose_streams(account,region,name,config) VALUES(?1,?2,?3,?4)
         ON CONFLICT(account,region,name) DO UPDATE SET config=excluded.config",
        params![key.scope.account_id, key.scope.region, key.name, config],
    )?;
    Ok(())
}

fn delete_routing_plan(
    connection: &Connection,
    key: &StreamKey,
    token: Uuid,
) -> Result<(), FirehoseError> {
    connection.execute(
        "DELETE FROM firehose_routing_plans WHERE account=?1 AND region=?2 AND name=?3 AND token=?4",
        params![key.scope.account_id, key.scope.region, key.name, token.to_string()],
    ).map_err(|_| FirehoseError::Persistence)?;
    Ok(())
}

impl Inner {
    pub(super) fn persist_create(
        &self,
        key: &StreamKey,
        stream: &DeliveryStream,
    ) -> Result<(), FirehoseError> {
        let Some(state) = &self.state else {
            return Ok(());
        };
        let connection = state.connection().map_err(|_| FirehoseError::Persistence)?;
        save_config(&connection, key, stream).map_err(|_| FirehoseError::Persistence)
    }

    pub(super) fn persist_delete(&self, key: &StreamKey) -> Result<(), FirehoseError> {
        let Some(state) = &self.state else {
            return Ok(());
        };
        let connection = state.connection().map_err(|_| FirehoseError::Persistence)?;
        connection
            .execute(
                "DELETE FROM firehose_streams WHERE account=?1 AND region=?2 AND name=?3",
                params![key.scope.account_id, key.scope.region, key.name],
            )
            .map_err(|_| FirehoseError::Persistence)?;
        Ok(())
    }

    /// Records and source fetched position enter SQLite in one commit before an ACK or poll advance.
    pub(super) fn persist_append(
        &self,
        key: &StreamKey,
        stream: &DeliveryStream,
        records: &[BufferedRecord],
    ) -> Result<(), FirehoseError> {
        let Some(state) = &self.state else {
            return Ok(());
        };
        let mut connection = state.connection().map_err(|_| FirehoseError::Persistence)?;
        let tx = connection
            .transaction()
            .map_err(|_| FirehoseError::Persistence)?;
        save_config(&tx, key, stream).map_err(|_| FirehoseError::Persistence)?;
        for record in records {
            let arrival_ms = record
                .arrival_ms
                .map(i64::try_from)
                .transpose()
                .map_err(|_| FirehoseError::Persistence)?;
            tx.execute("INSERT INTO firehose_records(account,region,name,state,payload,arrival_ms) VALUES(?1,?2,?3,'pending',?4,?5)",
                params![key.scope.account_id,key.scope.region,key.name,record.payload,arrival_ms]).map_err(|_| FirehoseError::Persistence)?;
        }
        tx.commit().map_err(|_| FirehoseError::Persistence)
    }

    pub(super) fn persist_take(
        &self,
        key: &StreamKey,
        queue: &str,
        count: usize,
        token: Uuid,
        stream: &DeliveryStream,
    ) -> Result<(), FirehoseError> {
        let Some(state) = &self.state else {
            return Ok(());
        };
        let mut connection = state.connection().map_err(|_| FirehoseError::Persistence)?;
        let tx = connection
            .transaction()
            .map_err(|_| FirehoseError::Persistence)?;
        if queue == "retained" {
            tx.execute(
                "UPDATE firehose_records SET state='retained' WHERE account=?1 AND region=?2 AND name=?3 AND state='inflight' AND token=?4",
                params![key.scope.account_id,key.scope.region,key.name,token.to_string()],
            ).map_err(|_| FirehoseError::Persistence)?;
        }
        let changed = tx.execute(
            "UPDATE firehose_records SET state='inflight',token=?1 WHERE id IN (
                SELECT id FROM firehose_records WHERE account=?2 AND region=?3 AND name=?4 AND state=?5
                ORDER BY id LIMIT ?6)",
            params![token.to_string(),key.scope.account_id,key.scope.region,key.name,queue,count as i64],
        ).map_err(|_| FirehoseError::Persistence)?;
        if changed != count {
            return Err(FirehoseError::Persistence);
        }
        save_config(&tx, key, stream).map_err(|_| FirehoseError::Persistence)?;
        tx.commit().map_err(|_| FirehoseError::Persistence)
    }

    pub(super) fn persist_expiry(
        &self,
        key: &StreamKey,
        stream: &DeliveryStream,
        token: Uuid,
        count: usize,
    ) -> Result<(), FirehoseError> {
        let Some(state) = &self.state else {
            return Ok(());
        };
        let mut connection = state.connection().map_err(|_| FirehoseError::Persistence)?;
        let tx = connection
            .transaction()
            .map_err(|_| FirehoseError::Persistence)?;
        let changed = tx.execute(
            "DELETE FROM firehose_records WHERE account=?1 AND region=?2 AND name=?3 AND state IN ('retained','inflight') AND token=?4",
            params![key.scope.account_id, key.scope.region, key.name, token.to_string()],
        ).map_err(|_| FirehoseError::Persistence)?;
        if changed != count {
            return Err(FirehoseError::Persistence);
        }
        delete_routing_plan(&tx, key, token)?;
        save_config(&tx, key, stream).map_err(|_| FirehoseError::Persistence)?;
        tx.commit().map_err(|_| FirehoseError::Persistence)
    }

    /// A downstream ACK and Kinesis checkpoint commit atomically with removal of delivered rows.
    pub(super) fn persist_complete(
        &self,
        key: &StreamKey,
        stream: &DeliveryStream,
        token: Uuid,
        count: usize,
        delivered: bool,
    ) -> Result<(), FirehoseError> {
        let Some(state) = &self.state else {
            return Ok(());
        };
        let mut connection = state.connection().map_err(|_| FirehoseError::Persistence)?;
        let tx = connection
            .transaction()
            .map_err(|_| FirehoseError::Persistence)?;
        let changed = if delivered {
            tx.execute("DELETE FROM firehose_records WHERE account=?1 AND region=?2 AND name=?3 AND state='inflight' AND token=?4",
                params![key.scope.account_id,key.scope.region,key.name,token.to_string()])
        } else {
            tx.execute("UPDATE firehose_records SET state='retained' WHERE account=?1 AND region=?2 AND name=?3 AND state='inflight' AND token=?4",
                params![key.scope.account_id,key.scope.region,key.name,token.to_string()])
        }.map_err(|_| FirehoseError::Persistence)?;
        if changed != count {
            return Err(FirehoseError::Persistence);
        }
        if delivered {
            delete_routing_plan(&tx, key, token)?;
        }
        save_config(&tx, key, stream).map_err(|_| FirehoseError::Persistence)?;
        tx.commit().map_err(|_| FirehoseError::Persistence)
    }
}
