//! Region/account-scoped table store and table definition model.
//!
//! Items are held in a `BTreeMap` keyed by a type-aware primary key so range queries on the
//! sort key follow AWS sort order. Secondary-index views are derived on read by re-keying
//! base items, which is functionally faithful without maintaining separate entry maps.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::{DashMap, DashSet};
use locallycloud_state::{StateCipher, StateDb};
use rusqlite::{params, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, Notify, RwLock};

use crate::error::DdbError;
use crate::value::{number_cmp, AttributeValue, Item};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyType {
    Hash,
    Range,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySchemaElement {
    pub name: String,
    pub key_type: KeyType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttributeDefinition {
    pub name: String,
    pub attr_type: String, // "S" | "N" | "B"
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProjectionType {
    All,
    KeysOnly,
    Include,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Projection {
    pub projection_type: ProjectionType,
    pub non_key_attributes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecondaryIndex {
    pub name: String,
    pub key_schema: Vec<KeySchemaElement>,
    pub projection: Projection,
    /// `true` for a GSI, `false` for an LSI.
    pub global: bool,
    #[serde(default)]
    pub read_capacity: u64,
    #[serde(default)]
    pub write_capacity: u64,
    #[serde(default)]
    pub warm_throughput: Option<WarmThroughput>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct WarmThroughput {
    pub read: u64,
    pub write: u64,
}

impl WarmThroughput {
    pub fn baseline(read_capacity: u64, write_capacity: u64) -> Self {
        Self {
            read: read_capacity.max(12_000),
            write: write_capacity.max(4_000),
        }
    }

    pub fn raised(self, read_capacity: u64, write_capacity: u64) -> Self {
        Self {
            read: self.read.max(read_capacity),
            write: self.write.max(write_capacity),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamSpecification {
    pub enabled: bool,
    pub view_type: String, // NEW_IMAGE | OLD_IMAGE | NEW_AND_OLD_IMAGES | KEYS_ONLY
}

/// A single change record captured on a table's stream (Requirement 28).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamRecord {
    pub event_id: String,
    pub event_name: String, // INSERT | MODIFY | REMOVE
    pub keys: Item,
    pub old_image: Option<Item>,
    pub new_image: Option<Item>,
    pub sequence_number: String,
    pub size_bytes: usize,
    pub creation_unix: f64,
    pub view_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReplicaIdentity {
    pub account: String,
    pub region: String,
    pub name: String,
}

impl ReplicaIdentity {
    pub fn arn(&self) -> String {
        format!(
            "arn:aws:dynamodb:{}:{}:table/{}",
            self.region, self.account, self.name
        )
    }
}

fn protection_default() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableDefinition {
    #[serde(default)]
    pub deletion_protection_enabled: bool,
    #[serde(default)]
    pub sse_type: Option<String>,
    pub name: String,
    pub arn: String,
    pub key_schema: Vec<KeySchemaElement>,
    pub attribute_definitions: Vec<AttributeDefinition>,
    pub indexes: Vec<SecondaryIndex>,
    pub billing_mode: String, // PROVISIONED | PAY_PER_REQUEST
    pub read_capacity: u64,
    pub write_capacity: u64,
    #[serde(default)]
    pub warm_throughput: Option<WarmThroughput>,
    pub stream_spec: Option<StreamSpecification>,
    pub creation_date: String,
    pub status: String,        // ACTIVE
    pub replicas: Vec<String>, // Legacy same-account MREC regions, including this region.
    #[serde(default)]
    pub replica_members: Vec<ReplicaIdentity>,
    #[serde(default)]
    pub replication_unauthorized: Vec<String>,
    #[serde(default)]
    pub settings_replication_mode: Option<String>,
    #[serde(default)]
    pub global_table_source_arn: Option<String>,
    #[serde(default = "protection_default")]
    pub disassociation_protection_enabled: bool,
    #[serde(default)]
    pub last_replica_source_time: f64,
}

impl TableDefinition {
    pub fn hash_key(&self) -> &str {
        &self
            .key_schema
            .iter()
            .find(|k| k.key_type == KeyType::Hash)
            .unwrap()
            .name
    }

    pub fn range_key(&self) -> Option<&str> {
        self.key_schema
            .iter()
            .find(|k| k.key_type == KeyType::Range)
            .map(|k| k.name.as_str())
    }

    pub fn index(&self, name: &str) -> Option<&SecondaryIndex> {
        self.indexes.iter().find(|i| i.name == name)
    }
}

/// A type-aware key scalar with AWS sort semantics (numbers numeric, strings/bytes ordered).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyScalar {
    S(String),
    N(String),
    B(Vec<u8>),
}

impl KeyScalar {
    pub fn from_value(value: &AttributeValue) -> Option<KeyScalar> {
        match value {
            AttributeValue::S(s) => Some(KeyScalar::S(s.clone())),
            AttributeValue::N(n) => Some(KeyScalar::N(n.clone())),
            AttributeValue::B(b) => Some(KeyScalar::B(b.clone())),
            _ => None,
        }
    }

    fn rank(&self) -> u8 {
        match self {
            KeyScalar::N(_) => 0,
            KeyScalar::S(_) => 1,
            KeyScalar::B(_) => 2,
        }
    }
}

impl Ord for KeyScalar {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (KeyScalar::N(a), KeyScalar::N(b)) => number_cmp(a, b),
            (KeyScalar::S(a), KeyScalar::S(b)) => a.cmp(b),
            (KeyScalar::B(a), KeyScalar::B(b)) => a.cmp(b),
            _ => self.rank().cmp(&other.rank()),
        }
    }
}

impl PartialOrd for KeyScalar {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Stored primary key: partition plus optional sort, ordered for range scans.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StoredKey {
    pub partition: KeyScalar,
    pub sort: Option<KeyScalar>,
}

/// A Kinesis streaming destination associated with a table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KinesisDestination {
    pub stream_arn: String,
    pub status: String,
}

/// A table export-to-S3 job (Requirement 34). Export content is not materialized; the job
/// metadata and status are tracked (documented fidelity gap).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportJob {
    pub export_arn: String,
    pub status: String,
    pub start_time: f64,
    pub s3_bucket: Option<String>,
}

/// Local payload safeguards for the multi-account replication outbox, not AWS quotas.
pub(crate) const MAX_MULTI_ACCOUNT_PENDING_RECORDS: usize = 4096;
pub(crate) const MAX_MULTI_ACCOUNT_PENDING_BYTES: usize = 16 * 1024 * 1024;
const MAINTENANCE_RETRY_INTERVAL: Duration = Duration::from_millis(100);

/// Longest sleep before re-checking a far TTL deadline; also bounds `Instant` arithmetic.
const TTL_MAX_SLEEP: Duration = Duration::from_secs(3600);
/// AWS idempotency window of a transaction `ClientRequestToken` (10 minutes).
const CLIENT_REQUEST_TOKEN_WINDOW_SECS: i64 = 600;
pub(crate) const CLIENT_REQUEST_TOKEN_WINDOW: Duration =
    Duration::from_secs(CLIENT_REQUEST_TOKEN_WINDOW_SECS as u64);

/// An item's TTL in epoch seconds, when its TTL attribute is a finite number.
pub(crate) fn ttl_of(item: &Item, attribute: &str) -> Option<f64> {
    match item.get(attribute) {
        Some(AttributeValue::N(number)) => number.parse::<f64>().ok().filter(|t| t.is_finite()),
        _ => None,
    }
}

/// The monotonic instant at which an epoch-second deadline falls due, capped at one hour.
fn ttl_instant(deadline_secs: f64) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|time| time.as_secs_f64())
        .unwrap_or(0.0);
    let wait = deadline_secs - now_secs;
    if wait <= 0.0 {
        return now;
    }
    // Clamp before converting: a client TTL such as 1e100 would overflow `Duration`.
    now + Duration::from_secs_f64(wait.min(TTL_MAX_SLEEP.as_secs_f64()))
}

/// Live table state behind a per-table lock.
pub struct TableData {
    pub(crate) cmk: Option<crate::native_encryption::NativeKey>,
    pub(crate) data_cipher: Option<Arc<StateCipher>>,
    pub def: TableDefinition,
    pub(crate) write_window: crate::capacity::WriteWindow,
    persist_id: String,
    /// Whether this incarnation has completed its first SQLite commit.
    persisted: bool,
    pub items: BTreeMap<StoredKey, Item>,
    #[cfg(test)]
    pub(crate) query_entries_visited: std::sync::atomic::AtomicUsize,
    pub tags: BTreeMap<String, String>,
    pub resource_policy: Option<String>,
    pub policy_revision: Option<String>,
    pub ttl_attribute: Option<String>,
    pub pitr_enabled: bool,
    /// Ordered change records when a stream is enabled (oldest first).
    pub stream_records: Vec<StreamRecord>,
    /// Monotonic stream sequence counter.
    pub stream_seq: u64,
    /// Kinesis streaming destinations associated with the table.
    pub kinesis_destinations: Vec<KinesisDestination>,
    /// Change records awaiting delivery through the Core InternalDispatcher.
    pub kinesis_pending: Vec<(String, StreamRecord)>,
    /// Export jobs created for the table.
    pub exports: Vec<ExportJob>,
    pub replica_versions: BTreeMap<StoredKey, (u128, String)>,
    pub replica_pending: Vec<(StoredKey, Option<Item>, (u128, String))>,
    pub(crate) sealed_replica_pending: Option<String>,
    pub dirty_keys: std::collections::BTreeSet<StoredKey>,
    pub(crate) stream_persisted: usize,
}

impl TableData {
    pub(crate) fn has_replica_pending(&self) -> bool {
        self.sealed_replica_pending.is_some() || !self.replica_pending.is_empty()
    }

    /// Create table state with empty items/streams.
    pub fn new(
        def: TableDefinition,
        tags: BTreeMap<String, String>,
        ttl_attribute: Option<String>,
        pitr_enabled: bool,
    ) -> Self {
        TableData {
            cmk: None,
            data_cipher: None,
            def,
            persist_id: uuid::Uuid::new_v4().to_string(),
            persisted: false,
            items: BTreeMap::new(),
            #[cfg(test)]
            query_entries_visited: Default::default(),
            tags,
            resource_policy: None,
            policy_revision: None,
            ttl_attribute,
            pitr_enabled,
            stream_records: Vec::new(),
            stream_seq: 0,
            kinesis_destinations: Vec::new(),
            kinesis_pending: Vec::new(),
            exports: Vec::new(),
            replica_versions: BTreeMap::new(),
            replica_pending: Vec::new(),
            sealed_replica_pending: None,
            dirty_keys: std::collections::BTreeSet::new(),
            stream_persisted: 0,
            write_window: Default::default(),
        }
    }

    /// Whether a stream is currently enabled on this table.
    pub fn stream_enabled(&self) -> bool {
        self.def
            .stream_spec
            .as_ref()
            .map(|s| s.enabled)
            .unwrap_or(false)
    }

    /// The stream ARN for this table when a stream is enabled.
    pub fn stream_arn(&self) -> Option<String> {
        self.def
            .stream_spec
            .as_ref()
            .filter(|s| s.enabled)
            .map(|_| format!("{}/stream/{}", self.def.arn, self.def.creation_date))
    }

    /// Project the key attributes of an item per the table key schema.
    fn key_image(&self, item: &Item) -> Item {
        let mut keys = Item::new();
        let hk = self.def.hash_key();
        if let Some(v) = item.get(hk) {
            keys.insert(hk.to_string(), v.clone());
        }
        if let Some(rk) = self.def.range_key() {
            if let Some(v) = item.get(rk) {
                keys.insert(rk.to_string(), v.clone());
            }
        }
        keys
    }

    /// Record a committed item change for DynamoDB Streams and every active Kinesis
    /// destination. Kinesis always receives both images; the table stream honors its view type.
    /// The earliest TTL among the items, when TTL is enabled and any item carries one.
    pub(crate) fn next_expiry(&self) -> Option<f64> {
        let attribute = self.ttl_attribute.as_deref()?;
        self.items
            .values()
            .filter_map(|item| ttl_of(item, attribute))
            .min_by(f64::total_cmp)
    }

    pub fn emit_stream(&mut self, old: Option<&Item>, new: Option<&Item>) {
        self.emit_change(old, new, true);
    }

    pub fn emit_replica_stream(&mut self, old: Option<&Item>, new: Option<&Item>) {
        self.emit_change(old, new, false);
    }

    /// Admit the complete post-write outbox before item, stream or capacity effects.
    pub(crate) fn validate_replica_changes<'a>(
        &'a self,
        changes: impl IntoIterator<Item = (&'a StoredKey, Option<&'a Item>)>,
    ) -> Result<(), DdbError> {
        if self.def.replica_members.is_empty()
            && (self.cmk.is_none() || self.def.replicas.is_empty())
        {
            return Ok(());
        }
        let scalar_size = |value: &KeyScalar| match value {
            KeyScalar::S(value) | KeyScalar::N(value) => value.len(),
            KeyScalar::B(value) => value.len(),
        };
        let record_bytes = |key: &StoredKey, item: Option<&Item>, origin: &str| {
            scalar_size(&key.partition)
                + key.sort.as_ref().map_or(0, scalar_size)
                + item.map_or(0, crate::value::item_size)
                + std::mem::size_of::<u128>()
                + origin.len()
        };
        if self.def.replica_members.is_empty() {
            let mut count = self.replica_pending.len();
            let mut bytes = self
                .replica_pending
                .iter()
                .map(|(key, item, (_, origin))| record_bytes(key, item.as_ref(), origin))
                .fold(0usize, usize::saturating_add);
            for (key, item) in changes {
                count = count.saturating_add(1);
                bytes = bytes.saturating_add(record_bytes(key, item, &self.def.arn));
            }
            if count > MAX_MULTI_ACCOUNT_PENDING_RECORDS || bytes > MAX_MULTI_ACCOUNT_PENDING_BYTES
            {
                return Err(DdbError::LimitExceeded(
                    "DynamoDB encrypted replication outbox is full".into(),
                ));
            }
            return Ok(());
        }
        let mut pending = self
            .replica_pending
            .iter()
            .map(|(key, item, (_, origin))| (key, record_bytes(key, item.as_ref(), origin)))
            .collect::<BTreeMap<_, _>>();
        for (key, item) in changes {
            pending.insert(key, record_bytes(key, item, &self.def.arn));
        }
        if pending.len() > MAX_MULTI_ACCOUNT_PENDING_RECORDS
            || pending
                .values()
                .try_fold(0_usize, |sum, bytes| sum.checked_add(*bytes))
                .is_none_or(|bytes| bytes > MAX_MULTI_ACCOUNT_PENDING_BYTES)
        {
            return Err(DdbError::UnsupportedOperation(format!("Native multi-account replication outbox is limited to {MAX_MULTI_ACCOUNT_PENDING_RECORDS} pending keys and {MAX_MULTI_ACCOUNT_PENDING_BYTES} payload bytes; restore replication permissions or wait for delivery before writing")));
        }
        Ok(())
    }

    /// A delete of an absent key still needs a tombstone for concurrent MREC writes.
    pub fn record_replica_change(&mut self, key: StoredKey, item: Option<Item>) {
        self.dirty_keys.insert(key.clone());
        if self.def.replicas.is_empty() && self.def.replica_members.is_empty() {
            return;
        }
        let region = self
            .def
            .arn
            .split(':')
            .nth(3)
            .unwrap_or_default()
            .to_string();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|time| time.as_nanos())
            .unwrap_or_default();
        let previous = self.replica_versions.get(&key).map(|v| v.0).unwrap_or(0);
        let origin = if self.def.replica_members.is_empty() {
            region
        } else {
            self.def.arn.clone()
        };
        let version = (now.max(previous.saturating_add(1)), origin);
        self.replica_versions.insert(key.clone(), version.clone());
        if !self.def.replica_members.is_empty() {
            self.replica_pending
                .retain(|(pending, _, _)| pending != &key);
        }
        self.replica_pending.push((key, item, version));
    }

    fn emit_change(&mut self, old: Option<&Item>, new: Option<&Item>, local: bool) {
        if local {
            if let Some(item) = new.or(old) {
                if let Ok(key) = self.key_of(item) {
                    self.dirty_keys.insert(key.clone());
                    self.record_replica_change(key, new.cloned());
                }
            }
        }
        if !self.stream_enabled() && self.kinesis_destinations.is_empty() {
            return;
        }
        let event_name = match (old, new) {
            (None, Some(_)) => "INSERT",
            (Some(_), Some(_)) => "MODIFY",
            (Some(_), None) => "REMOVE",
            (None, None) => return,
        };
        self.stream_seq += 1;
        let record = StreamRecord {
            event_id: uuid::Uuid::new_v4().to_string(),
            event_name: event_name.to_string(),
            keys: self.key_image(new.or(old).unwrap()),
            old_image: old.cloned(),
            new_image: new.cloned(),
            sequence_number: format!("{:025}", self.stream_seq),
            size_bytes: new.or(old).map(crate::value::item_size).unwrap_or(0),
            creation_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0),
            view_type: "NEW_AND_OLD_IMAGES".to_string(),
        };

        if self.stream_enabled() {
            let view = self.def.stream_spec.as_ref().unwrap().view_type.clone();
            let mut stream_record = record.clone();
            stream_record.view_type = view.clone();
            match view.as_str() {
                "KEYS_ONLY" => {
                    stream_record.old_image = None;
                    stream_record.new_image = None;
                }
                "NEW_IMAGE" => stream_record.old_image = None,
                "OLD_IMAGE" => stream_record.new_image = None,
                _ => {}
            }
            self.stream_records.push(stream_record);
        }

        for destination in self
            .kinesis_destinations
            .iter()
            .filter(|destination| destination.status == "ACTIVE")
        {
            self.kinesis_pending
                .push((destination.stream_arn.clone(), record.clone()));
        }
    }

    /// Extract the storage key for `item` per the table key schema; error if a key attribute
    /// is missing or has the wrong scalar type.
    pub fn key_of(&self, item: &Item) -> Result<StoredKey, DdbError> {
        let partition = self.scalar_key(item, self.def.hash_key())?;
        let sort = match self.def.range_key() {
            Some(rk) => Some(self.scalar_key(item, rk)?),
            None => None,
        };
        Ok(StoredKey { partition, sort })
    }

    fn scalar_key(&self, item: &Item, name: &str) -> Result<KeyScalar, DdbError> {
        let value = item
            .get(name)
            .ok_or_else(|| DdbError::Validation(format!("missing key attribute {name}")))?;
        KeyScalar::from_value(value).ok_or_else(|| {
            DdbError::Validation(format!("key attribute {name} must be a scalar S/N/B"))
        })
    }
}

type ScopedKey = (String, String, String);
type TxnTokenKey = (String, String, String);

#[derive(Clone)]
pub struct TxnOutcome {
    pub fingerprint: String,
    pub result: Result<Value, DdbError>,
    pub created_at: Instant,
}

/// Table access registers persistence candidates at the mutation boundary.
pub struct StoredTable {
    pub(crate) data: Arc<RwLock<TableData>>,
    key: ScopedKey,
    pending: Arc<DashSet<ScopedKey>>,
}

impl StoredTable {
    fn new(data: TableData, key: ScopedKey, pending: Arc<DashSet<ScopedKey>>) -> Self {
        Self {
            data: Arc::new(RwLock::new(data)),
            key,
            pending,
        }
    }

    pub async fn read(&self) -> tokio::sync::RwLockReadGuard<'_, TableData> {
        self.data.read().await
    }

    pub(crate) fn try_read(&self) -> Result<tokio::sync::RwLockReadGuard<'_, TableData>, DdbError> {
        self.data
            .try_read()
            .map_err(|_| DdbError::ResourceInUse("Table is busy; retry the operation".into()))
    }

    pub(crate) fn try_write(
        &self,
    ) -> Result<tokio::sync::RwLockWriteGuard<'_, TableData>, DdbError> {
        let guard = self
            .data
            .try_write()
            .map_err(|_| DdbError::ResourceInUse("Table is busy; retry the operation".into()))?;
        self.pending.insert(self.key.clone());
        Ok(guard)
    }

    pub async fn write(&self) -> tokio::sync::RwLockWriteGuard<'_, TableData> {
        let guard = self.data.write().await;
        self.pending.insert(self.key.clone());
        guard
    }

    pub async fn write_owned(self: Arc<Self>) -> tokio::sync::OwnedRwLockWriteGuard<TableData> {
        let guard = self.data.clone().write_owned().await;
        self.pending.insert(self.key.clone());
        guard
    }
}

/// Region/account-scoped table store.
#[derive(Default)]
pub struct TableStore {
    pub(crate) kms_config: crate::DynamoDbConfig,
    tables: DashMap<ScopedKey, Arc<StoredTable>>,
    pending_tables: Arc<DashSet<ScopedKey>>,
    maintenance_tables: DashSet<ScopedKey>,
    /// Earliest TTL (epoch seconds) per table with TTL enabled and items; infinity when no
    /// item carries a numeric TTL. It may be early, never late: the sweep recomputes it.
    ttl_deadlines: DashMap<ScopedKey, f64>,
    txn_tokens: DashMap<TxnTokenKey, Arc<Mutex<Option<TxnOutcome>>>>,
    pub replica_topology: Mutex<()>,
    pub operation_gate: Arc<Mutex<()>>,
    pub(crate) maintenance_changed: Arc<Notify>,
    pub(crate) capacity: crate::capacity::CapacityModel,
    uncommitted: AtomicBool,
    pub(crate) state: Option<Arc<StateDb>>,
    connection: Option<std::sync::Mutex<rusqlite::Connection>>,
    pub(crate) cipher: Option<Arc<StateCipher>>,
}

impl Drop for TableStore {
    fn drop(&mut self) {
        self.maintenance_changed.notify_waiters();
    }
}

pub(crate) fn validate_table_name(name: &str) -> Result<(), DdbError> {
    if !(3..=255).contains(&name.len())
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(DdbError::Validation(
            "TableName must contain 3 to 255 characters from A-Z, a-z, 0-9, _, -, or .".into(),
        ));
    }
    Ok(())
}

impl TableStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(config: crate::DynamoDbConfig) -> Result<Self, DdbError> {
        config.validate().map_err(DdbError::Internal)?;
        let mut store = Self::default();
        store.capacity.enabled = config.simulate_write_limits;
        store.kms_config = config;
        Ok(store)
    }

    pub fn with_state(state: Arc<StateDb>) -> Result<Self, DdbError> {
        Self::with_state_and_config(state, crate::DynamoDbConfig::default())
    }

    pub fn with_state_and_config(
        state: Arc<StateDb>,
        config: crate::DynamoDbConfig,
    ) -> Result<Self, DdbError> {
        config.validate().map_err(DdbError::Internal)?;
        let cipher = if std::env::var_os("LOCALLYCLOUD_KMS_MASTER_KEY").is_some() {
            Some(Arc::new(StateCipher::from_env().map_err(persist_error)?))
        } else {
            None
        };
        Self::with_state_cipher_and_config(state, cipher, config)
    }

    #[cfg(test)]
    pub(crate) fn with_state_and_cipher(
        state: Arc<StateDb>,
        cipher: Option<Arc<StateCipher>>,
    ) -> Result<Self, DdbError> {
        Self::with_state_cipher_and_config(state, cipher, crate::DynamoDbConfig::default())
    }

    fn with_state_cipher_and_config(
        state: Arc<StateDb>,
        cipher: Option<Arc<StateCipher>>,
        config: crate::DynamoDbConfig,
    ) -> Result<Self, DdbError> {
        config.validate().map_err(DdbError::Internal)?;
        let connection = state.connection().map_err(persist_error)?;
        connection
            .execute_batch(
                "
            CREATE TABLE IF NOT EXISTS dynamodb_tables (
                account TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL,
                metadata TEXT NOT NULL,
                PRIMARY KEY(account, region, name)
            );
            CREATE TABLE IF NOT EXISTS dynamodb_txn_tokens (
                account TEXT NOT NULL, region TEXT NOT NULL, token TEXT NOT NULL,
                fingerprint TEXT NOT NULL, created_unix INTEGER NOT NULL, result TEXT NOT NULL,
                PRIMARY KEY(account, region, token)
            );
            CREATE TABLE IF NOT EXISTS dynamodb_stream_records (
                account TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL,
                sequence INTEGER NOT NULL, record TEXT NOT NULL,
                PRIMARY KEY(account, region, name, sequence),
                FOREIGN KEY(account, region, name)
                    REFERENCES dynamodb_tables(account, region, name) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS dynamodb_replica_versions (
                account TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL,
                item_key TEXT NOT NULL, version TEXT NOT NULL,
                PRIMARY KEY(account, region, name, item_key),
                FOREIGN KEY(account, region, name)
                    REFERENCES dynamodb_tables(account, region, name) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS dynamodb_items (
                account TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL,
                item_key TEXT NOT NULL, item TEXT NOT NULL,
                PRIMARY KEY(account, region, name, item_key),
                FOREIGN KEY(account, region, name)
                    REFERENCES dynamodb_tables(account, region, name) ON DELETE CASCADE
            );
        ",
            )
            .map_err(persist_error)?;
        connection
            .execute_batch(crate::recovery::SCHEMA)
            .map_err(persist_error)?;
        let mut store = Self::with_config(config)?;
        store.state = Some(state);
        store.cipher = cipher;
        {
            let mut query = connection
                .prepare("SELECT account, region, name, metadata FROM dynamodb_tables")
                .map_err(persist_error)?;
            let rows = query
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .map_err(persist_error)?;
            for row in rows {
                let (account, region, name, metadata) = row.map_err(persist_error)?;
                let metadata = crate::recovery::decode(
                    store.cipher.as_deref(),
                    &["dynamodb-metadata", &account, &region, &name],
                    &metadata,
                )?;
                let saved: PersistedTable =
                    serde_json::from_str(&metadata).map_err(persist_error)?;
                if (saved.cmk.is_some() && !saved.replica_pending.is_empty())
                    || (saved.cmk.is_none() && saved.sealed_replica_pending.is_some())
                    || saved.cmk.as_ref().is_some_and(|key| {
                        key.scope.account() != account
                            || key.scope.region() != region
                            || key.scope.table_name() != name
                            || saved.def.sse_type.as_deref() != Some("KMS")
                    })
                {
                    return Err(DdbError::Internal(
                        "Encrypted table identity is invalid".into(),
                    ));
                }
                let key = (account, region, name);
                store.tables.insert(
                    key.clone(),
                    Arc::new(StoredTable::new(
                        saved.into_data(),
                        key,
                        store.pending_tables.clone(),
                    )),
                );
            }
        }
        let mut query = connection
            .prepare("SELECT account, region, name, item_key, item FROM dynamodb_items")
            .map_err(persist_error)?;
        let rows = query
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .map_err(persist_error)?;
        for row in rows {
            let (account, region, name, key, item) = row.map_err(persist_error)?;
            if store
                .get(&account, &region, &name)
                .is_some_and(|table| table.data.try_read().is_ok_and(|data| data.cmk.is_some()))
            {
                continue;
            }
            let item = crate::recovery::decode_item(
                store.cipher.as_deref(),
                &[&account, &region, &name],
                &key,
                &item,
            )?;
            let key: StoredKey = serde_json::from_str(&key).map_err(persist_error)?;
            if let Some(table) = store.get(&account, &region, &name) {
                table
                    .data
                    .try_write()
                    .expect("newly loaded table has no readers")
                    .items
                    .insert(key, item);
            }
        }
        {
            let mut query = connection.prepare("SELECT account,region,name,record,sequence FROM dynamodb_stream_records ORDER BY account,region,name,sequence")
                .map_err(persist_error)?;
            let rows = query
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                })
                .map_err(persist_error)?;
            for row in rows {
                let (account, region, name, record, sequence) = row.map_err(persist_error)?;
                let Some(table) = store.get(&account, &region, &name) else {
                    continue;
                };
                let mut guard = table
                    .data
                    .try_write()
                    .expect("newly loaded table has no readers");
                if guard.cmk.is_some() {
                    // The same KMS authorization that opens table items opens the stream.
                    continue;
                }
                let record = crate::recovery::decode_stream(
                    store.cipher.as_deref(),
                    &[&account, &region, &name],
                    sequence,
                    &record,
                )?;
                guard.stream_records.push(record);
                guard.stream_persisted += 1;
            }
        }
        {
            let mut query = connection
                .prepare(
                    "SELECT account,region,name,item_key,version FROM dynamodb_replica_versions",
                )
                .map_err(persist_error)?;
            let rows = query
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                })
                .map_err(persist_error)?;
            for row in rows {
                let (account, region, name, key, version) = row.map_err(persist_error)?;
                let key = serde_json::from_str(&key).map_err(persist_error)?;
                let version = serde_json::from_str(&version).map_err(persist_error)?;
                if let Some(table) = store.get(&account, &region, &name) {
                    table
                        .data
                        .try_write()
                        .expect("newly loaded table has no readers")
                        .replica_versions
                        .insert(key, version);
                }
            }
        }
        {
            let now = unix_secs();
            let mut query = connection.prepare("SELECT account,region,token,fingerprint,created_unix,result FROM dynamodb_txn_tokens WHERE created_unix>?1")
                .map_err(persist_error)?;
            let rows = query
                .query_map(params![now - CLIENT_REQUEST_TOKEN_WINDOW_SECS], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                })
                .map_err(persist_error)?;
            for row in rows {
                let (account, region, token, fingerprint, created_unix, result) =
                    row.map_err(persist_error)?;
                let age = (now - created_unix).max(0) as u64;
                let result = serde_json::from_str(&result).map_err(persist_error)?;
                store.txn_tokens.insert(
                    (account, region, token),
                    Arc::new(Mutex::new(Some(TxnOutcome {
                        fingerprint,
                        result: Ok(result),
                        created_at: Instant::now() - Duration::from_secs(age),
                    }))),
                );
            }
        }
        for entry in &store.tables {
            let data = entry.value().data.try_read().map_err(persist_error)?;
            store.track_maintenance(entry.key(), &data);
        }
        drop(query);
        store.connection = Some(std::sync::Mutex::new(connection));
        Ok(store)
    }

    /// A cancelled or failed request must commit its in-memory changes before another read.
    pub fn mark_uncommitted(&self) {
        self.uncommitted.store(true, AtomicOrdering::Release);
    }

    pub fn has_uncommitted(&self) -> bool {
        self.uncommitted.load(AtomicOrdering::Acquire)
    }

    // Callers hold operation_gate and have either committed or ruled out mutations.
    pub fn clear_uncommitted(&self) {
        self.pending_tables.clear();
        self.uncommitted.store(false, AtomicOrdering::Release);
    }

    pub async fn has_dirty_items(&self) -> bool {
        for key in self.pending_keys() {
            let Some(table) = self.tables.get(&key).map(|entry| entry.value().clone()) else {
                continue;
            };
            if !table.read().await.dirty_keys.is_empty() {
                return true;
            }
        }
        false
    }

    /// Commit changed items and metadata before the service acknowledges a write.
    /// Acquire the operation gate before handing the commit to a blocking worker.
    pub async fn persist(self: &Arc<Self>) -> Result<(), DdbError> {
        let gate = self.operation_gate.clone().lock_owned().await;
        self.persist_locked(gate).await.map(drop)
    }

    /// The worker owns the operation gate through commit and bookkeeping, even if
    /// the caller drops its future while SQLite waits for a writer.
    pub(crate) async fn persist_locked(
        self: &Arc<Self>,
        gate: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, DdbError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            store.persist_blocking()?;
            Ok(gate)
        })
        .await
        .map_err(|_| DdbError::Internal("DynamoDB persistence task failed".into()))?
    }

    fn persist_blocking(&self) -> Result<(), DdbError> {
        let pending = self.pending_keys();
        let entries: Vec<_> = pending
            .iter()
            .filter_map(|key| {
                self.tables
                    .get(key)
                    .map(|entry| (key, entry.value().clone()))
            })
            .collect();
        let mut locked = Vec::with_capacity(entries.len());
        for ((account, region, _), table) in &entries {
            locked.push((account, region, table.data.blocking_write()));
        }
        let Some(connection) = &self.connection else {
            for (account, region, table) in &mut locked {
                self.track_maintenance(
                    &(
                        account.to_string(),
                        region.to_string(),
                        table.def.name.clone(),
                    ),
                    table,
                );
                table.dirty_keys.clear();
            }
            for key in &pending {
                if !self.tables.contains_key(key) {
                    self.maintenance_tables.remove(key);
                    self.ttl_deadlines.remove(key);
                }
            }
            self.clear_uncommitted();
            return Ok(());
        };
        let mut connection = connection.lock().map_err(|_| {
            DdbError::Internal("DynamoDB persistence connection is poisoned".into())
        })?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(persist_error)?;
        for (account, region, table) in &locked {
            let name = &table.def.name;
            if table.cmk.is_some()
                && table.data_cipher.is_none()
                && (!table.dirty_keys.is_empty()
                    || table.stream_records.len() > table.stream_persisted)
            {
                return Err(DdbError::Internal(
                    "Encrypted table key is not available".into(),
                ));
            }
            let data_cipher = table.data_cipher.as_deref().or(self.cipher.as_deref());
            if !table.persisted {
                // A new incarnation must not inherit the previous table's child rows.
                transaction
                    .execute(
                        "DELETE FROM dynamodb_tables WHERE account=?1 AND region=?2 AND name=?3",
                        params![account, region, name],
                    )
                    .map_err(persist_error)?;
            }
            let metadata =
                serde_json::to_string(&PersistedTable::from_data(table, account, region)?)
                    .map_err(persist_error)?;
            let metadata = crate::recovery::encode(
                self.cipher.as_deref(),
                table.def.sse_type.is_some(),
                &["dynamodb-metadata", account, region, name],
                &metadata,
            )?;
            transaction
                .execute(
                    "INSERT INTO dynamodb_tables(account,region,name,metadata) VALUES(?1,?2,?3,?4)
                ON CONFLICT(account,region,name) DO UPDATE SET metadata=excluded.metadata",
                    params![account, region, name, metadata],
                )
                .map_err(persist_error)?;
            for record in table.stream_records.iter().skip(table.stream_persisted) {
                let sequence: i64 = record.sequence_number.parse().map_err(persist_error)?;
                let encoded = crate::recovery::encode_stream(
                    data_cipher,
                    table.def.sse_type.is_some(),
                    &[account, region, name],
                    sequence,
                    record,
                )?;
                transaction.execute("INSERT INTO dynamodb_stream_records(account,region,name,sequence,record) VALUES(?1,?2,?3,?4,?5)",
                    params![account,region,name,sequence,encoded]).map_err(persist_error)?;
            }
            crate::recovery::record(&transaction, account, region, table, data_cipher)?;
            for key in &table.dirty_keys {
                let encoded_key = serde_json::to_string(key).map_err(persist_error)?;
                if let Some(version) = table.replica_versions.get(key) {
                    let encoded_version = serde_json::to_string(version).map_err(persist_error)?;
                    transaction.execute("INSERT INTO dynamodb_replica_versions(account,region,name,item_key,version) VALUES(?1,?2,?3,?4,?5)
                        ON CONFLICT(account,region,name,item_key) DO UPDATE SET version=excluded.version",
                        params![account,region,name,encoded_key,encoded_version]).map_err(persist_error)?;
                }
                if let Some(item) = table.items.get(key) {
                    let encoded_item = crate::recovery::encode_item(
                        data_cipher,
                        table.def.sse_type.is_some(),
                        &[account, region, name],
                        &encoded_key,
                        item,
                    )?;
                    transaction.execute("INSERT INTO dynamodb_items(account,region,name,item_key,item) VALUES(?1,?2,?3,?4,?5)
                        ON CONFLICT(account,region,name,item_key) DO UPDATE SET item=excluded.item",
                        params![account, region, name, encoded_key, encoded_item]).map_err(persist_error)?;
                } else {
                    transaction.execute("DELETE FROM dynamodb_items WHERE account=?1 AND region=?2 AND name=?3 AND item_key=?4",
                        params![account, region, name, encoded_key]).map_err(persist_error)?;
                }
            }
        }
        for (account, region, name) in &pending {
            if !self
                .tables
                .contains_key(&(account.clone(), region.clone(), name.clone()))
            {
                transaction
                    .execute(
                        "DELETE FROM dynamodb_tables WHERE account=?1 AND region=?2 AND name=?3",
                        params![account, region, name],
                    )
                    .map_err(persist_error)?;
            }
        }
        let now = unix_secs();
        transaction
            .execute(
                "DELETE FROM dynamodb_txn_tokens WHERE created_unix<=?1",
                params![now - CLIENT_REQUEST_TOKEN_WINDOW_SECS],
            )
            .map_err(persist_error)?;
        for entry in &self.txn_tokens {
            let Some(outcome) = entry.value().try_lock().ok() else {
                continue;
            };
            let Some(outcome) = outcome.as_ref() else {
                continue;
            };
            let Ok(result) = &outcome.result else {
                continue;
            };
            let created_unix = now - outcome.created_at.elapsed().as_secs() as i64;
            let encoded_result = serde_json::to_string(result).map_err(persist_error)?;
            transaction.execute("INSERT INTO dynamodb_txn_tokens(account,region,token,fingerprint,created_unix,result) VALUES(?1,?2,?3,?4,?5,?6)
                ON CONFLICT(account,region,token) DO UPDATE SET fingerprint=excluded.fingerprint,created_unix=excluded.created_unix,result=excluded.result",
                params![entry.key().0,entry.key().1,entry.key().2,outcome.fingerprint,created_unix,encoded_result])
                .map_err(persist_error)?;
        }
        crate::recovery::prune(&transaction)?;
        transaction.commit().map_err(persist_error)?;
        for (account, region, table) in &locked {
            self.track_maintenance(
                &(
                    account.to_string(),
                    region.to_string(),
                    table.def.name.clone(),
                ),
                table,
            );
        }
        for key in &pending {
            if !self.tables.contains_key(key) {
                self.maintenance_tables.remove(key);
                self.ttl_deadlines.remove(key);
            }
        }
        self.clear_uncommitted();
        for (_, _, mut table) in locked {
            table.persisted = true;
            table.dirty_keys.clear();
            table.stream_persisted = table.stream_records.len();
        }
        Ok(())
    }

    fn key(account: &str, region: &str, name: &str) -> ScopedKey {
        (account.to_string(), region.to_string(), name.to_string())
    }

    /// Atomically create a table; `ResourceInUseException` if the name already exists.
    pub fn create(&self, account: &str, region: &str, mut data: TableData) -> Result<(), DdbError> {
        validate_table_name(&data.def.name)?;
        let key = Self::key(account, region, &data.def.name);
        use dashmap::mapref::entry::Entry;
        match self.tables.entry(key.clone()) {
            Entry::Occupied(_) => Err(DdbError::ResourceInUse(format!(
                "Table already exists: {}",
                data.def.name
            ))),
            Entry::Vacant(slot) => {
                data.persisted = false;
                self.pending_tables.insert(key.clone());
                slot.insert(Arc::new(StoredTable::new(
                    data,
                    key,
                    self.pending_tables.clone(),
                )));
                Ok(())
            }
        }
    }

    pub fn get(&self, account: &str, region: &str, name: &str) -> Option<Arc<StoredTable>> {
        self.tables
            .get(&Self::key(account, region, name))
            .map(|e| e.clone())
    }

    pub fn remove(&self, account: &str, region: &str, name: &str) -> Option<Arc<StoredTable>> {
        let key = Self::key(account, region, name);
        let removed = self.tables.remove(&key).map(|(_, value)| value);
        if removed.is_some() {
            self.pending_tables.insert(key);
        }
        removed
    }

    fn pending_keys(&self) -> Vec<ScopedKey> {
        let mut keys: Vec<_> = self
            .pending_tables
            .iter()
            .map(|entry| entry.key().clone())
            .collect();
        keys.sort_unstable();
        keys
    }

    /// Snapshot every table with its scope. Arcs keep entries alive only for the current sweep.
    pub fn all_tables(&self) -> Vec<(String, String, Arc<StoredTable>)> {
        self.tables
            .iter()
            .map(|entry| {
                (
                    entry.key().0.clone(),
                    entry.key().1.clone(),
                    entry.value().clone(),
                )
            })
            .collect()
    }

    /// Serialize all uses of one idempotency token and retain its original outcome.
    pub fn txn_slot(
        &self,
        account: &str,
        region: &str,
        token: &str,
    ) -> Arc<Mutex<Option<TxnOutcome>>> {
        self.txn_tokens
            .entry((account.to_string(), region.to_string(), token.to_string()))
            .or_insert_with(|| Arc::new(Mutex::new(None)))
            .clone()
    }

    fn track_maintenance(&self, key: &ScopedKey, data: &TableData) {
        if data.has_replica_pending() || !data.kinesis_pending.is_empty() {
            self.maintenance_tables.insert(key.clone());
        } else {
            self.maintenance_tables.remove(key);
        }
        self.track_ttl(key, data);
    }

    /// Keeps the table's earliest expiry current after a commit. Changed items can only
    /// bring it forward; a later or deleted item leaves an early wakeup the sweep corrects.
    fn track_ttl(&self, key: &ScopedKey, data: &TableData) {
        let Some(attribute) = data.ttl_attribute.as_deref() else {
            self.ttl_deadlines.remove(key);
            return;
        };
        if data.items.is_empty() {
            self.ttl_deadlines.remove(key);
            return;
        }
        let current = self.ttl_deadlines.get(key).map(|deadline| *deadline);
        let next = match current {
            Some(current) => data
                .dirty_keys
                .iter()
                .filter_map(|changed| data.items.get(changed))
                .filter_map(|item| ttl_of(item, attribute))
                .fold(current, f64::min),
            None => data.next_expiry().unwrap_or(f64::INFINITY),
        };
        self.ttl_deadlines.insert(key.clone(), next);
    }

    /// Tables whose earliest expiry is at or before `now_secs`. A due entry whose table no
    /// longer exists is dropped, so it cannot keep the worker waking up.
    pub(crate) fn due_ttl_tables(&self, now_secs: f64) -> Vec<(ScopedKey, Arc<StoredTable>)> {
        let due: Vec<ScopedKey> = self
            .ttl_deadlines
            .iter()
            .filter(|deadline| *deadline.value() <= now_secs)
            .map(|deadline| deadline.key().clone())
            .collect();
        due.into_iter()
            .filter_map(
                |key| match self.tables.get(&key).map(|t| t.value().clone()) {
                    Some(table) => Some((key, table)),
                    None => {
                        self.ttl_deadlines.remove(&key);
                        None
                    }
                },
            )
            .collect()
    }

    /// Recomputes the exact earliest expiry after a sweep.
    pub(crate) fn reset_ttl_deadline(&self, key: &ScopedKey, data: &TableData) {
        self.ttl_deadlines.remove(key);
        self.track_ttl(key, data);
    }

    pub(crate) fn defer_ttl_retry(&self, key: &ScopedKey, now_secs: f64) {
        self.ttl_deadlines.insert(
            key.clone(),
            now_secs + MAINTENANCE_RETRY_INTERVAL.as_secs_f64(),
        );
    }

    pub(crate) fn maintenance_deadline(
        &self,
        last_run: tokio::time::Instant,
    ) -> Option<tokio::time::Instant> {
        let retry = last_run + MAINTENANCE_RETRY_INTERVAL;
        if self.has_uncommitted() {
            return Some(retry);
        }
        if !self.maintenance_tables.is_empty() {
            return Some(retry);
        }
        let ttl = self
            .ttl_deadlines
            .iter()
            .map(|deadline| *deadline.value())
            .filter(|deadline| deadline.is_finite())
            .min_by(f64::total_cmp)
            .map(ttl_instant);
        let tokens = self
            .txn_tokens
            .iter()
            .map(|entry| {
                let outcome = match entry.value().try_lock() {
                    Ok(outcome) => outcome,
                    Err(_) => return retry,
                };
                match outcome.as_ref() {
                    Some(outcome) if outcome.created_at.elapsed() < CLIENT_REQUEST_TOKEN_WINDOW => {
                        tokio::time::Instant::from_std(
                            outcome.created_at + CLIENT_REQUEST_TOKEN_WINDOW,
                        )
                    }
                    _ => retry,
                }
            })
            .min();
        tokens.into_iter().chain(ttl).min()
    }

    pub fn purge_expired_txn_tokens(&self) {
        self.txn_tokens.retain(|_, slot| {
            // Active/waiting requests must keep the shared idempotency mutex.
            if Arc::strong_count(slot) != 1 {
                return true;
            }
            let Ok(outcome) = slot.try_lock() else {
                return true;
            };
            outcome
                .as_ref()
                .is_some_and(|outcome| outcome.created_at.elapsed() < CLIENT_REQUEST_TOKEN_WINDOW)
        });
    }

    /// Sorted table names in a scope.
    pub fn list_names(&self, account: &str, region: &str) -> Vec<String> {
        let mut names: Vec<String> = self
            .tables
            .iter()
            .filter(|e| e.key().0 == account && e.key().1 == region)
            .map(|e| e.key().2.clone())
            .collect();
        names.sort();
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn persistence_errors_do_not_expose_source_paths_or_values() {
        let marker = "/owned/private/host-path-secret";
        let response = persist_error(marker).into_response("owned-request", None);
        assert_eq!(response.status(), 500);
        let body = axum::body::to_bytes(response.into_body(), 2048)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(!body.contains(marker));
        assert!(body.contains("state database and master key"));
    }

    fn simple_def(name: &str) -> TableDefinition {
        TableDefinition {
            deletion_protection_enabled: false,
            sse_type: None,
            name: name.to_string(),
            arn: format!("arn:aws:dynamodb:us-east-1:0:table/{name}"),
            key_schema: vec![KeySchemaElement {
                name: "pk".into(),
                key_type: KeyType::Hash,
            }],
            attribute_definitions: vec![AttributeDefinition {
                name: "pk".into(),
                attr_type: "S".into(),
            }],
            indexes: vec![],
            billing_mode: "PAY_PER_REQUEST".into(),
            read_capacity: 0,
            write_capacity: 0,
            warm_throughput: None,
            stream_spec: None,
            creation_date: "now".into(),
            status: "ACTIVE".into(),
            replicas: vec![],
            replica_members: vec![],
            replication_unauthorized: vec![],
            settings_replication_mode: None,
            global_table_source_arn: None,
            disassociation_protection_enabled: true,
            last_replica_source_time: 0.0,
        }
    }

    fn data(def: TableDefinition) -> TableData {
        TableData::new(def, BTreeMap::new(), None, false)
    }

    #[test]
    fn older_table_definitions_default_to_unprotected() {
        let mut stored = serde_json::to_value(simple_def("legacy")).unwrap();
        stored
            .as_object_mut()
            .unwrap()
            .remove("deletion_protection_enabled");
        let definition: TableDefinition = serde_json::from_value(stored).unwrap();
        assert!(!definition.deletion_protection_enabled);
    }

    #[test]
    fn table_name_validation_matches_aws_limits() {
        for invalid in ["", "b", "ab", "bad/name", "bad name", "ééé"] {
            assert!(matches!(
                validate_table_name(invalid),
                Err(DdbError::Validation(_))
            ));
        }
        assert!(validate_table_name(&"a".repeat(256)).is_err());
        for valid in ["abc", "Orders_2026-10.05"] {
            assert!(validate_table_name(valid).is_ok());
        }
        assert!(validate_table_name(&"a".repeat(255)).is_ok());
    }

    #[test]
    fn create_is_exclusive() {
        let store = TableStore::new();
        assert!(store
            .create("0", "us-east-1", data(simple_def("tbl")))
            .is_ok());
        assert!(matches!(
            store.create("0", "us-east-1", data(simple_def("tbl"))),
            Err(DdbError::ResourceInUse(_))
        ));
    }

    #[test]
    fn scoped_by_account_and_region() {
        let store = TableStore::new();
        store
            .create("0", "us-east-1", data(simple_def("tbl")))
            .unwrap();
        assert!(store.get("0", "us-east-1", "tbl").is_some());
        assert!(store.get("0", "eu-west-1", "tbl").is_none());
        assert!(store.get("1", "us-east-1", "tbl").is_none());
    }

    #[tokio::test]
    async fn accepted_item_and_replica_backlog_survive_restart() {
        let root = std::env::temp_dir().join(format!(
            "locallycloud-ddb-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let mut def = simple_def("events");
        def.replicas = vec!["us-east-1".into(), "eu-west-1".into()];
        def.stream_spec = Some(StreamSpecification {
            enabled: true,
            view_type: "NEW_AND_OLD_IMAGES".into(),
        });
        let store = Arc::new(TableStore::with_state(state.clone()).unwrap());
        store.create("0", "us-east-1", data(def)).unwrap();
        let table = store.get("0", "us-east-1", "events").unwrap();
        let mut item = Item::new();
        item.insert("pk".into(), AttributeValue::S("one".into()));
        item.insert("payload".into(), AttributeValue::S("durable".into()));
        let key = {
            let mut guard = table.write().await;
            let key = guard.key_of(&item).unwrap();
            guard.emit_stream(None, Some(&item));
            guard.items.insert(key.clone(), item.clone());
            key
        };
        store.persist().await.unwrap();
        drop(store);

        let store = Arc::new(TableStore::with_state(state.clone()).unwrap());
        let table = store.get("0", "us-east-1", "events").unwrap();
        {
            let guard = table.read().await;
            assert_eq!(guard.items.get(&key), Some(&item));
            assert_eq!(guard.stream_records.len(), 1);
            assert_eq!(guard.replica_pending.len(), 1);
        }
        {
            let mut guard = table.write().await;
            guard.emit_stream(Some(&item), None);
            guard.items.remove(&key);
        }
        store.persist().await.unwrap();
        drop(store);
        let reopened = TableStore::with_state(state).unwrap();
        let table = reopened.get("0", "us-east-1", "events").unwrap();
        assert!(!table.read().await.items.contains_key(&key));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recreating_same_table_name_clears_prior_rows() {
        let root = std::env::temp_dir().join(format!(
            "locallycloud-ddb-recreate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let store = Arc::new(TableStore::with_state(state.clone()).unwrap());
        store
            .create("0", "us-east-1", data(simple_def("tbl")))
            .unwrap();
        let table = store.get("0", "us-east-1", "tbl").unwrap();
        let mut item = Item::new();
        item.insert("pk".into(), AttributeValue::S("old".into()));
        {
            let mut guard = table.write().await;
            let key = guard.key_of(&item).unwrap();
            guard.emit_stream(None, Some(&item));
            guard.items.insert(key, item);
        }
        store.persist().await.unwrap();
        // One commit sees the replacement incarnation directly, without persisting removal first.
        store.remove("0", "us-east-1", "tbl");
        store
            .create("0", "us-east-1", data(simple_def("tbl")))
            .unwrap();
        let connection = state.connection().unwrap();
        connection.execute_batch("CREATE TRIGGER reject_recreation BEFORE INSERT ON dynamodb_tables BEGIN SELECT RAISE(ABORT, 'injected first commit failure'); END;").unwrap();
        assert!(store.persist().await.is_err());
        assert!(
            !store
                .get("0", "us-east-1", "tbl")
                .unwrap()
                .read()
                .await
                .persisted
        );
        assert_eq!(
            connection
                .query_row("SELECT count(*) FROM dynamodb_items", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
        connection
            .execute_batch("DROP TRIGGER reject_recreation")
            .unwrap();
        store.persist().await.unwrap();
        drop(store);
        let reopened = Arc::new(TableStore::with_state(state.clone()).unwrap());
        assert!(reopened
            .get("0", "us-east-1", "tbl")
            .unwrap()
            .read()
            .await
            .items
            .is_empty());
        let table = reopened.get("0", "us-east-1", "tbl").unwrap();
        assert!(table.read().await.persisted);
        for pk in ["first", "second"] {
            let mut item = Item::new();
            item.insert("pk".into(), AttributeValue::S(pk.into()));
            {
                let mut guard = table.write().await;
                let key = guard.key_of(&item).unwrap();
                guard.emit_stream(None, Some(&item));
                guard.items.insert(key, item);
            }
            reopened.persist().await.unwrap();
        }
        drop(reopened);
        let restored = TableStore::with_state(state).unwrap();
        assert_eq!(
            restored
                .get("0", "us-east-1", "tbl")
                .unwrap()
                .read()
                .await
                .items
                .len(),
            2
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn persistence_does_not_lock_or_update_unrelated_tables() {
        let root = std::env::temp_dir().join(format!("ddb-incremental-{}", uuid::Uuid::new_v4()));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let store = Arc::new(TableStore::with_state(state.clone()).unwrap());
        for name in ["alpha", "bravo"] {
            store
                .create("0", "us-east-1", data(simple_def(name)))
                .unwrap();
        }
        store.persist().await.unwrap();
        let connection = state.connection().unwrap();
        connection.execute_batch("CREATE TRIGGER reject_unrelated BEFORE UPDATE ON dynamodb_tables WHEN OLD.name='bravo' BEGIN SELECT RAISE(ABORT, 'unrelated table updated'); END;").unwrap();
        let unrelated = store.get("0", "us-east-1", "bravo").unwrap();
        let _reader = unrelated.read().await;
        store
            .get("0", "us-east-1", "alpha")
            .unwrap()
            .write()
            .await
            .tags
            .insert("owner".into(), "changed".into());
        tokio::time::timeout(Duration::from_secs(1), store.persist())
            .await
            .unwrap()
            .unwrap();
        let reopened = TableStore::with_state(state).unwrap();
        assert_eq!(
            reopened
                .get("0", "us-east-1", "alpha")
                .unwrap()
                .read()
                .await
                .tags
                .get("owner")
                .map(String::as_str),
            Some("changed")
        );
        assert!(store.pending_keys().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn failed_multitable_commit_preserves_candidates_for_retry_and_delete() {
        let root = std::env::temp_dir().join(format!("ddb-delta-retry-{}", uuid::Uuid::new_v4()));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let store = Arc::new(TableStore::with_state(state.clone()).unwrap());
        for name in ["alpha", "bravo", "removed"] {
            store
                .create("0", "us-east-1", data(simple_def(name)))
                .unwrap();
        }
        store.persist().await.unwrap();
        store.mark_uncommitted();
        for name in ["alpha", "bravo"] {
            // TransactWriteItems uses owned guards; they must register changes too.
            let mut guard = store
                .get("0", "us-east-1", name)
                .unwrap()
                .write_owned()
                .await;
            guard.tags.insert("owner".into(), "changed".into());
        }
        store.remove("0", "us-east-1", "removed");
        let connection = state.connection().unwrap();
        connection.execute_batch("CREATE TRIGGER reject_second BEFORE UPDATE ON dynamodb_tables WHEN OLD.name='bravo' BEGIN SELECT RAISE(ABORT, 'injected commit failure'); END;").unwrap();
        assert!(store.persist().await.is_err());
        {
            let connection = store.connection.as_ref().unwrap().lock().unwrap();
            assert!(
                connection.is_autocommit(),
                "failed transaction must roll back before reuse"
            );
            assert_eq!(
                connection
                    .pragma_query_value(None, "synchronous", |row| row.get::<_, i64>(0))
                    .unwrap(),
                2
            );
            assert_eq!(
                connection
                    .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
                    .unwrap(),
                "wal"
            );
        }
        assert!(store.has_uncommitted());
        assert_eq!(store.pending_keys().len(), 3);
        let reopened = TableStore::with_state(state.clone()).unwrap();
        for name in ["alpha", "bravo"] {
            assert!(reopened
                .get("0", "us-east-1", name)
                .unwrap()
                .read()
                .await
                .tags
                .is_empty());
        }
        assert!(reopened.get("0", "us-east-1", "removed").is_some());
        drop(reopened);
        connection
            .execute_batch("DROP TRIGGER reject_second")
            .unwrap();
        store.persist().await.unwrap();
        assert!(!store.has_uncommitted());
        assert!(store.pending_keys().is_empty());
        let reopened = TableStore::with_state(state).unwrap();
        for name in ["alpha", "bravo"] {
            assert_eq!(
                reopened
                    .get("0", "us-east-1", name)
                    .unwrap()
                    .read()
                    .await
                    .tags
                    .get("owner")
                    .map(String::as_str),
                Some("changed")
            );
        }
        assert!(reopened.get("0", "us-east-1", "removed").is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn maintenance_deadlines_follow_commits_restore_and_token_expiry() {
        let root = std::env::temp_dir().join(format!("ddb-maintenance-{}", uuid::Uuid::new_v4()));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let store = Arc::new(TableStore::with_state(state.clone()).unwrap());
        store
            .create("0", "us-east-1", data(simple_def("plain")))
            .unwrap();
        store.persist().await.unwrap();
        let last = tokio::time::Instant::now();
        assert!(store.maintenance_deadline(last).is_none());
        let mut ttl = data(simple_def("expires"));
        ttl.ttl_attribute = Some("exp".into());
        let mut item = Item::new();
        item.insert("pk".into(), AttributeValue::S("one".into()));
        item.insert("exp".into(), AttributeValue::N("1".into()));
        let key = ttl.key_of(&item).unwrap();
        ttl.emit_stream(None, Some(&item));
        ttl.items.insert(key, item);
        store.create("0", "us-east-1", ttl).unwrap();
        store.persist().await.unwrap();
        // An already expired item is due now, not on the 100 ms retry cadence.
        assert!(store.maintenance_deadline(last).unwrap() <= tokio::time::Instant::now());
        drop(store);
        let store = Arc::new(TableStore::with_state(state).unwrap());
        assert!(store.maintenance_deadline(last).is_some());
        store
            .get("0", "us-east-1", "expires")
            .unwrap()
            .write()
            .await
            .ttl_attribute = None;
        store.persist().await.unwrap();
        assert!(store.maintenance_deadline(last).is_none());
        let created_at = Instant::now();
        let slot = store.txn_slot("0", "us-east-1", "token");
        *slot.lock().await = Some(TxnOutcome {
            fingerprint: "request".into(),
            result: Ok(serde_json::json!({})),
            created_at,
        });
        assert_eq!(
            store.maintenance_deadline(last),
            Some(tokio::time::Instant::from_std(
                created_at + CLIENT_REQUEST_TOKEN_WINDOW
            ))
        );
        slot.lock().await.as_mut().unwrap().created_at = created_at - Duration::from_secs(601);
        drop(slot);
        store.purge_expired_txn_tokens();
        assert!(store.maintenance_deadline(last).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn ttl_deadline_waits_for_the_earliest_expiry_and_is_capped() {
        let store = Arc::new(TableStore::new());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut ttl = data(simple_def("expires"));
        ttl.ttl_attribute = Some("exp".into());
        for (id, expiry) in [("far", now + 864_000), ("none", 0), ("soon", now + 120)] {
            let mut item = Item::new();
            item.insert("pk".into(), AttributeValue::S(id.into()));
            if expiry > 0 {
                item.insert("exp".into(), AttributeValue::N(expiry.to_string()));
            }
            ttl.emit_stream(None, Some(&item));
            ttl.items.insert(ttl.key_of(&item).unwrap(), item);
        }
        store.create("0", "us-east-1", ttl).unwrap();
        store.persist().await.unwrap();
        let wait = store
            .maintenance_deadline(tokio::time::Instant::now())
            .unwrap()
            .duration_since(tokio::time::Instant::now());
        assert!(wait > Duration::from_secs(110) && wait <= Duration::from_secs(121));
        assert!(store.due_ttl_tables(now as f64).is_empty());

        // A write that expires sooner brings the deadline forward without a full rescan.
        let table = store.get("0", "us-east-1", "expires").unwrap();
        {
            let mut guard = table.write().await;
            let mut item = Item::new();
            item.insert("pk".into(), AttributeValue::S("now".into()));
            item.insert("exp".into(), AttributeValue::N("1".into()));
            guard.emit_stream(None, Some(&item));
            let key = guard.key_of(&item).unwrap();
            guard.items.insert(key, item);
        }
        store.persist().await.unwrap();
        assert_eq!(store.due_ttl_tables(now as f64).len(), 1);
        crate::ops::sweep_expired(&store).await;
        let wait = store
            .maintenance_deadline(tokio::time::Instant::now())
            .unwrap()
            .duration_since(tokio::time::Instant::now());
        assert!(
            wait > Duration::from_secs(110),
            "the sweep restores the exact deadline"
        );

        // Only far expiries left: the worker re-checks within the one-hour cap.
        {
            let mut guard = table.write().await;
            let soon = guard
                .items
                .keys()
                .find(|key| key.partition == KeyScalar::S("soon".into()))
                .cloned()
                .unwrap();
            guard.items.remove(&soon);
        }
        store.reset_ttl_deadline(
            &("0".into(), "us-east-1".into(), "expires".into()),
            &*table.read().await,
        );
        let wait = store
            .maintenance_deadline(tokio::time::Instant::now())
            .unwrap()
            .duration_since(tokio::time::Instant::now());
        assert!(wait > Duration::from_secs(3590) && wait <= TTL_MAX_SLEEP);
    }

    #[tokio::test]
    async fn huge_ttl_values_do_not_overflow_the_maintenance_deadline() {
        let store = Arc::new(TableStore::new());
        let mut ttl = data(simple_def("expires"));
        ttl.ttl_attribute = Some("exp".into());
        let mut item = Item::new();
        item.insert("pk".into(), AttributeValue::S("far".into()));
        item.insert("exp".into(), AttributeValue::N("1e100".into()));
        ttl.emit_stream(None, Some(&item));
        ttl.items.insert(ttl.key_of(&item).unwrap(), item);
        store.create("0", "us-east-1", ttl).unwrap();
        store.persist().await.unwrap();
        let deadline = store
            .maintenance_deadline(tokio::time::Instant::now())
            .unwrap();
        assert!(deadline <= tokio::time::Instant::now() + TTL_MAX_SLEEP);

        // A due deadline left behind by a vanished table is dropped by the next sweep.
        store
            .ttl_deadlines
            .insert(("0".into(), "us-east-1".into(), "gone".into()), 1.0);
        crate::ops::sweep_expired(&store).await;
        assert!(!store.ttl_deadlines.contains_key(&(
            "0".into(),
            "us-east-1".into(),
            "gone".into()
        )));
    }

    #[tokio::test]
    async fn cancelled_memory_mutation_keeps_maintenance_scheduled() {
        let store = Arc::new(TableStore::new());
        let mut ttl = data(simple_def("expires"));
        ttl.ttl_attribute = Some("exp".into());
        let mut item = Item::new();
        item.insert("pk".into(), AttributeValue::S("one".into()));
        item.insert("exp".into(), AttributeValue::N("1".into()));
        ttl.items.insert(ttl.key_of(&item).unwrap(), item);
        store.mark_uncommitted();
        store.create("0", "us-east-1", ttl).unwrap();
        // Simulate cancellation after mutation but before persist refreshes the index.
        assert!(store.maintenance_tables.is_empty());
        assert!(store
            .maintenance_deadline(tokio::time::Instant::now())
            .is_some());
        crate::ops::run_maintenance(&store, &std::sync::Weak::new()).await;
        assert!(!store.has_uncommitted());
        assert!(store
            .get("0", "us-east-1", "expires")
            .unwrap()
            .read()
            .await
            .items
            .is_empty());
        assert!(store
            .maintenance_deadline(tokio::time::Instant::now())
            .is_none());
    }

    #[test]
    fn numeric_key_orders_numerically() {
        let mut items: BTreeMap<StoredKey, ()> = BTreeMap::new();
        for n in ["10", "9", "100", "1"] {
            items.insert(
                StoredKey {
                    partition: KeyScalar::N(n.into()),
                    sort: None,
                },
                (),
            );
        }
        let order: Vec<_> = items
            .keys()
            .map(|k| match &k.partition {
                KeyScalar::N(n) => n.clone(),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(order, vec!["1", "9", "10", "100"]);
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedTable {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cmk: Option<crate::native_encryption::NativeKey>,
    def: TableDefinition,
    #[serde(default)]
    persist_id: String,
    tags: BTreeMap<String, String>,
    #[serde(default)]
    resource_policy: Option<String>,
    #[serde(default)]
    policy_revision: Option<String>,
    ttl_attribute: Option<String>,
    pitr_enabled: bool,
    stream_seq: u64,
    kinesis_destinations: Vec<KinesisDestination>,
    kinesis_pending: Vec<(String, StreamRecord)>,
    exports: Vec<ExportJob>,
    replica_pending: Vec<(StoredKey, Option<Item>, (u128, String))>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed_replica_pending: Option<String>,
}

impl PersistedTable {
    fn identity(&self) -> String {
        if self.persist_id.is_empty() {
            format!("legacy:{}", self.def.creation_date)
        } else {
            self.persist_id.clone()
        }
    }

    fn from_data(data: &TableData, account: &str, region: &str) -> Result<Self, DdbError> {
        let (replica_pending, sealed_replica_pending) = if data.cmk.is_some() {
            let sealed = if data.replica_pending.is_empty() {
                data.sealed_replica_pending.clone()
            } else {
                Some(crate::recovery::encode(
                    data.data_cipher.as_deref(),
                    true,
                    &["dynamodb-replica-outbox", account, region, &data.def.name],
                    &serde_json::to_string(&data.replica_pending).map_err(persist_error)?,
                )?)
            };
            (Vec::new(), sealed)
        } else {
            (data.replica_pending.clone(), None)
        };
        Ok(Self {
            cmk: data.cmk.clone(),
            def: data.def.clone(),
            persist_id: data.persist_id.clone(),
            tags: data.tags.clone(),
            resource_policy: data.resource_policy.clone(),
            policy_revision: data.policy_revision.clone(),
            ttl_attribute: data.ttl_attribute.clone(),
            pitr_enabled: data.pitr_enabled,
            stream_seq: data.stream_seq,
            kinesis_destinations: data.kinesis_destinations.clone(),
            kinesis_pending: data.kinesis_pending.clone(),
            exports: data.exports.clone(),
            replica_pending,
            sealed_replica_pending,
        })
    }

    fn into_data(self) -> TableData {
        let persist_id = self.identity();
        TableData {
            cmk: self.cmk,
            data_cipher: None,
            def: self.def,
            persist_id,
            persisted: true,
            items: BTreeMap::new(),
            #[cfg(test)]
            query_entries_visited: Default::default(),
            tags: self.tags,
            resource_policy: self.resource_policy,
            policy_revision: self.policy_revision,
            ttl_attribute: self.ttl_attribute,
            pitr_enabled: self.pitr_enabled,
            stream_records: Vec::new(),
            stream_seq: self.stream_seq,
            kinesis_destinations: self.kinesis_destinations,
            kinesis_pending: self.kinesis_pending,
            exports: self.exports,
            replica_versions: BTreeMap::new(),
            replica_pending: self.replica_pending,
            sealed_replica_pending: self.sealed_replica_pending,
            dirty_keys: Default::default(),
            stream_persisted: 0,
            write_window: Default::default(),
        }
    }
}

/// Decode one persisted table for read-only administrative inspection.
pub(crate) fn migration_table(
    cipher: &StateCipher,
    account: &str,
    region: &str,
    name: &str,
    encoded: &str,
) -> Result<(TableData, bool), DdbError> {
    let invalid = || {
        DdbError::Internal("Native DynamoDB metadata is invalid or cannot be authenticated".into())
    };
    crate::streams::validate_scope_values(account, region).map_err(|_| invalid())?;
    validate_table_name(name).map_err(|_| invalid())?;
    let plaintext = crate::recovery::decode(
        Some(cipher),
        &["dynamodb-metadata", account, region, name],
        encoded,
    )
    .map_err(|_| invalid())?;
    let value: Value = serde_json::from_str(&plaintext).map_err(|_| invalid())?;
    let known = [
        "def",
        "persist_id",
        "tags",
        "resource_policy",
        "policy_revision",
        "ttl_attribute",
        "pitr_enabled",
        "stream_seq",
        "kinesis_destinations",
        "kinesis_pending",
        "exports",
        "replica_pending",
        "sealed_replica_pending",
    ];
    let object = value.as_object().ok_or_else(invalid)?;
    let definition_fields = [
        "sse_type",
        "name",
        "arn",
        "key_schema",
        "attribute_definitions",
        "indexes",
        "billing_mode",
        "read_capacity",
        "write_capacity",
        "warm_throughput",
        "stream_spec",
        "creation_date",
        "status",
        "replicas",
        "replica_members",
        "replication_unauthorized",
        "settings_replication_mode",
        "global_table_source_arn",
        "disassociation_protection_enabled",
        "last_replica_source_time",
    ];
    let definition = object
        .get("def")
        .and_then(Value::as_object)
        .ok_or_else(invalid)?;
    let unknown = object.keys().any(|key| !known.contains(&key.as_str()))
        || definition
            .keys()
            .any(|key| !definition_fields.contains(&key.as_str()));
    let saved: PersistedTable = serde_json::from_value(value).map_err(|_| invalid())?;
    let hash_keys = saved
        .def
        .key_schema
        .iter()
        .filter(|key| key.key_type == KeyType::Hash)
        .count();
    let range_keys = saved
        .def
        .key_schema
        .iter()
        .filter(|key| key.key_type == KeyType::Range)
        .count();
    if saved.def.name != name
        || saved.def.arn != format!("arn:aws:dynamodb:{region}:{account}:table/{name}")
        || hash_keys != 1
        || range_keys > 1
        || saved.def.key_schema.len() != hash_keys + range_keys
    {
        return Err(invalid());
    }
    Ok((saved.into_data(), unknown))
}

fn persist_error(_: impl std::fmt::Display) -> DdbError {
    DdbError::Internal(
        "DynamoDB state could not be committed or loaded; check the state database and master key"
            .into(),
    )
}

fn unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default()
}
