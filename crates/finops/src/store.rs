//! Bounded daily rollups. Only identifiers needed for attribution enter the encrypted envelope.
use crate::{catalog::Catalog, Result};
use locallycloud_state::{resource_lifetimes, StateCipher, StateDb};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};
use time::{Date, OffsetDateTime};

pub const HISTORY_DAYS: i64 = 90;
const MAX_DAILY_ROWS: i64 = 4096;
const MAX_REPORT_ROWS: usize = 20_000;

#[derive(Clone, Debug, PartialEq, Eq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Dimension {
    pub service: String,
    pub operation: String,
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_arn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alb_epoch_hour: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Ord, PartialOrd)]
pub struct Key {
    pub account: String,
    pub region: String,
    pub day: Date,
    pub dimension: Dimension,
}
#[derive(Default, Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Usage {
    pub requests: u64,
    pub bytes_in: u64,
    pub errors: u64,
    pub latency_ms: u64,
    pub memory_mb_ms: u64,
    pub billable_units: u64,
    pub measured_requests: u64,
    pub new_connections: u64,
    pub connection_ms: u64,
    pub billed_rule_evaluations: u64,
}
impl Usage {
    pub fn add(&mut self, other: Self) {
        self.requests = self.requests.saturating_add(other.requests);
        self.bytes_in = self.bytes_in.saturating_add(other.bytes_in);
        self.new_connections = self.new_connections.saturating_add(other.new_connections);
        self.connection_ms = self.connection_ms.saturating_add(other.connection_ms);
        self.billed_rule_evaluations = self
            .billed_rule_evaluations
            .saturating_add(other.billed_rule_evaluations);
        self.errors = self.errors.saturating_add(other.errors);
        self.memory_mb_ms = self.memory_mb_ms.saturating_add(other.memory_mb_ms);
        self.latency_ms = self.latency_ms.saturating_add(other.latency_ms);
        self.billable_units = self.billable_units.saturating_add(other.billable_units);
        self.measured_requests = self
            .measured_requests
            .saturating_add(other.measured_requests);
    }
}
pub type Batch = BTreeMap<Key, Usage>;

pub struct Store {
    db: Arc<StateDb>,
    cipher: StateCipher,
}
impl Store {
    pub fn open(db: Arc<StateDb>, cipher: StateCipher) -> Result<Self> {
        let store = Self { db, cipher };
        let mut conn = store.connection()?;
        resource_lifetimes::initialize(&conn)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS finops_daily(
          day INTEGER NOT NULL,account TEXT NOT NULL,region TEXT NOT NULL,id TEXT NOT NULL,
          dimension BLOB NOT NULL,requests INTEGER NOT NULL,bytes INTEGER NOT NULL,errors INTEGER NOT NULL,latency INTEGER NOT NULL,memory INTEGER NOT NULL,
          billable_units INTEGER NOT NULL DEFAULT 0,measured_requests INTEGER NOT NULL DEFAULT 0,
          new_connections INTEGER NOT NULL DEFAULT 0,connection_ms INTEGER NOT NULL DEFAULT 0,billed_rule_evaluations INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY(day,account,region,id)) WITHOUT ROWID;
          CREATE TABLE IF NOT EXISTS finops_catalog(region TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;")?;
        let has_units: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('finops_daily') WHERE name='billable_units')",
            [],
            |r| r.get(0),
        )?;
        if !has_units {
            tx.execute_batch(
                "ALTER TABLE finops_daily ADD COLUMN billable_units INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE finops_daily ADD COLUMN measured_requests INTEGER NOT NULL DEFAULT 0;",
            )?;
        }
        let has_connections: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('finops_daily') WHERE name='new_connections')",
            [],
            |r| r.get(0),
        )?;
        if !has_connections {
            tx.execute_batch(
                "ALTER TABLE finops_daily ADD COLUMN new_connections INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE finops_daily ADD COLUMN connection_ms INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE finops_daily ADD COLUMN billed_rule_evaluations INTEGER NOT NULL DEFAULT 0;",
            )?;
        }
        let sample = tx
            .query_row("SELECT id,dimension FROM finops_daily LIMIT 1", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        if let Some((id, dimension)) = sample {
            store.decode(id, dimension)?;
        }
        tx.commit()?;
        Ok(store)
    }
    fn connection(&self) -> Result<rusqlite::Connection> {
        Ok(self.db.connection()?)
    }
    pub(crate) fn resource_lifetimes(
        &self,
        account: &str,
        region: &str,
        kind: resource_lifetimes::ResourceKind,
        start: OffsetDateTime,
    ) -> Result<Vec<resource_lifetimes::Lifetime>> {
        let rows = resource_lifetimes::load(
            &self.connection()?,
            account,
            region,
            kind,
            epoch_ms(start),
            i64::try_from(MAX_REPORT_ROWS + 1)?,
        )?;
        if rows.len() > MAX_REPORT_ROWS {
            return Err("too many resource lifetimes in period".into());
        }
        Ok(rows)
    }
    fn decode(&self, id: String, payload: Vec<u8>) -> Result<Dimension> {
        Ok(serde_json::from_slice(
            &self.cipher.open(&["finops", &id], &payload)?,
        )?)
    }
    pub fn commit(&self, batch: &Batch) -> Result<u64> {
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let earliest = crate::today() - time::Duration::days(HISTORY_DAYS - 1);
        tx.execute(
            "DELETE FROM finops_daily WHERE day < ?1",
            [earliest.to_julian_day()],
        )?;
        resource_lifetimes::prune(&tx, epoch_ms(earliest.midnight().assume_utc()))?;
        let mut counts = BTreeMap::new();
        let mut omitted = 0;
        let mut update=tx.prepare("UPDATE finops_daily SET requests=requests+?5,bytes=bytes+?6,errors=errors+?7,latency=latency+?8,memory=memory+?9,billable_units=billable_units+?10,measured_requests=measured_requests+?11,
              new_connections=new_connections+?12,connection_ms=connection_ms+?13,billed_rule_evaluations=billed_rule_evaluations+?14
              WHERE day=?1 AND account=?2 AND region=?3 AND id=?4")?;
        let mut insert = tx.prepare(
            "INSERT INTO finops_daily
             (day,account,region,id,dimension,requests,bytes,errors,latency,memory,
              billable_units,measured_requests,new_connections,connection_ms,billed_rule_evaluations)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        )?;
        for (key, usage) in batch {
            let day = key.day.to_julian_day();
            let payload = serde_json::to_vec(&key.dimension)?;
            let id = format!("{:x}", Sha256::digest(&payload));
            let updated = update.execute(params![
                day,
                key.account,
                key.region,
                id,
                i64::try_from(usage.requests)?,
                i64::try_from(usage.bytes_in)?,
                i64::try_from(usage.errors)?,
                i64::try_from(usage.latency_ms)?,
                i64::try_from(usage.memory_mb_ms)?,
                i64::try_from(usage.billable_units)?,
                i64::try_from(usage.measured_requests)?,
                i64::try_from(usage.new_connections)?,
                i64::try_from(usage.connection_ms)?,
                i64::try_from(usage.billed_rule_evaluations)?
            ])?;
            if updated > 0 {
                continue;
            }
            let count = match counts.entry(day) {
                std::collections::btree_map::Entry::Vacant(e) => e.insert(tx.query_row(
                    "SELECT COUNT(*) FROM finops_daily WHERE day=?1",
                    [day],
                    |r| r.get::<_, i64>(0),
                )?),
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            };
            if *count >= MAX_DAILY_ROWS {
                omitted += usage.requests.max(1);
                continue;
            }
            let sealed = self.cipher.seal(&["finops", &id], &payload)?;
            insert.execute(params![
                day,
                key.account,
                key.region,
                id,
                sealed,
                i64::try_from(usage.requests)?,
                i64::try_from(usage.bytes_in)?,
                i64::try_from(usage.errors)?,
                i64::try_from(usage.latency_ms)?,
                i64::try_from(usage.memory_mb_ms)?,
                i64::try_from(usage.billable_units)?,
                i64::try_from(usage.measured_requests)?,
                i64::try_from(usage.new_connections)?,
                i64::try_from(usage.connection_ms)?,
                i64::try_from(usage.billed_rule_evaluations)?
            ])?;
            *count += 1;
        }
        drop(update);
        drop(insert);
        tx.commit()?;
        Ok(omitted)
    }
    pub fn load(
        &self,
        account: &str,
        region: Option<&str>,
        start: Date,
        end: Date,
    ) -> Result<Batch> {
        let conn = self.connection()?;
        let mut stmt = conn.prepare(
            "SELECT day,region,id,dimension,requests,bytes,errors,latency,memory,billable_units,measured_requests,new_connections,connection_ms,billed_rule_evaluations FROM finops_daily
            WHERE account=?1 AND (?2 IS NULL OR region=?2) AND day>=?3 AND day<?4 LIMIT ?5",
        )?;
        let mut rows = stmt.query(params![
            account,
            region,
            start.to_julian_day(),
            end.to_julian_day(),
            MAX_REPORT_ROWS as i64 + 1
        ])?;
        let mut result = Batch::new();
        while let Some(r) = rows.next()? {
            if result.len() >= MAX_REPORT_ROWS {
                return Err("Narrow the report period".into());
            }
            let key = Key {
                account: account.to_owned(),
                region: r.get(1)?,
                day: Date::from_julian_day(r.get(0)?)?,
                dimension: self.decode(r.get(2)?, r.get(3)?)?,
            };
            result.insert(
                key,
                Usage {
                    requests: u64::try_from(r.get::<_, i64>(4)?)?,
                    bytes_in: u64::try_from(r.get::<_, i64>(5)?)?,
                    errors: u64::try_from(r.get::<_, i64>(6)?)?,
                    latency_ms: u64::try_from(r.get::<_, i64>(7)?)?,
                    memory_mb_ms: u64::try_from(r.get::<_, i64>(8)?)?,
                    billable_units: u64::try_from(r.get::<_, i64>(9)?)?,
                    measured_requests: u64::try_from(r.get::<_, i64>(10)?)?,
                    new_connections: u64::try_from(r.get::<_, i64>(11)?)?,
                    connection_ms: u64::try_from(r.get::<_, i64>(12)?)?,
                    billed_rule_evaluations: u64::try_from(r.get::<_, i64>(13)?)?,
                },
            );
        }
        Ok(result)
    }
    pub fn save_catalog(&self, catalog: &Catalog) -> Result<()> {
        self.connection()?.execute("INSERT INTO finops_catalog VALUES(?1,?2) ON CONFLICT(region) DO UPDATE SET data=excluded.data",
          params![catalog.region,serde_json::to_string(catalog)?])?;
        Ok(())
    }
    pub fn catalog(&self, region: &str) -> Result<Catalog> {
        let data: Option<String> = self
            .connection()?
            .query_row(
                "SELECT data FROM finops_catalog WHERE region=?1",
                [region],
                |r| r.get(0),
            )
            .optional()?;
        match data {
            Some(data) => {
                let mut catalog: Catalog = serde_json::from_str(&data)?;
                catalog.add_bundled_dimensions()?;
                Ok(catalog)
            }
            None => Catalog::baseline(region),
        }
    }
}

pub(crate) fn epoch_ms(time: OffsetDateTime) -> i64 {
    (time.unix_timestamp_nanos() / 1_000_000) as i64
}
