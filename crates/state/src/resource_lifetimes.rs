//! Billable intervals written in the resource owner's SQLite transaction.
use aws_lc_rs::digest::{digest, SHA256};
use rusqlite::{params, Connection};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy)]
pub enum ResourceKind {
    Secret,
    ApplicationLoadBalancer,
    ZonalNatGateway,
    RegionalNatGateway,
    ElasticIpv4,
}

impl ResourceKind {
    fn key(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::ApplicationLoadBalancer => "alb",
            Self::ZonalNatGateway => "zonal-nat",
            Self::RegionalNatGateway => "regional-nat",
            Self::ElasticIpv4 => "elastic-ipv4",
        }
    }
}

pub struct Resource<'a> {
    pub account: &'a str,
    pub region: &'a str,
    pub kind: ResourceKind,
    pub identity: &'a str,
}

pub struct Lifetime {
    pub id: Vec<u8>,
    pub started_ms: i64,
    pub ended_ms: Option<i64>,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

pub fn id(identity: &str) -> Vec<u8> {
    digest(&SHA256, identity.as_bytes()).as_ref().to_vec()
}

pub fn initialize(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS finops_resource_lifetimes (
            account TEXT NOT NULL, region TEXT NOT NULL, kind TEXT NOT NULL,
            id BLOB NOT NULL, started_ms INTEGER NOT NULL, ended_ms INTEGER
        );
        CREATE UNIQUE INDEX IF NOT EXISTS finops_resource_open
            ON finops_resource_lifetimes(account,region,kind,id) WHERE ended_ms IS NULL;
        CREATE INDEX IF NOT EXISTS finops_resource_scope
            ON finops_resource_lifetimes(account,region,kind,ended_ms);
        CREATE INDEX IF NOT EXISTS finops_resource_ended
            ON finops_resource_lifetimes(ended_ms) WHERE ended_ms IS NOT NULL;",
    )
}

impl Resource<'_> {
    pub fn start(&self, tx: &rusqlite::Transaction<'_>, now: i64) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO finops_resource_lifetimes(account,region,kind,id,started_ms)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(account,region,kind,id) WHERE ended_ms IS NULL DO NOTHING",
            params![
                self.account,
                self.region,
                self.kind.key(),
                id(self.identity),
                now
            ],
        )?;
        Ok(())
    }

    pub fn end(&self, tx: &rusqlite::Transaction<'_>, now: i64) -> rusqlite::Result<()> {
        tx.execute(
            "UPDATE finops_resource_lifetimes SET ended_ms=MAX(started_ms, ?5)
             WHERE account=?1 AND region=?2 AND kind=?3 AND id=?4 AND ended_ms IS NULL",
            params![
                self.account,
                self.region,
                self.kind.key(),
                id(self.identity),
                now
            ],
        )?;
        Ok(())
    }
}

pub fn load(
    db: &Connection,
    account: &str,
    region: &str,
    kind: ResourceKind,
    start_ms: i64,
    limit: i64,
) -> rusqlite::Result<Vec<Lifetime>> {
    let mut stmt = db.prepare(
        "SELECT id,started_ms,ended_ms FROM finops_resource_lifetimes
         WHERE account=?1 AND region=?2 AND kind=?3 AND (ended_ms IS NULL OR ended_ms>?4)
         LIMIT ?5",
    )?;
    let rows = stmt.query_map(
        params![account, region, kind.key(), start_ms, limit],
        |row| {
            Ok(Lifetime {
                id: row.get(0)?,
                started_ms: row.get(1)?,
                ended_ms: row.get(2)?,
            })
        },
    )?;
    rows.collect()
}

pub fn prune(tx: &rusqlite::Transaction<'_>, before_ms: i64) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM finops_resource_lifetimes WHERE ended_ms<=?1",
        [before_ms],
    )?;
    Ok(())
}
