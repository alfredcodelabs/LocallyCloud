use crate::{Error, SERVICE};
use locallycloud_state::{StateCipher, StateDb};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{de::DeserializeOwned, Serialize};
use std::sync::Arc;

#[derive(Clone, Copy)]
pub(crate) struct Key<'a> {
    pub account: &'a str,
    pub region: &'a str,
    pub kind: &'static str,
    pub id: &'a str,
}

impl<'a> Key<'a> {
    fn context(self) -> [&'a str; 5] {
        [SERVICE, self.account, self.region, self.kind, self.id]
    }
}

pub(crate) struct Store {
    db: Arc<StateDb>,
    cipher: StateCipher,
}

impl Store {
    pub fn new(db: Arc<StateDb>) -> Result<Self, Error> {
        Self::with_cipher(db, StateCipher::from_env().map_err(|_| Error::Internal)?)
    }

    pub(crate) fn with_cipher(db: Arc<StateDb>, cipher: StateCipher) -> Result<Self, Error> {
        let store = Self { db, cipher };
        let db = store.connection()?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS oam_resources (
                account TEXT NOT NULL, region TEXT NOT NULL, kind TEXT NOT NULL,
                id TEXT NOT NULL, sink TEXT, record BLOB NOT NULL,
                PRIMARY KEY (account, region, kind, id)
             );
             CREATE INDEX IF NOT EXISTS oam_sink_links ON oam_resources (sink, id);",
        )?;
        let mut statement =
            db.prepare("SELECT account, region, kind, id, record FROM oam_resources LIMIT 1")?;
        let mut rows = statement.query([])?;
        if let Some(row) = rows.next()? {
            let account: String = row.get(0)?;
            let region: String = row.get(1)?;
            let kind: String = row.get(2)?;
            let id: String = row.get(3)?;
            let record: Vec<u8> = row.get(4)?;
            store
                .cipher
                .open(&[SERVICE, &account, &region, &kind, &id], &record)
                .map_err(|_| Error::Internal)?;
        }
        Ok(store)
    }

    fn connection(&self) -> Result<Connection, Error> {
        self.db.connection().map_err(|_| Error::Internal)
    }

    pub async fn execute<T: Send + 'static>(
        self: Arc<Self>,
        write: bool,
        action: impl FnOnce(&Store, &Connection) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        tokio::task::spawn_blocking(move || {
            let mut connection = self.connection()?;
            let mode = if write {
                TransactionBehavior::Immediate
            } else {
                TransactionBehavior::Deferred
            };
            let transaction = connection.transaction_with_behavior(mode)?;
            let result = action(&self, &transaction)?;
            transaction.commit()?;
            Ok(result)
        })
        .await
        .map_err(|_| Error::Internal)?
    }

    pub fn get<T: DeserializeOwned>(&self, db: &Connection, key: Key<'_>) -> Result<T, Error> {
        let record: Option<Vec<u8>> = db
            .query_row(
                "SELECT record FROM oam_resources WHERE account=?1 AND region=?2 AND kind=?3 AND id=?4",
                params![key.account, key.region, key.kind, key.id],
                |row| row.get(0),
            )
            .optional()?;
        self.decode(key, &record.ok_or(Error::NotFound)?)
    }

    pub fn put(
        &self,
        db: &Connection,
        key: Key<'_>,
        sink: Option<&str>,
        record: &impl Serialize,
    ) -> Result<(), Error> {
        let body = serde_json::to_vec(record).map_err(|_| Error::Internal)?;
        let sealed = self
            .cipher
            .seal(&key.context(), &body)
            .map_err(|_| Error::Internal)?;
        db.execute(
            "INSERT INTO oam_resources(account,region,kind,id,sink,record) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(account,region,kind,id) DO UPDATE SET record=excluded.record",
            params![key.account,key.region,key.kind,key.id,sink,sealed],
        )?;
        Ok(())
    }

    pub fn delete(db: &Connection, key: Key<'_>) -> Result<(), Error> {
        db.execute(
            "DELETE FROM oam_resources WHERE account=?1 AND region=?2 AND kind=?3 AND id=?4",
            params![key.account, key.region, key.kind, key.id],
        )?;
        Ok(())
    }

    pub fn count(db: &Connection, key: Key<'_>) -> Result<i64, Error> {
        Ok(db.query_row(
            "SELECT count(*) FROM oam_resources WHERE account=?1 AND region=?2 AND kind=?3",
            params![key.account, key.region, key.kind],
            |row| row.get(0),
        )?)
    }

    pub fn attached(db: &Connection, sink: &str) -> Result<bool, Error> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM oam_resources WHERE sink=?1)",
            [sink],
            |row| row.get(0),
        )?)
    }

    pub fn source_attached(db: &Connection, account: &str, sink: &str) -> Result<bool, Error> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM oam_resources WHERE sink=?1 AND account=?2)",
            [sink, account],
            |row| row.get(0),
        )?)
    }

    pub fn attached_count(db: &Connection, sink: &str) -> Result<i64, Error> {
        Ok(db.query_row(
            "SELECT count(*) FROM oam_resources WHERE sink=?1",
            [sink],
            |row| row.get(0),
        )?)
    }

    pub fn list<T: DeserializeOwned>(
        &self,
        db: &Connection,
        key: Key<'_>,
        max: usize,
    ) -> Result<Vec<(String, T)>, Error> {
        let mut statement = db.prepare(
            "SELECT id,record FROM oam_resources
             WHERE account=?1 AND region=?2 AND kind=?3 AND id>?4 ORDER BY id LIMIT ?5",
        )?;
        let limit = i64::try_from(max).map_err(|_| Error::Internal)?;
        let mut rows =
            statement.query(params![key.account, key.region, key.kind, key.id, limit])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let record: Vec<u8> = row.get(1)?;
            let resource = self.decode(Key { id: &id, ..key }, &record)?;
            items.push((id, resource));
        }
        Ok(items)
    }

    fn decode<T: DeserializeOwned>(&self, key: Key<'_>, record: &[u8]) -> Result<T, Error> {
        let body = self
            .cipher
            .open(&key.context(), record)
            .map_err(|_| Error::Internal)?;
        serde_json::from_slice(&body).map_err(|_| Error::Internal)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Internal
    }
}
