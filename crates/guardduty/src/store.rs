use crate::{Detector, Error, SERVICE};
use locallycloud_state::{StateCipher, StateDb};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::sync::Arc;

pub(crate) struct Store {
    db: Arc<StateDb>,
    cipher: StateCipher,
}

impl Store {
    pub fn new(db: Arc<StateDb>, cipher: StateCipher) -> Result<Self, Error> {
        let store = Self { db, cipher };
        let connection = store.connection()?;
        connection.execute(
            "CREATE TABLE IF NOT EXISTS guardduty_detectors (
                account TEXT NOT NULL,
                region TEXT NOT NULL,
                record BLOB NOT NULL,
                PRIMARY KEY (account, region)
             )",
            [],
        )?;
        let first: Option<(String, String, Vec<u8>)> = connection
            .query_row(
                "SELECT account, region, record FROM guardduty_detectors LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        if let Some((account, region, record)) = first {
            store.decode(&account, &region, &record)?;
        }
        Ok(store)
    }

    fn connection(&self) -> Result<Connection, Error> {
        self.db.connection().map_err(|_| Error::Internal)
    }

    pub async fn execute<T: Send + 'static>(
        self: Arc<Self>,
        write: bool,
        operation: impl FnOnce(&Store, &Connection) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        tokio::task::spawn_blocking(move || {
            let mut connection = self.connection()?;
            if write {
                let transaction =
                    connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let result = operation(&self, &transaction)?;
                transaction.commit()?;
                Ok(result)
            } else {
                operation(&self, &connection)
            }
        })
        .await
        .map_err(|_| Error::Internal)?
    }

    fn decode(&self, account: &str, region: &str, record: &[u8]) -> Result<Detector, Error> {
        let clear = self
            .cipher
            .open(&[SERVICE, account, region], record)
            .map_err(|_| Error::Internal)?;
        serde_json::from_slice(&clear).map_err(|_| Error::Internal)
    }

    pub fn get(
        &self,
        db: &Connection,
        account: &str,
        region: &str,
    ) -> Result<Option<Detector>, Error> {
        let record: Option<Vec<u8>> = db
            .query_row(
                "SELECT record FROM guardduty_detectors WHERE account = ?1 AND region = ?2",
                params![account, region],
                |row| row.get(0),
            )
            .optional()?;
        record
            .map(|record| self.decode(account, region, &record))
            .transpose()
    }

    pub fn put(
        &self,
        db: &Connection,
        account: &str,
        region: &str,
        detector: &Detector,
    ) -> Result<(), Error> {
        let clear = serde_json::to_vec(detector).map_err(|_| Error::Internal)?;
        let record = self
            .cipher
            .seal(&[SERVICE, account, region], &clear)
            .map_err(|_| Error::Internal)?;
        db.execute(
            "INSERT INTO guardduty_detectors (account, region, record) VALUES (?1, ?2, ?3)
             ON CONFLICT (account, region) DO UPDATE SET record = excluded.record",
            params![account, region, record],
        )?;
        Ok(())
    }

    pub fn delete(db: &Connection, account: &str, region: &str) -> Result<(), Error> {
        db.execute(
            "DELETE FROM guardduty_detectors WHERE account = ?1 AND region = ?2",
            params![account, region],
        )?;
        Ok(())
    }

    pub fn regions(db: &Connection, account: &str) -> Result<Vec<String>, Error> {
        let mut statement = db
            .prepare("SELECT region FROM guardduty_detectors WHERE account = ?1 ORDER BY region")?;
        let regions = statement.query_map([account], |row| row.get(0))?;
        Ok(regions.collect::<Result<Vec<_>, _>>()?)
    }
}
