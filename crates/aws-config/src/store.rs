//! Indexed, encrypted source-account and Region state.
use super::{Authorization, Error, Scope, SERVICE};
use locallycloud_state::{StateCipher, StateDb};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::sync::Arc;

pub(super) struct Store {
    db: Arc<StateDb>,
    pub(super) cipher: StateCipher,
}

impl Store {
    pub(super) fn new(db: Arc<StateDb>, cipher: StateCipher) -> Result<Self, Error> {
        let store = Self { db, cipher };
        let connection = store.db.connection().map_err(|_| Error::Internal)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS aws_config_aggregation_authorizations (
                account TEXT NOT NULL, region TEXT NOT NULL, id TEXT NOT NULL, record BLOB NOT NULL,
                PRIMARY KEY (account, region, id)
            );",
        )?;
        let first: Option<(String, String, String, Vec<u8>)> = connection
            .query_row(
                "SELECT account, region, id, record FROM aws_config_aggregation_authorizations LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        if let Some((account, region, id, record)) = first {
            store.decode(&Scope { account, region }, &id, &record)?;
        }
        super::recording::initialize(&store, &connection)?;
        Ok(store)
    }

    pub(super) async fn execute<T: Send + 'static>(
        self: Arc<Self>,
        write: bool,
        action: impl FnOnce(&Self, &Connection) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        tokio::task::spawn_blocking(move || {
            let mut connection = self.db.connection().map_err(|_| Error::Internal)?;
            let transaction = connection.transaction_with_behavior(if write {
                TransactionBehavior::Immediate
            } else {
                TransactionBehavior::Deferred
            })?;
            let response = action(&self, &transaction)?;
            transaction.commit()?;
            Ok(response)
        })
        .await
        .map_err(|_| Error::Internal)?
    }

    pub(super) fn get(
        &self,
        connection: &Connection,
        scope: &Scope,
        id: &str,
    ) -> Result<Option<Authorization>, Error> {
        let bytes: Option<Vec<u8>> = connection
            .query_row(
                "SELECT record FROM aws_config_aggregation_authorizations
             WHERE account=?1 AND region=?2 AND id=?3",
                params![scope.account, scope.region, id],
                |row| row.get(0),
            )
            .optional()?;
        bytes
            .map(|bytes| self.decode(scope, id, &bytes))
            .transpose()
    }

    pub(super) fn put(
        &self,
        connection: &Connection,
        scope: &Scope,
        id: &str,
        record: &Authorization,
    ) -> Result<(), Error> {
        let bytes = serde_json::to_vec(record).map_err(|_| Error::Internal)?;
        let bytes = self
            .cipher
            .seal(&context(scope, id), &bytes)
            .map_err(|_| Error::Internal)?;
        connection.execute(
            "INSERT INTO aws_config_aggregation_authorizations (account,region,id,record)
             VALUES (?1,?2,?3,?4) ON CONFLICT(account,region,id) DO UPDATE SET record=excluded.record",
            params![scope.account, scope.region, id, bytes],
        )?;
        Ok(())
    }

    pub(super) fn delete(connection: &Connection, scope: &Scope, id: &str) -> Result<(), Error> {
        connection.execute(
            "DELETE FROM aws_config_aggregation_authorizations WHERE account=?1 AND region=?2 AND id=?3",
            params![scope.account, scope.region, id],
        )?;
        Ok(())
    }

    pub(super) fn page(
        &self,
        connection: &Connection,
        scope: &Scope,
        after: &str,
        limit: usize,
    ) -> Result<Vec<(String, Authorization)>, Error> {
        let mut statement = connection.prepare(
            "SELECT id,record FROM aws_config_aggregation_authorizations
             WHERE account=?1 AND region=?2 AND id>?3 ORDER BY id LIMIT ?4",
        )?;
        let limit = i64::try_from(limit).map_err(|_| Error::Internal)?;
        let mut rows = statement.query(params![scope.account, scope.region, after, limit])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let bytes: Vec<u8> = row.get(1)?;
            let record = self.decode(scope, &id, &bytes)?;
            items.push((id, record));
        }
        Ok(items)
    }

    fn decode(&self, scope: &Scope, id: &str, bytes: &[u8]) -> Result<Authorization, Error> {
        let bytes = self
            .cipher
            .open(&context(scope, id), bytes)
            .map_err(|_| Error::Internal)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Internal)
    }
}

fn context<'a>(scope: &'a Scope, id: &'a str) -> [&'a str; 5] {
    [
        SERVICE,
        &scope.account,
        &scope.region,
        "aggregation-authorization",
        id,
    ]
}
