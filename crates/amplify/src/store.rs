use crate::{Error, Target, SERVICE};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use locallycloud_state::{StateCipher, StateDb};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use zeroize::Zeroizing;

pub(crate) struct Store {
    db: Arc<StateDb>,
    cipher: StateCipher,
}

impl Store {
    pub(crate) fn open(db: Arc<StateDb>, cipher: StateCipher) -> Result<Self, Error> {
        let store = Self { db, cipher };
        let db = store.db.connection().map_err(|_| Error::Internal)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS amplify_resources (
                account TEXT NOT NULL,
                region TEXT NOT NULL,
                app TEXT NOT NULL,
                branch TEXT NOT NULL,
                payload BLOB NOT NULL,
                PRIMARY KEY (account, region, app, branch)
            ) WITHOUT ROWID;",
        )?;
        db.execute_batch(crate::deployment::SCHEMA)?;
        db.execute_batch(crate::file_uploads::SCHEMA)?;
        let mut probe =
            db.prepare("SELECT account,region,app,branch,payload FROM amplify_resources LIMIT 1")?;
        let mut rows = probe.query([])?;
        if let Some(row) = rows.next()? {
            let target = Target {
                account: row.get(0)?,
                region: row.get(1)?,
                app: row.get(2)?,
                branch: row.get(3)?,
            };
            let payload: Vec<u8> = row.get(4)?;
            store.decode(&target, &target.app, &target.branch, &payload)?;
        }
        Ok(store)
    }

    pub(crate) fn seal(&self, context: &[&str], data: &[u8]) -> Result<Vec<u8>, Error> {
        let context: Vec<_> = std::iter::once(SERVICE)
            .chain(context.iter().copied())
            .collect();
        self.cipher
            .seal(&context, data)
            .map_err(|_| Error::Internal)
    }

    pub(crate) fn open_payload(&self, context: &[&str], data: &[u8]) -> Result<Vec<u8>, Error> {
        let context: Vec<_> = std::iter::once(SERVICE)
            .chain(context.iter().copied())
            .collect();
        self.cipher
            .open(&context, data)
            .map(|bytes| bytes.to_vec())
            .map_err(|_| Error::Internal)
    }

    pub(crate) async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        write: bool,
        operation: impl FnOnce(&Self, &Transaction<'_>) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let store = self.clone();
        transaction(
            self.db.clone(),
            write,
            || Error::Internal,
            move |txn| operation(&store, txn),
        )
        .await
    }

    fn context<'a>(target: &'a Target, app: &'a str, branch: &'a str) -> [&'a str; 6] {
        [
            SERVICE,
            "resource",
            &target.account,
            &target.region,
            app,
            branch,
        ]
    }

    pub(crate) fn get(
        &self,
        db: &Transaction<'_>,
        t: &Target,
    ) -> Result<Map<String, Value>, Error> {
        let data: Vec<u8> = db.query_row(
            "SELECT payload FROM amplify_resources WHERE account=?1 AND region=?2 AND app=?3 AND branch=?4",
            params![t.account, t.region, t.app, t.branch],
            |row| row.get(0),
        ).optional()?.ok_or(Error::NotFound)?;
        self.decode(t, &t.app, &t.branch, &data)
    }

    fn decode(
        &self,
        t: &Target,
        app: &str,
        branch: &str,
        bytes: &[u8],
    ) -> Result<Map<String, Value>, Error> {
        let plain = self
            .cipher
            .open(&Self::context(t, app, branch), bytes)
            .map_err(|_| Error::Internal)?;
        serde_json::from_slice(&plain).map_err(|_| Error::Internal)
    }

    pub(crate) fn put(
        &self,
        db: &Transaction<'_>,
        t: &Target,
        value: &Map<String, Value>,
        create: bool,
    ) -> Result<(), Error> {
        let plain = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::Internal)?);
        let data = self
            .cipher
            .seal(&Self::context(t, &t.app, &t.branch), &plain)
            .map_err(|_| Error::Internal)?;
        let statement = if create {
            "INSERT INTO amplify_resources(account,region,app,branch,payload) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(account,region,app,branch) DO NOTHING"
        } else {
            "UPDATE amplify_resources SET payload=?5 WHERE account=?1 AND region=?2 AND app=?3 AND branch=?4"
        };
        if db.execute(
            statement,
            params![t.account, t.region, t.app, t.branch, data],
        )? == 0
        {
            return Err(if create {
                Error::BadRequest("Resource already exists".into())
            } else {
                Error::NotFound
            });
        }
        Ok(())
    }

    pub(crate) fn delete(&self, db: &Transaction<'_>, t: &Target) -> Result<(), Error> {
        db.execute(
            "DELETE FROM amplify_resources WHERE account=?1 AND region=?2 AND app=?3 AND (?4='' OR branch=?4)",
            params![t.account,t.region,t.app,t.branch],
        )?;
        Ok(())
    }

    pub(crate) fn list(
        &self,
        db: &Transaction<'_>,
        t: &Target,
        token: Option<&str>,
        size: u32,
    ) -> Result<Value, Error> {
        let context = [SERVICE, "pagination", &t.account, &t.region, &t.app];
        let cursor = token
            .map(|token| {
                let invalid = || Error::BadRequest("Invalid nextToken".into());
                let token = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
                let plain = self.cipher.open(&context, &token).map_err(|_| invalid())?;
                String::from_utf8(plain.to_vec()).map_err(|_| invalid())
            })
            .transpose()?
            .unwrap_or_default();
        let (sql, key) = if t.app.is_empty() {
            (
                "SELECT app,branch,payload FROM amplify_resources
              WHERE account=?1 AND region=?2 AND branch=?3 AND app>?4 ORDER BY app LIMIT ?5",
                "apps",
            )
        } else {
            (
                "SELECT app,branch,payload FROM amplify_resources
              WHERE account=?1 AND region=?2 AND app=?3 AND branch>?4 ORDER BY branch LIMIT ?5",
                "branches",
            )
        };
        let mut statement = db.prepare(sql)?;
        let mut rows = statement.query(params![t.account, t.region, t.app, cursor, size + 1])?;
        let mut result = Vec::new();
        let mut last = String::new();
        let mut next_token = None;
        while let Some(row) = rows.next()? {
            if result.len() == size as usize {
                let token = self
                    .cipher
                    .seal(&context, last.as_bytes())
                    .map_err(|_| Error::Internal)?;
                next_token = Some(URL_SAFE_NO_PAD.encode(token));
                break;
            }
            let app: String = row.get(0)?;
            let branch: String = row.get(1)?;
            let bytes: Vec<u8> = row.get(2)?;
            result.push(self.decode(t, &app, &branch, &bytes)?);
            last = if t.app.is_empty() { app } else { branch };
        }
        let mut page = json!({(key): result});
        if let Some(token) = next_token {
            page["nextToken"] = Value::String(token);
        }
        Ok(page)
    }
}

pub(crate) fn resource_regions(
    txn: &Transaction<'_>,
    query: &str,
    account: &str,
) -> rusqlite::Result<Vec<String>> {
    let mut statement = txn.prepare(query)?;
    let regions = statement.query_map([account], |row| row.get(0))?;
    regions.collect()
}

pub(crate) async fn transaction<T, E>(
    db: Arc<StateDb>,
    write: bool,
    internal: fn() -> E,
    operation: impl FnOnce(&Transaction<'_>) -> Result<T, E> + Send + 'static,
) -> Result<T, E>
where
    T: Send + 'static,
    E: From<rusqlite::Error> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut db = db.connection().map_err(|_| internal())?;
        let mode = if write {
            TransactionBehavior::Immediate
        } else {
            TransactionBehavior::Deferred
        };
        let transaction = db.transaction_with_behavior(mode)?;
        let result = operation(&transaction)?;
        transaction.commit()?;
        Ok(result)
    })
    .await
    .map_err(|_| internal())?
}
