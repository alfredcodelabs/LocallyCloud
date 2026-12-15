use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use locallycloud_state::{StateCipher, StateDb};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{Error, Target, SERVICE};

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS amplifygen3_resources (
    account TEXT NOT NULL,
    region TEXT NOT NULL,
    app TEXT NOT NULL,
    environment TEXT NOT NULL,
    payload BLOB NOT NULL,
    PRIMARY KEY (account, region, app, environment)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS amplifygen3_app_listing
    ON amplifygen3_resources(account, region, environment, app);";

pub(super) struct Store {
    db: Arc<StateDb>,
    cipher: StateCipher,
}

impl Store {
    pub(super) fn open(db: Arc<StateDb>, cipher: StateCipher) -> Result<Self, Error> {
        let store = Self { db, cipher };
        let connection = store.db.connection().map_err(|_| Error::Internal)?;
        connection.execute_batch(SCHEMA)?;
        super::release::install_schema(&connection)?;
        let mut probe = connection.prepare(
            "SELECT account, region, app, environment, payload FROM amplifygen3_resources LIMIT 1",
        )?;
        let mut rows = probe.query([])?;
        if let Some(row) = rows.next()? {
            let target = Target {
                account: row.get(0)?,
                region: row.get(1)?,
                app: row.get(2)?,
                environment: row.get(3)?,
            };
            store.decode(
                &target,
                &target.app,
                &target.environment,
                &row.get::<_, Vec<u8>>(4)?,
            )?;
        }
        Ok(store)
    }

    pub(super) async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        write: bool,
        operation: impl FnOnce(&Self, &Transaction<'_>) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let store = self.clone();
        crate::store::transaction(
            self.db.clone(),
            write,
            || Error::Internal,
            move |txn| operation(&store, txn),
        )
        .await
    }

    pub(super) fn seal(&self, context: &[&str], bytes: &[u8]) -> Result<Vec<u8>, Error> {
        self.cipher
            .seal(context, bytes)
            .map_err(|_| Error::Internal)
    }

    pub(super) fn open_payload(
        &self,
        context: &[&str],
        bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.cipher
            .open(context, bytes)
            .map_err(|_| Error::Internal)
    }

    pub(super) fn get(&self, db: &Transaction<'_>, target: &Target) -> Result<Value, Error> {
        let bytes: Vec<u8> = db.query_row(
            "SELECT payload FROM amplifygen3_resources WHERE account=?1 AND region=?2 AND app=?3 AND environment=?4",
            params![target.account, target.region, target.app, target.environment],
            |row| row.get(0),
        ).optional()?.ok_or(Error::NotFound)?;
        self.decode(target, &target.app, &target.environment, &bytes)
    }

    fn context<'a>(target: &'a Target, app: &'a str, environment: &'a str) -> [&'a str; 6] {
        [
            SERVICE,
            "resource",
            &target.account,
            &target.region,
            app,
            environment,
        ]
    }

    fn decode(
        &self,
        target: &Target,
        app: &str,
        environment: &str,
        bytes: &[u8],
    ) -> Result<Value, Error> {
        let plaintext = self
            .cipher
            .open(&Self::context(target, app, environment), bytes)
            .map_err(|_| Error::Internal)?;
        serde_json::from_slice(&plaintext).map_err(|_| Error::Internal)
    }

    pub(super) fn create(
        &self,
        db: &Transaction<'_>,
        target: &Target,
        value: &Value,
    ) -> Result<(), Error> {
        let payload = self.encode(target, value)?;
        if db.execute(
            "INSERT INTO amplifygen3_resources(account, region, app, environment, payload)
             VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
            params![
                target.account,
                target.region,
                target.app,
                target.environment,
                payload
            ],
        )? == 0
        {
            return Err(Error::Conflict("Resource already exists"));
        }
        Ok(())
    }

    pub(super) fn update(
        &self,
        db: &Transaction<'_>,
        target: &Target,
        value: &Value,
    ) -> Result<(), Error> {
        let payload = self.encode(target, value)?;
        if db.execute(
            "UPDATE amplifygen3_resources SET payload=?5 WHERE account=?1 AND region=?2 AND app=?3 AND environment=?4",
            params![target.account, target.region, target.app, target.environment, payload],
        )? == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn encode(&self, target: &Target, value: &Value) -> Result<Vec<u8>, Error> {
        let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::Internal)?);
        self.cipher
            .seal(
                &Self::context(target, &target.app, &target.environment),
                &bytes,
            )
            .map_err(|_| Error::Internal)
    }

    pub(super) fn delete(&self, db: &Transaction<'_>, target: &Target) -> Result<(), Error> {
        if db.execute(
            "DELETE FROM amplifygen3_resources WHERE account=?1 AND region=?2 AND app=?3 AND (?4='' OR environment=?4)",
            params![target.account, target.region, target.app, target.environment],
        )? == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    pub(super) fn list(
        &self,
        db: &Transaction<'_>,
        target: &Target,
        size: u32,
        token: Option<&str>,
    ) -> Result<Value, Error> {
        let context = [
            SERVICE,
            "pagination",
            &target.account,
            &target.region,
            &target.app,
        ];
        let cursor = token
            .map(|token| {
                let invalid = || Error::validation("Invalid nextToken");
                let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
                let plain = self.cipher.open(&context, &bytes).map_err(|_| invalid())?;
                String::from_utf8(plain.to_vec()).map_err(|_| invalid())
            })
            .transpose()?
            .unwrap_or_default();
        let apps = target.app.is_empty();
        let (sql, member, projection): (_, _, &[&str]) = if apps {
            (
                "SELECT app, environment, payload FROM amplifygen3_resources
                 WHERE account=?1 AND region=?2 AND environment=?3 AND app>?4 ORDER BY app LIMIT ?5",
                "Apps",
                &["AppName", "AppArn", "CreatedAt", "UpdatedAt"],
            )
        } else {
            (
                "SELECT app, environment, payload FROM amplifygen3_resources
                 WHERE account=?1 AND region=?2 AND app=?3 AND environment>?4 ORDER BY environment LIMIT ?5",
                "Environments",
                &["AppName", "EnvironmentName", "EnvironmentArn", "Type", "CreatedAt", "UpdatedAt"],
            )
        };
        let mut statement = db.prepare(sql)?;
        let key = if apps { "" } else { target.app.as_str() };
        let mut rows = statement.query(params![
            target.account,
            target.region,
            key,
            cursor,
            size + 1
        ])?;
        let mut values = Vec::new();
        let mut last = String::new();
        let mut next = None;
        while let Some(row) = rows.next()? {
            if values.len() == size as usize {
                next = Some(
                    URL_SAFE_NO_PAD.encode(
                        self.cipher
                            .seal(&context, last.as_bytes())
                            .map_err(|_| Error::Internal)?,
                    ),
                );
                break;
            }
            let app: String = row.get(0)?;
            let environment: String = row.get(1)?;
            let payload: Vec<u8> = row.get(2)?;
            let mut value = self.decode(target, &app, &environment, &payload)?;
            let object = value.as_object_mut().ok_or(Error::Internal)?;
            object.retain(|key, _| projection.contains(&key.as_str()));
            values.push(value);
            last = if apps { app } else { environment };
        }
        let mut page = json!({(member): values});
        if let Some(token) = next {
            page["NextToken"] = json!(token);
        }
        Ok(page)
    }
}
