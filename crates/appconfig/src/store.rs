use std::sync::Arc;

use locallycloud_state::{StateCipher, StateDb};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{Error, Tags, SERVICE};

// https://docs.aws.amazon.com/general/latest/gr/appconfig.html
const APPLICATION_QUOTA: i64 = 100;
pub(crate) const ID_LENGTH: usize = 7;
const ID_ATTEMPTS: usize = 4;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Application {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Record {
    pub application: Application,
    pub tags: Tags,
}

pub(crate) struct Store {
    database: Arc<StateDb>,
    cipher: StateCipher,
}

pub(crate) struct Scope<'a> {
    pub account: &'a str,
    pub region: &'a str,
}

impl Store {
    pub fn open(database: Arc<StateDb>, cipher: StateCipher) -> Result<Self, Error> {
        database
            .connection()
            .map_err(|_| Error::Internal)?
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS appconfig_applications (
                account TEXT NOT NULL,
                region TEXT NOT NULL,
                id TEXT NOT NULL,
                name TEXT NOT NULL,
                payload BLOB NOT NULL,
                PRIMARY KEY (account, region, id),
                UNIQUE (account, region, name)
            ) WITHOUT ROWID",
            )?;
        let store = Self { database, cipher };
        let connection = store.connection()?;
        let first_record = connection
            .query_row(
                "SELECT account, region, id, payload FROM appconfig_applications LIMIT 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()?;
        if let Some((account, region, id, payload)) = first_record {
            store.decode(
                &Scope {
                    account: &account,
                    region: &region,
                },
                &id,
                &payload,
            )?;
        }
        Ok(store)
    }

    pub fn connection(&self) -> Result<Connection, Error> {
        self.database.connection().map_err(|_| Error::Internal)
    }

    pub fn transaction(connection: &mut Connection) -> Result<Transaction<'_>, Error> {
        Ok(connection.transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    fn decode(&self, scope: &Scope<'_>, id: &str, payload: &[u8]) -> Result<Record, Error> {
        let plaintext = self
            .cipher
            .open(&[SERVICE, scope.account, scope.region, id], payload)
            .map_err(|_| Error::Internal)?;
        serde_json::from_slice(&plaintext).map_err(|_| Error::Internal)
    }

    fn encode(&self, scope: &Scope<'_>, record: &Record) -> Result<Vec<u8>, Error> {
        let plaintext = serde_json::to_vec(record).map_err(|_| Error::Internal)?;
        self.cipher
            .seal(
                &[SERVICE, scope.account, scope.region, &record.application.id],
                &plaintext,
            )
            .map_err(|_| Error::Internal)
    }

    pub fn find(
        &self,
        connection: &Connection,
        scope: &Scope<'_>,
        identifier: &str,
        by_name: bool,
    ) -> Result<Option<Record>, Error> {
        let row: Option<(String, Vec<u8>)> = connection
            .query_row(
                "SELECT id, payload FROM appconfig_applications
             WHERE account=?1 AND region=?2 AND (id=?3 OR (?4 AND name=?3))
             ORDER BY id=?3 DESC LIMIT 1",
                params![scope.account, scope.region, identifier, by_name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|(id, payload)| self.decode(scope, &id, &payload))
            .transpose()
    }

    pub fn list(
        &self,
        connection: &Connection,
        scope: &Scope<'_>,
        after: &str,
        limit: usize,
    ) -> Result<Vec<Application>, Error> {
        let mut statement = connection.prepare(
            "SELECT id,payload FROM appconfig_applications
             WHERE account=?1 AND region=?2 AND id>?3 ORDER BY id LIMIT ?4",
        )?;
        let mut rows =
            statement.query(params![scope.account, scope.region, after, limit as i64])?;
        let mut applications = Vec::with_capacity(limit);
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let payload: Vec<u8> = row.get(1)?;
            applications.push(self.decode(scope, &id, &payload)?.application);
        }
        Ok(applications)
    }

    fn ensure_unique_name(
        connection: &Connection,
        scope: &Scope<'_>,
        name: &str,
        except_id: &str,
    ) -> Result<(), Error> {
        let exists: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM appconfig_applications
             WHERE account=?1 AND region=?2 AND name=?3 AND id<>?4)",
            params![scope.account, scope.region, name, except_id],
            |row| row.get(0),
        )?;
        if exists {
            return Err(Error::Duplicate);
        }
        Ok(())
    }

    pub fn create(
        &self,
        transaction: &Transaction<'_>,
        scope: &Scope<'_>,
        name: String,
        description: Option<String>,
        tags: Tags,
        authorize_tags: impl Fn(&str, &Tags) -> Result<(), Error>,
    ) -> Result<Application, Error> {
        Self::ensure_unique_name(transaction, scope, &name, "")?;
        let count: i64 = transaction.query_row(
            "SELECT count(*) FROM appconfig_applications WHERE account=?1 AND region=?2",
            params![scope.account, scope.region],
            |row| row.get(0),
        )?;
        if count >= APPLICATION_QUOTA {
            return Err(Error::Quota);
        }

        let mut record = Record {
            application: Application {
                id: String::new(),
                name,
                description,
            },
            tags,
        };
        for _ in 0..ID_ATTEMPTS {
            record.application.id = Uuid::new_v4()
                .simple()
                .to_string()
                .chars()
                .take(ID_LENGTH)
                .collect();
            authorize_tags(&record.application.id, &record.tags)?;
            let changed = transaction.execute(
                "INSERT INTO appconfig_applications(account,region,id,name,payload)
                 VALUES (?1,?2,?3,?4,?5) ON CONFLICT(account,region,id) DO NOTHING",
                params![
                    scope.account,
                    scope.region,
                    record.application.id,
                    record.application.name,
                    self.encode(scope, &record)?
                ],
            )?;
            if changed == 1 {
                return Ok(record.application);
            }
        }
        Err(Error::Internal)
    }

    pub fn update(
        &self,
        transaction: &Transaction<'_>,
        scope: &Scope<'_>,
        record: &Record,
    ) -> Result<(), Error> {
        let Application { id, name, .. } = &record.application;
        Self::ensure_unique_name(transaction, scope, name, id)?;
        transaction.execute(
            "UPDATE appconfig_applications SET name=?4, payload=?5
             WHERE account=?1 AND region=?2 AND id=?3",
            params![
                scope.account,
                scope.region,
                id,
                name,
                self.encode(scope, record)?
            ],
        )?;
        Ok(())
    }

    pub fn delete(transaction: &Transaction<'_>, scope: &Scope<'_>, id: &str) -> Result<(), Error> {
        transaction.execute(
            "DELETE FROM appconfig_applications WHERE account=?1 AND region=?2 AND id=?3",
            params![scope.account, scope.region, id],
        )?;
        Ok(())
    }
}
