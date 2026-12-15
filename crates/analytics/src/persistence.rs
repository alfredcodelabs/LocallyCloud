//! Incremental encrypted analytics records. Callers hold the scope lock.
mod athena;

use std::sync::Arc;

use locallycloud_state::{StateCipher, StateDb};
use rusqlite::{params, Connection, OptionalExtension};

use crate::state::{AnalyticsState, DatabaseRecord, Scope, TableRecord};

pub(crate) type PersistError = Box<dyn std::error::Error + Send + Sync>;

pub(crate) struct Persistence {
    database: Arc<StateDb>,
    cipher: StateCipher,
}

impl Persistence {
    pub(crate) fn new(database: Arc<StateDb>, cipher: StateCipher) -> Result<Self, PersistError> {
        database.connection()?.execute_batch(
            "CREATE TABLE IF NOT EXISTS glue_databases (
                account TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL,
                version INTEGER NOT NULL, payload BLOB NOT NULL,
                PRIMARY KEY(account,region,name)
            );
            CREATE TABLE IF NOT EXISTS glue_tables (
                account TEXT NOT NULL, region TEXT NOT NULL, database_name TEXT NOT NULL,
                name TEXT NOT NULL, version INTEGER NOT NULL, payload BLOB NOT NULL,
                PRIMARY KEY(account,region,database_name,name),
                FOREIGN KEY(account,region,database_name)
                    REFERENCES glue_databases(account,region,name)
            );
            CREATE TABLE IF NOT EXISTS athena_workgroups (account TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(account,region,name));
            CREATE TABLE IF NOT EXISTS athena_queries (
                account TEXT NOT NULL, region TEXT NOT NULL, id TEXT NOT NULL,
                workgroup TEXT NOT NULL, version INTEGER NOT NULL,
                payload BLOB NOT NULL, token_payload BLOB, result_payload BLOB,
                PRIMARY KEY(account,region,id)
            );
            CREATE INDEX IF NOT EXISTS athena_queries_workgroup
                ON athena_queries(account,region,workgroup);
            CREATE TABLE IF NOT EXISTS athena_iceberg_commits (
                account TEXT NOT NULL, region TEXT NOT NULL, query_id TEXT NOT NULL,
                payload BLOB NOT NULL,
                PRIMARY KEY(account,region,query_id),
                FOREIGN KEY(account,region,query_id)
                    REFERENCES athena_queries(account,region,id) ON DELETE CASCADE
            );",
        )?;
        Ok(Self { database, cipher })
    }

    pub(crate) fn restore(&self, state: &AnalyticsState) -> Result<(), PersistError> {
        let connection = self.database.connection()?;
        let mut databases =
            connection.prepare("SELECT account,region,name,version,payload FROM glue_databases")?;
        let mut rows = databases.query([])?;
        while let Some(row) = rows.next()? {
            let account: String = row.get(0)?;
            let region: String = row.get(1)?;
            let name: String = row.get(2)?;
            check_version(row.get(3)?)?;
            let payload: Vec<u8> = row.get(4)?;
            let clear = self
                .cipher
                .open(&["glue", &account, &region, "database", &name], &payload)?;
            let record: DatabaseRecord = serde_json::from_slice(&clear)?;
            if record.input.name != name || !valid_times(record.create_time, record.update_time) {
                return Err(invalid_state());
            }
            state
                .catalog(&Scope::new(&account, &region))
                .lock()
                .map_err(|_| invalid_state())?
                .databases
                .insert(name, record);
        }
        let mut tables = connection
            .prepare("SELECT account,region,database_name,name,version,payload FROM glue_tables")?;
        let mut rows = tables.query([])?;
        while let Some(row) = rows.next()? {
            let account: String = row.get(0)?;
            let region: String = row.get(1)?;
            let database: String = row.get(2)?;
            let name: String = row.get(3)?;
            check_version(row.get(4)?)?;
            let payload: Vec<u8> = row.get(5)?;
            let clear = self.cipher.open(
                &["glue", &account, &region, "table", &database, &name],
                &payload,
            )?;
            let record: TableRecord = serde_json::from_slice(&clear)?;
            if record.input.name != name
                || record.version_id == 0
                || !valid_times(record.create_time, record.update_time)
            {
                return Err(invalid_state());
            }
            let slot = state.catalog(&Scope::new(&account, &region));
            let mut catalog = slot.lock().map_err(|_| invalid_state())?;
            catalog
                .databases
                .get_mut(&database)
                .ok_or_else(invalid_state)?
                .tables
                .insert(name, record);
        }
        let mut statement =
            connection.prepare("SELECT account,region,name,payload FROM athena_workgroups")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let account: String = row.get(0)?;
            let region: String = row.get(1)?;
            let name: String = row.get(2)?;
            let payload: Vec<u8> = row.get(3)?;
            let clear = self
                .cipher
                .open(&["athena", &account, &region, "workgroup", &name], &payload)?;
            let group = serde_json::from_slice(&clear)?;
            state
                .workgroups
                .lock()
                .map_err(|_| invalid_state())?
                .entry(Scope::new(&account, &region))
                .or_default()
                .insert(name, group);
        }
        Ok(())
    }

    pub(crate) fn save_workgroup(
        &self,
        scope: &Scope,
        name: &str,
        group: &crate::athena::workgroups::WorkGroup,
    ) -> Result<(), PersistError> {
        let payload = self.cipher.seal(
            &[
                "athena",
                scope.account_id(),
                scope.region(),
                "workgroup",
                name,
            ],
            &serde_json::to_vec(group)?,
        )?;
        self.database.connection()?.execute("INSERT INTO athena_workgroups(account,region,name,payload) VALUES (?1,?2,?3,?4) ON CONFLICT(account,region,name) DO UPDATE SET payload=excluded.payload", params![scope.account_id(), scope.region(), name, payload])?;
        Ok(())
    }
    pub(crate) fn delete_workgroup(&self, scope: &Scope, name: &str) -> Result<(), PersistError> {
        let mut connection = self.database.connection()?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "DELETE FROM athena_queries WHERE account=?1 AND region=?2 AND workgroup=?3",
            params![scope.account_id(), scope.region(), name],
        )?;
        transaction.execute(
            "DELETE FROM athena_workgroups WHERE account=?1 AND region=?2 AND name=?3",
            params![scope.account_id(), scope.region(), name],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub(crate) fn save_database(
        &self,
        scope: &Scope,
        record: &DatabaseRecord,
    ) -> Result<(), PersistError> {
        let name = &record.input.name;
        let payload = self.cipher.seal(
            &["glue", scope.account_id(), scope.region(), "database", name],
            &serde_json::to_vec(record)?,
        )?;
        self.database.connection()?.execute(
            "INSERT INTO glue_databases(account,region,name,version,payload) VALUES (?1,?2,?3,1,?4)
             ON CONFLICT(account,region,name) DO UPDATE SET payload=excluded.payload",
            params![scope.account_id(), scope.region(), name, payload],
        )?;
        Ok(())
    }

    pub(crate) fn save_table(
        &self,
        scope: &Scope,
        database: &str,
        record: &TableRecord,
    ) -> Result<(), PersistError> {
        self.write_table(&self.database.connection()?, scope, database, record)
    }

    pub(crate) fn commit_iceberg_table(
        &self,
        scope: &Scope,
        database: &str,
        record: &TableRecord,
        query_id: &str,
        metadata: &str,
    ) -> Result<(), PersistError> {
        let payload = self.cipher.seal(
            &iceberg_commit_context(scope, query_id, database, &record.input.name),
            metadata.as_bytes(),
        )?;
        let mut connection = self.database.connection()?;
        let transaction = connection.transaction()?;
        self.write_table(&transaction, scope, database, record)?;
        transaction.execute(
            "INSERT INTO athena_iceberg_commits(account,region,query_id,payload) VALUES (?1,?2,?3,?4)",
            params![scope.account_id(), scope.region(), query_id, payload],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub(crate) fn has_iceberg_commit(
        &self,
        scope: &Scope,
        query_id: &str,
        database: &str,
        table: &str,
        metadata: &str,
    ) -> Result<bool, PersistError> {
        let payload: Option<Vec<u8>> = self
            .database
            .connection()?
            .query_row(
                "SELECT payload FROM athena_iceberg_commits WHERE account=?1 AND region=?2 AND query_id=?3",
                params![scope.account_id(), scope.region(), query_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(payload) = payload else {
            return Ok(false);
        };
        let committed = self.cipher.open(
            &iceberg_commit_context(scope, query_id, database, table),
            &payload,
        )?;
        Ok(committed.as_slice() == metadata.as_bytes())
    }

    fn write_table(
        &self,
        connection: &Connection,
        scope: &Scope,
        database: &str,
        record: &TableRecord,
    ) -> Result<(), PersistError> {
        let name = &record.input.name;
        let payload = self.cipher.seal(
            &[
                "glue",
                scope.account_id(),
                scope.region(),
                "table",
                database,
                name,
            ],
            &serde_json::to_vec(record)?,
        )?;
        connection.execute(
            "INSERT INTO glue_tables(account,region,database_name,name,version,payload)
             VALUES (?1,?2,?3,?4,1,?5)
             ON CONFLICT(account,region,database_name,name) DO UPDATE SET payload=excluded.payload",
            params![scope.account_id(), scope.region(), database, name, payload],
        )?;
        Ok(())
    }

    pub(crate) fn delete_database(&self, scope: &Scope, name: &str) -> Result<(), PersistError> {
        let changed = self.database.connection()?.execute(
            "DELETE FROM glue_databases WHERE account=?1 AND region=?2 AND name=?3",
            params![scope.account_id(), scope.region(), name],
        )?;
        check_deleted(changed)
    }

    pub(crate) fn delete_table(
        &self,
        scope: &Scope,
        database: &str,
        name: &str,
    ) -> Result<(), PersistError> {
        let changed = self.database.connection()?.execute(
            "DELETE FROM glue_tables WHERE account=?1 AND region=?2 AND database_name=?3 AND name=?4",
            params![scope.account_id(), scope.region(), database, name],
        )?;
        check_deleted(changed)
    }
}

fn iceberg_commit_context<'a>(
    scope: &'a Scope,
    query_id: &'a str,
    database: &'a str,
    table: &'a str,
) -> [&'a str; 7] {
    [
        "athena",
        scope.account_id(),
        scope.region(),
        "iceberg-commit",
        query_id,
        database,
        table,
    ]
}

fn check_deleted(changed: usize) -> Result<(), PersistError> {
    if changed != 1 {
        return Err(invalid_state());
    }
    Ok(())
}

fn check_version(version: i64) -> Result<(), PersistError> {
    if version != 1 {
        return Err(std::io::Error::other(
            "unsupported Glue state version; use a compatible locallycloud binary",
        )
        .into());
    }
    Ok(())
}

fn valid_times(created: f64, updated: f64) -> bool {
    created.is_finite() && updated.is_finite() && created >= 0.0 && updated >= 0.0
}

fn invalid_state() -> PersistError {
    std::io::Error::other("invalid Glue catalog state; restore a consistent state database backup")
        .into()
}
