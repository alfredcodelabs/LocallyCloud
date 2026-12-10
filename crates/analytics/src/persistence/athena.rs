//! Query, token and lazy-result payloads share one scoped history row.
use rusqlite::{params, Connection, OptionalExtension};

use super::{PersistError, Persistence};
use crate::state::Scope;

const QUERY_STATE_VERSION: i64 = 1;
const QUERY_STATE_AAD_VERSION: &str = "1";

struct QueryRow {
    scope: Scope,
    id: String,
    workgroup: String,
    version: i64,
    payload: Vec<u8>,
    token_payload: Option<Vec<u8>>,
}

struct Cursor {
    account: String,
    region: String,
    id: String,
}

impl Persistence {
    pub(crate) fn insert_query(
        &self,
        scope: &Scope,
        id: &str,
        workgroup: &str,
        query_bytes: &[u8],
        token_bytes: Option<&[u8]>,
    ) -> Result<(), PersistError> {
        let payload = self
            .cipher
            .seal(&context(scope, id, workgroup, "query"), query_bytes)?;
        let token_payload = token_bytes
            .map(|bytes| {
                self.cipher
                    .seal(&context(scope, id, workgroup, "token"), bytes)
            })
            .transpose()?;
        self.database.connection()?.execute(
            "INSERT INTO athena_queries(account,region,id,workgroup,version,payload,token_payload)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                scope.account_id(),
                scope.region(),
                id,
                workgroup,
                QUERY_STATE_VERSION,
                payload,
                token_payload
            ],
        )?;
        Ok(())
    }

    pub(crate) fn update_query(
        &self,
        scope: &Scope,
        id: &str,
        workgroup: &str,
        query_bytes: &[u8],
    ) -> Result<bool, PersistError> {
        let payload = self
            .cipher
            .seal(&context(scope, id, workgroup, "query"), query_bytes)?;
        let changed = self.database.connection()?.execute(
            "UPDATE athena_queries SET payload=?1
             WHERE account=?2 AND region=?3 AND id=?4 AND workgroup=?5 AND version=?6",
            params![
                payload,
                scope.account_id(),
                scope.region(),
                id,
                workgroup,
                QUERY_STATE_VERSION
            ],
        )?;
        Ok(changed != 0)
    }

    pub(crate) fn update_query_with_result(
        &self,
        scope: &Scope,
        id: &str,
        workgroup: &str,
        query_bytes: &[u8],
        result_bytes: &[u8],
    ) -> Result<bool, PersistError> {
        let payload = self
            .cipher
            .seal(&context(scope, id, workgroup, "query"), query_bytes)?;
        let result_payload = self
            .cipher
            .seal(&context(scope, id, workgroup, "result"), result_bytes)?;
        let changed = self.database.connection()?.execute(
            "UPDATE athena_queries SET payload=?1,result_payload=?2
             WHERE account=?3 AND region=?4 AND id=?5 AND workgroup=?6 AND version=?7",
            params![
                payload,
                result_payload,
                scope.account_id(),
                scope.region(),
                id,
                workgroup,
                QUERY_STATE_VERSION
            ],
        )?;
        Ok(changed != 0)
    }

    pub(crate) fn load_query_result(
        &self,
        scope: &Scope,
        id: &str,
        workgroup: &str,
    ) -> Result<Option<Vec<u8>>, PersistError> {
        let row: Option<(i64, Option<Vec<u8>>)> = self
            .database
            .connection()?
            .query_row(
                "SELECT version,result_payload FROM athena_queries
                 WHERE account=?1 AND region=?2 AND id=?3 AND workgroup=?4",
                params![scope.account_id(), scope.region(), id, workgroup],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((version, payload)) = row else {
            return Ok(None);
        };
        check_query_version(version)?;
        let Some(payload) = payload else {
            return Ok(None);
        };
        let mut clear = self
            .cipher
            .open(&context(scope, id, workgroup, "result"), &payload)?;
        Ok(Some(std::mem::take(&mut *clear)))
    }

    pub(crate) fn restore_queries(
        &self,
        mut visitor: impl FnMut(Scope, String, String, &[u8], Option<&[u8]>) -> Result<(), PersistError>,
    ) -> Result<(), PersistError> {
        let connection = self.database.connection()?;
        let mut cursor = None;
        while let Some(row) = next_query(&connection, cursor.as_ref())? {
            check_query_version(row.version)?;
            let query = self.cipher.open(
                &context(&row.scope, &row.id, &row.workgroup, "query"),
                &row.payload,
            )?;
            let token = row
                .token_payload
                .as_ref()
                .map(|payload| {
                    self.cipher.open(
                        &context(&row.scope, &row.id, &row.workgroup, "token"),
                        payload,
                    )
                })
                .transpose()?;
            cursor = Some(Cursor {
                account: row.scope.account_id().to_owned(),
                region: row.scope.region().to_owned(),
                id: row.id.clone(),
            });
            // next_query has dropped its statement, so recovery may update this row.
            visitor(
                row.scope,
                row.id,
                row.workgroup,
                &query,
                token.as_ref().map(|clear| clear.as_slice()),
            )?;
        }
        Ok(())
    }
}

fn check_query_version(version: i64) -> Result<(), PersistError> {
    if version != QUERY_STATE_VERSION {
        return Err(std::io::Error::other(
            "unsupported Athena query state version; use a compatible locallycloud binary",
        )
        .into());
    }
    Ok(())
}

fn next_query(
    connection: &Connection,
    cursor: Option<&Cursor>,
) -> rusqlite::Result<Option<QueryRow>> {
    let read = |row: &rusqlite::Row<'_>| {
        let account: String = row.get(0)?;
        let region: String = row.get(1)?;
        Ok(QueryRow {
            scope: Scope::new(&account, &region),
            id: row.get(2)?,
            workgroup: row.get(3)?,
            version: row.get(4)?,
            payload: row.get(5)?,
            token_payload: row.get(6)?,
        })
    };
    match cursor {
        Some(cursor) => connection
            .query_row(
                "SELECT account,region,id,workgroup,version,payload,token_payload
                 FROM athena_queries WHERE (account,region,id) > (?1,?2,?3)
                 ORDER BY account,region,id LIMIT 1",
                params![cursor.account, cursor.region, cursor.id],
                read,
            )
            .optional(),
        None => connection
            .query_row(
                "SELECT account,region,id,workgroup,version,payload,token_payload
                 FROM athena_queries ORDER BY account,region,id LIMIT 1",
                [],
                read,
            )
            .optional(),
    }
}

fn context<'a>(scope: &'a Scope, id: &'a str, workgroup: &'a str, kind: &'a str) -> [&'a str; 7] {
    [
        "athena",
        scope.account_id(),
        scope.region(),
        id,
        workgroup,
        kind,
        QUERY_STATE_AAD_VERSION,
    ]
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use locallycloud_state::{StateCipher, StateDb};

    use super::*;

    #[test]
    fn query_updates_and_streamed_recovery_preserve_tokens_and_scoped_deletion() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-state")
            .join(format!("athena-storage-{}", uuid::Uuid::new_v4()));
        let database = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let persistence =
            Persistence::new(database.clone(), StateCipher::with_key(&[7; 32])).unwrap();
        let owner = Scope::new("111111111111", "us-east-1");
        let other = Scope::new("222222222222", "us-east-1");
        let queued = b"synthetic-query-state-before-transition";
        let completed = b"synthetic-query-state-after-transition";
        let token = b"synthetic-client-token-and-request-fingerprint";
        for scope in [&owner, &other] {
            persistence
                .insert_query(scope, "same-id", "analytics", queued, Some(token))
                .unwrap();
        }
        persistence
            .insert_query(&owner, "other-group", "retained", queued, None)
            .unwrap();
        assert!(persistence
            .insert_query(&owner, "same-id", "analytics", completed, None)
            .is_err());
        let encrypted: (Vec<u8>, Vec<u8>) = database
            .connection()
            .unwrap()
            .query_row(
                "SELECT payload,token_payload FROM athena_queries
                 WHERE account=?1 AND region=?2 AND id=?3",
                params![owner.account_id(), owner.region(), "same-id"],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_ne!(encrypted.0.as_slice(), queued.as_slice());
        assert_ne!(encrypted.1.as_slice(), token.as_slice());
        let mut restored = 0;
        persistence
            .restore_queries(|scope, id, workgroup, query, saved_token| {
                restored += 1;
                assert_eq!(query, queued);
                if id == "same-id" {
                    assert_eq!(saved_token, Some(token.as_slice()));
                } else {
                    assert_eq!(saved_token, None);
                }
                if scope == owner && id == "same-id" {
                    // Recovery writes must not wait on an unfinished read statement.
                    assert!(persistence.update_query(&scope, &id, &workgroup, completed)?);
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(restored, 3);
        persistence
            .restore_queries(|scope, id, _, query, saved_token| {
                if scope == owner && id == "same-id" {
                    assert_eq!(query, completed);
                    assert_eq!(saved_token, Some(token.as_slice()));
                } else {
                    assert_eq!(query, queued);
                }
                Ok(())
            })
            .unwrap();
        let result = b"synthetic-nullable-managed-result-rows";
        assert!(persistence
            .update_query_with_result(&owner, "same-id", "analytics", completed, result)
            .unwrap());
        assert_eq!(
            persistence
                .load_query_result(&owner, "same-id", "analytics")
                .unwrap()
                .as_deref(),
            Some(result.as_slice())
        );
        assert!(persistence
            .load_query_result(&other, "same-id", "analytics")
            .unwrap()
            .is_none());
        assert!(persistence
            .update_query(&owner, "same-id", "analytics", queued)
            .unwrap());
        let connection = database.connection().unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER reject_managed_result AFTER UPDATE ON athena_queries
             WHEN NEW.result_payload IS NOT OLD.result_payload
             BEGIN SELECT RAISE(ABORT,'blocked managed result write'); END;",
            )
            .unwrap();
        assert!(persistence
            .update_query_with_result(&owner, "same-id", "analytics", completed, b"replacement")
            .is_err());
        connection
            .execute_batch("DROP TRIGGER reject_managed_result")
            .unwrap();
        drop(connection);
        persistence
            .restore_queries(|_, id, _, query, saved_token| {
                assert_eq!(query, queued);
                if id == "same-id" {
                    assert_eq!(saved_token, Some(token.as_slice()));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(
            persistence
                .load_query_result(&owner, "same-id", "analytics")
                .unwrap()
                .as_deref(),
            Some(result.as_slice())
        );
        persistence.delete_workgroup(&owner, "analytics").unwrap();
        assert!(!persistence
            .update_query(&owner, "same-id", "analytics", completed)
            .unwrap());
        assert!(!persistence
            .update_query_with_result(&owner, "same-id", "analytics", completed, result)
            .unwrap());
        assert!(persistence
            .load_query_result(&owner, "same-id", "analytics")
            .unwrap()
            .is_none());
        let mut remaining = 0;
        persistence
            .restore_queries(|scope, id, workgroup, _, _| {
                remaining += 1;
                assert!(scope == other || (id == "other-group" && workgroup == "retained"));
                Ok(())
            })
            .unwrap();
        assert_eq!(remaining, 2);
        drop(persistence);
        drop(database);
        std::fs::remove_dir_all(root).unwrap();
    }
}
