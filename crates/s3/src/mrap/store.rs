//! Commit individual MRAP and operation records before publishing the in-memory change.
use super::model::{AccessPoint, Operation, MAX_NATIVE_OPERATIONS, MAX_NATIVE_POINTS};
use crate::error::S3Error;
use locallycloud_state::StateDb;
use rusqlite::params;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

type Key = (String, String);
#[derive(Default)]
struct Index {
    points: BTreeMap<Key, AccessPoint>,
    operations: BTreeMap<Key, Operation>,
}
#[derive(Default)]
pub(crate) struct Store {
    index: Mutex<Index>,
    commit_gate: Mutex<()>,
    database: Option<Arc<StateDb>>,
}

pub(super) enum Change {
    Keep,
    Put(AccessPoint),
    Delete,
}

impl Store {
    pub(crate) fn with_state(database: Arc<StateDb>) -> Result<Self, String> {
        let connection = database.connection().map_err(|e| e.to_string())?;
        connection.execute_batch("CREATE TABLE IF NOT EXISTS s3_mrap_points(account TEXT NOT NULL,name TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(account,name));
        CREATE TABLE IF NOT EXISTS s3_mrap_operations(account TEXT NOT NULL,token TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(account,token));")
            .map_err(|e| e.to_string())?;
        let mut index = Index::default();
        let mut statement = connection
            .prepare("SELECT account,name,payload FROM s3_mrap_points ORDER BY account,name")
            .map_err(|e| e.to_string())?;
        let mut rows = statement.query([]).map_err(|e| e.to_string())?;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let account: String = row.get(0).map_err(|e| e.to_string())?;
            let name: String = row.get(1).map_err(|e| e.to_string())?;
            let payload: Vec<u8> = row.get(2).map_err(|e| e.to_string())?;
            let point: AccessPoint = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
            if point.account != account || point.name != name {
                return Err("MRAP record identity mismatch".into());
            }
            index.points.insert((account, name), point);
        }
        drop(rows);
        drop(statement);
        let mut statement = connection
            .prepare("SELECT account,token,payload FROM s3_mrap_operations ORDER BY account,token")
            .map_err(|e| e.to_string())?;
        let mut rows = statement.query([]).map_err(|e| e.to_string())?;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let account: String = row.get(0).map_err(|e| e.to_string())?;
            let token: String = row.get(1).map_err(|e| e.to_string())?;
            let payload: Vec<u8> = row.get(2).map_err(|e| e.to_string())?;
            let operation: Operation =
                serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
            if operation.account != account || operation.client_token != token {
                return Err("MRAP operation identity mismatch".into());
            }
            index.operations.insert((account, token), operation);
        }
        drop(rows);
        drop(statement);
        drop(connection);
        Ok(Self {
            index: Mutex::new(index),
            commit_gate: Mutex::new(()),
            database: Some(database),
        })
    }

    pub(super) fn get(&self, account: &str, name: &str) -> Result<AccessPoint, S3Error> {
        self.index
            .lock()
            .map_err(|_| S3Error::InternalError)?
            .points
            .get(&(account.into(), name.into()))
            .cloned()
            .ok_or(S3Error::NoSuchMultiRegionAccessPoint)
    }

    pub(crate) fn attached(&self, account: &str, bucket: &str) -> Result<bool, S3Error> {
        Ok(self
            .index
            .lock()
            .map_err(|_| S3Error::InternalError)?
            .points
            .values()
            .any(|point| {
                point
                    .members
                    .iter()
                    .any(|member| member.account == account && member.bucket == bucket)
            }))
    }

    pub(crate) fn alias(&self, alias: &str) -> Result<AccessPoint, S3Error> {
        self.index
            .lock()
            .map_err(|_| S3Error::InternalError)?
            .points
            .values()
            .find(|point| point.alias == alias)
            .cloned()
            .ok_or(S3Error::NoSuchMultiRegionAccessPoint)
    }

    pub(crate) fn list(&self, account: &str) -> Result<Vec<AccessPoint>, S3Error> {
        Ok(self
            .index
            .lock()
            .map_err(|_| S3Error::InternalError)?
            .points
            .range((account.into(), String::new())..)
            .take_while(|((owner, _), _)| owner == account)
            .map(|(_, point)| point.clone())
            .collect())
    }

    pub(super) fn operation(&self, account: &str, arn: &str) -> Result<Operation, S3Error> {
        self.index
            .lock()
            .map_err(|_| S3Error::InternalError)?
            .operations
            .values()
            .find(|operation| operation.account == account && operation.token_arn == arn)
            .cloned()
            .ok_or(S3Error::NoSuchAsyncRequest)
    }

    pub(super) fn replay(
        &self,
        account: &str,
        token: &str,
        fingerprint: &str,
    ) -> Result<Option<Operation>, S3Error> {
        let index = self.index.lock().map_err(|_| S3Error::InternalError)?;
        let Some(previous) = index.operations.get(&(account.into(), token.into())) else {
            return Ok(None);
        };
        if previous.fingerprint != fingerprint {
            return Err(S3Error::ClientTokenConflict);
        }
        Ok(Some(previous.clone()))
    }

    // Called inside spawn_blocking, under S3's exclusive namespace admission for mutations.
    pub(super) fn commit(
        &self,
        account: &str,
        name: &str,
        change: Change,
        operation: Option<Operation>,
    ) -> Result<(), S3Error> {
        let _commit = self
            .commit_gate
            .lock()
            .map_err(|_| S3Error::InternalError)?;
        let index = self.index.lock().map_err(|_| S3Error::InternalError)?;
        let key = (account.to_string(), name.to_string());
        if !index.points.contains_key(&key)
            && matches!(change, Change::Put(_))
            && index
                .points
                .keys()
                .filter(|(owner, _)| owner == account)
                .count()
                >= MAX_NATIVE_POINTS
        {
            return Err(S3Error::SlowDown);
        }
        if operation.is_some()
            && index
                .operations
                .keys()
                .filter(|(owner, _)| owner == account)
                .count()
                >= MAX_NATIVE_OPERATIONS
        {
            return Err(S3Error::SlowDown);
        }
        drop(index);
        if let Some(database) = &self.database {
            let mut connection = database.connection().map_err(|_| S3Error::InternalError)?;
            let transaction = connection
                .transaction()
                .map_err(|_| S3Error::InternalError)?;
            match &change {
                Change::Put(point) => {
                    transaction.execute("INSERT INTO s3_mrap_points(account,name,payload) VALUES(?1,?2,?3) ON CONFLICT(account,name) DO UPDATE SET payload=excluded.payload",params![account,name,serde_json::to_vec(point).map_err(|_| S3Error::InternalError)?]).map_err(|_| S3Error::InternalError)?;
                }
                Change::Delete => {
                    transaction
                        .execute(
                            "DELETE FROM s3_mrap_points WHERE account=?1 AND name=?2",
                            params![account, name],
                        )
                        .map_err(|_| S3Error::InternalError)?;
                }
                Change::Keep => {}
            }
            if let Some(operation) = &operation {
                transaction
                    .execute(
                        "INSERT INTO s3_mrap_operations(account,token,payload) VALUES(?1,?2,?3)",
                        params![
                            account,
                            operation.client_token,
                            serde_json::to_vec(operation).map_err(|_| S3Error::InternalError)?
                        ],
                    )
                    .map_err(|_| S3Error::InternalError)?;
            }
            transaction.commit().map_err(|_| S3Error::InternalError)?;
        }
        let mut index = self.index.lock().map_err(|_| S3Error::InternalError)?;
        match change {
            Change::Put(point) => {
                index.points.insert(key, point);
            }
            Change::Delete => {
                index.points.remove(&key);
            }
            Change::Keep => {}
        }
        if let Some(operation) = operation {
            index
                .operations
                .insert((account.into(), operation.client_token.clone()), operation);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        mrap::model::{AsyncAction, Member, OperationResult},
        store::PublicAccessBlock,
    };
    #[test]
    fn failed_operation_commit_publishes_neither_point_nor_token_and_restart_restores_success() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-state");
        std::fs::create_dir_all(&base).unwrap();
        let root = tempfile::Builder::new()
            .prefix("mrap-commit-")
            .tempdir_in(&base)
            .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let database = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let store = Store::with_state(database.clone()).unwrap();
        let point = AccessPoint {
            account: "000000000000".into(),
            name: "geo".into(),
            alias: "test-alias.mrap".into(),
            created_at: "2026-12-12T00:00:00Z".into(),
            public_access_block: PublicAccessBlock::default(),
            members: vec![Member {
                bucket: "member".into(),
                region: "us-east-1".into(),
                account: "000000000000".into(),
                active: true,
            }],
            policy: None,
        };
        let operation = Operation {
            account: point.account.clone(),
            client_token: "create".into(),
            token_arn: "arn:aws:s3:us-west-2:000000000000:async-request/mrap/create".into(),
            created_at: point.created_at.clone(),
            action: AsyncAction::Create,
            fingerprint: "original".into(),
            parameters_xml: String::new(),
            result: OperationResult::Succeeded {
                regions: vec!["us-east-1".into()],
            },
        };
        database.connection().unwrap().execute_batch("CREATE TRIGGER reject_operation BEFORE INSERT ON s3_mrap_operations BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
        assert!(store
            .commit(
                &point.account,
                &point.name,
                Change::Put(point.clone()),
                Some(operation.clone())
            )
            .is_err());
        assert!(matches!(
            store.get(&point.account, &point.name),
            Err(S3Error::NoSuchMultiRegionAccessPoint)
        ));
        assert!(store
            .replay(
                &point.account,
                &operation.client_token,
                &operation.fingerprint
            )
            .unwrap()
            .is_none());
        let restored = Store::with_state(database.clone()).unwrap();
        assert!(restored.get(&point.account, &point.name).is_err());
        database
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_operation;")
            .unwrap();
        store
            .commit(
                &point.account,
                &point.name,
                Change::Put(point.clone()),
                Some(operation.clone()),
            )
            .unwrap();
        let restored = Store::with_state(database.clone()).unwrap();
        assert_eq!(
            restored.get(&point.account, &point.name).unwrap().alias,
            point.alias
        );
        assert_eq!(
            restored
                .replay(
                    &point.account,
                    &operation.client_token,
                    &operation.fingerprint
                )
                .unwrap()
                .unwrap()
                .token_arn,
            operation.token_arn
        );
        database.connection().unwrap().execute_batch("CREATE TRIGGER reject_delete BEFORE DELETE ON s3_mrap_points BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
        assert!(restored
            .commit(&point.account, &point.name, Change::Delete, None)
            .is_err());
        assert!(restored.get(&point.account, &point.name).is_ok());
        assert!(Store::with_state(database.clone())
            .unwrap()
            .get(&point.account, &point.name)
            .is_ok());
    }
}

#[cfg(test)]
mod commit_progress_tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        time::{Duration, Instant},
    };
    #[test]
    fn metadata_lookup_progresses_while_a_durable_route_change_waits_for_sqlite() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-state");
        std::fs::create_dir_all(&base).unwrap();
        let root = tempfile::tempdir_in(base).unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let db = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let store = Arc::new(Store::with_state(db.clone()).unwrap());
        let point:AccessPoint=serde_json::from_value(serde_json::json!({"account":"000000000000","name":"progress","alias":"progress.mrap","created_at":"2026-12-12T00:00:00Z","public_access_block":{"block_public_acls":true,"ignore_public_acls":true,"block_public_policy":true,"restrict_public_buckets":true},"members":[{"bucket":"east-bucket","region":"us-east-1","account":"000000000000","active":true},{"bucket":"west-bucket","region":"us-west-2","account":"000000000000","active":true}],"policy":null})).unwrap();
        store
            .commit(
                &point.account,
                &point.name,
                Change::Put(point.clone()),
                None,
            )
            .unwrap();
        let mut connection = db.connection().unwrap();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let mut updated = point.clone();
        updated.members[0].active = false;
        let writer_store = store.clone();
        let writer = std::thread::spawn(move || {
            writer_store.commit(
                &updated.account.clone(),
                &updated.name.clone(),
                Change::Put(updated),
                None,
            )
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if store.commit_gate.try_lock().is_err() {
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        let (send, receive) = std::sync::mpsc::channel();
        let reader_store = store.clone();
        let reader =
            std::thread::spawn(move || send.send(reader_store.alias("progress.mrap")).unwrap());
        let observed = receive.recv_timeout(Duration::from_millis(200));
        transaction.rollback().unwrap();
        writer.join().unwrap().unwrap();
        reader.join().unwrap();
        assert!(
            observed.is_ok(),
            "Metadata lookup blocked on an unrelated SQLite wait"
        );
        assert!(
            observed.unwrap().unwrap().members[0].active,
            "Uncommitted route became visible"
        );
        assert!(!store.alias("progress.mrap").unwrap().members[0].active);
    }
}
