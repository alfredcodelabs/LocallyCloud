use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use locallycloud_state::StateDb;
use rusqlite::{params, Connection};
use std::{collections::BTreeMap, sync::Mutex};
type Key = (String, String, String);
const MAX_PAGINATION_TOKEN_BYTES: usize = 2048;
#[derive(Clone, Copy)]
pub(crate) enum WriteMode {
    Create,
    Update,
}
#[derive(Default)]
pub(crate) struct Store {
    points: Mutex<BTreeMap<Key, Endpoint>>,
    commit_gate: Mutex<()>,
    database: Option<Arc<StateDb>>,
    pub gate: tokio::sync::Mutex<()>,
}
fn internal() -> EventsError {
    EventsError::Internal("Endpoint state unavailable".into())
}
impl Store {
    pub fn restore(database: Arc<StateDb>, connection: &Connection) -> Result<Self, String> {
        connection.execute_batch("CREATE TABLE IF NOT EXISTS events_endpoints(account TEXT NOT NULL,region TEXT NOT NULL,name TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(account,region,name));").map_err(|e|e.to_string())?;
        let mut statement=connection.prepare("SELECT account,region,name,payload FROM events_endpoints ORDER BY account,region,name").map_err(|e|e.to_string())?;
        let mut rows = statement.query([]).map_err(|e| e.to_string())?;
        let mut points = BTreeMap::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let key: Key = (
                row.get(0).map_err(|e| e.to_string())?,
                row.get(1).map_err(|e| e.to_string())?,
                row.get(2).map_err(|e| e.to_string())?,
            );
            let payload: Vec<u8> = row.get(3).map_err(|e| e.to_string())?;
            let endpoint: Endpoint = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
            if endpoint.name != key.2
                || endpoint.arn != format!("arn:aws:events:{}:{}:endpoint/{}", key.1, key.0, key.2)
            {
                return Err("Endpoint record identity mismatch".into());
            }
            points.insert(key, endpoint);
        }
        Ok(Self {
            points: Mutex::new(points),
            commit_gate: Mutex::new(()),
            database: Some(database),
            gate: tokio::sync::Mutex::new(()),
        })
    }
    pub fn managed_rules(
        &self,
        account: &str,
        region: &str,
        bus: &str,
    ) -> Result<Vec<crate::model::Rule>, EventsError> {
        Ok(self
            .points
            .lock()
            .map_err(|_| internal())?
            .iter()
            .filter(|((owner, _, _), _)| owner == account)
            .filter_map(|(_, point)| super::managed::rule(point, account, region, bus))
            .collect())
    }
    pub fn managed_rule(
        &self,
        account: &str,
        region: &str,
        bus: &str,
        name: &str,
    ) -> Result<Option<crate::model::Rule>, EventsError> {
        Ok(self
            .managed_rules(account, region, bus)?
            .into_iter()
            .find(|rule| rule.name == name))
    }
    pub fn regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let points = self
            .points
            .lock()
            .map_err(|_| "Endpoint inventory unavailable")?;
        Ok(points
            .keys()
            .filter(|(owner, _, _)| owner == account)
            .map(|(_, region, _)| region.clone())
            .collect())
    }
    pub fn get(&self, account: &str, region: &str, name: &str) -> Result<Endpoint, EventsError> {
        self.points
            .lock()
            .map_err(|_| internal())?
            .get(&(account.into(), region.into(), name.into()))
            .cloned()
            .ok_or_else(|| EventsError::ResourceNotFound("Endpoint not found".into()))
    }
    pub fn home_for_id(&self, id: &str) -> Result<Option<String>, EventsError> {
        Ok(self
            .points
            .lock()
            .map_err(|_| internal())?
            .values()
            .find(|point| point.endpoint_id == id)
            .and_then(|point| point.arn.split(':').nth(3))
            .map(str::to_owned))
    }
    pub fn by_id(&self, account: &str, id: &str) -> Result<Endpoint, EventsError> {
        self.points
            .lock()
            .map_err(|_| internal())?
            .iter()
            .find(|((owner, _, _), point)| owner == account && point.endpoint_id == id)
            .map(|(_, point)| point.clone())
            .ok_or_else(|| EventsError::ResourceNotFound("Endpoint not found".into()))
    }
    pub fn put(&self, key: Key, endpoint: Endpoint, mode: WriteMode) -> Result<(), EventsError> {
        let _commit = self.commit_gate.lock().map_err(|_| internal())?;
        let points = self.points.lock().map_err(|_| internal())?;
        let exists = points.contains_key(&key);
        if matches!(mode, WriteMode::Create) && exists {
            return Err(EventsError::ResourceAlreadyExists(
                "Endpoint already exists".into(),
            ));
        }
        if matches!(mode, WriteMode::Update) && !exists {
            return Err(EventsError::ResourceNotFound("Endpoint not found".into()));
        }
        if matches!(mode, WriteMode::Create)
            && points
                .keys()
                .filter(|(account, _, _)| account == &key.0)
                .count()
                >= MAX_NATIVE_ENDPOINTS
        {
            return Err(EventsError::LimitExceeded(
                "Native endpoint inventory limit reached".into(),
            ));
        }
        drop(points);
        if let Some(database) = &self.database {
            let connection = database.connection().map_err(|_| internal())?;
            connection.execute("INSERT INTO events_endpoints(account,region,name,payload) VALUES(?1,?2,?3,?4) ON CONFLICT(account,region,name) DO UPDATE SET payload=excluded.payload",params![key.0,key.1,key.2,serde_json::to_vec(&endpoint).map_err(|_|internal())?]).map_err(|_|internal())?;
        }
        self.points
            .lock()
            .map_err(|_| internal())?
            .insert(key, endpoint);
        Ok(())
    }
    pub fn delete(&self, key: Key) -> Result<(), EventsError> {
        let _commit = self.commit_gate.lock().map_err(|_| internal())?;
        let points = self.points.lock().map_err(|_| internal())?;
        if !points.contains_key(&key) {
            return Err(EventsError::ResourceNotFound("Endpoint not found".into()));
        }
        drop(points);
        if let Some(database) = &self.database {
            database
                .connection()
                .map_err(|_| internal())?
                .execute(
                    "DELETE FROM events_endpoints WHERE account=?1 AND region=?2 AND name=?3",
                    params![key.0, key.1, key.2],
                )
                .map_err(|_| internal())?;
        }
        self.points.lock().map_err(|_| internal())?.remove(&key);
        Ok(())
    }
    pub fn list(&self, account: &str, region: &str, body: &Value) -> Result<Value, EventsError> {
        let prefix = match body.get("NamePrefix") {
            None => "",
            Some(Value::String(prefix)) => {
                name(prefix)?;
                prefix
            }
            _ => return Err(validation("Invalid NamePrefix")),
        };
        let max = body
            .get("MaxResults")
            .map(|v| {
                v.as_u64()
                    .filter(|v| (1..=MAX_PAGE as u64).contains(v))
                    .ok_or_else(|| validation("Invalid MaxResults"))
            })
            .transpose()?
            .unwrap_or(MAX_PAGE as u64) as usize;
        let binding = json!([account, region, prefix, max]);
        let marker = match body.get("NextToken") {
            None => None,
            Some(Value::String(token)) if token.len() <= MAX_PAGINATION_TOKEN_BYTES => {
                let bytes = URL_SAFE_NO_PAD
                    .decode(token)
                    .map_err(|_| EventsError::InvalidToken("Invalid pagination token".into()))?;
                let token: Value = serde_json::from_slice(&bytes)
                    .map_err(|_| EventsError::InvalidToken("Invalid pagination token".into()))?;
                if token.get("binding") != Some(&binding) {
                    return Err(EventsError::InvalidToken(
                        "Pagination arguments changed".into(),
                    ));
                }
                Some(
                    token
                        .get("last")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            EventsError::InvalidToken("Invalid pagination token".into())
                        })?
                        .to_string(),
                )
            }
            _ => return Err(EventsError::InvalidToken("Invalid pagination token".into())),
        };
        let points = self.points.lock().map_err(|_| internal())?;
        let mut page = points
            .iter()
            .filter(|((owner, home, name), _)| {
                owner == account
                    && home == region
                    && name.starts_with(prefix)
                    && marker.as_ref().is_none_or(|marker| name > marker)
            })
            .take(max + 1)
            .map(|(_, p)| p.clone())
            .collect::<Vec<_>>();
        let more = page.len() > max;
        page.truncate(max);
        let token = if more {
            page.last().map(|point| {
                URL_SAFE_NO_PAD.encode(json!({"binding":binding,"last":point.name}).to_string())
            })
        } else {
            None
        };
        let mut output = json!({"Endpoints":page});
        if let Some(token) = token {
            output["NextToken"] = json!(token);
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn endpoint() -> Endpoint {
        serde_json::from_value(json!({"Name":"geo","Arn":"arn:aws:events:us-east-1:000000000000:endpoint/geo","EndpointId":"test.endpoint","EndpointUrl":"https://test.endpoint.endpoint.events.amazonaws.com","EventBuses":[{"EventBusArn":"arn:aws:events:us-east-1:000000000000:event-bus/shared"},{"EventBusArn":"arn:aws:events:us-west-2:000000000000:event-bus/shared"}],"RoutingConfig":{"FailoverConfig":{"Primary":{"HealthCheck":"arn:aws:route53:::healthcheck/test"},"Secondary":{"Route":"us-west-2"}}},"ReplicationConfig":{"State":"DISABLED"},"CreationTime":1.25,"LastModifiedTime":1.25,"State":"ACTIVE"})).unwrap()
    }
    #[test]
    fn failed_durable_writes_preserve_visible_endpoint_and_restart_restores_exact_record() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-state");
        std::fs::create_dir_all(&base).unwrap();
        let root = tempfile::Builder::new()
            .prefix("endpoint-commit-")
            .tempdir_in(base)
            .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let database = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let store = Store::restore(database.clone(), &database.connection().unwrap()).unwrap();
        let point = endpoint();
        let key = ("000000000000".into(), "us-east-1".into(), "geo".into());
        database.connection().unwrap().execute_batch("CREATE TRIGGER reject_endpoint BEFORE INSERT ON events_endpoints BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
        assert!(store
            .put(key.clone(), point.clone(), WriteMode::Create)
            .is_err());
        assert!(store.get(&key.0, &key.1, &key.2).is_err());
        assert!(
            Store::restore(database.clone(), &database.connection().unwrap())
                .unwrap()
                .get(&key.0, &key.1, &key.2)
                .is_err()
        );
        database
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_endpoint;")
            .unwrap();
        store
            .put(key.clone(), point.clone(), WriteMode::Create)
            .unwrap();
        let restored = Store::restore(database.clone(), &database.connection().unwrap()).unwrap();
        assert_eq!(
            serde_json::to_value(restored.get(&key.0, &key.1, &key.2).unwrap()).unwrap(),
            serde_json::to_value(&point).unwrap()
        );
        database.connection().unwrap().execute_batch("CREATE TRIGGER reject_endpoint_delete BEFORE DELETE ON events_endpoints BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
        assert!(restored.delete(key.clone()).is_err());
        assert!(restored.get(&key.0, &key.1, &key.2).is_ok());
        assert!(
            Store::restore(database.clone(), &database.connection().unwrap())
                .unwrap()
                .get(&key.0, &key.1, &key.2)
                .is_ok()
        );
    }
}

#[cfg(test)]
mod progress_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn metadata_lookup_progresses_while_endpoint_update_waits_for_sqlite() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-state");
        std::fs::create_dir_all(&base).unwrap();
        let root = tempfile::tempdir_in(base).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let database = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let store =
            Arc::new(Store::restore(database.clone(), &database.connection().unwrap()).unwrap());
        let point = super::tests::endpoint();
        let key = ("000000000000".into(), "us-east-1".into(), "geo".into());
        store
            .put(key.clone(), point.clone(), WriteMode::Create)
            .unwrap();
        let mut connection = database.connection().unwrap();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let mut updated = point.clone();
        updated.description = Some("committed update".into());
        let writer_store = store.clone();
        let writer = std::thread::spawn(move || writer_store.put(key, updated, WriteMode::Update));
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
        let reader = std::thread::spawn(move || {
            send.send(reader_store.by_id("000000000000", "test.endpoint"))
                .unwrap()
        });
        let observed = receive.recv_timeout(Duration::from_millis(200));
        transaction.rollback().unwrap();
        writer.join().unwrap().unwrap();
        reader.join().unwrap();
        assert!(
            observed.is_ok(),
            "Metadata lookup blocked on an unrelated SQLite wait"
        );
        assert_eq!(observed.unwrap().unwrap().description, point.description);
        assert_eq!(
            store
                .by_id("000000000000", "test.endpoint")
                .unwrap()
                .description
                .as_deref(),
            Some("committed update")
        );
    }
}
