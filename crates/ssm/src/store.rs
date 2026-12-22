use std::collections::{BTreeMap, BinaryHeap};
use std::sync::{Arc, Mutex};

use locallycloud_state::StateDb;
use rusqlite::params;

use dashmap::DashMap;

use crate::error::SsmError;
use crate::model::{
    ParameterMetadataSnapshot, ParameterRecord, ParameterSnapshot, ParameterTier, ParameterValue,
    ParameterVersion, ResourcePolicy, Scope,
};

mod history;
pub(crate) use history::{LabelAuthorization, LabelChange, MAX_VERSION_LABELS};

#[derive(Eq, Hash, PartialEq)]
struct StoreKey {
    scope: Scope,
    name: String,
}

impl StoreKey {
    fn new(scope: &Scope, name: &str) -> Self {
        Self {
            scope: scope.clone(),
            name: name.to_owned(),
        }
    }
}

pub(crate) struct ParameterStore {
    parameters: DashMap<StoreKey, ParameterRecord>,
    state: Option<Arc<StateDb>>,
    historical: DashMap<StoreKey, BTreeMap<u64, ParameterVersion>>,
    mutation: Mutex<()>,
}

impl ParameterStore {
    pub(crate) fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        Ok(self
            .parameters
            .iter()
            .filter(|e| e.key().scope.account_id == account)
            .map(|e| e.key().scope.region.clone())
            .collect())
    }

    pub(crate) fn new() -> Self {
        Self {
            parameters: DashMap::new(),
            state: None,
            historical: DashMap::new(),
            mutation: Mutex::new(()),
        }
    }

    pub(crate) fn with_state(state: Arc<StateDb>) -> Result<Self, SsmError> {
        let store = Self {
            state: Some(state),
            ..Self::new()
        };
        store.load()?;
        Ok(store)
    }

    fn persist(&self, key: &StoreKey, record: &ParameterRecord) -> Result<(), SsmError> {
        self.persist_with_history(key, record, None)
    }

    fn persist_with_history(
        &self,
        key: &StoreKey,
        record: &ParameterRecord,
        previous: Option<&ParameterVersion>,
    ) -> Result<(), SsmError> {
        let Some(state) = &self.state else {
            if let Some(previous) = previous {
                let mut versions = self
                    .historical
                    .entry(StoreKey::new(&key.scope, &key.name))
                    .or_default();
                versions.retain(|version, _| {
                    *version >= history::oldest_retained(previous.version + 1)
                });
                versions.insert(previous.version, previous.clone());
            }
            return Ok(());
        };
        let mut db = state.connection().map_err(|_| SsmError::Persistence)?;
        let tx = db.transaction().map_err(|_| SsmError::Persistence)?;
        let json = serde_json::to_vec(record).map_err(|_| SsmError::Persistence)?;
        tx.execute("INSERT INTO ssm_parameters(account_id,region,name,record) VALUES (?1,?2,?3,?4) ON CONFLICT(account_id,region,name) DO UPDATE SET record=excluded.record",
            params![key.scope.account_id, key.scope.region, key.name, json]).map_err(|_| SsmError::Persistence)?;
        history::persist_versions(&tx, key, Some(record), previous)?;
        tx.commit().map_err(|_| SsmError::Persistence)
    }

    fn load(&self) -> Result<(), SsmError> {
        let Some(state) = &self.state else {
            return Ok(());
        };
        let db = state.connection().map_err(|_| SsmError::Internal)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS ssm_parameters (account_id TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL, record BLOB NOT NULL, PRIMARY KEY(account_id,region,name))").map_err(|_| SsmError::Internal)?;
        history::initialize(&db)?;
        let mut query = db
            .prepare("SELECT account_id,region,name,record FROM ssm_parameters")
            .map_err(|_| SsmError::Internal)?;
        let rows = query
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(|_| SsmError::Internal)?;
        for row in rows {
            let (account, region, name, json) = row.map_err(|_| SsmError::Internal)?;
            let record: ParameterRecord =
                serde_json::from_slice(&json).map_err(|_| SsmError::Internal)?;
            if record.name != name {
                return Err(SsmError::Internal);
            }
            self.parameters
                .insert(StoreKey::new(&Scope::new(&account, &region), &name), record);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn put(
        &self,
        scope: &Scope,
        name: String,
        value: ParameterValue,
        description: Option<String>,
        overwrite: bool,
        initial_tags: Option<BTreeMap<String, String>>,
        now: f64,
        requested_tier: Option<ParameterTier>,
    ) -> Result<(u64, ParameterTier), SsmError> {
        let _serial = self.mutation.lock().map_err(|_| SsmError::Internal)?;
        let key = StoreKey::new(scope, &name);
        let existing = self.parameters.get(&key).map(|record| record.clone());
        let tier = requested_tier.unwrap_or_else(|| {
            existing
                .as_ref()
                .map_or(ParameterTier::Standard, |record| record.tier)
        });
        if existing
            .as_ref()
            .is_some_and(|record| record.tier == ParameterTier::Advanced)
            && tier == ParameterTier::Standard
        {
            return Err(SsmError::Validation);
        }
        match &value {
            ParameterValue::Plain(value) | ParameterValue::StringList(value)
                if value.expose().len() > tier.value_limit() =>
            {
                return Err(SsmError::Validation)
            }
            ParameterValue::Encrypted { .. } if tier == ParameterTier::Advanced => {
                return Err(SsmError::UnsupportedOperation(
                    "Advanced SecureString encryption",
                ))
            }
            _ => {}
        }
        let mut previous = None;
        let record = match existing {
            None => ParameterRecord {
                generation: uuid::Uuid::new_v4().to_string(),
                name,
                description,
                value,
                version: 1,
                last_modified_date: now,
                tags: initial_tags.unwrap_or_default(),
                tier,
                resource_policies: BTreeMap::new(),
                labels: BTreeMap::new(),
            },
            Some(mut record) => {
                if !overwrite {
                    return Err(SsmError::ParameterAlreadyExists);
                }
                if initial_tags.is_some() {
                    return Err(SsmError::Validation);
                }
                previous = Some(ParameterVersion::from(&record));
                record.version = record.version.checked_add(1).ok_or(SsmError::Internal)?;
                if record
                    .labels
                    .values()
                    .any(|version| *version < history::oldest_retained(record.version))
                {
                    return Err(SsmError::ParameterMaxVersionLimitExceeded);
                }
                record.value = value;
                record.tier = tier;
                record.description = description;
                record.last_modified_date = now;
                record
            }
        };
        let version = record.version;
        self.persist_with_history(&key, &record, previous.as_ref())?;
        self.parameters.insert(key, record);
        Ok((version, tier))
    }

    pub(crate) fn tier(&self, scope: &Scope, name: &str) -> Option<ParameterTier> {
        self.parameters
            .get(&StoreKey::new(scope, name))
            .map(|record| record.tier)
    }

    pub(crate) fn get(&self, scope: &Scope, name: &str) -> Result<ParameterSnapshot, SsmError> {
        let record = self
            .parameters
            .get(&StoreKey::new(scope, name))
            .ok_or(SsmError::ParameterNotFound)?;
        Ok(ParameterSnapshot {
            generation: record.generation.clone(),
            tier: record.tier,
            resource_policies: record.resource_policies.values().cloned().collect(),
            tags: record.tags.clone(),
            name: record.name.clone(),
            value: (&record.value).into(),
            version: record.version,
            last_modified_date: record.last_modified_date,
        })
    }

    /// Metadata-only snapshot: inventory and discovery never materialize parameter values.
    pub(crate) fn metadata(&self, scope: &Scope, name: &str) -> Option<ParameterMetadataSnapshot> {
        let entry = self.parameters.get(&StoreKey::new(scope, name))?;
        Some(ParameterMetadataSnapshot {
            generation: entry.generation.clone(),
            tier: entry.tier,
            name: entry.name.clone(),
            description: entry.description.clone(),
            parameter_type: entry.value.parameter_type(),
            key_id: entry.value.key_id().map(str::to_owned),
            version: entry.version,
            last_modified_date: entry.last_modified_date,
        })
    }

    pub(crate) fn canonical_name(&self, scope: &Scope, name: &str) -> Option<String> {
        self.parameters
            .get(&StoreKey::new(scope, name))
            .map(|record| record.name.clone())
            .or_else(|| {
                self.parameters
                    .get(&StoreKey::new(scope, name.trim_start_matches('/')))
                    .map(|record| record.name.clone())
            })
    }

    pub(crate) fn resource_policy_page(
        &self,
        scope: &Scope,
        name: &str,
        after: &str,
        limit: usize,
    ) -> Result<Vec<ResourcePolicy>, SsmError> {
        let record = self
            .parameters
            .get(&StoreKey::new(scope, name))
            .ok_or(SsmError::ResourceNotFound)?;
        Ok(record
            .resource_policies
            .range::<str, _>((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
            .take(limit)
            .map(|(_, policy)| policy.clone())
            .collect())
    }

    pub(crate) fn put_resource_policy(
        &self,
        scope: &Scope,
        name: &str,
        policy: String,
        policy_id: Option<&str>,
        policy_hash: Option<&str>,
    ) -> Result<ResourcePolicy, SsmError> {
        let _serial = self.mutation.lock().map_err(|_| SsmError::Internal)?;
        let key = StoreKey::new(scope, name);
        let mut record = self
            .parameters
            .get(&key)
            .map(|record| record.clone())
            .ok_or(SsmError::ResourceNotFound)?;
        if record.tier != ParameterTier::Advanced {
            return Err(SsmError::ResourcePolicyInvalidParameter);
        }
        let id = match (policy_id, policy_hash) {
            (None, None) => uuid::Uuid::new_v4().to_string(),
            (Some(id), Some(hash)) => {
                let existing = record
                    .resource_policies
                    .get(id)
                    .ok_or(SsmError::ResourcePolicyNotFound)?;
                if existing.policy_hash != hash {
                    return Err(SsmError::ResourcePolicyConflict);
                }
                id.into()
            }
            _ => return Err(SsmError::ResourcePolicyInvalidParameter),
        };
        let policy = ResourcePolicy {
            policy_id: id.clone(),
            policy_hash: uuid::Uuid::new_v4().to_string(),
            policy,
        };
        record.resource_policies.insert(id, policy.clone());
        let aggregate_bytes = record
            .resource_policies
            .values()
            .try_fold(0usize, |total, policy| {
                total
                    .checked_add(policy.policy.len())
                    .and_then(|total| total.checked_add(policy.policy_id.len()))
                    .and_then(|total| total.checked_add(policy.policy_hash.len()))
            })
            .ok_or(SsmError::Internal)?;
        if aggregate_bytes > crate::model::MAX_NATIVE_RESOURCE_POLICY_BYTES {
            return Err(SsmError::ResourcePolicyAggregateLimit);
        }
        self.persist(&key, &record)?;
        self.parameters.insert(key, record);
        Ok(policy)
    }

    pub(crate) fn delete_resource_policy(
        &self,
        scope: &Scope,
        name: &str,
        id: &str,
        hash: &str,
    ) -> Result<(), SsmError> {
        let _serial = self.mutation.lock().map_err(|_| SsmError::Internal)?;
        let key = StoreKey::new(scope, name);
        let mut record = self
            .parameters
            .get(&key)
            .map(|record| record.clone())
            .ok_or(SsmError::ResourceNotFound)?;
        let policy = record
            .resource_policies
            .get(id)
            .ok_or(SsmError::ResourcePolicyNotFound)?;
        if policy.policy_hash != hash {
            return Err(SsmError::ResourcePolicyConflict);
        }
        record.resource_policies.remove(id);
        self.persist(&key, &record)?;
        self.parameters.insert(key, record);
        Ok(())
    }

    /// Select the next names without cloning metadata for the full store.
    pub(crate) fn page_names(
        &self,
        scope: &Scope,
        after: &str,
        limit: usize,
        matches: impl Fn(&ParameterRecord) -> bool,
    ) -> Vec<String> {
        if limit == 0 {
            return Vec::new();
        }
        // ponytail: bounded heap keeps O(page) memory; add an ordered index only if scans become a measured bottleneck.
        let mut names = BinaryHeap::with_capacity(limit);
        for record in &self.parameters {
            if record.key().scope != *scope || record.name.as_str() <= after || !matches(&record) {
                continue;
            }
            if names.len() < limit {
                names.push(record.name.clone());
            } else if let Some(mut last) = names.peek_mut() {
                if record.name < *last {
                    *last = record.name.clone();
                }
            }
        }
        names.into_sorted_vec()
    }

    #[cfg(test)]
    pub(crate) fn describe(
        &self,
        scope: &Scope,
        exact_name: Option<&str>,
    ) -> Vec<ParameterMetadataSnapshot> {
        let mut parameters: Vec<_> = self
            .parameters
            .iter()
            .filter(|entry| {
                entry.key().scope == *scope
                    && exact_name.is_none_or(|name| entry.key().name == name)
            })
            .map(|entry| ParameterMetadataSnapshot {
                generation: entry.generation.clone(),
                tier: entry.tier,
                name: entry.name.clone(),
                description: entry.description.clone(),
                parameter_type: entry.value.parameter_type(),
                key_id: entry.value.key_id().map(str::to_owned),
                version: entry.version,
                last_modified_date: entry.last_modified_date,
            })
            .collect();
        parameters.sort_by(|left, right| left.name.cmp(&right.name));
        parameters
    }

    pub(crate) fn delete(&self, scope: &Scope, name: &str) -> Result<(), SsmError> {
        let (deleted, _) = self.delete_many(scope, std::iter::once(name), |_, _| Ok(()))?;
        if deleted.is_empty() {
            return Err(SsmError::ParameterNotFound);
        }
        Ok(())
    }

    pub(crate) fn delete_many<'a>(
        &self,
        scope: &Scope,
        names: impl Iterator<Item = &'a str>,
        mut authorize: impl FnMut(&str, BTreeMap<String, String>) -> Result<(), SsmError>,
    ) -> Result<(Vec<String>, Vec<String>), SsmError> {
        let _serial = self.mutation.lock().map_err(|_| SsmError::Internal)?;
        let mut keys = Vec::new();
        let mut missing = Vec::new();
        for name in names {
            let key = StoreKey::new(scope, name);
            let tags = self.parameters.get(&key).map(|record| record.tags.clone());
            let exists = tags.is_some();
            authorize(name, tags.unwrap_or_default())?;
            if exists {
                keys.push(key);
            } else {
                missing.push(name.to_owned());
            }
        }
        if let Some(state) = self.state.as_ref().filter(|_| !keys.is_empty()) {
            let mut db = state.connection().map_err(|_| SsmError::Persistence)?;
            let tx = db.transaction().map_err(|_| SsmError::Persistence)?;
            for key in &keys {
                tx.execute(
                    "DELETE FROM ssm_parameters WHERE account_id=?1 AND region=?2 AND name=?3",
                    params![scope.account_id, scope.region, key.name],
                )
                .map_err(|_| SsmError::Persistence)?;
                history::persist_versions(&tx, key, None, None)?;
            }
            tx.commit().map_err(|_| SsmError::Persistence)?;
        }
        let deleted = keys
            .into_iter()
            .map(|key| {
                self.parameters.remove(&key);
                self.historical.remove(&key);
                key.name
            })
            .collect();
        Ok((deleted, missing))
    }

    pub(crate) fn add_tags(
        &self,
        scope: &Scope,
        name: &str,
        additions: BTreeMap<String, String>,
    ) -> Result<(), SsmError> {
        let _serial = self.mutation.lock().map_err(|_| SsmError::Internal)?;
        let mut candidate = self
            .parameters
            .get(&StoreKey::new(scope, name))
            .ok_or(SsmError::InvalidResourceId)?
            .clone();
        let mut replacement = candidate.tags.clone();
        replacement.extend(additions);
        if replacement.len() > 50 {
            return Err(SsmError::Validation);
        }
        candidate.tags = replacement;
        self.persist(&StoreKey::new(scope, name), &candidate)?;
        self.parameters
            .insert(StoreKey::new(scope, name), candidate);
        Ok(())
    }

    pub(crate) fn remove_tags(
        &self,
        scope: &Scope,
        name: &str,
        keys: &[String],
    ) -> Result<(), SsmError> {
        let _serial = self.mutation.lock().map_err(|_| SsmError::Internal)?;
        let mut candidate = self
            .parameters
            .get(&StoreKey::new(scope, name))
            .ok_or(SsmError::InvalidResourceId)?
            .clone();
        for key in keys {
            candidate.tags.remove(key);
        }
        self.persist(&StoreKey::new(scope, name), &candidate)?;
        self.parameters
            .insert(StoreKey::new(scope, name), candidate);
        Ok(())
    }

    pub(crate) fn authorization_tags(&self, scope: &Scope, name: &str) -> BTreeMap<String, String> {
        self.parameters
            .get(&StoreKey::new(scope, name))
            .or_else(|| {
                self.parameters
                    .get(&StoreKey::new(scope, &format!("/{name}")))
            })
            .map(|record| record.tags.clone())
            .unwrap_or_default()
    }

    pub(crate) fn list_tags(
        &self,
        scope: &Scope,
        name: &str,
    ) -> Result<Vec<(String, String)>, SsmError> {
        let record = self
            .parameters
            .get(&StoreKey::new(scope, name))
            .ok_or(SsmError::InvalidResourceId)?;
        Ok(record
            .tags
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ParameterValueSnapshot;

    #[test]
    fn bounded_pages_match_sorted_metadata_without_materializing_the_store() {
        let store = ParameterStore::new();
        let scope = Scope::new("000000000000", "us-east-1");
        let foreign = Scope::new("111111111111", "us-east-1");
        let region = Scope::new("000000000000", "us-west-2");
        let put = |scope: &Scope, name: String| {
            store
                .put(
                    scope,
                    name,
                    ParameterValue::Plain(crate::model::SecretString::new("value".into())),
                    Some("d".repeat(128)),
                    false,
                    None,
                    1.0,
                    None,
                )
                .unwrap()
        };
        for index in 0..20_000 {
            put(&scope, format!("/app/{index:05}"));
        }
        for other in [&foreign, &region] {
            put(other, "/app/00000/foreign".into());
        }
        put(&scope, "/app-near/00000".into());
        put(&scope, "/app/00000/nested".into());
        let start = std::time::Instant::now();
        let metadata = store.describe(&scope, None);
        let expected: Vec<_> = metadata
            .iter()
            .filter(|record| {
                record.name.as_str() > "/app/00020"
                    && record
                        .name
                        .strip_prefix("/app/")
                        .is_some_and(|tail| !tail.contains('/'))
            })
            .take(11)
            .map(|record| record.name.clone())
            .collect();
        let old_time = start.elapsed();
        let old_text_bytes: usize = metadata
            .iter()
            .map(|record| record.name.len() + record.description.as_ref().map_or(0, String::len))
            .sum();
        let start = std::time::Instant::now();
        let page = store.page_names(&scope, "/app/00020", 11, |record| {
            record
                .name
                .strip_prefix("/app/")
                .is_some_and(|tail| !tail.contains('/'))
        });
        let new_time = start.elapsed();
        assert_eq!(page, expected);
        assert_eq!(page.len(), 11);
        assert!(page.windows(2).all(|names| names[0] < names[1]));
        assert!(store.page_names(&scope, "", 0, |_| true).is_empty());
        eprintln!("ssm_page_20000 old_us={} bounded_us={} old_metadata_rows={} retained_names={} old_text_bytes={} retained_name_bytes={}", old_time.as_micros(), new_time.as_micros(), metadata.len(), page.len(), old_text_bytes, page.iter().map(String::len).sum::<usize>());
    }

    #[tokio::test]
    async fn sqlite_wait_does_not_block_reads_of_committed_parameters() {
        let path = std::env::temp_dir()
            .join(format!("ssm-read-{}", uuid::Uuid::new_v4()))
            .join("state.sqlite3");
        let state = Arc::new(StateDb::open(path).unwrap());
        let store = Arc::new(ParameterStore::with_state(state.clone()).unwrap());
        let scope = Scope::new("000000000000", "us-east-1");
        store
            .put(
                &scope,
                "/config".into(),
                ParameterValue::Plain(crate::model::SecretString::new("old".into())),
                None,
                false,
                None,
                1.0,
                None,
            )
            .unwrap();
        let blocker = state.connection().unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let writing = store.clone();
        let writing_scope = scope.clone();
        let writer = tokio::task::spawn_blocking(move || {
            writing.put(
                &writing_scope,
                "/config".into(),
                ParameterValue::Plain(crate::model::SecretString::new("new".into())),
                None,
                true,
                None,
                2.0,
                None,
            )
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while store.mutation.try_lock().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let reading = store.clone();
        let reading_scope = scope.clone();
        let reader = tokio::task::spawn_blocking(move || reading.get(&reading_scope, "/config"));
        let snapshot = tokio::time::timeout(std::time::Duration::from_secs(2), reader)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.version, 1);
        blocker.execute_batch("ROLLBACK").unwrap();
        assert_eq!(writer.await.unwrap().unwrap(), (2, ParameterTier::Standard));
        assert_eq!(store.get(&scope, "/config").unwrap().version, 2);
    }

    #[test]
    fn writes_touch_one_entity_and_failed_commits_do_not_publish() {
        let path = std::env::temp_dir()
            .join(format!("ssm-delta-{}", uuid::Uuid::new_v4()))
            .join("state.sqlite3");
        let state = Arc::new(StateDb::open(path).unwrap());
        let store = ParameterStore::with_state(state.clone()).unwrap();
        let scope = Scope::new("000000000000", "us-east-1");
        let foreign = Scope::new("111111111111", "us-east-1");
        let put = |scope: &Scope, value: &str| {
            store.put(
                scope,
                "/config".into(),
                ParameterValue::Plain(crate::model::SecretString::new(value.into())),
                None,
                true,
                None,
                1.0,
                None,
            )
        };
        put(&scope, "first").unwrap();
        put(&foreign, "unrelated").unwrap();
        state.connection().unwrap().execute_batch("CREATE TRIGGER protect_other_update BEFORE UPDATE ON ssm_parameters WHEN OLD.account_id='111111111111' BEGIN SELECT RAISE(ABORT,'unrelated update'); END;
            CREATE TRIGGER protect_other_delete BEFORE DELETE ON ssm_parameters WHEN OLD.account_id='111111111111' BEGIN SELECT RAISE(ABORT,'unrelated delete'); END;").unwrap();
        assert_eq!(put(&scope, "second").unwrap(), (2, ParameterTier::Standard));
        store
            .add_tags(
                &scope,
                "/config",
                BTreeMap::from([("team".into(), "data".into())]),
            )
            .unwrap();
        state.connection().unwrap().execute_batch("CREATE TRIGGER fail_write BEFORE UPDATE ON ssm_parameters WHEN OLD.account_id='000000000000' BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
        assert!(put(&scope, "failed").is_err());
        assert!(store
            .remove_tags(&scope, "/config", &["team".into()])
            .is_err());
        assert_eq!(store.get(&scope, "/config").unwrap().version, 2);
        assert_eq!(store.list_tags(&scope, "/config").unwrap().len(), 1);
        state
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_write;")
            .unwrap();
        store.delete(&scope, "/config").unwrap();
        drop(store);
        let restored = ParameterStore::with_state(state).unwrap();
        assert!(matches!(
            restored.get(&scope, "/config"),
            Err(SsmError::ParameterNotFound)
        ));
        assert_eq!(restored.get(&foreign, "/config").unwrap().version, 1);
    }

    #[test]
    fn secure_string_ciphertext_survives_restart() {
        let path = std::env::temp_dir()
            .join(format!("locallycloud-ssm-{}", uuid::Uuid::new_v4()))
            .join("state.sqlite3");
        let state = Arc::new(StateDb::open(path).unwrap());
        let scope = Scope::new("000000000000", "us-east-1");
        let store = ParameterStore::with_state(state.clone()).unwrap();
        store
            .put(
                &scope,
                "/etl/password".into(),
                ParameterValue::Encrypted {
                    ciphertext: vec![0x81, 0x82, 0x83],
                    key_arn: "arn:aws:kms:us-east-1:000000000000:key/test".into(),
                    key_id: "alias/aws/ssm".into(),
                },
                None,
                false,
                None,
                1.0,
                None,
            )
            .unwrap();
        drop(store);
        let restarted = ParameterStore::with_state(state).unwrap();
        match restarted.get(&scope, "/etl/password").unwrap().value {
            ParameterValueSnapshot::Encrypted {
                ciphertext,
                key_arn,
            } => {
                assert_eq!(ciphertext, vec![0x81, 0x82, 0x83]);
                assert_eq!(key_arn, "arn:aws:kms:us-east-1:000000000000:key/test");
            }
            ParameterValueSnapshot::Plain(_) | ParameterValueSnapshot::StringList(_) => {
                panic!("SecureString lost its ciphertext")
            }
        }
    }
}

#[cfg(test)]
mod sharing_tests {
    use super::*;
    use crate::model::SecretString;

    fn advanced(store: &ParameterStore, scope: &Scope, name: &str, value: &str) {
        store
            .put(
                scope,
                name.into(),
                ParameterValue::Plain(SecretString::new(value.into())),
                None,
                false,
                None,
                1.0,
                Some(ParameterTier::Advanced),
            )
            .unwrap();
    }

    #[test]
    fn older_parameter_records_restore_as_unshared_standard_values() {
        let old = serde_json::json!({"name":"/legacy","description":null,"value":{"Plain":"value"},"version":1,"last_modified_date":1.0,"tags":{}});
        let record: ParameterRecord = serde_json::from_value(old).unwrap();
        assert!(record.tier == ParameterTier::Standard);
        assert!(record.resource_policies.is_empty());
    }

    #[test]
    fn durable_policy_cas_rolls_back_failed_commits_and_deletion_discards_grants() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-state")
            .join(format!("ssm-sharing-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let scope = Scope::new("123456789012", "us-east-1");
        let store = ParameterStore::with_state(state.clone()).unwrap();
        advanced(&store, &scope, "/shared", "owner");
        let policy = store
            .put_resource_policy(&scope, "/shared", "{\"Statement\":[]}".into(), None, None)
            .unwrap();
        state.connection().unwrap().execute_batch("CREATE TRIGGER fail_policy BEFORE UPDATE ON ssm_parameters BEGIN SELECT RAISE(ABORT,'injected policy commit failure'); END;").unwrap();
        assert!(matches!(
            store.put_resource_policy(
                &scope,
                "/shared",
                "{\"Statement\":{}}".into(),
                Some(&policy.policy_id),
                Some(&policy.policy_hash)
            ),
            Err(SsmError::Persistence)
        ));
        assert!(matches!(
            store.delete_resource_policy(&scope, "/shared", &policy.policy_id, &policy.policy_hash),
            Err(SsmError::Persistence)
        ));
        let committed = store.get(&scope, "/shared").unwrap();
        assert_eq!(committed.resource_policies.len(), 1);
        assert_eq!(
            committed.resource_policies[0].policy_hash,
            policy.policy_hash
        );
        state
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_policy;")
            .unwrap();
        drop(store);
        let store = ParameterStore::with_state(state.clone()).unwrap();
        let restored = store.get(&scope, "/shared").unwrap();
        assert!(restored.tier == ParameterTier::Advanced);
        assert_eq!(
            restored.resource_policies[0].policy_hash,
            policy.policy_hash
        );
        assert_eq!(
            store
                .put(
                    &scope,
                    "/shared".into(),
                    ParameterValue::Plain(SecretString::new("updated".into())),
                    None,
                    true,
                    None,
                    2.0,
                    None
                )
                .unwrap()
                .0,
            2
        );
        assert_eq!(
            store.get(&scope, "/shared").unwrap().resource_policies[0].policy_hash,
            policy.policy_hash
        );
        store.delete(&scope, "/shared").unwrap();
        store
            .put(
                &scope,
                "/shared".into(),
                ParameterValue::Plain(SecretString::new("recreated".into())),
                None,
                false,
                None,
                3.0,
                None,
            )
            .unwrap();
        drop(store);
        let store = ParameterStore::with_state(state.clone()).unwrap();
        let recreated = store.get(&scope, "/shared").unwrap();
        assert!(recreated.tier == ParameterTier::Standard);
        assert!(recreated.resource_policies.is_empty());
        drop(store);
        drop(state);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn concurrent_policy_updates_have_only_one_winner_per_hash() {
        let store = Arc::new(ParameterStore::new());
        let scope = Scope::new("123456789012", "us-east-1");
        advanced(&store, &scope, "/shared", "value");
        let original = store
            .put_resource_policy(&scope, "/shared", "{\"Statement\":[]}".into(), None, None)
            .unwrap();
        let gate = Arc::new(std::sync::Barrier::new(2));
        let writers = (0..2)
            .map(|_| {
                let store = store.clone();
                let gate = gate.clone();
                let scope = scope.clone();
                let original = original.clone();
                std::thread::spawn(move || {
                    gate.wait();
                    store.put_resource_policy(
                        &scope,
                        "/shared",
                        "{\"Statement\":[]}".into(),
                        Some(&original.policy_id),
                        Some(&original.policy_hash),
                    )
                })
            })
            .collect::<Vec<_>>();
        let results = writers
            .into_iter()
            .map(|writer| writer.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(SsmError::ResourcePolicyConflict)))
                .count(),
            1
        );
        assert_eq!(
            store
                .get(&scope, "/shared")
                .unwrap()
                .resource_policies
                .len(),
            1
        );
    }
    #[test]
    fn native_aggregate_policy_safeguard_preserves_previous_hash_and_pagination_is_bounded() {
        let store = ParameterStore::new();
        let scope = Scope::new("123456789012", "us-east-1");
        advanced(&store, &scope, "/shared", "value");
        let sized_policy = |size: usize| {
            let mut value = serde_json::json!({"Statement":[],"Id":""});
            let overhead = value.to_string().len();
            value["Id"] = "x".repeat(size - overhead).into();
            let text = value.to_string();
            assert_eq!(text.len(), size);
            text
        };
        let mut last = None;
        // UUID IDs/hashes are72 bytes together, making each retained entry1024 bytes.
        let document_bytes =
            crate::model::RESOURCE_POLICY_BYTES - uuid::Uuid::nil().to_string().len() * 2;
        for _ in
            0..crate::model::MAX_NATIVE_RESOURCE_POLICY_BYTES / crate::model::RESOURCE_POLICY_BYTES
        {
            last = Some(
                store
                    .put_resource_policy(
                        &scope,
                        "/shared",
                        sized_policy(document_bytes),
                        None,
                        None,
                    )
                    .unwrap(),
            );
        }
        let last = last.unwrap();
        assert_eq!(
            store
                .resource_policy_page(&scope, "/shared", "", 2)
                .unwrap()
                .len(),
            2
        );
        assert!(matches!(
            store.put_resource_policy(
                &scope,
                "/shared",
                sized_policy(document_bytes + 1),
                Some(&last.policy_id),
                Some(&last.policy_hash)
            ),
            Err(SsmError::ResourcePolicyAggregateLimit)
        ));
        assert!(matches!(
            store.put_resource_policy(&scope, "/shared", "{\"Statement\":[]}".into(), None, None),
            Err(SsmError::ResourcePolicyAggregateLimit)
        ));
        let retained = store.get(&scope, "/shared").unwrap();
        assert_eq!(
            retained
                .resource_policies
                .iter()
                .find(|policy| policy.policy_id == last.policy_id)
                .unwrap()
                .policy_hash,
            last.policy_hash
        );
        assert_eq!(retained.version, 1);
    }
}
