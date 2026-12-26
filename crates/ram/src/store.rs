//! Incremental encrypted RAM entities. Readers see the last published state
//! while a writer persists its changes.
use crate::error::RamError;
use crate::model::*;
use locallycloud_state::{StateCipher, StateDb};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

const MAX_EPHEMERAL_IDEMPOTENCY_RECORDS: usize = 10_000;
// StateCipher's versioned AEAD envelope adds a nonce and authentication tag.
const MAX_ENCRYPTED_RECORD_BYTES: usize = MAX_RECORD_BYTES + 64;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TokenKey {
    pub account: String,
    pub region: String,
    pub operation: &'static str,
    pub token: String,
}

impl TokenKey {
    fn id(&self) -> String {
        format!("{}:{}", self.operation, self.token)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Replay {
    pub fingerprint: String,
    pub response: Value,
}

#[derive(Default)]
struct Counters {
    shares: usize,
    resources: usize,
    principals: usize,
}

#[derive(Default)]
struct Data {
    shares: BTreeMap<ShareKey, ResourceShare>,
    owner: BTreeMap<(String, String), BTreeSet<ShareKey>>,
    resource: BTreeMap<String, BTreeSet<ShareKey>>,
    account_principal: BTreeMap<(String, String), BTreeSet<ShareKey>>,
    organization_principal: BTreeMap<(String, String), BTreeSet<ShareKey>>,
    counts: BTreeMap<(String, String), Counters>,
    enabled: BTreeMap<String, String>,
    ephemeral_tokens: BTreeMap<TokenKey, Replay>,
}

impl Data {
    fn remove(&mut self, key: &ShareKey) {
        let Some(old) = self.shares.remove(key) else {
            return;
        };
        let scope = (key.account.clone(), key.region.clone());
        if let Some(count) = self.counts.get_mut(&scope) {
            count.shares -= 1;
            count.resources -= old.resources.len();
            count.principals -= old.principals.len();
        }
        remove_index(&mut self.owner, &scope, key);
        for resource in &old.resources {
            remove_index(&mut self.resource, resource, key);
        }
        for principal in &old.principals {
            match principal {
                Principal::Account(account) => remove_index(
                    &mut self.account_principal,
                    &(key.region.clone(), account.clone()),
                    key,
                ),
                Principal::Organization { id, .. } => remove_index(
                    &mut self.organization_principal,
                    &(key.region.clone(), id.clone()),
                    key,
                ),
            }
        }
    }
    fn insert(&mut self, share: ResourceShare) {
        let key = share.key.clone();
        self.remove(&key);
        let scope = (key.account.clone(), key.region.clone());
        let count = self.counts.entry(scope.clone()).or_default();
        count.shares += 1;
        count.resources += share.resources.len();
        count.principals += share.principals.len();
        self.owner.entry(scope).or_default().insert(key.clone());
        for resource in &share.resources {
            self.resource
                .entry(resource.clone())
                .or_default()
                .insert(key.clone());
        }
        for principal in &share.principals {
            match principal {
                Principal::Account(account) => self
                    .account_principal
                    .entry((key.region.clone(), account.clone()))
                    .or_default()
                    .insert(key.clone()),
                Principal::Organization { id, .. } => self
                    .organization_principal
                    .entry((key.region.clone(), id.clone()))
                    .or_default()
                    .insert(key.clone()),
            };
        }
        self.shares.insert(key, share);
    }
    fn check_capacity(&self, share: &ResourceShare) -> Result<(), RamError> {
        if share.resources.len() > MAX_ASSOCIATIONS_PER_SHARE
            || share.principals.len() > MAX_ASSOCIATIONS_PER_SHARE
        {
            return Err(RamError::ResourceLimit);
        }
        let scope = (share.key.account.clone(), share.key.region.clone());
        let old = self.shares.get(&share.key);
        let counts = self.counts.get(&scope);
        let active = counts.map_or(0, |c| c.shares) + usize::from(old.is_none());
        let resources = counts.map_or(0, |c| c.resources) - old.map_or(0, |s| s.resources.len())
            + share.resources.len();
        let principals = counts.map_or(0, |c| c.principals) - old.map_or(0, |s| s.principals.len())
            + share.principals.len();
        if active > MAX_SHARES_PER_REGION
            || resources > MAX_ASSOCIATIONS_PER_REGION
            || principals > MAX_ASSOCIATIONS_PER_REGION
        {
            return Err(RamError::ResourceLimit);
        }
        Ok(())
    }
}

fn remove_index<K: Ord>(
    index: &mut BTreeMap<K, BTreeSet<ShareKey>>,
    index_key: &K,
    share: &ShareKey,
) {
    if let Some(keys) = index.get_mut(index_key) {
        keys.remove(share);
        if keys.is_empty() {
            index.remove(index_key);
        }
    }
}

pub(crate) struct RamStore {
    data: Mutex<Data>,
    // Serialize validation, durable writes, and index publication.
    mutation: Mutex<()>,
    database: Option<Arc<StateDb>>,
    cipher: StateCipher,
    #[cfg(test)]
    pub(crate) before_share_commit: Option<Box<dyn Fn() + Send + Sync>>,
}

impl RamStore {
    pub(crate) fn new() -> Result<Self, RamError> {
        Ok(Self {
            data: Mutex::new(Data::default()),
            mutation: Mutex::new(()),
            database: None,
            cipher: StateCipher::ephemeral().map_err(|_| RamError::Internal)?,
            #[cfg(test)]
            before_share_commit: None,
        })
    }
    pub(crate) fn with_state(database: Arc<StateDb>) -> Result<Self, RamError> {
        let cipher = StateCipher::from_env().map_err(|_| RamError::Internal)?;
        Self::with_cipher(database, cipher)
    }
    pub(crate) fn with_cipher(
        database: Arc<StateDb>,
        cipher: StateCipher,
    ) -> Result<Self, RamError> {
        let store = Self {
            data: Mutex::new(Data::default()),
            mutation: Mutex::new(()),
            database: Some(database),
            cipher,
            #[cfg(test)]
            before_share_commit: None,
        };
        store.load()?;
        Ok(store)
    }
    pub(crate) fn cipher(&self) -> &StateCipher {
        &self.cipher
    }
    fn load(&self) -> Result<(), RamError> {
        let Some(db) = &self.database else {
            return Ok(());
        };
        let connection = db.connection().map_err(|_| RamError::Internal)?;
        connection.execute_batch("CREATE TABLE IF NOT EXISTS ram_entities(account_id TEXT NOT NULL,region TEXT NOT NULL,kind TEXT NOT NULL,id TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(account_id,region,kind,id))").map_err(|_|RamError::Internal)?;
        let mut query=connection.prepare("SELECT account_id,region,kind,id,payload FROM ram_entities WHERE kind IN ('share','organization-sharing') ORDER BY account_id,region,id").map_err(|_|RamError::Internal)?;
        let mut rows = query.query([]).map_err(|_| RamError::Internal)?;
        let mut data = self.data.lock().map_err(|_| RamError::Internal)?;
        while let Some(row) = rows.next().map_err(|_| RamError::Internal)? {
            let account: String = row.get(0).map_err(|_| RamError::Internal)?;
            let region: String = row.get(1).map_err(|_| RamError::Internal)?;
            let kind: String = row.get(2).map_err(|_| RamError::Internal)?;
            let id: String = row.get(3).map_err(|_| RamError::Internal)?;
            let encrypted: Vec<u8> = row.get(4).map_err(|_| RamError::Internal)?;
            if encrypted.len() > MAX_ENCRYPTED_RECORD_BYTES {
                return Err(RamError::Internal);
            }
            let plaintext = self
                .cipher
                .open(&["ram", &account, &region, &kind, &id], &encrypted)
                .map_err(|_| RamError::Internal)?;
            if plaintext.len() > MAX_RECORD_BYTES {
                return Err(RamError::Internal);
            }
            match kind.as_str() {
                "share" => {
                    let share: ResourceShare =
                        serde_json::from_slice(&plaintext).map_err(|_| RamError::Internal)?;
                    if share.key.account != account
                        || share.key.region != region
                        || share.key.id != id
                    {
                        return Err(RamError::Internal);
                    }
                    data.check_capacity(&share)?;
                    data.insert(share);
                }
                "organization-sharing" => {
                    let management: String =
                        serde_json::from_slice(&plaintext).map_err(|_| RamError::Internal)?;
                    if management != account || !region.is_empty() {
                        return Err(RamError::Internal);
                    }
                    data.enabled.insert(id, management);
                }
                _ => return Err(RamError::Internal),
            }
        }
        Ok(())
    }
    pub(crate) fn enabled(&self, org: &str, management: &str) -> Result<bool, RamError> {
        Ok(self
            .data
            .lock()
            .map_err(|_| RamError::Internal)?
            .enabled
            .get(org)
            .is_some_and(|owner| owner == management))
    }
    pub(crate) fn enable(&self, org: &str, management: &str) -> Result<(), RamError> {
        let _mutation = self.mutation.lock().map_err(|_| RamError::Internal)?;
        if self.enabled(org, management)? {
            return Ok(());
        }
        if let Some(db) = &self.database {
            let plain = serde_json::to_vec(management).map_err(|_| RamError::Internal)?;
            let sealed = self
                .cipher
                .seal(
                    &["ram", management, "", "organization-sharing", org],
                    &plain,
                )
                .map_err(|_| RamError::Internal)?;
            db.connection().map_err(|_|RamError::Internal)?.execute("INSERT INTO ram_entities(account_id,region,kind,id,payload) VALUES(?1,'','organization-sharing',?2,?3) ON CONFLICT(account_id,region,kind,id) DO UPDATE SET payload=excluded.payload",params![management,org,sealed]).map_err(|_|RamError::Internal)?;
        }
        self.data
            .lock()
            .map_err(|_| RamError::Internal)?
            .enabled
            .insert(org.into(), management.into());
        Ok(())
    }
    pub(crate) fn share(&self, key: &ShareKey) -> Result<Option<ResourceShare>, RamError> {
        Ok(self
            .data
            .lock()
            .map_err(|_| RamError::Internal)?
            .shares
            .get(key)
            .cloned())
    }
    pub(crate) fn owner_keys(
        &self,
        account: &str,
        region: &str,
    ) -> Result<Vec<ShareKey>, RamError> {
        Ok(self
            .data
            .lock()
            .map_err(|_| RamError::Internal)?
            .owner
            .get(&(account.into(), region.into()))
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default())
    }
    pub(crate) fn recipient_keys(
        &self,
        account: &str,
        region: &str,
        org: &str,
    ) -> Result<Vec<ShareKey>, RamError> {
        let data = self.data.lock().map_err(|_| RamError::Internal)?;
        let mut keys = data
            .account_principal
            .get(&(region.into(), account.into()))
            .cloned()
            .unwrap_or_default();
        if let Some(org_keys) = data
            .organization_principal
            .get(&(region.into(), org.into()))
        {
            keys.extend(org_keys.iter().cloned());
        }
        Ok(keys.into_iter().collect())
    }
    pub(crate) fn resource_keys(&self, arn: &str) -> Result<Vec<ShareKey>, RamError> {
        Ok(self
            .data
            .lock()
            .map_err(|_| RamError::Internal)?
            .resource
            .get(arn)
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default())
    }
    pub(crate) fn regions(&self, account: &str) -> Result<Vec<String>, RamError> {
        let data = self.data.lock().map_err(|_| RamError::Internal)?;
        Ok(data
            .owner
            .keys()
            .filter(|(owner, _)| owner == account)
            .map(|(_, region)| region.clone())
            .collect())
    }
    pub(crate) fn replay(
        &self,
        key: &TokenKey,
        fingerprint: &str,
    ) -> Result<Option<Value>, RamError> {
        let _mutation = self.mutation.lock().map_err(|_| RamError::Internal)?;
        self.read_replay(key, fingerprint)
    }
    fn read_replay(&self, key: &TokenKey, fingerprint: &str) -> Result<Option<Value>, RamError> {
        let record = if let Some(db) = &self.database {
            let id = key.id();
            let encrypted:Option<Vec<u8>>=db.connection().map_err(|_|RamError::Internal)?.query_row("SELECT payload FROM ram_entities WHERE account_id=?1 AND region=?2 AND kind='token' AND id=?3",params![key.account,key.region,id],|row|row.get(0)).optional().map_err(|_|RamError::Internal)?;
            match encrypted {
                Some(bytes) => {
                    if bytes.len() > MAX_ENCRYPTED_RECORD_BYTES {
                        return Err(RamError::Internal);
                    }
                    let plain = self
                        .cipher
                        .open(&["ram", &key.account, &key.region, "token", &id], &bytes)
                        .map_err(|_| RamError::Internal)?;
                    if plain.len() > MAX_RECORD_BYTES {
                        return Err(RamError::Internal);
                    }
                    Some(serde_json::from_slice::<Replay>(&plain).map_err(|_| RamError::Internal)?)
                }
                None => None,
            }
        } else {
            self.data
                .lock()
                .map_err(|_| RamError::Internal)?
                .ephemeral_tokens
                .get(key)
                .cloned()
        };
        match record {
            Some(record) if record.fingerprint != fingerprint => Err(RamError::IdempotentMismatch),
            Some(record) => Ok(Some(record.response)),
            None => Ok(None),
        }
    }
    pub(crate) fn commit(
        &self,
        key: ShareKey,
        expected_revision: Option<u64>,
        candidate: Option<ResourceShare>,
        token: Option<(TokenKey, String)>,
        response: Value,
    ) -> Result<Value, RamError> {
        let _mutation = self.mutation.lock().map_err(|_| RamError::Internal)?;
        if let Some((token_key, fingerprint)) = &token {
            if let Some(result) = self.read_replay(token_key, fingerprint)? {
                return Ok(result);
            }
        }
        {
            let data = self.data.lock().map_err(|_| RamError::Internal)?;
            if token.is_some()
                && self.database.is_none()
                && data.ephemeral_tokens.len() >= MAX_EPHEMERAL_IDEMPOTENCY_RECORDS
            {
                return Err(RamError::Safeguard);
            }
            match (data.shares.get(&key), expected_revision) {
                (None, None) => {}
                (Some(current), Some(version)) if current.revision == version => {}
                _ => return Err(RamError::Unavailable),
            }
            if let Some(share) = &candidate {
                data.check_capacity(share)?;
            }
        }
        let encoded = candidate
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|_| RamError::Internal)?;
        let replay = token.as_ref().map(|(_, fingerprint)| Replay {
            fingerprint: fingerprint.clone(),
            response: response.clone(),
        });
        let replay_plain = replay
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|_| RamError::Internal)?;
        if encoded.as_ref().is_some_and(|p| p.len() > MAX_RECORD_BYTES)
            || replay_plain
                .as_ref()
                .is_some_and(|p| p.len() > MAX_RECORD_BYTES)
        {
            return Err(RamError::Safeguard);
        }
        if let Some(db) = &self.database {
            let mut connection = db.connection().map_err(|_| RamError::Internal)?;
            let transaction = connection.transaction().map_err(|_| RamError::Internal)?;
            if let Some(plain) = &encoded {
                let sealed = self
                    .cipher
                    .seal(&["ram", &key.account, &key.region, "share", &key.id], plain)
                    .map_err(|_| RamError::Internal)?;
                transaction.execute("INSERT INTO ram_entities(account_id,region,kind,id,payload) VALUES(?1,?2,'share',?3,?4) ON CONFLICT(account_id,region,kind,id) DO UPDATE SET payload=excluded.payload",params![key.account,key.region,key.id,sealed]).map_err(|_|RamError::Internal)?;
            } else {
                transaction.execute("DELETE FROM ram_entities WHERE account_id=?1 AND region=?2 AND kind='share' AND id=?3",params![key.account,key.region,key.id]).map_err(|_|RamError::Internal)?;
            }
            if let (Some((token_key, _)), Some(plain)) = (&token, &replay_plain) {
                let id = token_key.id();
                let sealed = self
                    .cipher
                    .seal(&["ram", &key.account, &key.region, "token", &id], plain)
                    .map_err(|_| RamError::Internal)?;
                transaction.execute("INSERT INTO ram_entities(account_id,region,kind,id,payload) VALUES(?1,?2,'token',?3,?4)",params![key.account,key.region,id,sealed]).map_err(|_|RamError::Internal)?;
            }
            #[cfg(test)]
            if let Some(before_commit) = &self.before_share_commit {
                before_commit();
            }
            transaction.commit().map_err(|_| RamError::Internal)?;
        }
        let mut data = self.data.lock().map_err(|_| RamError::Internal)?;
        match candidate {
            Some(share) => data.insert(share),
            None => data.remove(&key),
        }
        if self.database.is_none() {
            if let (Some((token_key, _)), Some(replay)) = (token, replay) {
                data.ephemeral_tokens.insert(token_key, replay);
            }
        }
        Ok(response)
    }
}
