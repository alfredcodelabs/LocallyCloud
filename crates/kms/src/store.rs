use crate::persistence::KmsPersistence;
use base64::{engine::general_purpose::STANDARD, Engine};
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use locallycloud_state::StateDb;
use std::sync::Arc;

use crate::error::KmsError;
use crate::model::{AliasRecord, KeyListEntry, KeyRecord, Scope};

#[derive(Eq, Hash, PartialEq)]
struct StoreKey {
    scope: Scope,
    key_id: String,
}

impl StoreKey {
    fn new(scope: &Scope, key_id: &str) -> Self {
        Self {
            scope: scope.clone(),
            key_id: key_id.to_owned(),
        }
    }
}

#[derive(Eq, Hash, PartialEq)]
struct DefaultKey {
    scope: Scope,
    service: String,
}

impl DefaultKey {
    fn new(scope: &Scope, service: &str) -> Self {
        Self {
            scope: scope.clone(),
            service: service.to_owned(),
        }
    }
}

#[derive(Eq, Hash, PartialEq)]
struct AliasKey {
    scope: Scope,
    alias_name: String,
}

impl AliasKey {
    fn new(scope: &Scope, alias_name: &str) -> Self {
        Self {
            scope: scope.clone(),
            alias_name: alias_name.to_owned(),
        }
    }
}

pub(crate) struct KmsStore {
    persistence: KmsPersistence,
    keys: DashMap<StoreKey, KeyRecord>,
    defaults: DashMap<DefaultKey, String>,
    aliases: DashMap<AliasKey, AliasRecord>,
}

impl KmsStore {
    pub(crate) fn validate_grant_tokens(
        &self,
        scope: &Scope,
        key_id: &str,
        tokens: &[serde_json::Value],
    ) -> Result<(), KmsError> {
        const MAX_TOKENS: usize = 10;
        const MAX_TOKEN_BYTES: usize = 8192;
        if tokens.len() > MAX_TOKENS {
            return Err(KmsError::Validation);
        }
        if tokens.is_empty() {
            return Ok(());
        }
        let cipher = self.persistence.grant_cipher();
        let conn = self.persistence.connection()?;
        for token in tokens {
            let token = token
                .as_str()
                .filter(|token| !token.is_empty() && token.len() <= MAX_TOKEN_BYTES)
                .ok_or(KmsError::Validation)?;
            let token = STANDARD
                .decode(token)
                .map_err(|_| KmsError::InvalidGrantToken)?;
            let id = cipher
                .open(
                    &["kms-grant-token", &scope.account_id, &scope.region, key_id],
                    &token,
                )
                .map_err(|_| KmsError::InvalidGrantToken)?;
            let id = std::str::from_utf8(&id).map_err(|_| KmsError::InvalidGrantToken)?;
            let found: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM kms_grants WHERE account=?1 AND region=?2 AND key_id=?3 AND grant_id=?4)",
                rusqlite::params![scope.account_id, scope.region, key_id, id], |row| row.get(0)
            ).map_err(|_| KmsError::Internal)?;
            if !found {
                return Err(KmsError::InvalidGrantToken);
            }
        }
        Ok(())
    }

    pub(crate) fn create_grant(
        &self,
        scope: &Scope,
        key_id: &str,
        grant: &crate::grants::DecryptGrant,
    ) -> Result<(String, Vec<u8>), KmsError> {
        let cipher = self.persistence.grant_cipher();
        self.with_key(scope, key_id, |key| {
            if key.manager != crate::model::KeyManager::Customer || !key.is_enabled() {
                return Err(KmsError::InvalidState);
            }
            let id = crate::grants::create(
                &mut self.persistence.connection()?,
                &cipher,
                scope,
                key_id,
                grant,
            )?;
            let token = cipher
                .seal(
                    &["kms-grant-token", &scope.account_id, &scope.region, key_id],
                    id.as_bytes(),
                )
                .map_err(|_| KmsError::Internal)?;
            Ok((id, token))
        })
        .ok_or(KmsError::NotFound)?
    }

    pub(crate) fn revoke_grant(
        &self,
        scope: &Scope,
        key_id: &str,
        grant_id: &str,
    ) -> Result<(), KmsError> {
        self.with_key(scope, key_id, |_| {
            crate::grants::revoke(&self.persistence.connection()?, scope, key_id, grant_id)
        })
        .ok_or(KmsError::NotFound)?
    }

    pub(crate) fn grant_allows_decrypt(
        &self,
        scope: &Scope,
        key_id: &str,
        principal_id: &str,
        context: &std::collections::BTreeMap<String, String>,
        replication_grant_id: Option<&str>,
    ) -> Result<bool, KmsError> {
        crate::grants::allows_decrypt(
            &self.persistence.connection()?,
            &self.persistence.grant_cipher(),
            scope,
            key_id,
            principal_id,
            context,
            replication_grant_id,
        )
    }

    pub(crate) fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        Ok(self
            .keys
            .iter()
            .filter(|e| e.key().scope.account_id == account)
            .map(|e| e.key().scope.region.clone())
            .collect())
    }

    pub(crate) fn new(db: Arc<StateDb>) -> Result<Self, KmsError> {
        let persistence = KmsPersistence::new(db)?;
        let store = Self {
            persistence,
            keys: DashMap::new(),
            defaults: DashMap::new(),
            aliases: DashMap::new(),
        };
        for (scope, record) in store.persistence.load_keys()? {
            store
                .keys
                .insert(StoreKey::new(&scope, &record.key_id), record);
        }
        for (scope, alias) in store.persistence.load_aliases()? {
            if !store
                .keys
                .contains_key(&StoreKey::new(&scope, &alias.target_key_id))
            {
                return Err(KmsError::Internal);
            }
            store
                .aliases
                .insert(AliasKey::new(&scope, &alias.alias_name), alias);
        }
        for (scope, service, key_id) in store.persistence.load_defaults()? {
            if !store.keys.contains_key(&StoreKey::new(&scope, &key_id))
                || store
                    .alias_target(&scope, &format!("alias/aws/{service}"))
                    .as_deref()
                    != Some(&key_id)
            {
                return Err(KmsError::Internal);
            }
            store
                .defaults
                .insert(DefaultKey::new(&scope, &service), key_id);
        }
        Ok(store)
    }

    pub(crate) fn insert(&self, scope: &Scope, record: KeyRecord) -> Result<bool, KmsError> {
        let key = StoreKey::new(scope, &record.key_id);
        match self.keys.entry(key) {
            Entry::Vacant(entry) => {
                self.persistence.save_key(scope, &record)?;
                entry.insert(record);
                Ok(true)
            }
            Entry::Occupied(_) => Ok(false),
        }
    }

    pub(crate) fn service_default_key(
        &self,
        scope: &Scope,
        service: &str,
        create: impl FnOnce() -> Result<KeyRecord, KmsError>,
    ) -> Result<String, KmsError> {
        match self.defaults.entry(DefaultKey::new(scope, service)) {
            Entry::Occupied(entry) => Ok(entry.get().clone()),
            Entry::Vacant(entry) => {
                let record = create()?;
                let key_id = record.key_id.clone();
                let alias = AliasRecord {
                    alias_name: format!("alias/aws/{service}"),
                    target_key_id: key_id.clone(),
                    creation_date: record.creation_date,
                    last_updated_date: record.creation_date,
                };
                self.persistence
                    .save_default(scope, service, &record, &alias)?;
                self.keys.insert(StoreKey::new(scope, &key_id), record);
                self.aliases
                    .insert(AliasKey::new(scope, &alias.alias_name), alias);
                entry.insert(key_id.clone());
                Ok(key_id)
            }
        }
    }

    pub(crate) fn with_key<R>(
        &self,
        scope: &Scope,
        key_id: &str,
        operation: impl FnOnce(&KeyRecord) -> R,
    ) -> Option<R> {
        let key = self.keys.get(&StoreKey::new(scope, key_id))?;
        Some(operation(&key))
    }

    pub(crate) fn with_key_mut<R>(
        &self,
        scope: &Scope,
        key_id: &str,
        operation: impl FnOnce(&mut KeyRecord) -> Result<R, KmsError>,
    ) -> Result<Option<R>, KmsError> {
        let Some(mut key) = self.keys.get_mut(&StoreKey::new(scope, key_id)) else {
            return Ok(None);
        };
        let mut staged = key.clone();
        let value = operation(&mut staged)?;
        self.persistence.save_key(scope, &staged)?;
        *key = staged;
        Ok(Some(value))
    }

    pub(crate) fn list(&self, scope: &Scope) -> Vec<KeyListEntry> {
        let mut keys: Vec<KeyListEntry> = self
            .keys
            .iter()
            .filter(|entry| entry.key().scope == *scope)
            .map(|entry| KeyListEntry {
                key_id: entry.value().key_id.clone(),
                key_arn: scope.key_arn(&entry.value().key_id),
            })
            .collect();
        keys.sort_by(|left, right| left.key_id.cmp(&right.key_id));
        keys
    }

    pub(crate) fn insert_alias(
        &self,
        scope: &Scope,
        record: AliasRecord,
    ) -> Result<bool, KmsError> {
        match self.aliases.entry(AliasKey::new(scope, &record.alias_name)) {
            Entry::Vacant(entry) => {
                self.persistence.save_alias(scope, &record)?;
                entry.insert(record);
                Ok(true)
            }
            Entry::Occupied(_) => Ok(false),
        }
    }

    pub(crate) fn alias_target(&self, scope: &Scope, alias_name: &str) -> Option<String> {
        self.aliases
            .get(&AliasKey::new(scope, alias_name))
            .map(|record| record.target_key_id.clone())
    }

    pub(crate) fn update_alias(
        &self,
        scope: &Scope,
        alias_name: &str,
        target_key_id: String,
        last_updated_date: f64,
        expected_target: Option<&str>,
    ) -> Result<bool, KmsError> {
        let Some(mut record) = self.aliases.get_mut(&AliasKey::new(scope, alias_name)) else {
            return Ok(false);
        };
        if expected_target.is_some_and(|target| record.target_key_id != target) {
            // A concurrent retarget invalidated the authorization snapshot; retry the request.
            return Err(KmsError::Internal);
        }
        let mut staged = record.clone();
        staged.target_key_id = target_key_id;
        staged.last_updated_date = last_updated_date;
        self.persistence.save_alias(scope, &staged)?;
        *record = staged;
        Ok(true)
    }

    pub(crate) fn remove_alias(&self, scope: &Scope, alias_name: &str) -> Result<bool, KmsError> {
        let key = AliasKey::new(scope, alias_name);
        match self.aliases.entry(key) {
            Entry::Occupied(entry) => {
                self.persistence.delete_alias(scope, alias_name)?;
                entry.remove();
                Ok(true)
            }
            Entry::Vacant(_) => Ok(false),
        }
    }

    pub(crate) fn resource_aliases(&self, scope: &Scope, key_id: &str) -> Vec<String> {
        let mut aliases: Vec<_> = self
            .aliases
            .iter()
            .filter(|entry| entry.key().scope == *scope && entry.target_key_id == key_id)
            .map(|entry| entry.alias_name.clone())
            .take(51)
            .collect();
        aliases.sort();
        aliases
    }

    pub(crate) fn list_aliases(&self, scope: &Scope) -> Vec<AliasRecord> {
        let mut aliases: Vec<AliasRecord> = self
            .aliases
            .iter()
            .filter(|entry| entry.key().scope == *scope)
            .map(|entry| entry.value().clone())
            .collect();
        aliases.sort_by(|left, right| left.alias_name.cmp(&right.alias_name));
        aliases
    }
}
