use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use dashmap::DashMap;
use locallycloud_state::{
    resource_lifetimes::{self, Resource, ResourceKind},
    StateDb,
};
use rusqlite::params;
use uuid::Uuid;

use crate::error::SecretsError;
use crate::model::{Scope, SecretRecord};
use crate::protocol::{SortBy, SortOrder};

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

#[derive(Clone, Eq, Hash, PartialEq)]
struct PageBinding {
    scope: Scope,
    operation: String,
    query: String,
    max_results: usize,
}

struct FrozenPage {
    binding: PageBinding,
    ids: Vec<String>,
    next_token: Option<String>,
    accounted_bytes: usize,
}

// Native snapshot-cache safeguards, independent of AWS result-count limits.
const MAX_PAGINATION_CACHE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PAGINATION_CACHE_PAGES: usize = 1024;
const PAGINATION_TOKEN_BYTES: usize = 36;

#[derive(Clone, Copy)]
struct PageBudget {
    bytes: usize,
    pages: usize,
}

const PAGE_BUDGET: PageBudget = PageBudget {
    bytes: MAX_PAGINATION_CACHE_BYTES,
    pages: MAX_PAGINATION_CACHE_PAGES,
};

#[derive(Default)]
struct FrozenPages {
    entries: HashMap<String, FrozenPage>,
    order: VecDeque<String>,
    bytes: usize,
}

fn page_bytes(binding: &PageBinding, ids: &[String], has_next: bool) -> Option<usize> {
    // Include entry/FIFO structs, both stored token copies, every binding string,
    // the IDs' vector storage, and the optional continuation-link payload.
    let fixed = std::mem::size_of::<(String, FrozenPage)>()
        + std::mem::size_of::<String>()
        + PAGINATION_TOKEN_BYTES * 2;
    let lengths = [
        binding.scope.account_id.len(),
        binding.scope.region.len(),
        binding.operation.len(),
        binding.query.len(),
        ids.len().checked_mul(std::mem::size_of::<String>())?,
        if has_next { PAGINATION_TOKEN_BYTES } else { 0 },
    ];
    lengths
        .into_iter()
        .chain(ids.iter().map(String::len))
        .try_fold(fixed, usize::checked_add)
}

pub(crate) struct PageResult {
    pub(crate) ids: Vec<String>,
    pub(crate) next_token: Option<String>,
}

pub(crate) struct SecretStore {
    secrets: DashMap<StoreKey, Arc<Mutex<Option<SecretRecord>>>>,
    pages: Mutex<FrozenPages>,
    state: Option<Arc<StateDb>>,
    mutation: Mutex<()>,
}

fn active_arn(record: Option<&SecretRecord>) -> Option<&str> {
    record
        .filter(|record| record.deleted_date.is_none())
        .map(|record| record.arn.as_str())
}

fn secret_resource<'a>(scope: &'a Scope, arn: &'a str) -> Resource<'a> {
    Resource {
        account: &scope.account_id,
        region: &scope.region,
        kind: ResourceKind::Secret,
        identity: arn,
    }
}

impl SecretStore {
    pub(crate) fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let mut regions = Vec::new();
        for e in self
            .secrets
            .iter()
            .filter(|e| e.key().scope.account_id == account)
        {
            if e.value()
                .lock()
                .map_err(|_| "secret inventory unavailable")?
                .is_some()
            {
                regions.push(e.key().scope.region.clone());
            }
        }
        Ok(regions)
    }

    pub(crate) fn new() -> Self {
        Self {
            secrets: DashMap::new(),
            pages: Mutex::new(FrozenPages::default()),
            state: None,
            mutation: Mutex::new(()),
        }
    }

    pub(crate) fn with_state(state: Arc<StateDb>) -> Result<Self, SecretsError> {
        let store = Self {
            state: Some(state),
            ..Self::new()
        };
        store.reload()?;
        Ok(store)
    }

    /// Stage one secret, commit it, then publish it. Readers retain the last
    /// committed value while the writer waits for SQLite.
    pub(crate) async fn update<T: Send + 'static>(
        self: &Arc<Self>,
        scope: Scope,
        slot: Arc<Mutex<Option<SecretRecord>>>,
        change: impl FnOnce(&mut Option<SecretRecord>) -> Result<T, SecretsError> + Send + 'static,
    ) -> Result<T, SecretsError> {
        self.update_if(scope, slot, |_| true, change)
            .await?
            .ok_or(SecretsError::Internal)
    }

    pub(crate) async fn update_if<T: Send + 'static>(
        self: &Arc<Self>,
        scope: Scope,
        slot: Arc<Mutex<Option<SecretRecord>>>,
        applies: impl FnOnce(Option<&SecretRecord>) -> bool + Send + 'static,
        change: impl FnOnce(&mut Option<SecretRecord>) -> Result<T, SecretsError> + Send + 'static,
    ) -> Result<Option<T>, SecretsError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let _serial = store.mutation.lock().map_err(|_| SecretsError::Internal)?;
            let mut candidate = {
                let current = slot.lock().map_err(|_| SecretsError::Internal)?;
                if !applies(current.as_ref()) {
                    return Ok(None);
                }
                current.clone()
            };
            let previous_name = candidate.as_ref().map(|record| record.name.clone());
            let previous_active = active_arn(candidate.as_ref()).map(str::to_owned);
            let result = change(&mut candidate)?;
            if let Some(name) = candidate
                .as_ref()
                .map(|record| record.name.as_str())
                .or(previous_name.as_deref())
            {
                store.persist(&scope, name, previous_active.as_deref(), candidate.as_ref())?;
            }
            *slot.lock().map_err(|_| SecretsError::Internal)? = candidate;
            Ok(Some(result))
        })
        .await
        .map_err(|_| SecretsError::Internal)?
    }

    pub(crate) async fn record_access(
        self: &Arc<Self>,
        scope: Scope,
        slot: Arc<Mutex<Option<SecretRecord>>>,
        arn: String,
        version_id: String,
        date: u64,
    ) -> Result<(), SecretsError> {
        if !arn.starts_with(&scope.arn_prefix()) {
            return Err(SecretsError::Internal);
        }
        let applies_version = version_id.clone();
        self.update_if(
            scope,
            slot,
            move |record| {
                record
                    .filter(|record| record.arn == arn && record.deleted_date.is_none())
                    .and_then(|record| record.versions.get(&applies_version))
                    .is_some_and(|version| version.last_accessed_date < Some(date))
            },
            move |record| {
                let record = record.as_mut().ok_or(SecretsError::Internal)?;
                let version = record
                    .versions
                    .get_mut(&version_id)
                    .ok_or(SecretsError::Internal)?;
                version.last_accessed_date = Some(date);
                record.last_accessed_date = record.last_accessed_date.max(Some(date));
                Ok(())
            },
        )
        .await
        .map_err(|error| match error {
            // A failed access-date transaction leaves the last committed secret available.
            SecretsError::Persistence => SecretsError::Internal,
            other => other,
        })?;
        Ok(())
    }

    fn persist(
        &self,
        scope: &Scope,
        name: &str,
        previous_active: Option<&str>,
        record: Option<&SecretRecord>,
    ) -> Result<(), SecretsError> {
        let Some(state) = &self.state else {
            return Ok(());
        };
        let mut db = state.connection().map_err(|_| SecretsError::Persistence)?;
        let tx = db.transaction().map_err(|_| SecretsError::Persistence)?;
        match record {
            Some(record) => {
                let json = serde_json::to_vec(record).map_err(|_| SecretsError::Persistence)?;
                tx.execute("INSERT INTO sm_secrets(account_id,region,name,record) VALUES (?1,?2,?3,?4) ON CONFLICT(account_id,region,name) DO UPDATE SET record=excluded.record",
                    params![scope.account_id, scope.region, name, json]).map_err(|_| SecretsError::Persistence)?;
            }
            None => {
                tx.execute(
                    "DELETE FROM sm_secrets WHERE account_id=?1 AND region=?2 AND name=?3",
                    params![scope.account_id, scope.region, name],
                )
                .map_err(|_| SecretsError::Persistence)?;
            }
        }
        let current_active = active_arn(record);
        if previous_active != current_active {
            let now = resource_lifetimes::now_ms();
            if let Some(arn) = previous_active {
                secret_resource(scope, arn)
                    .end(&tx, now)
                    .map_err(|_| SecretsError::Persistence)?;
            }
            if let Some(arn) = current_active {
                secret_resource(scope, arn)
                    .start(&tx, now)
                    .map_err(|_| SecretsError::Persistence)?;
            }
        }
        tx.commit().map_err(|_| SecretsError::Persistence)
    }

    pub(crate) fn reload(&self) -> Result<(), SecretsError> {
        let Some(state) = &self.state else {
            return Ok(());
        };
        let mut db = state.connection().map_err(|_| SecretsError::Internal)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS sm_secrets (account_id TEXT NOT NULL, region TEXT NOT NULL, name TEXT NOT NULL, record BLOB NOT NULL, PRIMARY KEY(account_id,region,name))").map_err(|_| SecretsError::Internal)?;
        resource_lifetimes::initialize(&db).map_err(|_| SecretsError::Internal)?;
        let tx = db.transaction().map_err(|_| SecretsError::Internal)?;
        let mut query = tx
            .prepare("SELECT account_id,region,name,record FROM sm_secrets")
            .map_err(|_| SecretsError::Internal)?;
        let records = query
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(|_| SecretsError::Internal)?;
        self.secrets.clear();
        *self.pages.lock().map_err(|_| SecretsError::Internal)? = FrozenPages::default();
        let now = resource_lifetimes::now_ms();
        for row in records {
            let (account, region, name, json) = row.map_err(|_| SecretsError::Internal)?;
            let mut record: SecretRecord =
                serde_json::from_slice(&json).map_err(|_| SecretsError::Internal)?;
            if let Some(rotation) = record.rotation.as_mut() {
                if let Some(occurrence) = rotation.occurrence.as_mut() {
                    occurrence.in_flight = false;
                }
            }
            let scope = Scope::new(&account, &region);
            if record.name != name || !record.arn.starts_with(&scope.arn_prefix()) {
                return Err(SecretsError::Internal);
            }
            if let Some(arn) = active_arn(Some(&record)) {
                // Older state cannot prove that the secret was continuously active.
                secret_resource(&scope, arn)
                    .start(&tx, now)
                    .map_err(|_| SecretsError::Internal)?;
            }
            self.secrets.insert(
                StoreKey::new(&scope, &name),
                Arc::new(Mutex::new(Some(record))),
            );
        }
        drop(query);
        tx.commit().map_err(|_| SecretsError::Internal)
    }

    pub(crate) fn slot_for_name(
        &self,
        scope: &Scope,
        name: &str,
    ) -> Arc<Mutex<Option<SecretRecord>>> {
        self.secrets
            .entry(StoreKey::new(scope, name))
            .or_insert_with(|| Arc::new(Mutex::new(None)))
            .clone()
    }

    pub(crate) fn resolve(
        &self,
        scope: &Scope,
        secret_id: &str,
    ) -> Result<Arc<Mutex<Option<SecretRecord>>>, SecretsError> {
        if secret_id.starts_with("arn:") {
            let parts: Vec<&str> = secret_id.splitn(7, ':').collect();
            if parts.len() != 7
                || parts[0] != "arn"
                || parts[1] != "aws"
                || parts[2] != "secretsmanager"
                || parts[5] != "secret"
                || parts[6].is_empty()
            {
                return Err(SecretsError::InvalidParameter);
            }
            if !secret_id.starts_with(&scope.arn_prefix()) {
                return Err(SecretsError::ResourceNotFound);
            }
            for entry in self.secrets.iter() {
                if entry.key().scope != *scope {
                    continue;
                }
                let slot = entry.value().clone();
                let matches = slot
                    .lock()
                    .map_err(|_| SecretsError::Internal)?
                    .as_ref()
                    .is_some_and(|record| record.arn == secret_id);
                if matches {
                    return Ok(slot);
                }
            }
            return Err(SecretsError::ResourceNotFound);
        }
        if secret_id.is_empty() || secret_id.contains(':') {
            return Err(SecretsError::InvalidParameter);
        }
        let slot = self
            .secrets
            .get(&StoreKey::new(scope, secret_id))
            .map(|entry| entry.value().clone())
            .ok_or(SecretsError::ResourceNotFound)?;
        let exists = slot.lock().map_err(|_| SecretsError::Internal)?.is_some();
        if exists {
            Ok(slot)
        } else {
            Err(SecretsError::ResourceNotFound)
        }
    }

    pub(crate) fn list_filtered_names(
        &self,
        scope: &Scope,
        include_deleted: bool,
        sort_by: SortBy,
        order: SortOrder,
        matches: impl Fn(&SecretRecord) -> bool,
    ) -> Vec<String> {
        let mut entries = Vec::new();
        for entry in self.secrets.iter() {
            if entry.key().scope != *scope {
                continue;
            }
            let Ok(record) = entry.value().lock() else {
                continue;
            };
            let Some(record) = record.as_ref().filter(|record| {
                (include_deleted || record.deleted_date.is_none()) && matches(record)
            }) else {
                continue;
            };
            let date = match sort_by {
                SortBy::CreatedDate => Some(record.created_date),
                SortBy::LastChangedDate => Some(record.last_changed_date),
                SortBy::LastAccessedDate => record.last_accessed_date.map(|date| date as f64),
                SortBy::Name => None,
            };
            entries.push((date, entry.key().name.clone()));
        }
        entries.sort_unstable_by(|(left_date, left_name), (right_date, right_name)| {
            let ascending = match (left_date, right_date) {
                (Some(left), Some(right)) => left.total_cmp(right),
                _ => left_date.is_some().cmp(&right_date.is_some()),
            }
            .then_with(|| left_name.cmp(right_name));
            match order {
                SortOrder::Ascending => ascending,
                SortOrder::Descending => ascending.reverse(),
            }
        });
        entries.into_iter().map(|(_, name)| name).collect()
    }

    pub(crate) fn paginate(
        &self,
        scope: &Scope,
        operation: &str,
        query: String,
        ids: Vec<String>,
        max_results: usize,
        next_token: Option<&str>,
    ) -> Result<PageResult, SecretsError> {
        self.paginate_with_budget(
            PageBinding {
                scope: scope.clone(),
                operation: operation.to_owned(),
                query,
                max_results,
            },
            ids,
            next_token,
            PAGE_BUDGET,
        )
    }

    fn paginate_with_budget(
        &self,
        binding: PageBinding,
        ids: Vec<String>,
        next_token: Option<&str>,
        budget: PageBudget,
    ) -> Result<PageResult, SecretsError> {
        let max_results = binding.max_results;
        if max_results == 0 {
            return Err(SecretsError::InvalidParameter);
        }
        if let Some(token) = next_token {
            let pages = self.pages.lock().map_err(|_| SecretsError::Internal)?;
            let page = pages
                .entries
                .get(token)
                .ok_or(SecretsError::InvalidNextToken)?;
            if page.binding != binding {
                return Err(SecretsError::InvalidNextToken);
            }
            return Ok(PageResult {
                ids: page.ids.clone(),
                next_token: page.next_token.clone(),
            });
        }

        let split = ids.len().min(max_results);
        let remaining = &ids[split..];
        let page_count = remaining.len().div_ceil(max_results);
        if page_count > budget.pages {
            return Err(SecretsError::PaginationCapacity);
        }
        // Preflight borrowed chunks before cloning any continuation pages or evicting tokens.
        let chain_bytes = remaining
            .chunks(max_results)
            .rev()
            .enumerate()
            .try_fold(0usize, |total, (index, chunk)| {
                page_bytes(&binding, chunk, index != 0).and_then(|weight| total.checked_add(weight))
            })
            .ok_or(SecretsError::PaginationCapacity)?;
        if chain_bytes > budget.bytes {
            return Err(SecretsError::PaginationCapacity);
        }
        let first = ids[..split].to_vec();
        let mut pages = self.pages.lock().map_err(|_| SecretsError::Internal)?;
        // Capacity checks and insertion share one lock across all concurrent starts.
        while pages
            .entries
            .len()
            .checked_add(page_count)
            .is_none_or(|count| count > budget.pages)
            || pages
                .bytes
                .checked_add(chain_bytes)
                .is_none_or(|bytes| bytes > budget.bytes)
        {
            let oldest = pages.order.pop_front().ok_or(SecretsError::Internal)?;
            let evicted = pages
                .entries
                .remove(&oldest)
                .ok_or(SecretsError::Internal)?;
            pages.bytes = pages
                .bytes
                .checked_sub(evicted.accounted_bytes)
                .ok_or(SecretsError::Internal)?;
        }
        let mut next = None;
        for chunk in remaining.chunks(max_results).rev() {
            let mut token = Uuid::new_v4().to_string();
            while pages.entries.contains_key(&token) {
                token = Uuid::new_v4().to_string();
            }
            let accounted_bytes = page_bytes(&binding, chunk, next.is_some())
                .ok_or(SecretsError::PaginationCapacity)?;
            pages.entries.insert(
                token.clone(),
                FrozenPage {
                    binding: binding.clone(),
                    ids: chunk.to_vec(),
                    next_token: next,
                    accounted_bytes,
                },
            );
            pages.order.push_back(token.clone());
            next = Some(token);
        }
        pages.bytes = pages
            .bytes
            .checked_add(chain_bytes)
            .ok_or(SecretsError::Internal)?;
        Ok(PageResult {
            ids: first,
            next_token: next,
        })
    }

    pub(crate) fn records_for_names(
        &self,
        scope: &Scope,
        names: &[String],
    ) -> Result<Vec<BTreeMap<String, serde_json::Value>>, SecretsError> {
        let mut records = Vec::new();
        for name in names {
            let slot = self.slot_for_name(scope, name);
            let guard = slot.lock().map_err(|_| SecretsError::Internal)?;
            let Some(record) = guard.as_ref() else {
                continue;
            };
            let mut value = BTreeMap::new();
            value.insert("ARN".to_owned(), record.arn.clone().into());
            value.insert("Name".to_owned(), record.name.clone().into());
            value.insert("CreatedDate".to_owned(), record.created_date.into());
            value.insert(
                "LastChangedDate".to_owned(),
                record.last_changed_date.into(),
            );
            if let Some(date) = record.last_accessed_date {
                value.insert("LastAccessedDate".to_owned(), date.into());
            }
            if let Some(owner) = &record.owner {
                value.insert("OwningService".to_owned(), owner.service().into());
            }
            if let Some(description) = &record.description {
                value.insert("Description".to_owned(), description.clone().into());
            }
            if let Some(kms_key_id) = &record.kms_key_id {
                value.insert("KmsKeyId".to_owned(), kms_key_id.clone().into());
            }
            if let Some(deleted_date) = record.deleted_date {
                value.insert("DeletedDate".to_owned(), deleted_date.into());
            }
            let tags = record
                .tags
                .iter()
                .map(|(key, value)| serde_json::json!({"Key": key, "Value": value}))
                .collect();
            value.insert("Tags".to_owned(), serde_json::Value::Array(tags));
            records.push(value);
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_name_resolution_does_not_allocate_scopes_or_slots() {
        let store = SecretStore::new();
        for account in ["135791357913", "246802468024"] {
            let scope = Scope::new(account, "us-east-1");
            for index in 0..20 {
                assert!(matches!(
                    store.resolve(&scope, &format!("missing-{index}")),
                    Err(SecretsError::ResourceNotFound)
                ));
            }
        }
        assert!(store.secrets.is_empty());
        let scope = Scope::new("135791357913", "us-east-1");
        // The creation path still reserves its normal slot after an absent read.
        let slot = store.slot_for_name(&scope, "missing-0");
        assert_eq!(store.secrets.len(), 1);
        assert!(Arc::ptr_eq(
            &slot,
            &store.slot_for_name(&scope, "missing-0")
        ));
        assert!(matches!(
            store.resolve(&scope, "missing-0"),
            Err(SecretsError::ResourceNotFound)
        ));
    }

    fn page(
        store: &SecretStore,
        query: &str,
        ids: &[&str],
        token: Option<&str>,
        budget: PageBudget,
    ) -> Result<PageResult, SecretsError> {
        store.paginate_with_budget(
            page_binding(query),
            ids.iter().map(|id| (*id).to_owned()).collect(),
            token,
            budget,
        )
    }

    fn page_binding(query: &str) -> PageBinding {
        PageBinding {
            scope: Scope::new("135791357913", "us-east-1"),
            operation: "BatchGetSecretValue".to_owned(),
            query: query.to_owned(),
            max_results: 1,
        }
    }

    fn cached_page_weight(query: &str, id: &str) -> usize {
        page_bytes(&page_binding(query), &[id.to_owned()], false).unwrap()
    }

    #[test]
    fn pagination_preserves_tokens_and_bindings_until_fifo_eviction() {
        let store = SecretStore::new();
        let budget = PageBudget {
            pages: 2,
            bytes: usize::MAX,
        };
        let a = page(&store, "query", &["first", "a"], None, budget)
            .unwrap()
            .next_token
            .unwrap();
        let b = page(&store, "query", &["first", "b"], None, budget)
            .unwrap()
            .next_token
            .unwrap();
        for _ in 0..2 {
            let saved = page(&store, "query", &[], Some(&a), budget).unwrap();
            assert_eq!(saved.ids, ["a"]);
            assert!(saved.next_token.is_none());
        }
        assert!(matches!(
            page(&store, "changed", &[], Some(&a), budget),
            Err(SecretsError::InvalidNextToken)
        ));
        assert!(matches!(
            store.paginate_with_budget(
                PageBinding {
                    scope: Scope::new("246802468024", "us-east-1"),
                    ..page_binding("query")
                },
                vec![],
                Some(&a),
                budget,
            ),
            Err(SecretsError::InvalidNextToken)
        ));
        assert!(matches!(
            store.paginate_with_budget(
                PageBinding {
                    operation: "ListSecrets".to_owned(),
                    ..page_binding("query")
                },
                vec![],
                Some(&a),
                budget,
            ),
            Err(SecretsError::InvalidNextToken)
        ));
        let c = page(&store, "query", &["first", "c"], None, budget)
            .unwrap()
            .next_token
            .unwrap();
        assert!(matches!(
            page(&store, "query", &[], Some(&a), budget),
            Err(SecretsError::InvalidNextToken)
        ));
        assert_eq!(
            page(&store, "query", &[], Some(&b), budget).unwrap().ids,
            ["b"]
        );
        assert_eq!(
            page(&store, "query", &[], Some(&c), budget).unwrap().ids,
            ["c"]
        );
        let cache = store.pages.lock().unwrap();
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.order.len(), 2);
        assert_eq!(
            cache.bytes,
            cache
                .entries
                .values()
                .map(|page| page.accounted_bytes)
                .sum::<usize>()
        );
    }

    #[test]
    fn pagination_byte_capacity_evicts_and_oversized_chains_have_no_effect() {
        let store = SecretStore::new();
        let weight = cached_page_weight("query", "a");
        let budget = PageBudget {
            pages: 8,
            bytes: weight,
        };
        let a = page(&store, "query", &["first", "a"], None, budget)
            .unwrap()
            .next_token
            .unwrap();
        let b = page(&store, "query", &["first", "b"], None, budget)
            .unwrap()
            .next_token
            .unwrap();
        assert!(matches!(
            page(&store, "query", &[], Some(&a), budget),
            Err(SecretsError::InvalidNextToken)
        ));
        let oversized = "x".repeat(weight);
        assert!(matches!(
            page(&store, "query", &["first", &oversized], None, budget),
            Err(SecretsError::PaginationCapacity)
        ));
        let page_budget = PageBudget {
            pages: 1,
            bytes: weight * 8,
        };
        assert!(matches!(
            page(&store, "query", &["first", "a", "b"], None, page_budget),
            Err(SecretsError::PaginationCapacity)
        ));
        assert_eq!(
            page(&store, "query", &[], Some(&b), budget).unwrap().ids,
            ["b"]
        );
        let cache = store.pages.lock().unwrap();
        assert_eq!(cache.bytes, weight);
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.order.len(), 1);
    }

    #[test]
    fn pagination_concurrent_starts_share_one_aggregate_budget() {
        let store = Arc::new(SecretStore::new());
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let weight = cached_page_weight("query", "a");
        let budget = PageBudget {
            pages: 2,
            bytes: weight * 2,
        };
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let store = store.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    page(&store, "query", &["first", "a"], None, budget).unwrap()
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        let cache = store.pages.lock().unwrap();
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.order.len(), 2);
        assert_eq!(cache.bytes, weight * 2);
    }
}
