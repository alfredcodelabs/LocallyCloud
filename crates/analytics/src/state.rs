use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Eq, Hash, PartialEq)]
pub(crate) struct Scope {
    account_id: String,
    region: String,
}

impl Scope {
    pub(crate) fn new(account_id: &str, region: &str) -> Self {
        Self {
            account_id: account_id.to_owned(),
            region: region.to_owned(),
        }
    }

    pub(crate) fn account_id(&self) -> &str {
        &self.account_id
    }

    pub(crate) fn region(&self) -> &str {
        &self.region
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct DatabaseInput {
    #[serde(rename = "Name")]
    pub(crate) name: String,
    #[serde(flatten)]
    pub(crate) fields: BTreeMap<String, Value>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct TableInput {
    #[serde(rename = "Name")]
    pub(crate) name: String,
    #[serde(flatten)]
    pub(crate) fields: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct DatabaseRecord {
    pub(crate) input: DatabaseInput,
    #[serde(with = "timestamp_bits")]
    pub(crate) create_time: f64,
    #[serde(with = "timestamp_bits")]
    pub(crate) update_time: f64,
    #[serde(skip)]
    pub(crate) tables: BTreeMap<String, TableRecord>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct TableRecord {
    pub(crate) input: TableInput,
    #[serde(with = "timestamp_bits")]
    pub(crate) create_time: f64,
    #[serde(with = "timestamp_bits")]
    pub(crate) update_time: f64,
    pub(crate) version_id: u64,
    pub(crate) partitions: Vec<Value>,
}

#[derive(Default)]
pub(crate) struct Catalog {
    pub(crate) databases: BTreeMap<String, DatabaseRecord>,
    pub(crate) pending_tables: BTreeSet<(String, String)>,
}

// Preserve the exact wire timestamp across JSON persistence without decimal rounding.
mod timestamp_bits {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(value: &f64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(value.to_bits())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<f64, D::Error> {
        Ok(f64::from_bits(u64::deserialize(deserializer)?))
    }
}

pub(crate) struct AnalyticsState {
    pub(crate) query_history: crate::athena::history::QueryHistory,
    pub(crate) workgroups: Mutex<
        std::collections::HashMap<Scope, BTreeMap<String, crate::athena::workgroups::WorkGroup>>,
    >,
    catalogs: DashMap<Scope, Arc<Mutex<Catalog>>>,
    pub(crate) persistence: Option<Arc<crate::persistence::Persistence>>,
    pub(crate) iceberg_creations: Arc<tokio::sync::Semaphore>,
}

impl AnalyticsState {
    pub(crate) fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let mut regions = Vec::new();
        for e in self
            .catalogs
            .iter()
            .filter(|e| e.key().account_id == account)
        {
            if !e
                .value()
                .lock()
                .map_err(|_| "Glue inventory unavailable")?
                .databases
                .is_empty()
            {
                regions.push(e.key().region.clone());
            }
        }
        Ok(regions)
    }

    pub(crate) fn new() -> Self {
        Self {
            query_history: crate::athena::history::QueryHistory::default(),
            catalogs: DashMap::new(),
            workgroups: Mutex::new(std::collections::HashMap::new()),
            persistence: None,
            iceberg_creations: Arc::new(tokio::sync::Semaphore::new(16)),
        }
    }

    pub(crate) fn with_state(
        database: Arc<locallycloud_state::StateDb>,
        cipher: locallycloud_state::StateCipher,
    ) -> Result<Self, crate::persistence::PersistError> {
        let persistence = crate::persistence::Persistence::new(database, cipher)?;
        let state = Self {
            persistence: Some(Arc::new(persistence)),
            ..Self::new()
        };
        if let Some(persistence) = &state.persistence {
            persistence.restore(&state)?;
            state.query_history.restore(persistence, &state)?;
        }
        Ok(state)
    }

    pub(crate) fn catalog(&self, scope: &Scope) -> Arc<Mutex<Catalog>> {
        self.catalogs
            .entry(scope.clone())
            .or_insert_with(|| Arc::new(Mutex::new(Catalog::default())))
            .clone()
    }

    pub(crate) fn iceberg_publication_visible(
        &self,
        scope: &Scope,
        database: &str,
        table: &str,
        metadata_location: &str,
    ) -> Result<bool, crate::persistence::PersistError> {
        let Some(catalog) = self
            .catalogs
            .get(scope)
            .map(|entry| Arc::clone(entry.value()))
        else {
            return Ok(false);
        };
        let catalog = catalog
            .lock()
            .map_err(|_| std::io::Error::other("Glue catalog is unavailable"))?;
        let parameters = catalog
            .databases
            .get(database)
            .and_then(|database| database.tables.get(table))
            .and_then(|table| table.input.fields.get("Parameters"));
        Ok(parameters.is_some_and(|parameters| {
            ["metadata_location", "previous_metadata_location"]
                .into_iter()
                .any(|key| parameters.get(key).and_then(Value::as_str) == Some(metadata_location))
        }))
    }
}
