use super::*;

// https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-versions.html
const MAX_PARAMETER_VERSIONS: u64 = 100;
// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_LabelParameterVersion.html
pub(crate) const MAX_VERSION_LABELS: usize = 10;

pub(crate) struct LabelAuthorization {
    generation: String,
    pub(crate) tags: BTreeMap<String, String>,
}

pub(crate) enum LabelChange {
    Attach {
        version: Option<u64>,
        labels: Vec<String>,
    },
    Remove {
        version: u64,
        labels: Vec<String>,
    },
}

pub(super) fn oldest_retained(current: u64) -> u64 {
    current.saturating_sub(MAX_PARAMETER_VERSIONS - 1)
}

pub(super) fn initialize(db: &rusqlite::Connection) -> Result<(), SsmError> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS ssm_parameter_versions (
            account_id TEXT NOT NULL,
            region TEXT NOT NULL,
            name TEXT NOT NULL,
            version INTEGER NOT NULL,
            record BLOB NOT NULL,
            PRIMARY KEY(account_id,region,name,version)
        )",
    )
    .map_err(|_| SsmError::Internal)
}

pub(super) fn persist_versions(
    tx: &rusqlite::Transaction<'_>,
    key: &StoreKey,
    current: Option<&ParameterRecord>,
    previous: Option<&ParameterVersion>,
) -> Result<(), SsmError> {
    match (current, previous) {
        (Some(current), Some(previous)) => {
            let payload = serde_json::to_vec(previous).map_err(|_| SsmError::Persistence)?;
            tx.execute(
                "INSERT INTO ssm_parameter_versions(account_id,region,name,version,record)
                 VALUES (?1,?2,?3,?4,?5)",
                params![
                    key.scope.account_id,
                    key.scope.region,
                    key.name,
                    i64::try_from(previous.version).map_err(|_| SsmError::Internal)?,
                    payload
                ],
            )
            .map_err(|_| SsmError::Persistence)?;
            tx.execute(
                "DELETE FROM ssm_parameter_versions
                 WHERE account_id=?1 AND region=?2 AND name=?3 AND version<?4",
                params![
                    key.scope.account_id,
                    key.scope.region,
                    key.name,
                    i64::try_from(oldest_retained(current.version))
                        .map_err(|_| SsmError::Internal)?
                ],
            )
            .map_err(|_| SsmError::Persistence)?;
        }
        (None, _) => {
            tx.execute(
                "DELETE FROM ssm_parameter_versions WHERE account_id=?1 AND region=?2 AND name=?3",
                params![key.scope.account_id, key.scope.region, key.name],
            )
            .map_err(|_| SsmError::Persistence)?;
        }
        (Some(_), None) => {}
    }
    Ok(())
}

impl ParameterStore {
    /// The current record was authorized before the historical lookup. Guard the
    /// generation until the read finishes so deleting and recreating the name
    /// cannot substitute values from another incarnation.
    pub(crate) fn version_history(
        &self,
        scope: &Scope,
        name: &str,
        generation: &str,
        min: u64,
        max: u64,
        limit: usize,
    ) -> Result<Vec<ParameterVersion>, SsmError> {
        let _serial = self.mutation.lock().map_err(|_| SsmError::Internal)?;
        let key = StoreKey::new(scope, name);
        let current = self
            .parameters
            .get(&key)
            .filter(|record| record.generation == generation)
            .ok_or(SsmError::ParameterNotFound)?;
        let mut versions = if let Some(state) = &self.state {
            let db = state.connection().map_err(|_| SsmError::Internal)?;
            let mut stmt = db
                .prepare(
                    "SELECT record FROM ssm_parameter_versions
                 WHERE account_id=?1 AND region=?2 AND name=?3 AND version BETWEEN ?4 AND ?5
                 ORDER BY version LIMIT ?6",
                )
                .map_err(|_| SsmError::Internal)?;
            let rows = stmt
                .query_map(
                    params![
                        scope.account_id,
                        scope.region,
                        name,
                        i64::try_from(min).map_err(|_| SsmError::Internal)?,
                        i64::try_from(max).map_err(|_| SsmError::Internal)?,
                        i64::try_from(limit).map_err(|_| SsmError::Internal)?,
                    ],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .map_err(|_| SsmError::Internal)?;
            rows.map(|row| {
                let payload = row.map_err(|_| SsmError::Internal)?;
                serde_json::from_slice(&payload).map_err(|_| SsmError::Internal)
            })
            .collect::<Result<Vec<_>, _>>()?
        } else {
            self.historical.get(&key).map_or_else(Vec::new, |versions| {
                versions
                    .range(min..=max)
                    .take(limit)
                    .map(|(_, value)| value.clone())
                    .collect()
            })
        };
        if versions.len() < limit && (min..=max).contains(&current.version) {
            versions.push(ParameterVersion::from(&*current));
        }
        for version in &mut versions {
            version.labels = current
                .labels
                .iter()
                .filter(|(_, target)| **target == version.version)
                .map(|(label, _)| label.clone())
                .collect();
        }
        Ok(versions)
    }

    pub(crate) fn version_for_label(
        &self,
        scope: &Scope,
        name: &str,
        generation: &str,
        label: &str,
    ) -> Option<u64> {
        self.parameters
            .get(&StoreKey::new(scope, name))
            .filter(|record| record.generation == generation)
            .and_then(|record| record.labels.get(label).copied())
    }

    pub(crate) fn label_authorization(
        &self,
        scope: &Scope,
        name: &str,
    ) -> Option<LabelAuthorization> {
        self.parameters
            .get(&StoreKey::new(scope, name))
            .map(|record| LabelAuthorization {
                generation: record.generation.clone(),
                tags: record.tags.clone(),
            })
    }

    pub(crate) fn change_labels(
        &self,
        scope: &Scope,
        name: &str,
        authorization: &LabelAuthorization,
        change: LabelChange,
    ) -> Result<(u64, Vec<String>), SsmError> {
        let _serial = self.mutation.lock().map_err(|_| SsmError::Internal)?;
        let key = StoreKey::new(scope, name);
        let mut current = self
            .parameters
            .get(&key)
            .map(|record| record.clone())
            .ok_or(SsmError::ParameterNotFound)?;
        if current.generation != authorization.generation || current.tags != authorization.tags {
            return Err(SsmError::AccessDenied);
        }
        let version = match &change {
            LabelChange::Attach { version, .. } => version.unwrap_or(current.version),
            LabelChange::Remove { version, .. } => *version,
        };
        let exists = if version == current.version {
            true
        } else if version == 0 || version > current.version {
            false
        } else if let Some(state) = &self.state {
            state
                .connection()
                .map_err(|_| SsmError::Internal)?
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM ssm_parameter_versions
                     WHERE account_id=?1 AND region=?2 AND name=?3 AND version=?4)",
                    params![
                        scope.account_id,
                        scope.region,
                        name,
                        i64::try_from(version).map_err(|_| SsmError::Internal)?
                    ],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(|_| SsmError::Internal)?
        } else {
            self.historical
                .get(&key)
                .is_some_and(|entries| entries.contains_key(&version))
        };
        if !exists {
            return Err(SsmError::ParameterVersionNotFound);
        }
        let previous = current.labels.clone();
        let removed = match change {
            LabelChange::Attach { labels, .. } => {
                current
                    .labels
                    .extend(labels.into_iter().map(|label| (label, version)));
                if current
                    .labels
                    .values()
                    .filter(|target| **target == version)
                    .count()
                    > MAX_VERSION_LABELS
                {
                    return Err(SsmError::ParameterVersionLabelLimitExceeded);
                }
                Vec::new()
            }
            LabelChange::Remove { labels, .. } => {
                let mut removed = Vec::new();
                for label in labels {
                    if current.labels.get(&label) == Some(&version) {
                        current.labels.remove(&label);
                        removed.push(label);
                    }
                }
                removed
            }
        };
        if previous != current.labels {
            self.persist(&key, Some(&current))?;
            self.parameters.insert(key, current);
        }
        Ok((version, removed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SecretString;

    fn write(store: &ParameterStore, scope: &Scope, version: u64) -> Result<(), SsmError> {
        store.put(
            scope,
            "/versioned".into(),
            ParameterValue::Plain(SecretString::new(version.to_string())),
            None,
            true,
            None,
            version as f64,
            None,
        )?;
        Ok(())
    }

    #[test]
    fn stale_label_authorization_does_not_change_labels() {
        let store = ParameterStore::new();
        let scope = Scope::new("123456789012", "us-east-1");
        write(&store, &scope, 1).unwrap();
        let authorization = store.label_authorization(&scope, "/versioned").unwrap();
        let change = || LabelChange::Attach {
            version: None,
            labels: vec!["release".into()],
        };
        store
            .add_tags(
                &scope,
                "/versioned",
                BTreeMap::from([("team".into(), "new".into())]),
            )
            .unwrap();
        assert!(matches!(
            store.change_labels(&scope, "/versioned", &authorization, change()),
            Err(SsmError::AccessDenied)
        ));
        assert_eq!(
            store.version_for_label(&scope, "/versioned", &authorization.generation, "release"),
            None
        );
        store.delete(&scope, "/versioned").unwrap();
        write(&store, &scope, 1).unwrap();
        assert!(matches!(
            store.change_labels(&scope, "/versioned", &authorization, change()),
            Err(SsmError::AccessDenied)
        ));
        let recreated = store.label_authorization(&scope, "/versioned").unwrap();
        assert_eq!(
            store.version_for_label(&scope, "/versioned", &recreated.generation, "release"),
            None
        );
    }

    #[test]
    fn historical_writes_follow_the_current_record_transaction() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-state")
            .join(format!("ssm-history-{}", uuid::Uuid::new_v4()));
        let state = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let store = ParameterStore::with_state(state.clone()).unwrap();
        let scope = Scope::new("123456789012", "us-east-1");
        write(&store, &scope, 1).unwrap();
        let generation = store.get(&scope, "/versioned").unwrap().generation;
        let authorization = store.label_authorization(&scope, "/versioned").unwrap();
        let connection = state.connection().unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER fail_history BEFORE INSERT ON ssm_parameter_versions
             BEGIN SELECT RAISE(ABORT, 'injected history failure'); END;",
            )
            .unwrap();

        assert!(matches!(
            write(&store, &scope, 2),
            Err(SsmError::Persistence)
        ));
        assert_eq!(store.get(&scope, "/versioned").unwrap().version, 1);
        connection
            .execute_batch("DROP TRIGGER fail_history;")
            .unwrap();
        store
            .change_labels(
                &scope,
                "/versioned",
                &authorization,
                LabelChange::Attach {
                    version: Some(1),
                    labels: vec!["release".into()],
                },
            )
            .unwrap();
        for version in 2..=MAX_PARAMETER_VERSIONS {
            write(&store, &scope, version).unwrap();
        }
        assert!(matches!(
            write(&store, &scope, MAX_PARAMETER_VERSIONS + 1),
            Err(SsmError::ParameterMaxVersionLimitExceeded)
        ));
        assert_eq!(
            store.get(&scope, "/versioned").unwrap().version,
            MAX_PARAMETER_VERSIONS
        );
        store
            .change_labels(
                &scope,
                "/versioned",
                &authorization,
                LabelChange::Attach {
                    version: None,
                    labels: vec!["release".into()],
                },
            )
            .unwrap();
        assert!(matches!(
            store.change_labels(
                &scope,
                "/versioned",
                &authorization,
                LabelChange::Attach {
                    version: None,
                    labels: (0..MAX_VERSION_LABELS)
                        .map(|n| format!("label-{n}"))
                        .collect()
                },
            ),
            Err(SsmError::ParameterVersionLabelLimitExceeded)
        ));
        write(&store, &scope, MAX_PARAMETER_VERSIONS + 1).unwrap();
        drop(store);

        let store = ParameterStore::with_state(state.clone()).unwrap();
        assert_eq!(
            store.version_for_label(&scope, "/versioned", &generation, "release"),
            Some(MAX_PARAMETER_VERSIONS)
        );
        let page = store
            .version_history(&scope, "/versioned", &generation, 1, 4, 2)
            .unwrap();
        assert_eq!(
            page.iter().map(|item| item.version).collect::<Vec<_>>(),
            [2, 3]
        );
        assert!(matches!(&page[0].value, ParameterValue::Plain(value) if value.expose() == "2"));
        store.delete(&scope, "/versioned").unwrap();
        write(&store, &scope, 1).unwrap();
        assert!(matches!(
            store.version_history(&scope, "/versioned", &generation, 1, 4, 2),
            Err(SsmError::ParameterNotFound)
        ));
        let latest = store.get(&scope, "/versioned").unwrap();
        assert_eq!(
            store
                .version_history(&scope, "/versioned", &latest.generation, 1, 4, 2)
                .unwrap()
                .len(),
            1
        );
        drop(connection);
        drop(store);
        drop(state);
        std::fs::remove_dir_all(root).unwrap();
    }
}
