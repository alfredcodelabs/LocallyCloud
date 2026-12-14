//! Scoped ownership metadata, with optional incremental encrypted persistence.

use std::sync::{Arc, Mutex};

use crate::error::CfnError;
use crate::persistence::{now, Persistence, RETENTION_SECONDS};
use locallycloud_state::{StateCipher, StateDb};

use dashmap::DashMap;

use crate::model::{Stack, StackEvent, StackResource, StackStatus};
use crate::proto::Query;

/// Concurrent store of stacks keyed by `"{account}:{region}:{stack_name}"`.
pub struct CfnStore {
    stacks: DashMap<String, Stack>,
    change_sets: DashMap<String, ChangeSet>,
    deleted: DashMap<String, (i64, Stack)>,
    persistence: Option<Persistence>,
    mutation: Mutex<()>,
    operations: Mutex<std::collections::BTreeSet<String>>,
    operation_limit: Arc<tokio::sync::Semaphore>,
    pub(crate) config: crate::CloudFormationConfig,
    /// Stacks whose running update was asked to stop (`CancelUpdateStack`).
    cancellations: dashmap::DashSet<String>,
}

impl Default for CfnStore {
    fn default() -> Self {
        let config = crate::CloudFormationConfig::default();
        Self {
            config,
            stacks: DashMap::new(),
            change_sets: DashMap::new(),
            deleted: DashMap::new(),
            persistence: None,
            mutation: Mutex::new(()),
            operations: Mutex::new(Default::default()),
            cancellations: dashmap::DashSet::new(),
            operation_limit: Arc::new(tokio::sync::Semaphore::new(config.operation_capacity)),
        }
    }
}

pub(crate) struct OperationGuard {
    store: Arc<CfnStore>,
    key: String,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
impl Drop for OperationGuard {
    fn drop(&mut self) {
        if let Ok(mut operations) = self.store.operations.lock() {
            operations.remove(&self.key);
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ChangeSetChange {
    pub logical_id: String,
    pub resource_type: String,
    pub action: String,
    pub physical_id: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ChangeSet {
    #[serde(default)]
    pub(crate) validated_role_arn: Option<String>,
    pub id: String,
    pub name: String,
    pub stack_name: String,
    pub stack_id: String,
    pub change_type: String,
    pub status: String,
    pub reason: Option<String>,
    pub executed: bool,
    #[serde(default)]
    pub creation_time: Option<String>,
    pub request: Query,
    pub changes: Vec<ChangeSetChange>,
    #[serde(default)]
    pub(crate) execution: ExecutionRecord,
}

/// Change sets to write and keys to delete in one admission.
type ChangeSetWrites = (Vec<(String, ChangeSet)>, Vec<String>);

/// Revision facts that keep a change set's execution status independent of later updates.
#[derive(Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct ExecutionRecord {
    /// Stack revision an UPDATE change set was computed against.
    pub base_revision: Option<u64>,
    /// Stack revision of the operation its execution started.
    pub execution_revision: Option<u64>,
    /// Terminal outcome, frozen when the stack's next lifecycle operation is admitted.
    pub outcome: Option<ExecutionOutcome>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum ExecutionOutcome {
    Complete,
    Failed,
}

impl ExecutionOutcome {
    /// Outcome of a finished stack operation; `None` while it is still running.
    pub(crate) fn of(status: StackStatus) -> Option<Self> {
        match status {
            StackStatus::ReviewInProgress
            | StackStatus::CreateInProgress
            | StackStatus::UpdateInProgress
            | StackStatus::DeleteInProgress
            | StackStatus::RollbackInProgress
            | StackStatus::UpdateRollbackInProgress => None,
            StackStatus::CreateFailed
            | StackStatus::UpdateFailed
            | StackStatus::DeleteFailed
            | StackStatus::RollbackComplete
            | StackStatus::RollbackFailed
            | StackStatus::UpdateRollbackComplete
            | StackStatus::UpdateRollbackFailed => Some(Self::Failed),
            // The update finished; only the cleanup of replaced resources is pending.
            StackStatus::UpdateCompleteCleanupInProgress
            | StackStatus::CreateComplete
            | StackStatus::UpdateComplete
            | StackStatus::DeleteComplete => Some(Self::Complete),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "EXECUTE_COMPLETE",
            Self::Failed => "EXECUTE_FAILED",
        }
    }
}

/// Read projection: listing never clones templates or full resource-change vectors.
pub(crate) struct ChangeSetSummary {
    pub id: String,
    pub name: String,
    pub stack_name: String,
    pub stack_id: String,
    pub status: String,
    pub reason: Option<String>,
    pub executed: bool,
    pub creation_time: Option<String>,
    pub description: Option<String>,
    pub execution: ExecutionRecord,
}

impl CfnStore {
    async fn write<T, F>(
        self: &Arc<Self>,
        account: &str,
        region: &str,
        operation: F,
    ) -> Result<T, CfnError>
    where
        T: Send + 'static,
        F: FnOnce(&Self, &str, &str) -> Result<T, CfnError> + Send + 'static,
    {
        if self.persistence.is_none() {
            return operation(self, account, region);
        }
        let store = self.clone();
        let account = account.to_owned();
        let region = region.to_owned();
        tokio::task::spawn_blocking(move || operation(&store, &account, &region))
            .await
            .map_err(|_| CfnError::Internal)?
    }
    pub(crate) async fn save(
        self: &Arc<Self>,
        account: &str,
        region: &str,
        stack: Stack,
    ) -> Result<(), CfnError> {
        self.write(account, region, move |store, account, region| {
            store.put(account, region, stack)
        })
        .await
    }
    pub(crate) async fn admit_operation(
        self: &Arc<Self>,
        account: &str,
        region: &str,
        stack: Stack,
        change: Option<ChangeSet>,
    ) -> Result<(), CfnError> {
        self.write(account, region, move |store, account, region| {
            store.admit(account, region, stack, change.as_ref())
        })
        .await
    }
    /// Ask the running update of a stack to stop at its next resource boundary.
    pub(crate) fn request_cancel(&self, account: &str, region: &str, name: &str) {
        self.cancellations.insert(Self::key(account, region, name));
    }
    pub(crate) fn cancel_requested(&self, account: &str, region: &str, name: &str) -> bool {
        self.cancellations
            .contains(&Self::key(account, region, name))
    }
    pub(crate) async fn archive_stack(
        self: &Arc<Self>,
        account: &str,
        region: &str,
        stack: Stack,
    ) -> Result<(), CfnError> {
        self.write(account, region, move |store, account, region| {
            store.archive(account, region, stack)
        })
        .await
    }
    pub(crate) async fn insert_change(
        self: &Arc<Self>,
        account: &str,
        region: &str,
        change: ChangeSet,
    ) -> Result<bool, CfnError> {
        self.write(account, region, move |store, account, region| {
            store.insert_change_set(account, region, change)
        })
        .await
    }
    pub(crate) async fn delete_review_stack(
        self: &Arc<Self>,
        account: &str,
        region: &str,
        stack: Stack,
    ) -> Result<(), CfnError> {
        self.write(account, region, move |store, account, region| {
            let _guard = store.mutation.lock().map_err(|_| CfnError::Internal)?;
            if store.get(account, region, &stack.stack_name).is_some() {
                return Err(CfnError::Validation(format!(
                    "Stack [{}] is no longer in REVIEW_IN_PROGRESS",
                    stack.stack_name
                )));
            }
            if store
                .review_change_set(account, region, &stack.stack_id)
                .is_some()
            {
                store.archive_locked(account, region, stack, true)?;
            }
            Ok(())
        })
        .await
    }
    pub(crate) async fn delete_change(
        self: &Arc<Self>,
        account: &str,
        region: &str,
        change: ChangeSet,
    ) -> Result<(), CfnError> {
        self.write(account, region, move |store, account, region| {
            store.remove_change_set(account, region, &change)
        })
        .await
    }
    pub(crate) fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        Ok(self
            .stacks
            .iter()
            .filter(|e| e.value().status != crate::model::StackStatus::DeleteComplete)
            .filter_map(|e| {
                let (owner, tail) = e.key().split_once(':')?;
                let (region, _) = tail.split_once(':')?;
                (owner == account).then(|| region.to_owned())
            })
            .collect())
    }

    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn with_state(db: &StateDb) -> Result<Arc<Self>, CfnError> {
        Self::with_state_and_config(db, crate::CloudFormationConfig::default())
    }

    pub fn with_state_and_config(
        db: &StateDb,
        config: crate::CloudFormationConfig,
    ) -> Result<Arc<Self>, CfnError> {
        let cipher = StateCipher::from_env().map_err(|_| CfnError::Internal)?;
        Self::with_cipher_and_config(db, cipher, config)
    }

    #[cfg(test)]
    pub(crate) fn with_cipher(db: &StateDb, cipher: StateCipher) -> Result<Arc<Self>, CfnError> {
        Self::with_cipher_and_config(db, cipher, crate::CloudFormationConfig::default())
    }

    fn with_cipher_and_config(
        db: &StateDb,
        cipher: StateCipher,
        config: crate::CloudFormationConfig,
    ) -> Result<Arc<Self>, CfnError> {
        config.validate().map_err(CfnError::Validation)?;
        let persistence = Persistence::new(db, cipher)?;
        let store = Self {
            persistence: Some(persistence),
            config,
            operation_limit: Arc::new(tokio::sync::Semaphore::new(config.operation_capacity)),
            ..Self::default()
        };
        store
            .persistence
            .as_ref()
            .unwrap()
            .load(|kind, key, deleted_at, plaintext| {
                match kind {
                    "stack" => {
                        store.stacks.insert(
                            key,
                            serde_json::from_slice(plaintext).map_err(|_| CfnError::Internal)?,
                        );
                    }
                    "change" => {
                        store.change_sets.insert(
                            key,
                            serde_json::from_slice(plaintext).map_err(|_| CfnError::Internal)?,
                        );
                    }
                    "deleted" => {
                        let record: (i64, Stack) =
                            serde_json::from_slice(plaintext).map_err(|_| CfnError::Internal)?;
                        if Some(record.0) != deleted_at {
                            return Err(CfnError::Internal);
                        }
                        store.deleted.insert(key, record);
                    }
                    _ => return Err(CfnError::Internal),
                }
                Ok(())
            })?;
        store
            .persistence
            .as_ref()
            .unwrap()
            .load_progress(|key, plaintext| {
                let (logical_id, resource, events): (
                    String,
                    Option<StackResource>,
                    Vec<StackEvent>,
                ) = serde_json::from_slice(plaintext).map_err(|_| CfnError::Internal)?;
                let mut stack = store.stacks.get_mut(&key).ok_or(CfnError::Internal)?;
                apply_progress(&mut stack, &logical_id, resource.as_ref(), &events);
                Ok(())
            })?;
        let interrupted = store
            .stacks
            .iter()
            .filter(|entry| entry.status.is_in_progress())
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect::<Vec<_>>();
        for (key, mut stack) in interrupted {
            stack.status = stack
                .status
                .interrupted_failure()
                .ok_or(CfnError::Internal)?;
            stack.events.push(crate::model::StackEvent { client_request_token: None, event_id: uuid::Uuid::new_v4().to_string(), logical_id: stack.stack_name.clone(), resource_type: "AWS::CloudFormation::Stack".into(), status: stack.status.as_str().into(), reason: Some("LocallyCloud stopped during this operation; only recorded resource ownership is available".into()), timestamp: time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).map_err(|_| CfnError::Internal)? });
            stack.label_events();
            store
                .persistence
                .as_ref()
                .unwrap()
                .put("stack", &key, &stack)?;
            store.stacks.insert(key, stack);
        }
        store.expire_deleted();
        Ok(Arc::new(store))
    }

    pub(crate) fn operation(
        self: &Arc<Self>,
        account: &str,
        region: &str,
        name: &str,
    ) -> Result<OperationGuard, CfnError> {
        let key = Self::key(account, region, name);
        let mut operations = self.operations.lock().map_err(|_| CfnError::Internal)?;
        if operations.contains(&key) {
            return Err(CfnError::Validation(format!(
                "Stack [{name}] has an operation in progress"
            )));
        }
        let permit = self
            .operation_limit
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                CfnError::LimitExceeded("The concurrent stack operation limit was exceeded".into())
            })?;
        operations.insert(key.clone());
        Ok(OperationGuard {
            store: self.clone(),
            key,
            _permit: permit,
        })
    }

    pub(crate) fn admit(
        &self,
        account: &str,
        region: &str,
        mut stack: Stack,
        change: Option<&ChangeSet>,
    ) -> Result<(), CfnError> {
        let _guard = self.mutation.lock().map_err(|_| CfnError::Internal)?;
        self.validate_link_admission(account, region, &stack)?;
        if let Some(previous) = self.get(account, region, &stack.stack_name) {
            stack.links.exports.extend(previous.links.exports);
            stack.links.imports.extend(previous.links.imports);
        }
        stack.label_events();
        let stack_key = Self::key(account, region, &stack.stack_name);
        self.cancellations.remove(&stack_key);
        let previous = self
            .stacks
            .get(&stack_key)
            .map(|entry| entry.value().clone());
        let previous_revision = previous.as_ref().map_or(0, |stack| stack.revision);
        stack.revision = previous_revision + 1;
        let (updates, removals) =
            self.change_set_admission(account, region, &stack, previous.as_ref(), change)?;
        if let Some(persistence) = &self.persistence {
            persistence.admit(
                &stack_key,
                &stack,
                &updates
                    .iter()
                    .map(|(key, change)| (key.as_str(), change))
                    .collect::<Vec<_>>(),
                &removals,
            )?;
        }
        self.stacks.insert(stack_key, stack);
        for (key, change) in updates {
            self.change_sets.insert(key, change);
        }
        for key in removals {
            self.change_sets.remove(&key);
        }
        Ok(())
    }

    /// Change-set effects of admitting a lifecycle operation, as in AWS: the previous
    /// execution's outcome is frozen; executing a change set marks it and deletes every
    /// other change set of the stack; a change set computed against an older revision is
    /// obsolete and cannot run.
    fn change_set_admission(
        &self,
        account: &str,
        region: &str,
        stack: &Stack,
        previous: Option<&Stack>,
        executing: Option<&ChangeSet>,
    ) -> Result<ChangeSetWrites, CfnError> {
        let prefix = format!("{account}:{region}:");
        let previous_revision = previous.map_or(0, |stack| stack.revision);
        let frozen = previous.and_then(|stack| ExecutionOutcome::of(stack.status));
        let mut updates = Vec::new();
        let mut removals = Vec::new();
        let mut claimed = false;
        for entry in self
            .change_sets
            .iter()
            .filter(|entry| entry.key().starts_with(&prefix) && entry.stack_id == stack.stack_id)
        {
            let mut current = entry.value().clone();
            match executing {
                Some(change) if current.id == change.id => {
                    if current.executed || current.status != "CREATE_COMPLETE" {
                        return Err(CfnError::InvalidChangeSetStatus(format!(
                            "ChangeSet [{}] cannot be executed in its current status of [{}]",
                            change.name,
                            if current.executed {
                                "EXECUTE_COMPLETE"
                            } else {
                                "UNAVAILABLE"
                            }
                        )));
                    }
                    if current
                        .execution
                        .base_revision
                        .is_some_and(|base| base != previous_revision)
                    {
                        return Err(CfnError::InvalidChangeSetStatus(format!(
                            "ChangeSet [{}] cannot be executed in its current execution status of [OBSOLETE]",
                            change.name
                        )));
                    }
                    current.executed = true;
                    current.execution.execution_revision = Some(stack.revision);
                    updates.push((entry.key().clone(), current));
                    claimed = true;
                }
                Some(_) => removals.push(entry.key().clone()),
                None if current.executed
                    && current.execution.outcome.is_none()
                    && current.execution.execution_revision == Some(previous_revision) =>
                {
                    current.execution.outcome = frozen;
                    updates.push((entry.key().clone(), current));
                }
                None => {}
            }
        }
        if let Some(change) = executing.filter(|_| !claimed) {
            return Err(CfnError::ChangeSetNotFound(format!(
                "ChangeSet [{}] does not exist",
                change.name
            )));
        }
        Ok((updates, removals))
    }

    fn key(account: &str, region: &str, name: &str) -> String {
        format!("{account}:{region}:{name}")
    }

    pub fn get(&self, account: &str, region: &str, name: &str) -> Option<Stack> {
        self.stacks
            .get(&Self::key(account, region, name))
            .map(|s| s.clone())
    }

    pub(crate) fn find_by_physical_id(
        &self,
        account: &str,
        region: &str,
        physical: &str,
    ) -> Option<Stack> {
        let prefix = format!("{account}:{region}:");
        self.stacks
            .iter()
            .find(|entry| {
                entry.key().starts_with(&prefix)
                    && entry
                        .resources
                        .iter()
                        .any(|resource| resource.physical_id == physical)
            })
            .map(|entry| entry.value().clone())
            .or_else(|| {
                self.deleted
                    .iter()
                    .find(|entry| {
                        entry.key().starts_with(&prefix)
                            && entry.value().0 > now() - RETENTION_SECONDS
                            && entry
                                .value()
                                .1
                                .resources
                                .iter()
                                .any(|resource| resource.physical_id == physical)
                    })
                    .map(|entry| entry.value().1.clone())
            })
    }

    /// Look up a stack by name or by full stack id.
    pub fn find(&self, account: &str, region: &str, name_or_id: &str) -> Option<Stack> {
        if let Some(s) = self.get(account, region, name_or_id) {
            return Some(s);
        }
        let arn_prefix = format!("arn:aws:cloudformation:{region}:{account}:stack/");
        name_or_id
            .strip_prefix(&arn_prefix)
            .and_then(|resource| resource.split_once('/'))
            .and_then(|(name, _)| self.stacks.get(&Self::key(account, region, name)))
            .filter(|entry| entry.stack_id == name_or_id)
            .map(|entry| entry.value().clone())
            .or_else(|| {
                self.expire_deleted();
                self.deleted
                    .get(&Self::key(account, region, name_or_id))
                    .map(|entry| entry.value().1.clone())
            })
    }

    pub fn put(&self, account: &str, region: &str, mut stack: Stack) -> Result<(), CfnError> {
        let _guard = self.mutation.lock().map_err(|_| CfnError::Internal)?;
        stack.label_events();
        self.validate_exports(account, region, &stack.stack_id, &stack.outputs)?;
        let key = Self::key(account, region, &stack.stack_name);
        if let Some(current) = self.stacks.get(&key) {
            stack.revision = current.revision;
        }
        if let Some(persistence) = &self.persistence {
            persistence.put("stack", &key, &stack)?;
        }
        self.stacks.insert(key, stack);
        Ok(())
    }

    pub(crate) fn export_details(
        &self,
        account: &str,
        region: &str,
    ) -> std::collections::BTreeMap<String, (String, String)> {
        let prefix = format!("{account}:{region}:");
        self.stacks
            .iter()
            .filter(|entry| entry.key().starts_with(&prefix))
            .flat_map(|entry| {
                entry
                    .outputs
                    .iter()
                    .filter_map(|output| {
                        output.export_name.as_ref().map(|name| {
                            (name.clone(), (output.value.clone(), entry.stack_id.clone()))
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }
    pub(crate) fn export_values(
        &self,
        account: &str,
        region: &str,
    ) -> std::collections::BTreeMap<String, String> {
        self.export_details(account, region)
            .into_iter()
            .map(|(name, (value, _))| (name, value))
            .collect()
    }
    pub(crate) fn importers(
        &self,
        account: &str,
        region: &str,
        name: &str,
    ) -> std::collections::BTreeSet<String> {
        let prefix = format!("{account}:{region}:");
        self.stacks
            .iter()
            .filter(|entry| entry.key().starts_with(&prefix) && entry.links.imports.contains(name))
            .map(|entry| entry.stack_name.clone())
            .collect()
    }
    pub(crate) fn validate_exports(
        &self,
        account: &str,
        region: &str,
        id: &str,
        outputs: &[crate::model::Output],
    ) -> Result<(), CfnError> {
        let mut proposed = std::collections::BTreeMap::new();
        for output in outputs {
            if let Some(name) = &output.export_name {
                if proposed
                    .insert(name.as_str(), output.value.as_str())
                    .is_some()
                {
                    return Err(CfnError::Validation(format!("Export {name} is duplicated")));
                }
            }
        }
        let prefix = format!("{account}:{region}:");
        let imported = self
            .stacks
            .iter()
            .filter(|entry| entry.key().starts_with(&prefix) && entry.stack_id != id)
            .flat_map(|entry| entry.links.imports.iter().cloned().collect::<Vec<_>>())
            .collect::<std::collections::BTreeSet<_>>();
        for entry in self
            .stacks
            .iter()
            .filter(|entry| entry.key().starts_with(&prefix))
        {
            if entry.stack_id != id {
                for name in &entry.links.exports {
                    if proposed.contains_key(name.as_str()) {
                        return Err(CfnError::Validation(format!(
                            "Export {name} is already owned by another stack"
                        )));
                    }
                }
                for output in &entry.outputs {
                    if output
                        .export_name
                        .as_deref()
                        .is_some_and(|name| proposed.contains_key(name))
                    {
                        return Err(CfnError::Validation(
                            "Export is already owned by another stack".into(),
                        ));
                    }
                }
            } else {
                for output in &entry.outputs {
                    if let Some(name) = &output.export_name {
                        if proposed.get(name.as_str()).copied() != Some(output.value.as_str())
                            && imported.contains(name)
                        {
                            return Err(CfnError::Validation(format!(
                                "Export {name} cannot be changed or removed while it is imported"
                            )));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_link_admission(
        &self,
        account: &str,
        region: &str,
        stack: &Stack,
    ) -> Result<(), CfnError> {
        let prefix = format!("{account}:{region}:");
        let previous = self.get(account, region, &stack.stack_name);
        for other in self
            .stacks
            .iter()
            .filter(|entry| entry.key().starts_with(&prefix) && entry.stack_id != stack.stack_id)
        {
            let names = other
                .links
                .exports
                .iter()
                .cloned()
                .chain(
                    other
                        .outputs
                        .iter()
                        .filter_map(|output| output.export_name.clone()),
                )
                .collect::<std::collections::BTreeSet<_>>();
            if let Some(name) = names
                .intersection(&stack.links.exports)
                .find(|_| stack.status != crate::model::StackStatus::DeleteInProgress)
            {
                return Err(CfnError::Validation(format!(
                    "Export {name} is already owned by another stack"
                )));
            }
            for name in &stack.links.imports {
                if stack.status != crate::model::StackStatus::DeleteInProgress
                    && names.contains(name)
                    && other.status.is_in_progress()
                {
                    return Err(CfnError::Validation(format!(
                        "Export {name} is being updated; retry after its stack operation completes"
                    )));
                }
            }
            for name in &other.links.imports {
                let owned = previous.as_ref().is_some_and(|previous| {
                    previous
                        .outputs
                        .iter()
                        .any(|output| output.export_name.as_ref() == Some(name))
                });
                if owned
                    && (stack.status == crate::model::StackStatus::DeleteInProgress
                        || !stack.links.exports.contains(name))
                {
                    return Err(CfnError::Validation(format!(
                        "Export {name} cannot be removed while it is imported by {}",
                        other.stack_name
                    )));
                }
            }
        }
        if stack.status != crate::model::StackStatus::DeleteInProgress {
            let values = self.export_values(account, region);
            if let Some(name) = stack
                .links
                .imports
                .iter()
                .find(|name| !values.contains_key(*name))
            {
                return Err(CfnError::Validation(format!(
                    "No export named {name} found"
                )));
            }
        }
        Ok(())
    }

    /// Persist only the changed ownership record and new events.
    /// Keep known ownership in memory on failure so the worker can save its failure snapshot.
    /// An empty logical id appends events only; `None` otherwise removes that resource.
    pub(crate) fn progress(
        &self,
        account: &str,
        region: &str,
        name: &str,
        logical_id: &str,
        resource: Option<&StackResource>,
        events: &[StackEvent],
    ) -> Result<(), CfnError> {
        if resource.is_some_and(|resource| resource.logical_id != logical_id) {
            return Err(CfnError::Internal);
        }
        if logical_id.is_empty() && events.is_empty() {
            return Ok(());
        }
        let _guard = self.mutation.lock().map_err(|_| CfnError::Internal)?;
        let key = Self::key(account, region, name);
        if !self.stacks.contains_key(&key) {
            return Err(CfnError::Internal);
        }
        let token = self
            .stacks
            .get(&key)
            .and_then(|stack| stack.current_token.clone());
        let events = events
            .iter()
            .cloned()
            .map(|mut event| {
                if event.client_request_token.is_none() {
                    event.client_request_token = token.clone();
                }
                event
            })
            .collect::<Vec<_>>();
        let persisted = self.persistence.as_ref().map_or(Ok(()), |persistence| {
            persistence.progress(&key, &(logical_id, resource, &events))
        });
        let mut stack = self.stacks.get_mut(&key).ok_or(CfnError::Internal)?;
        apply_progress(&mut stack, logical_id, resource, &events);
        persisted
    }

    pub(crate) async fn record_progress(
        self: &Arc<Self>,
        account: &str,
        region: &str,
        name: &str,
        logical_id: &str,
        resource: Option<&StackResource>,
        events: &[StackEvent],
    ) -> Result<(), CfnError> {
        if self.persistence.is_none() || (logical_id.is_empty() && events.is_empty()) {
            return self.progress(account, region, name, logical_id, resource, events);
        }
        let store = self.clone();
        let account = account.to_owned();
        let region = region.to_owned();
        let name = name.to_owned();
        let logical_id = logical_id.to_owned();
        let resource = resource.cloned();
        let events = events.to_vec();
        tokio::task::spawn_blocking(move || {
            store.progress(
                &account,
                &region,
                &name,
                &logical_id,
                resource.as_ref(),
                &events,
            )
        })
        .await
        .map_err(|_| CfnError::Internal)?
    }

    fn expire_deleted(&self) {
        self.deleted
            .retain(|_, (deleted_at, _)| *deleted_at > now() - RETENTION_SECONDS);
    }

    pub fn archive(&self, account: &str, region: &str, stack: Stack) -> Result<(), CfnError> {
        let _guard = self.mutation.lock().map_err(|_| CfnError::Internal)?;
        self.archive_locked(account, region, stack, false)
    }

    fn archive_locked(
        &self,
        account: &str,
        region: &str,
        mut stack: Stack,
        include_review_siblings: bool,
    ) -> Result<(), CfnError> {
        stack.label_events();
        let active_key = Self::key(account, region, &stack.stack_name);
        let archive_key = Self::key(account, region, &stack.stack_id);
        let prefix = format!("{account}:{region}:");
        let changes = self
            .change_sets
            .iter()
            .filter(|e| {
                e.key().starts_with(&prefix)
                    && (e.stack_id == stack.stack_id
                        || (include_review_siblings
                            && e.stack_name == stack.stack_name
                            && e.change_type == "CREATE"
                            && !e.executed))
            })
            .map(|e| e.key().clone())
            .collect::<Vec<_>>();
        let deleted_at = now();
        if let Some(persistence) = &self.persistence {
            persistence.archive(&active_key, &archive_key, &stack, deleted_at, &changes)?;
        }
        self.stacks.remove(&active_key);
        for key in changes {
            self.change_sets.remove(&key);
        }
        self.expire_deleted();
        self.deleted.insert(archive_key, (deleted_at, stack));
        Ok(())
    }

    pub fn list_with_deleted(&self, account: &str, region: &str) -> Vec<Stack> {
        self.expire_deleted();
        let mut stacks = self.list(account, region);
        let prefix = format!("{account}:{region}:");
        stacks.extend(
            self.deleted
                .iter()
                .filter(|entry| entry.key().starts_with(&prefix))
                .map(|entry| entry.value().1.clone()),
        );
        stacks
    }

    pub fn list(&self, account: &str, region: &str) -> Vec<Stack> {
        let prefix = format!("{account}:{region}:");
        self.stacks
            .iter()
            .filter(|e| e.key().starts_with(&prefix))
            .map(|e| e.value().clone())
            .collect()
    }
    pub fn insert_change_set(
        &self,
        account: &str,
        region: &str,
        change: ChangeSet,
    ) -> Result<bool, CfnError> {
        let _guard = self.mutation.lock().map_err(|_| CfnError::Internal)?;
        if self
            .deleted
            .contains_key(&Self::key(account, region, &change.stack_id))
        {
            return Err(CfnError::Validation(format!(
                "Stack [{}] no longer exists",
                change.stack_id
            )));
        }
        let key = Self::key(
            account,
            region,
            &format!("{}:{}", change.stack_name, change.name),
        );
        if self.change_sets.contains_key(&key) {
            return Ok(false);
        }
        if let Some(persistence) = &self.persistence {
            persistence.put("change", &key, &change)?;
        }
        self.change_sets.insert(key, change);
        Ok(true)
    }

    pub(crate) fn change_set_summaries<'a>(
        &'a self,
        account: &str,
        region: &str,
        stack_id: &str,
    ) -> impl Iterator<Item = ChangeSetSummary> + 'a {
        let prefix = format!("{account}:{region}:");
        let stack_id = stack_id.to_owned();
        self.change_sets
            .iter()
            .filter(move |entry| entry.key().starts_with(&prefix) && entry.stack_id == stack_id)
            .map(|entry| ChangeSetSummary {
                id: entry.id.clone(),
                name: entry.name.clone(),
                stack_name: entry.stack_name.clone(),
                stack_id: entry.stack_id.clone(),
                status: entry.status.clone(),
                reason: entry.reason.clone(),
                executed: entry.executed,
                creation_time: entry.creation_time.clone(),
                description: entry.request.get("Description"),
                execution: entry.execution,
            })
    }

    pub fn find_change_set(
        &self,
        account: &str,
        region: &str,
        stack: &str,
        name: &str,
    ) -> Option<ChangeSet> {
        self.change_sets
            .iter()
            .find(|entry| {
                entry.key().starts_with(&format!("{account}:{region}:"))
                    && (entry.value().name == name || entry.value().id == name)
                    && (stack.is_empty()
                        || entry.value().stack_name == stack
                        || entry.value().stack_id == stack)
            })
            .map(|entry| entry.value().clone())
    }

    pub fn remove_change_set(
        &self,
        account: &str,
        region: &str,
        change: &ChangeSet,
    ) -> Result<(), CfnError> {
        let _guard = self.mutation.lock().map_err(|_| CfnError::Internal)?;
        let key = Self::key(
            account,
            region,
            &format!("{}:{}", change.stack_name, change.name),
        );
        if let Some(persistence) = &self.persistence {
            persistence.remove_change(&key)?;
        }
        self.change_sets.remove(&key);
        Ok(())
    }
    pub fn review_change_set(&self, account: &str, region: &str, stack: &str) -> Option<ChangeSet> {
        self.change_sets
            .iter()
            .find(|entry| {
                entry.key().starts_with(&format!("{account}:{region}:"))
                    && entry.value().change_type == "CREATE"
                    && !entry.value().executed
                    && (entry.value().stack_name == stack || entry.value().stack_id == stack)
            })
            .map(|entry| entry.value().clone())
    }
}

fn apply_progress(
    stack: &mut Stack,
    logical_id: &str,
    resource: Option<&StackResource>,
    events: &[StackEvent],
) {
    if !logical_id.is_empty() {
        match (
            stack
                .resources
                .iter()
                .position(|resource| resource.logical_id == logical_id),
            resource,
        ) {
            (Some(index), Some(resource)) => stack.resources[index] = resource.clone(),
            (None, Some(resource)) => stack.resources.push(resource.clone()),
            (Some(index), None) => {
                stack.resources.remove(index);
            }
            (None, None) => {}
        }
    }
    for event in events {
        if event.logical_id == stack.stack_name
            && event.resource_type == "AWS::CloudFormation::Stack"
        {
            match event.status.as_str() {
                "ROLLBACK_IN_PROGRESS" => {
                    stack.status = crate::model::StackStatus::RollbackInProgress
                }
                "UPDATE_ROLLBACK_IN_PROGRESS" => {
                    stack.status = crate::model::StackStatus::UpdateRollbackInProgress
                }
                "DELETE_IN_PROGRESS" => stack.status = crate::model::StackStatus::DeleteInProgress,
                _ => {}
            }
        }
    }
    stack.events.extend_from_slice(events);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_arn_lookup_is_exact_scoped_and_preserves_deleted_generations() {
        let store = CfnStore::new();
        let mut stack = Stack {
            revision: 0,
            last_stable: None,
            termination_protection: false,
            stack_policy: None,
            links: Default::default(),
            request_tokens: Default::default(),
            current_token: None,
            rollback_token: None,
            role_arn: None,
            stack_id: "arn:aws:cloudformation:us-east-1:111:stack/orders/first".into(),
            stack_name: "orders".into(),
            status: crate::model::StackStatus::CreateComplete,
            template_body: "{}".into(),
            parameters: Default::default(),
            ssm_keys: Default::default(),
            resources: Vec::new(),
            outputs: Vec::new(),
            events: Vec::new(),
            tags: Vec::new(),
            creation_time: String::new(),
            last_updated_time: None,
            disable_rollback: false,
        };
        for index in 0..512 {
            let mut other = stack.clone();
            other.stack_name = format!("other-{index}");
            other.stack_id = format!("arn:aws:cloudformation:us-east-1:111:stack/other-{index}/id");
            store.put("111", "us-east-1", other).unwrap();
        }
        store.put("111", "us-east-1", stack.clone()).unwrap();
        assert_eq!(
            store.find("111", "us-east-1", "orders").unwrap().stack_id,
            stack.stack_id
        );
        assert_eq!(
            store
                .find("111", "us-east-1", &stack.stack_id)
                .unwrap()
                .stack_id,
            stack.stack_id
        );
        assert!(store.find("222", "us-east-1", &stack.stack_id).is_none());
        assert!(store.find("111", "us-west-2", &stack.stack_id).is_none());
        for arn in [
            "arn:aws:cloudformation:us-east-1:111:stack/orders/wrong",
            "arn:aws:cloudformation:us-east-1:111:stack/orders/first/extra",
            "arn:aws:cloudformation:us-east-1:222:stack/orders/first",
            "arn:aws:cloudformation:us-west-2:111:stack/orders/first",
            "arn:aws:cloudformation:us-east-1:111:stack/orders",
        ] {
            assert!(store.find("111", "us-east-1", arn).is_none());
        }
        let old_arn = stack.stack_id.clone();
        stack.status = crate::model::StackStatus::DeleteComplete;
        store.archive("111", "us-east-1", stack.clone()).unwrap();
        stack.status = crate::model::StackStatus::CreateComplete;
        stack.stack_id = "arn:aws:cloudformation:us-east-1:111:stack/orders/second".into();
        store.put("111", "us-east-1", stack.clone()).unwrap();
        assert_eq!(
            store.find("111", "us-east-1", "orders").unwrap().stack_id,
            stack.stack_id
        );
        assert_eq!(
            store
                .find("111", "us-east-1", &stack.stack_id)
                .unwrap()
                .status,
            crate::model::StackStatus::CreateComplete
        );
        assert_eq!(
            store.find("111", "us-east-1", &old_arn).unwrap().status,
            crate::model::StackStatus::DeleteComplete
        );
        store
            .deleted
            .get_mut(&CfnStore::key("111", "us-east-1", &old_arn))
            .unwrap()
            .0 = now() - RETENTION_SECONDS - 1;
        assert!(store.find("111", "us-east-1", &old_arn).is_none());
    }

    #[test]
    fn configured_stack_operation_capacity_is_enforced_and_released() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../compatibility-tests/.work/cfn-capacity")
            .join(uuid::Uuid::new_v4().to_string());
        let db = StateDb::open(root.join("state.sqlite3")).unwrap();
        let store = CfnStore::with_cipher_and_config(
            &db,
            StateCipher::with_key(&[47; 32]),
            crate::CloudFormationConfig {
                operation_capacity: 2,
                ..Default::default()
            },
        )
        .unwrap();
        let first = store.operation("owner", "region", "one").unwrap();
        let second = store.operation("owner", "region", "two").unwrap();
        assert!(matches!(
            store.operation("owner", "region", "three"),
            Err(CfnError::LimitExceeded(_))
        ));
        drop(first);
        let third = store.operation("owner", "region", "three").unwrap();
        drop((second, third, store, db));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn progress_is_incremental_visible_and_recovered_before_interruption() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../compatibility-tests/.work/cfn-progress")
            .join(uuid::Uuid::new_v4().to_string());
        let db = StateDb::open(root.join("state.sqlite3")).unwrap();
        let reopen = || CfnStore::with_cipher(&db, StateCipher::with_key(&[47; 32])).unwrap();
        let store = reopen();
        let stack = Stack {
            revision: 0,
            last_stable: None,
            termination_protection: false,
            stack_policy: None,
            links: Default::default(),
            request_tokens: Default::default(),
            current_token: None,
            rollback_token: None,
            role_arn: None,
            stack_id: "arn:stack:progress".into(),
            stack_name: "progress".into(),
            status: crate::model::StackStatus::CreateInProgress,
            template_body: "private-template".into(),
            parameters: Default::default(),
            ssm_keys: Default::default(),
            resources: Vec::new(),
            outputs: Vec::new(),
            events: Vec::new(),
            tags: Vec::new(),
            creation_time: String::new(),
            last_updated_time: None,
            disable_rollback: false,
        };
        store.put("owner", "us-east-1", stack.clone()).unwrap();
        let sql = db.connection().unwrap();
        let snapshot = || {
            sql.query_row(
            "SELECT payload FROM cfn_metadata_v1 WHERE kind='stack' AND scope_key='owner:us-east-1:progress'",
            [], |row| row.get::<_,Vec<u8>>(0),
        ).unwrap()
        };
        let original_snapshot = snapshot();
        let mut resource = StackResource {
            rollback: None,
            logical_id: "Function".into(),
            physical_id: "owned-function".into(),
            resource_type: "AWS::Lambda::Function".into(),
            status: "CREATE_COMPLETE".into(),
            attributes: Default::default(),
            pending_cleanup: vec![crate::model::ReplacementCleanup {
                physical_id: "previous-owned-function".into(),
                properties: serde_json::json!({"secret": "private-property"}),
            }],
            lifecycle: None,
        };
        let event = StackEvent {
            client_request_token: None,
            event_id: "created".into(),
            logical_id: resource.logical_id.clone(),
            resource_type: resource.resource_type.clone(),
            status: resource.status.clone(),
            reason: None,
            timestamp: String::new(),
        };
        store
            .progress(
                "owner",
                "us-east-1",
                "progress",
                "Function",
                Some(&resource),
                std::slice::from_ref(&event),
            )
            .unwrap();
        store
            .progress(
                "owner",
                "us-east-1",
                "progress",
                "",
                None,
                std::slice::from_ref(&event),
            )
            .unwrap();
        let live = store.get("owner", "us-east-1", "progress").unwrap();
        assert_eq!(live.resources[0].physical_id, "owned-function");
        assert_eq!(live.events.len(), 2);
        assert_eq!(
            snapshot(),
            original_snapshot,
            "progress must not rewrite the full stack"
        );
        sql.execute_batch("CREATE TRIGGER reject_progress BEFORE INSERT ON cfn_progress_v1 BEGIN SELECT RAISE(ABORT,'forced failure'); END;").unwrap();
        resource.physical_id = "uncommitted-function".into();
        assert!(store
            .progress(
                "owner",
                "us-east-1",
                "progress",
                "Function",
                Some(&resource),
                &[]
            )
            .is_err());
        assert_eq!(
            store
                .get("owner", "us-east-1", "progress")
                .unwrap()
                .resources[0]
                .physical_id,
            "uncommitted-function"
        );
        sql.execute_batch("DROP TRIGGER reject_progress;").unwrap();
        drop(store);
        let store = reopen();
        let recovered = store.get("owner", "us-east-1", "progress").unwrap();
        assert_eq!(recovered.status, crate::model::StackStatus::CreateFailed);
        assert_eq!(recovered.resources[0].physical_id, "owned-function");
        assert_eq!(
            recovered.resources[0].pending_cleanup[0].physical_id,
            "previous-owned-function"
        );
        assert_eq!(recovered.events.len(), 3);
        assert!(store.get("other", "us-east-1", "progress").is_none());
        assert!(store.get("owner", "us-west-2", "progress").is_none());
        assert_eq!(
            sql.query_row("SELECT COUNT(*) FROM cfn_progress_v1", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        store
            .put(
                "owner",
                "us-east-1",
                Stack {
                    revision: 0,
                    last_stable: None,
                    termination_protection: false,
                    stack_policy: None,
                    links: Default::default(),
                    request_tokens: Default::default(),
                    current_token: None,
                    rollback_token: None,
                    role_arn: None,
                    status: crate::model::StackStatus::DeleteInProgress,
                    ..recovered
                },
            )
            .unwrap();
        store
            .progress("owner", "us-east-1", "progress", "Function", None, &[])
            .unwrap();
        drop(store);
        let store = reopen();
        let recovered = store.get("owner", "us-east-1", "progress").unwrap();
        assert!(
            recovered.resources.is_empty(),
            "deleted ownership must not reappear after restart"
        );
        drop(store);
        assert_eq!(
            reopen()
                .get("owner", "us-east-1", "progress")
                .unwrap()
                .events
                .len(),
            recovered.events.len()
        );
        for (phase, failure) in [
            (
                crate::model::StackStatus::RollbackInProgress,
                crate::model::StackStatus::RollbackFailed,
            ),
            (
                crate::model::StackStatus::UpdateRollbackInProgress,
                crate::model::StackStatus::UpdateRollbackFailed,
            ),
        ] {
            let store = reopen();
            let mut live = store.get("owner", "us-east-1", "progress").unwrap();
            live.status = crate::model::StackStatus::CreateInProgress;
            store.put("owner", "us-east-1", live).unwrap();
            let phase_event = StackEvent {
                client_request_token: None,
                event_id: uuid::Uuid::new_v4().to_string(),
                logical_id: "progress".into(),
                resource_type: "AWS::CloudFormation::Stack".into(),
                status: phase.as_str().into(),
                reason: None,
                timestamp: String::new(),
            };
            store
                .progress("owner", "us-east-1", "progress", "", None, &[phase_event])
                .unwrap();
            assert_eq!(
                store.get("owner", "us-east-1", "progress").unwrap().status,
                phase
            );
            drop(store);
            assert_eq!(
                reopen()
                    .get("owner", "us-east-1", "progress")
                    .unwrap()
                    .status,
                failure
            );
        }
        drop(sql);
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn durable_ownership_restart_isolation_claim_archive_and_failed_commit() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.kiro/localcloud-tmp/cfn-durable-tests")
            .join(uuid::Uuid::new_v4().to_string());
        let db = StateDb::open(root.join("state.sqlite3")).unwrap();
        let reopen = || CfnStore::with_cipher(&db, StateCipher::with_key(&[31; 32])).unwrap();
        let store = reopen();
        let stack = Stack {
            revision: 0,
            last_stable: None,
            termination_protection: false,
            stack_policy: None,
            links: Default::default(),
            request_tokens: Default::default(),
            current_token: None,
            rollback_token: None,
            role_arn: None,
            stack_id: "arn:stack:original".into(),
            stack_name: "orders".into(),
            status: crate::model::StackStatus::CreateComplete,
            template_body: "private-template-NoEcho-token".into(),
            parameters: [("Password".into(), "secret-password".into())].into(),
            ssm_keys: Default::default(),
            resources: vec![crate::model::StackResource {
                rollback: None,
                logical_id: "Queue".into(),
                physical_id: "queue-url".into(),
                resource_type: "AWS::SQS::Queue".into(),
                status: "CREATE_COMPLETE".into(),
                attributes: [("Arn".into(), "queue-arn".into())].into(),
                pending_cleanup: vec![crate::model::ReplacementCleanup {
                    physical_id: "old-resource".into(),
                    properties: serde_json::json!({"secret":"value"}),
                }],
                lifecycle: None,
            }],
            outputs: vec![crate::model::Output {
                key: "Queue".into(),
                value: "queue-url".into(),
                export_name: Some("OrdersQueue".into()),
            }],
            events: vec![crate::model::StackEvent {
                client_request_token: None,
                event_id: "event".into(),
                logical_id: "Queue".into(),
                resource_type: "AWS::SQS::Queue".into(),
                status: "CREATE_COMPLETE".into(),
                reason: None,
                timestamp: "2026-10-06T00:00:00Z".into(),
            }],
            tags: vec![("application".into(), "orders".into())],
            creation_time: "2026-10-06T00:00:00Z".into(),
            last_updated_time: None,
            disable_rollback: false,
        };
        store.put("owner", "us-east-1", stack.clone()).unwrap();
        let mut other = stack.clone();
        other.stack_id = "arn:stack:other".into();
        store.put("owner", "us-west-2", other).unwrap();
        let sql = db.connection().unwrap();
        let ciphertext: Vec<u8> = sql
            .query_row(
                "SELECT payload FROM cfn_metadata_v1 WHERE scope_key='owner:us-west-2:orders'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let change = ChangeSet {
            execution: Default::default(),
            validated_role_arn: None,
            id: "change-id".into(),
            name: "update".into(),
            stack_name: "billing".into(),
            stack_id: "arn:stack:billing".into(),
            change_type: "UPDATE".into(),
            status: "CREATE_COMPLETE".into(),
            reason: None,
            executed: false,
            creation_time: None,
            request: Query {
                documents: Default::default(),
                resolved_ssm: Default::default(),
                params: [("TemplateBody".into(), "private-change-template".into())].into(),
            },
            changes: vec![ChangeSetChange {
                logical_id: "Queue".into(),
                resource_type: "AWS::SQS::Queue".into(),
                action: "Modify".into(),
                physical_id: Some("queue-url".into()),
            }],
        };
        store
            .insert_change_set("owner", "us-east-1", change.clone())
            .unwrap();
        let mut admission = change.clone();
        admission.id = "admission-id".into();
        admission.name = "admission".into();
        admission.stack_name = "orders".into();
        admission.stack_id = stack.stack_id.clone();
        store
            .insert_change_set("owner", "us-east-1", admission.clone())
            .unwrap();
        let mut progress = stack.clone();
        progress.status = crate::model::StackStatus::UpdateInProgress;
        sql.execute_batch("CREATE TRIGGER cfn_reject_claim BEFORE UPDATE ON cfn_metadata_v1 WHEN NEW.kind='change' BEGIN SELECT RAISE(ABORT,'forced failure'); END;").unwrap();
        assert!(store
            .admit("owner", "us-east-1", progress.clone(), Some(&admission))
            .is_err());
        assert_eq!(
            store.get("owner", "us-east-1", "orders").unwrap().status,
            crate::model::StackStatus::CreateComplete
        );
        assert!(
            !store
                .find_change_set("owner", "us-east-1", "orders", "admission")
                .unwrap()
                .executed
        );
        let restored = reopen();
        assert_eq!(
            restored.get("owner", "us-east-1", "orders").unwrap().status,
            crate::model::StackStatus::CreateComplete
        );
        assert!(
            !restored
                .find_change_set("owner", "us-east-1", "orders", "admission")
                .unwrap()
                .executed
        );
        drop(restored);
        sql.execute_batch("DROP TRIGGER cfn_reject_claim;").unwrap();
        store
            .admit("owner", "us-east-1", progress, Some(&admission))
            .unwrap();
        drop(store);
        let store = reopen();
        let interrupted = store.get("owner", "us-east-1", "orders").unwrap();
        assert_eq!(interrupted.status, crate::model::StackStatus::UpdateFailed);
        assert_eq!(interrupted.resources[0].physical_id, "queue-url");
        assert!(interrupted
            .events
            .last()
            .unwrap()
            .reason
            .as_ref()
            .unwrap()
            .contains("only recorded resource ownership"));
        assert!(
            store
                .find_change_set("owner", "us-east-1", "orders", "admission")
                .unwrap()
                .executed
        );
        store.put("owner", "us-east-1", stack.clone()).unwrap();
        drop(store);
        assert!(CfnStore::with_cipher(&db, StateCipher::with_key(&[32; 32])).is_err());
        let store = reopen();
        let restored = store.find("owner", "us-east-1", "orders").unwrap();
        let mut expected = stack.clone();
        expected.revision = 1;
        assert_eq!(
            serde_json::to_value(&restored).unwrap(),
            serde_json::to_value(&expected).unwrap()
        );
        assert!(store.find("other", "us-east-1", "orders").is_none());
        assert!(store.find("owner", "eu-west-1", "orders").is_none());
        assert_eq!(
            store
                .find_change_set("owner", "us-east-1", "billing", "change-id")
                .unwrap()
                .changes[0]
                .action,
            "Modify"
        );
        sql.execute_batch("CREATE TRIGGER cfn_reject_update BEFORE UPDATE ON cfn_metadata_v1 BEGIN SELECT RAISE(ABORT,'forced failure'); END;").unwrap();
        let mut updated = stack.clone();
        updated.template_body = "changed".into();
        assert_eq!(
            store.put("owner", "us-east-1", updated).unwrap_err(),
            CfnError::Internal
        );
        assert_eq!(
            store
                .get("owner", "us-east-1", "orders")
                .unwrap()
                .template_body,
            stack.template_body
        );
        sql.execute_batch("DROP TRIGGER cfn_reject_update; CREATE TRIGGER cfn_reject_archive BEFORE INSERT ON cfn_metadata_v1 WHEN NEW.kind='deleted' BEGIN SELECT RAISE(ABORT,'forced failure'); END;").unwrap();
        assert!(store.archive("owner", "us-east-1", stack.clone()).is_err());
        assert!(store.get("owner", "us-east-1", "orders").is_some());
        assert!(reopen().get("owner", "us-east-1", "orders").is_some());
        assert!(reopen()
            .find_change_set("owner", "us-east-1", "orders", "admission")
            .is_some());
        sql.execute_batch("DROP TRIGGER cfn_reject_archive;")
            .unwrap();
        let mut deleted = stack.clone();
        deleted.status = crate::model::StackStatus::DeleteComplete;
        store
            .archive("owner", "us-east-1", deleted.clone())
            .unwrap();
        drop(store);
        let store = reopen();
        assert!(store.get("owner", "us-east-1", "orders").is_none());
        assert_eq!(
            store
                .find("owner", "us-east-1", &stack.stack_id)
                .unwrap()
                .status,
            crate::model::StackStatus::DeleteComplete
        );
        assert!(store
            .find_change_set("owner", "us-east-1", "orders", "admission")
            .is_none());
        let unchanged: Vec<u8> = sql
            .query_row(
                "SELECT payload FROM cfn_metadata_v1 WHERE scope_key='owner:us-west-2:orders'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            ciphertext, unchanged,
            "unrelated rows must not be rewritten"
        );
        let all_payloads: Vec<Vec<u8>> = sql
            .prepare("SELECT payload FROM cfn_metadata_v1")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for payload in all_payloads {
            assert!(!payload.windows(15).any(|part| part == b"secret-password"));
        }
        // A real older archive has its authenticated timestamp preserved through restart.
        let expired_at = now() - RETENTION_SECONDS - 1;
        store
            .persistence
            .as_ref()
            .unwrap()
            .archive(
                "owner:us-east-1:orders",
                "owner:us-east-1:arn:stack:original",
                &deleted,
                expired_at,
                &[],
            )
            .unwrap();
        drop(store);
        assert!(reopen()
            .find("owner", "us-east-1", &stack.stack_id)
            .is_none());
        assert_eq!(
            sql.query_row(
                "SELECT COUNT(*) FROM cfn_metadata_v1 WHERE kind='deleted'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        drop(sql);
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn deleted_history_is_scoped_expires_and_does_not_occupy_the_name() {
        let store = CfnStore::new();
        let mut stack = Stack {
            revision: 0,
            last_stable: None,
            termination_protection: false,
            stack_policy: None,
            links: Default::default(),
            request_tokens: Default::default(),
            current_token: None,
            rollback_token: None,
            role_arn: None,
            stack_id: "arn:stack:old".into(),
            stack_name: "stack".into(),
            status: crate::model::StackStatus::DeleteComplete,
            template_body: "{\"Resources\":{}}".into(),
            parameters: Default::default(),
            ssm_keys: Default::default(),
            resources: Vec::new(),
            outputs: Vec::new(),
            events: Vec::new(),
            tags: Vec::new(),
            creation_time: String::new(),
            last_updated_time: None,
            disable_rollback: false,
        };
        store.archive("account", "region", stack.clone()).unwrap();
        assert!(store.find("account", "region", "stack").is_none());
        assert!(store.find("other", "region", "arn:stack:old").is_none());
        assert!(store.find("account", "other", "arn:stack:old").is_none());
        assert!(store.find("account", "region", "arn:stack:old").is_some());
        stack.stack_id = "arn:stack:new".into();
        stack.status = crate::model::StackStatus::CreateComplete;
        store.put("account", "region", stack).unwrap();
        assert_eq!(
            store.find("account", "region", "stack").unwrap().stack_id,
            "arn:stack:new"
        );
        assert_eq!(store.list_with_deleted("account", "region").len(), 2);
        store
            .deleted
            .get_mut(&CfnStore::key("account", "region", "arn:stack:old"))
            .unwrap()
            .0 = now() - 91 * 24 * 60 * 60;
        assert!(store.find("account", "region", "arn:stack:old").is_none());
        assert_eq!(store.list_with_deleted("account", "region").len(), 1);
    }

    #[test]
    fn change_set_is_claimed_once_under_contention() {
        let store = CfnStore::new();
        let change = ChangeSet {
            execution: Default::default(),
            validated_role_arn: None,
            id: "id".into(),
            name: "change".into(),
            stack_name: "stack".into(),
            stack_id: "stack-id".into(),
            change_type: "CREATE".into(),
            status: "CREATE_COMPLETE".into(),
            reason: None,
            executed: false,
            creation_time: None,
            request: Query {
                documents: Default::default(),
                resolved_ssm: Default::default(),
                params: Default::default(),
            },
            changes: Vec::new(),
        };
        assert!(store
            .insert_change_set("account", "region", change.clone())
            .unwrap());
        let stack = Stack {
            revision: 0,
            last_stable: None,
            termination_protection: false,
            stack_policy: None,
            links: Default::default(),
            request_tokens: Default::default(),
            current_token: None,
            rollback_token: None,
            role_arn: None,
            stack_id: "stack-id".into(),
            stack_name: "stack".into(),
            status: StackStatus::CreateInProgress,
            template_body: String::new(),
            parameters: Default::default(),
            ssm_keys: Default::default(),
            resources: Vec::new(),
            outputs: Vec::new(),
            events: Vec::new(),
            tags: Vec::new(),
            creation_time: String::new(),
            last_updated_time: None,
            disable_rollback: false,
        };
        let workers = (0..8)
            .map(|_| {
                let store = store.clone();
                let change = change.clone();
                let stack = stack.clone();
                std::thread::spawn(move || {
                    store
                        .admit("account", "region", stack, Some(&change))
                        .is_ok()
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .filter(|claimed| *claimed)
                .count(),
            1
        );
        assert!(store
            .find_change_set("other-account", "region", "stack", "change")
            .is_none());
    }
}
