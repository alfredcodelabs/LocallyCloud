//! Control-plane ownership of the private Gen 3 backend for each environment.

use std::future::Future;
use std::num::NonZeroU16;
use std::sync::Arc;

use http::{Method, StatusCode};
use locallycloud_core::integration::arn::Arn;
use rusqlite::Transaction;
use serde_json::{json, Value};
use uuid::Uuid;

use super::backend_runtime::{
    BackendConnection, BackendFailure, BackendRuntime, MigrationError, MigrationFailure,
    MigrationProgress,
};
use super::model::{AppBackend, DefaultEnvironment, Document, Permissions};
use super::storage::{BackendRecord, Store};
use super::{create_app_rows, model, update_app_web, Error, Handler, Page, Target, SERVICE};
use crate::deployment::gen3_backend_domain;

const DEFAULT_MIGRATIONS_DIRECTORY: &str = "migrations";
const PRODUCTION_BRANCH: &str = "production";
const UPLOADED_BRANCH: &str = "source-upload";
const BRANCH_SEPARATOR: &str = "/branch/";
const MAX_BRANCH_NAME: usize = 128;
const MAX_KEY_ID: usize = 64;
const CLEANUP_BATCH: usize = 32;
// Local bound on one backend activation; each member uses a private PostgreSQL volume.
const MAX_BACKEND_ENVIRONMENTS: usize = 32;

pub(super) const LOCAL_PUBLISHABLE_KEY: &str = "hpk_v1.local";
pub(super) const MAX_PROVISION_JOBS: usize = 4;

pub(super) fn publishable_key(id: Uuid) -> String {
    format!("hpk_v1.{}", id.simple())
}

#[derive(Clone, Copy)]
enum KeyStatus {
    Active,
    Inactive,
}

impl KeyStatus {
    fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "ACTIVE" => Ok(Self::Active),
            "INACTIVE" => Ok(Self::Inactive),
            _ => Err(Error::validation("Status must be ACTIVE or INACTIVE")),
        }
    }

    fn wire(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Inactive => "INACTIVE",
        }
    }
}

pub(super) enum Read {
    Branch(String),
    Branches(Page),
    Key {
        branch: String,
        id: String,
    },
    Keys {
        branch: String,
        active: bool,
        page: Page,
    },
}

impl Read {
    pub(super) fn action(&self) -> &'static str {
        match self {
            Self::Branch(_) => "amplifygen3:GetBranch",
            Self::Branches(_) => "amplifygen3:ListBranches",
            Self::Key { .. } => "amplifygen3:GetApiKey",
            Self::Keys { .. } => "amplifygen3:ListApiKeys",
        }
    }

    pub(super) fn resource(&self, target: &Target) -> String {
        match self {
            Self::Branches(_) => target.arn(),
            Self::Branch(branch) | Self::Key { branch, .. } | Self::Keys { branch, .. } => {
                branch_arn(target, branch)
            }
        }
    }
}

fn branch_arn(target: &Target, branch: &str) -> String {
    format!("{}{BRANCH_SEPARATOR}{branch}", target.arn())
}

fn branch_name(value: &str) -> Result<String, Error> {
    if !(1..=MAX_BRANCH_NAME).contains(&value.len())
        || !value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        || value.starts_with('-')
        || value.ends_with('-')
    {
        return Err(Error::validation("Invalid BranchName"));
    }
    Ok(value.into())
}

fn key_id(value: &str) -> Result<String, Error> {
    let decoded = percent_encoding::percent_decode_str(value)
        .decode_utf8()
        .map_err(|_| Error::validation("Invalid ApiKeyId encoding"))?;
    if (1..=MAX_KEY_ID).contains(&decoded.chars().count()) {
        Ok(decoded.into_owned())
    } else {
        Err(Error::validation("Invalid ApiKeyId"))
    }
}

fn parse_branch_arn(value: &str, target: &mut Target) -> Result<String, Error> {
    let invalid = || Error::validation("Invalid BranchArn");
    let arn = Arn::parse(value).map_err(|_| invalid())?;
    if arn.service != SERVICE || !arn.has_valid_account() {
        return Err(invalid());
    }
    if arn.account_id != target.account || arn.region != target.region {
        return Err(Error::NotFound);
    }
    let mut parts = arn.resource.split('/');
    match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (
            Some("app"),
            Some(app),
            Some("environment"),
            Some(environment),
            Some("branch"),
            Some(branch),
            None,
        ) => {
            model::name(app, "AppName")?;
            model::name(environment, "EnvironmentName")?;
            target.app = app.into();
            target.environment = environment.into();
            branch_name(branch)
        }
        _ => Err(invalid()),
    }
}

pub(super) fn branch_route(
    method: &Method,
    rest: &[&str],
    query: Option<&str>,
) -> Result<Read, Error> {
    match (method, rest) {
        (&Method::GET, []) => Ok(Read::Branches(Page::parse(query)?)),
        (&Method::GET, [branch]) => {
            let branch = percent_encoding::percent_decode_str(branch)
                .decode_utf8()
                .map_err(|_| Error::validation("Invalid BranchName encoding"))?;
            Ok(Read::Branch(branch_name(&branch)?))
        }
        _ => Err(super::unknown_operation()),
    }
}

pub(super) fn key_route(
    method: &Method,
    rest: &[&str],
    query: Option<&str>,
    target: &mut Target,
) -> Result<Read, Error> {
    let (&Method::GET, [] | [_]) = (method, rest) else {
        return Err(super::unknown_operation());
    };
    let mut branch = None;
    let mut status = None;
    let mut page_args = Vec::new();
    for (key, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "branchArn" if branch.is_none() => branch = Some(parse_branch_arn(&value, target)?),
            "status" if rest.is_empty() && status.is_none() => {
                status = Some(KeyStatus::parse(&value)?);
            }
            "maxResults" | "nextToken" if rest.is_empty() => page_args.push((key, value)),
            _ => return Err(Error::validation("Invalid API key query parameters")),
        }
    }
    let branch = branch.ok_or_else(|| Error::validation("BranchArn is required"))?;
    if let [id] = rest {
        return Ok(Read::Key {
            branch,
            id: key_id(id)?,
        });
    }
    Ok(Read::Keys {
        branch,
        active: !matches!(status, Some(KeyStatus::Inactive)),
        page: Page::from_parameters(page_args)?,
    })
}

fn branch_for(environment: &Value) -> &'static str {
    if environment["Type"] == "PRODUCTION" {
        PRODUCTION_BRANCH
    } else {
        UPLOADED_BRANCH
    }
}

fn check_single_page(page: &Page) -> Result<(), Error> {
    if page.next.is_some() {
        return Err(Error::validation("Invalid nextToken"));
    }
    Ok(())
}

pub(super) fn backend_origin(port: NonZeroU16, id: Uuid) -> String {
    format!("https://{}", gen3_backend_domain(port, id))
}

impl Read {
    fn dispatch(
        self,
        store: &Store,
        db: &Transaction<'_>,
        target: &Target,
        port: Option<NonZeroU16>,
    ) -> Result<Value, Error> {
        let environment = store.get(db, target)?;
        let branch = branch_for(&environment);
        let record = store.backend(db, target)?;
        match self {
            Self::Branches(page) => {
                check_single_page(&page)?;
                let branches: Vec<_> = record
                    .map(|record| branch_summary(target, branch, record))
                    .into_iter()
                    .collect();
                Ok(json!({"Branches": branches}))
            }
            Self::Branch(requested) => {
                let record = branch_record(record, branch, &requested)?;
                let port = port.ok_or_else(|| {
                    Error::Unsupported("Gen 3 backend access requires automatic local TLS".into())
                })?;
                Ok(json!({
                    "AppName": target.app,
                    "EnvironmentName": target.environment,
                    "BranchName": branch,
                    "BranchArn": branch_arn(target, branch),
                    "CreatedAt": record.created_at,
                    "Backend": {"Url": backend_origin(port, record.id), "Status": "READY"}
                }))
            }
            Self::Key {
                branch: requested,
                id,
            } => {
                let record = branch_record(record, branch, &requested)?;
                if id != record.id.simple().to_string() {
                    return Err(Error::NotFound);
                }
                let mut key = key_summary(record);
                key["ApiKey"] = json!(publishable_key(record.id));
                Ok(key)
            }
            Self::Keys {
                branch: requested,
                active,
                page,
            } => {
                check_single_page(&page)?;
                let record = branch_record(record, branch, &requested)?;
                let keys: Vec<_> = active.then(|| key_summary(record)).into_iter().collect();
                Ok(json!({"ApiKeys": keys}))
            }
        }
    }
}

fn branch_record(
    record: Option<BackendRecord>,
    expected: &str,
    requested: &str,
) -> Result<BackendRecord, Error> {
    record
        .filter(|_| expected == requested)
        .ok_or(Error::NotFound)
}

fn branch_summary(target: &Target, branch: &str, record: BackendRecord) -> Value {
    json!({"BranchName": branch, "BranchArn": branch_arn(target, branch), "CreatedAt": record.created_at})
}

fn key_summary(record: BackendRecord) -> Value {
    json!({
        "ApiKeyId": record.id.simple().to_string(),
        "Status": KeyStatus::Active.wire(),
        "CreatedAt": record.created_at,
        "UpdatedAt": record.created_at,
    })
}

fn backend_metadata(config: &AppBackend, previous: Option<&Value>) -> Value {
    let migrations_directory = match config.migrations_directory.as_deref() {
        Some("") => DEFAULT_MIGRATIONS_DIRECTORY,
        Some(directory) => directory,
        None => previous
            .and_then(|metadata| metadata.get("MigrationsDirectory"))
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_MIGRATIONS_DIRECTORY),
    };
    json!({"MigrationsDirectory": migrations_directory, "Status": "READY"})
}

pub(super) struct DeploymentBackend {
    id: Uuid,
    pub(super) migrations_directory: String,
}

impl DeploymentBackend {
    pub(super) fn same_generation(before: Option<&Self>, after: Option<&Self>) -> bool {
        before.map(|backend| backend.id) == after.map(|backend| backend.id)
    }

    pub(super) fn load(
        store: &Store,
        db: &Transaction<'_>,
        target: &Target,
    ) -> Result<Option<Self>, Error> {
        let Some(backend) = store.backend(db, target)? else {
            return Ok(None);
        };
        let app = store.get(db, &target.app())?;
        let migrations_directory = app
            .pointer("/Backend/MigrationsDirectory")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_MIGRATIONS_DIRECTORY)
            .to_owned();
        Ok(Some(Self {
            id: backend.id,
            migrations_directory,
        }))
    }

    pub(super) fn branch_metadata(
        &self,
        port: NonZeroU16,
        target: &Target,
        environment: &Value,
    ) -> Value {
        let branch = branch_for(environment);
        json!({
            "BranchName": branch,
            "BranchArn": branch_arn(target, branch),
            "Backend": {
                "Url": backend_origin(port, self.id),
                "PublishableKeyId": self.id.simple().to_string()
            }
        })
    }

    pub(super) async fn apply_migrations(
        &self,
        runtime: Option<&Arc<BackendRuntime>>,
        files: Vec<(String, String)>,
    ) -> Result<MigrationProgress, MigrationError> {
        runtime
            .ok_or(MigrationFailure::Backend(BackendFailure::Unavailable))?
            .apply_migrations(self.id, files)
            .await
    }
}

fn require_generation(value: &Value, previous: &Value) -> Result<(), Error> {
    if value.get("CreatedAt") != previous.get("CreatedAt")
        || value.get("UpdatedAt") != previous.get("UpdatedAt")
        || value.get("Backend") != previous.get("Backend")
    {
        return Err(Error::Conflict(
            "Resource changed while configuring its backend",
        ));
    }
    Ok(())
}

enum EnvironmentPreparation {
    Frontend(Value),
    Backend { app: Value, generation: Uuid },
}

fn enable_environment(
    store: &Store,
    db: &Transaction<'_>,
    target: &Target,
    mut environment: Value,
    id: Uuid,
) -> Result<(), Error> {
    environment["Backend"] = json!({});
    store.update(db, target, &environment)?;
    store.publish_backend(db, target, id, crate::timestamp())
}

impl Handler {
    fn backend_runtime(&self) -> Result<&Arc<BackendRuntime>, Error> {
        self.gen3_backend
            .as_ref()
            .ok_or_else(|| Error::Unsupported("Local Gen 3 backend runtime is unavailable".into()))
    }

    async fn recover_backend_cleanup(&self) -> Result<(), Error> {
        self.backend_recovery
            .get_or_try_init(|| async {
                if self.gen3_backend.is_none() {
                    return Ok(());
                }
                let mut cursor = String::new();
                loop {
                    let after = cursor.clone();
                    let ids = self
                        .store
                        .run(false, move |store, db| {
                            store.pending_backend_cleanup(db, &after, CLEANUP_BATCH)
                        })
                        .await?;
                    let Some(last) = ids.last() else {
                        return Ok(());
                    };
                    cursor = last.simple().to_string();
                    clean_backends(&self.store, self.gen3_backend.as_ref(), &ids).await;
                }
            })
            .await
            .map(|_| ())
    }

    async fn provision_backends<T: Send + 'static>(
        &self,
        ids: Vec<Uuid>,
        commit: impl FnOnce(&Store, &Transaction<'_>) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let runtime = self.backend_runtime()?.clone();
        let port = self.hosting.port.ok_or_else(|| {
            Error::Unsupported("Gen 3 backend access requires automatic local TLS".into())
        })?;
        let permit = self
            .backend_provisioning
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::BackendBusy)?;
        self.recover_backend_cleanup().await?;
        let store = self.store.clone();
        complete_mutation(async move {
            let _permit = permit;
            let staged = ids.clone();
            store
                .run(true, move |store, db| store.stage_backends(db, &staged))
                .await?;
            for &id in &ids {
                if let Err(failure) = runtime.provision(id, &backend_origin(port, id)).await {
                    clean_backends(&store, Some(&runtime), &ids).await;
                    return Err(provisioning_error(failure));
                }
            }
            let result = store.run(true, commit).await;
            if result.is_err() {
                clean_backends(&store, Some(&runtime), &ids).await;
            }
            result
        })
        .await
    }

    pub(super) async fn create_backend_app(
        &self,
        target: Target,
        defaults: [DefaultEnvironment; 2],
        build: Document,
        config: AppBackend,
    ) -> Result<Value, Error> {
        let owner = target.clone();
        self.store
            .run(false, move |store, db| match store.get(db, &owner) {
                Err(Error::NotFound) => Ok(()),
                Ok(_) => Err(Error::Conflict("Resource already exists")),
                Err(error) => Err(error),
            })
            .await?;
        let ids = [Uuid::new_v4(), Uuid::new_v4()];
        self.provision_backends(ids.to_vec(), move |store, db| {
            let app_backend = backend_metadata(&config, None);
            let response =
                create_app_rows(store, db, &target, &defaults, build, Some(app_backend))?;
            for (default, id) in defaults.iter().zip(ids) {
                let name = default
                    .environment_type
                    .default_name()
                    .ok_or(Error::Internal)?;
                let scope = target.environment(name);
                enable_environment(store, db, &scope, store.get(db, &scope)?, id)?;
            }
            Ok(response)
        })
        .await
    }

    pub(super) async fn configure_backend(
        &self,
        target: Target,
        patch: Document,
        config: AppBackend,
    ) -> Result<Value, Error> {
        let owner = target.clone();
        let prepared = self
            .store
            .run(true, {
                let patch = patch.clone();
                let config = config.clone();
                move |store, db| {
                    let mut app = store.get(db, &owner)?;
                    if app.get("Backend").is_some() {
                        app["Backend"] = backend_metadata(&config, app.get("Backend"));
                        update_app_web(&mut app, patch)?;
                        app["UpdatedAt"] = json!(crate::timestamp());
                        store.update(db, &owner, &app)?;
                        return Ok(None);
                    }
                    let environments = store.environments(db, &owner, MAX_BACKEND_ENVIRONMENTS)?;
                    Ok(Some((app, environments)))
                }
            })
            .await?;
        let Some((app, environments)) = prepared else {
            return Ok(json!({}));
        };
        let ids: Vec<_> = environments.iter().map(|_| Uuid::new_v4()).collect();
        self.provision_backends(ids.clone(), move |store, db| {
            let mut current = store.get(db, &target)?;
            require_generation(&current, &app)?;
            let actual = store.environments(db, &target, MAX_BACKEND_ENVIRONMENTS)?;
            if actual.len() != environments.len()
                || actual.iter().zip(&environments).any(
                    |((scope, environment), (previous_scope, previous))| {
                        scope.environment != previous_scope.environment
                            || environment.get("CreatedAt") != previous.get("CreatedAt")
                    },
                )
            {
                return Err(Error::Conflict(
                    "Environments changed while configuring the app backend",
                ));
            }
            for ((scope, environment), id) in actual.into_iter().zip(ids) {
                enable_environment(store, db, &scope, environment, id)?;
            }
            current["Backend"] = backend_metadata(&config, None);
            update_app_web(&mut current, patch)?;
            current["UpdatedAt"] = json!(crate::timestamp());
            store.update(db, &target, &current)?;
            Ok(json!({}))
        })
        .await
    }

    pub(super) async fn create_environment(
        &self,
        target: Target,
        permissions: Permissions,
        requested_backend: bool,
    ) -> Result<Value, Error> {
        let owner = target.app();
        let scope = target.clone();
        let frontend_permissions = permissions.clone();
        let prepared = self
            .store
            .run(true, move |store, db| {
                let app = store.get(db, &owner)?;
                if app.get("Backend").is_some() {
                    if store
                        .environments(db, &owner, MAX_BACKEND_ENVIRONMENTS)?
                        .len()
                        >= MAX_BACKEND_ENVIRONMENTS
                    {
                        return Err(Error::Unsupported(
                            "Local backend environment limit exceeded".into(),
                        ));
                    }
                    match store.get(db, &scope) {
                        Err(Error::NotFound) => {
                            let generation = store
                                .backend(db, &owner.environment(PRODUCTION_BRANCH))?
                                .ok_or(Error::Internal)?
                                .id;
                            Ok(EnvironmentPreparation::Backend { app, generation })
                        }
                        Ok(_) => Err(Error::Conflict("Resource already exists")),
                        Err(error) => Err(error),
                    }
                } else if requested_backend {
                    Err(Error::validation(
                        "Environment backend settings require an app backend",
                    ))
                } else {
                    let environment =
                        scope.new_environment(model::EnvironmentType::Custom, frontend_permissions);
                    store.create(db, &scope, &environment)?;
                    Ok(EnvironmentPreparation::Frontend(
                        json!({"EnvironmentArn": scope.arn()}),
                    ))
                }
            })
            .await?;
        let (app, generation) = match prepared {
            EnvironmentPreparation::Frontend(response) => return Ok(response),
            EnvironmentPreparation::Backend { app, generation } => (app, generation),
        };
        let id = Uuid::new_v4();
        self.provision_backends(vec![id], move |store, db| {
            let current = store.get(db, &target.app())?;
            require_generation(&current, &app)?;
            if !store
                .backend(db, &target.environment(PRODUCTION_BRANCH))?
                .is_some_and(|record| record.id == generation)
            {
                return Err(Error::Conflict(
                    "App backend changed while creating the environment",
                ));
            }
            if store
                .environments(db, &target.app(), MAX_BACKEND_ENVIRONMENTS)?
                .len()
                >= MAX_BACKEND_ENVIRONMENTS
            {
                return Err(Error::Unsupported(
                    "Local backend environment limit exceeded".into(),
                ));
            }
            let mut environment =
                target.new_environment(model::EnvironmentType::Custom, permissions);
            environment["Backend"] = json!({});
            store.create(db, &target, &environment)?;
            store.publish_backend(db, &target, id, crate::timestamp())?;
            Ok(json!({"EnvironmentArn": target.arn()}))
        })
        .await
    }

    pub(super) async fn delete_with_backend(
        &self,
        target: Target,
        backend_only: bool,
    ) -> Result<Value, Error> {
        self.recover_backend_cleanup().await?;
        let store = self.store.clone();
        let runtime = self.gen3_backend.clone();
        complete_mutation(async move {
            let ids = store
                .run(true, move |store, db| {
                    let mut resource = store.get(db, &target)?;
                    let ids = store.backend_ids(db, &target)?;
                    if backend_only {
                        if resource.get("Backend").is_none() {
                            return Err(Error::NotFound);
                        }
                        clear_backend(&mut resource)?;
                        store.update(db, &target, &resource)?;
                        for (scope, mut environment) in
                            store.environments(db, &target, MAX_BACKEND_ENVIRONMENTS)?
                        {
                            clear_backend(&mut environment)?;
                            store.update(db, &scope, &environment)?;
                        }
                        store.delete_backend_members(db, &target)?;
                    } else {
                        if !target.environment.is_empty() && resource["Type"] != "CUSTOM" {
                            return Err(Error::Conflict("Default environments cannot be deleted"));
                        }
                        store.delete(db, &target)?;
                    }
                    Ok(ids)
                })
                .await?;
            clean_backends(&store, runtime.as_ref(), &ids).await;
            Ok(json!({}))
        })
        .await
    }

    pub(super) async fn read_backend(&self, command: Read, target: Target) -> Result<Value, Error> {
        let port = self.hosting.port;
        self.store
            .run(false, move |store, db| {
                command.dispatch(store, db, &target, port)
            })
            .await
    }

    pub(super) fn backend_request_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, StatusCode> {
        self.backend_runtime()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .admit()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    pub(super) async fn backend_connection(
        &self,
        id: Uuid,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<BackendConnection, StatusCode> {
        self.recover_backend_cleanup()
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        self.check_backend_membership(id).await?;
        let stream = self
            .backend_runtime()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .connect(id, permit)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        self.check_backend_membership(id).await?;
        Ok(stream)
    }

    pub(super) async fn check_backend_membership(&self, id: Uuid) -> Result<(), StatusCode> {
        let member = self
            .store
            .run(false, move |store, db| store.backend_exists(db, id))
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if member {
            Ok(())
        } else {
            Err(StatusCode::NOT_FOUND)
        }
    }
}

async fn complete_mutation<T: Send + 'static>(
    work: impl Future<Output = Result<T, Error>> + Send + 'static,
) -> Result<T, Error> {
    // The worker owns both the durable journal and the runtime effects through cancellation.
    tokio::spawn(work).await.map_err(|_| Error::Internal)?
}

fn provisioning_error(failure: BackendFailure) -> Error {
    match failure {
        BackendFailure::Unavailable | BackendFailure::Pack => {
            Error::Unsupported(failure.message().into())
        }
        BackendFailure::Busy => Error::BackendBusy,
        BackendFailure::Missing
        | BackendFailure::InvalidOrigin
        | BackendFailure::Storage
        | BackendFailure::Startup
        | BackendFailure::Cleanup => {
            tracing::warn!(
                service = SERVICE,
                cause_code = "backend_provision_failed",
                reason = failure.message(),
                "Could not provision local backend"
            );
            Error::Internal
        }
    }
}

async fn clean_backends(store: &Arc<Store>, runtime: Option<&Arc<BackendRuntime>>, ids: &[Uuid]) {
    let Some(runtime) = runtime else {
        return;
    };
    for id in ids.iter().copied() {
        if runtime.delete(id).await.is_err()
            || store
                .run(true, move |store, db| store.finish_backend_cleanup(db, id))
                .await
                .is_err()
        {
            tracing::warn!(
                service = SERVICE,
                cause_code = "backend_cleanup_pending",
                "Deferred local backend cleanup"
            );
        }
    }
}

fn clear_backend(value: &mut Value) -> Result<(), Error> {
    value
        .as_object_mut()
        .ok_or(Error::Internal)?
        .remove("Backend");
    value["UpdatedAt"] = json!(crate::timestamp());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn cancelled_request_keeps_backend_mutation_worker_alive() {
        let (started, wait_started) = oneshot::channel();
        let (release, wait_release) = oneshot::channel();
        let (committed, wait_committed) = oneshot::channel();
        let request = tokio::spawn(complete_mutation(async move {
            started.send(()).unwrap();
            wait_release.await.unwrap();
            committed.send(()).unwrap();
            Ok(())
        }));
        wait_started.await.unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        wait_committed.await.unwrap();
    }

    #[test]
    fn same_backend_settings_do_not_hide_a_delete_and_recreate() {
        let before = json!({
            "CreatedAt": 100.0,
            "UpdatedAt": 101.0,
            "Backend": {"Status":"READY", "MigrationsDirectory":"migrations"}
        });
        let mut replaced = before.clone();
        replaced["UpdatedAt"] = json!(102.0);
        assert!(matches!(
            require_generation(&replaced, &before),
            Err(Error::Conflict(_))
        ));
    }
}
