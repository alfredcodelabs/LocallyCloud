//! Gen 3 prebuilt deployments, source reservations and public HTTPS reads.
mod artifact;
mod manifest;
mod migrations;
mod source;
mod ssr;

pub use ssr::SsrRuntime;

use std::num::NonZeroU16;

use axum::{
    body::Body,
    response::{IntoResponse, Response},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::{Method, Request, StatusCode};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{
    backend::DeploymentBackend, document, model, Error, Handler, Page, ServiceRequest, Store,
    Target, SERVICE,
};
use crate::{
    archive::Archive,
    deployment::{gen3_domain, mint_token, upload_body, upload_token_hash, AssetRequest},
    PublicOrigin,
};

const DEPLOYMENT_ID_LENGTH: usize = 10;
const MAX_SOURCE_ID: usize = 128;
const MAX_DESCRIPTION: usize = 256;
const MAX_TRUSTED_RELEASE_ORIGINS: i64 = 100;
const RECENT_DEPLOYMENT_LOOKUP_LIMIT: i64 = 256;
const SOURCE_TYPE: &str = "PREBUILT_ARTIFACT";
const SUCCEEDED: &str = "SUCCEEDED";
const FAILED: &str = "FAILED";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS amplifygen3_deployments (
    account TEXT NOT NULL, region TEXT NOT NULL, app TEXT NOT NULL, environment TEXT NOT NULL,
    id TEXT NOT NULL, origin TEXT NOT NULL UNIQUE, created REAL NOT NULL, payload BLOB NOT NULL,
    PRIMARY KEY (account,region,app,environment,id),
    FOREIGN KEY (account,region,app,environment) REFERENCES amplifygen3_resources ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS amplifygen3_deployments_created
    ON amplifygen3_deployments(account,region,app,environment,created DESC,id DESC);
CREATE TABLE IF NOT EXISTS amplifygen3_assets (
    origin TEXT NOT NULL REFERENCES amplifygen3_deployments(origin) ON DELETE CASCADE,
    path TEXT NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(origin,path)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS amplifygen3_compute (
    origin TEXT PRIMARY KEY REFERENCES amplifygen3_deployments(origin) ON DELETE CASCADE,
    manifest BLOB NOT NULL, archive BLOB NOT NULL
) WITHOUT ROWID;";

pub(super) fn install_schema(db: &rusqlite::Connection) -> Result<(), Error> {
    db.execute_batch(source::SCHEMA)?;
    db.execute_batch(SCHEMA)?;
    Ok(())
}

pub(super) enum Command {
    Reserve(source::Checksum),
    Source(String),
    DeleteSource(String),
    Create(Create),
    Get(String),
    List(Page),
    Delete(String),
}

impl Command {
    pub(super) fn action(&self) -> &'static str {
        match self {
            Self::Reserve(_) => "amplifygen3:CreateSourceUpload",
            Self::Source(_) => "amplifygen3:GetSourceUpload",
            Self::DeleteSource(_) => "amplifygen3:DeleteSourceUpload",
            Self::Create(_) => "amplifygen3:CreateDeployment",
            Self::Get(_) => "amplifygen3:GetDeployment",
            Self::List(_) => "amplifygen3:ListDeploymentsForEnvironment",
            Self::Delete(_) => "amplifygen3:DeleteDeployment",
        }
    }

    pub(super) fn writes(&self) -> bool {
        matches!(
            self,
            Self::Reserve(_) | Self::DeleteSource(_) | Self::Create(_) | Self::Delete(_)
        )
    }

    pub(super) fn resource(&self, target: &Target) -> String {
        match self {
            Self::Get(id) | Self::Delete(id) => deployment_arn(target, id),
            Self::Reserve(_)
            | Self::Source(_)
            | Self::DeleteSource(_)
            | Self::Create(_)
            | Self::List(_) => target.arn(),
        }
    }
}

pub(super) fn route(
    request: &ServiceRequest,
    segments: &[&str],
    target: &mut Target,
) -> Result<Option<Command>, Error> {
    let operation = match (&request.method, segments) {
        (&Method::POST, ["", "source-uploads"]) => {
            let mut body = document(request)?;
            let mut zip = take_object(&mut body, "ZipUpload")?;
            let checksum = source::Checksum::parse(&model::required_string(&mut zip, "Digest")?)?;
            model::unsupported(&zip, &[])?;
            model::unsupported(&body, &[])?;
            Command::Reserve(checksum)
        }
        (&Method::GET, ["", "source-uploads", id]) => Command::Source(source_id(id)?),
        (&Method::DELETE, ["", "source-uploads", id]) => Command::DeleteSource(source_id(id)?),
        (method, ["", "apps", app, "environments", environment, "deployments", rest @ ..]) => {
            target.app = super::label(app, "AppName")?;
            target.environment = super::label(environment, "EnvironmentName")?;
            match (method, rest) {
                (&Method::POST, []) => Command::Create(Create::parse(document(request)?)?),
                (&Method::GET, []) => Command::List(Page::parse(request.uri.query())?),
                (&Method::GET, [id]) => Command::Get(deployment_id(id)?),
                (&Method::DELETE, [id]) => Command::Delete(deployment_id(id)?),
                _ => return Err(super::unknown_operation()),
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(operation))
}

fn take_object(body: &mut model::Document, field: &str) -> Result<model::Document, Error> {
    match body.remove(field) {
        Some(Value::Object(value)) => Ok(value),
        _ => Err(Error::validation(format!("{field} must be an object"))),
    }
}

fn source_id(value: &str) -> Result<String, Error> {
    if !value.is_empty()
        && value.len() <= MAX_SOURCE_ID
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Ok(value.into());
    }
    Err(Error::validation("Invalid SourceUploadId"))
}

fn deployment_id(value: &str) -> Result<String, Error> {
    if value.len() == DEPLOYMENT_ID_LENGTH
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Ok(value.into());
    }
    Err(Error::validation("Invalid DeploymentId"))
}

pub(super) struct Create {
    upload: String,
    description: Option<String>,
}

impl Create {
    fn parse(mut body: model::Document) -> Result<Self, Error> {
        let mut config = take_object(&mut body, "SourceConfig")?;
        if config.contains_key("GitSource") {
            return Err(Error::Unsupported("GitSource is unsupported".into()));
        }
        let mut source = take_object(&mut config, "ManualUploadSource")?;
        model::unsupported(&config, &[])?;
        let upload = source_id(&model::required_string(&mut source, "SourceUploadId")?)?;
        match model::required_string(&mut source, "SourceType")?.as_str() {
            SOURCE_TYPE => {}
            "SOURCE_CODE" => {
                return Err(Error::Unsupported(
                    "SourceType SOURCE_CODE is unsupported".into(),
                ))
            }
            _ => return Err(Error::validation("Invalid SourceType")),
        }
        model::unsupported(&source, &[])?;
        let description = model::optional_string(&mut body, "Description")?;
        if description
            .as_ref()
            .is_some_and(|text| text.chars().count() > MAX_DESCRIPTION)
        {
            return Err(Error::validation(format!(
                "Description exceeds {MAX_DESCRIPTION} characters"
            )));
        }
        if body.get("PublishableKeyAction").and_then(Value::as_str) == Some("REUSE") {
            body.remove("PublishableKeyAction");
        }
        model::unsupported(&body, &["Tags"])?;
        Ok(Self {
            upload,
            description,
        })
    }
}

fn deployment_arn(target: &Target, id: &str) -> String {
    format!("{}/deployment/{id}", target.arn())
}

fn deployment_context<'a>(target: &'a Target, id: &'a str) -> [&'a str; 7] {
    [
        SERVICE,
        "deployment",
        &target.account,
        &target.region,
        &target.app,
        &target.environment,
        id,
    ]
}

struct Prepared {
    environment_created_at: Value,
    backend: Option<DeploymentBackend>,
    branch: Option<Value>,
    artifact: Result<artifact::Artifact, &'static str>,
    migrations: Option<Result<migrations::FilesToApply, &'static str>>,
    zip: Zeroizing<Vec<u8>>,
}

impl Prepared {
    fn read(
        store: &Store,
        db: &Transaction<'_>,
        target: &Target,
        upload: &str,
        port: NonZeroU16,
    ) -> Result<Self, Error> {
        let environment = store.get(db, target)?;
        let environment_created_at = environment
            .get("CreatedAt")
            .cloned()
            .ok_or(Error::Internal)?;
        let backend = DeploymentBackend::load(store, db, target)?;
        let branch = backend
            .as_ref()
            .map(|backend| backend.branch_metadata(port, target, &environment));
        let zip = source::archive(store, db, target, upload)?;
        let mut migrations = None;
        let artifact = Archive::extract(&zip).and_then(|files| {
            let assets = if backend.is_some() {
                let (assets, inputs) = migrations::split(files);
                migrations = Some(inputs);
                assets
            } else if files
                .keys()
                .any(|path| migrations::filename(path).is_some())
            {
                return Err("Prebuilt migrations require an enabled environment backend");
            } else {
                files
            };
            artifact::from_files(assets)
        });
        Ok(Self {
            environment_created_at,
            backend,
            branch,
            artifact,
            migrations,
            zip,
        })
    }

    fn confirm_environment(
        &self,
        store: &Store,
        db: &Transaction<'_>,
        target: &Target,
    ) -> Result<(), Error> {
        if store.get(db, target)?.get("CreatedAt") != Some(&self.environment_created_at) {
            return Err(Error::NotFound);
        }
        let backend = DeploymentBackend::load(store, db, target)?;
        if !DeploymentBackend::same_generation(self.backend.as_ref(), backend.as_ref()) {
            return Err(Error::Conflict(
                "Environment backend changed while deploying",
            ));
        }
        Ok(())
    }
}

impl Handler {
    pub(super) async fn release(&self, command: Command, target: Target) -> Result<Value, Error> {
        if let Command::Create(create) = command {
            return self.create_deployment(target, create).await;
        }
        let port = self.hosting.port;
        self.store
            .run(command.writes(), move |store, db| match command {
                Command::Reserve(checksum) => {
                    source::reserve(store, db, &target, checksum, require_https(port)?)
                }
                Command::Source(id) => source::get(store, db, &target, &id, require_https(port)?),
                Command::DeleteSource(id) => source::delete(db, &target, &id),
                Command::Get(id) => get(store, db, &target, &id, port),
                Command::List(page) => {
                    store.get(db, &target)?;
                    list(store, db, &target, page, port)
                }
                Command::Delete(id) => delete(db, &target, &id),
                Command::Create(_) => Err(Error::Internal),
            })
            .await
    }

    async fn create_deployment(&self, target: Target, create: Create) -> Result<Value, Error> {
        let port = require_https(self.hosting.port)?;
        let permit = self.hosting.permit().map_err(|_| Error::Busy)?;
        let store = self.store.clone();
        let ssr = self.ssr.clone();
        let runtime = self.gen3_backend.clone();
        tokio::spawn(async move {
            // Committed migrations outlive the request, so keep the admission slot and finish
            // publishing the outcome even if the caller disconnects after the guest starts.
            let _permit = permit;
            let started_at = crate::timestamp();
            let scope = target.clone();
            let upload = create.upload.clone();
            let mut prepared = store
                .run(false, move |store, db| {
                    Prepared::read(store, db, &scope, &upload, port)
                })
                .await?;
            let mut migration = None;
            if let (true, Some(inputs)) = (prepared.artifact.is_ok(), prepared.migrations.take()) {
                let scope = target.clone();
                let upload = create.upload.clone();
                prepared = store
                    .run(false, move |store, db| {
                        prepared.confirm_environment(store, db, &scope)?;
                        if !source::is_available(db, &scope, &upload)? {
                            return Err(Error::validation("Unknown or expired SourceUploadId"));
                        }
                        Ok(prepared)
                    })
                    .await?;
                let backend = prepared.backend.as_ref().ok_or(Error::Internal)?;
                migration = Some(migrations::Step::apply(backend, runtime.as_ref(), inputs).await);
            }
            let compute = prepared
                .artifact
                .as_mut()
                .ok()
                .and_then(|artifact| artifact.compute.take());
            if let (true, Some(compute)) = (
                migration.as_ref().is_none_or(|step| step.failure.is_none()),
                compute,
            ) {
                let startup = match ssr {
                    Some(runtime) => runtime.probe(compute).await.map_err(ssr::Failure::reason),
                    None => Err(ssr::NOT_CONFIGURED),
                };
                if let Err(reason) = startup {
                    prepared.artifact = Err(reason);
                }
            }
            store
                .run(true, move |store, db| {
                    publish(store, db, &target, create, prepared, migration, started_at)
                })
                .await
        })
        .await
        .map_err(|_| Error::Internal)?
    }

    pub(super) async fn trusted_release_origin(
        &self,
        backend_id: uuid::Uuid,
        site_id: &str,
    ) -> Result<bool, Error> {
        let site_id = site_id.to_owned();
        self.store
            .run(false, move |store, db| {
                is_trusted_release(store, db, backend_id, &site_id)
            })
            .await
    }

    pub async fn serve_public(&self, origin: PublicOrigin<'_>, request: Request<Body>) -> Response {
        let result = match origin {
            PublicOrigin::Gen3Upload
                if request.method() == Method::PUT && request.uri().path() == "/zip" =>
            {
                self.upload_artifact(request).await
            }
            PublicOrigin::Gen3Site(id) => self.serve_site(id, request).await,
            PublicOrigin::Gen3Backend(id) => super::backend_proxy::serve(self, id, request).await,
            PublicOrigin::Upload | PublicOrigin::Site(_) | PublicOrigin::Gen3Upload => {
                Err(StatusCode::NOT_FOUND)
            }
        };
        result.unwrap_or_else(IntoResponse::into_response)
    }

    async fn serve_site(
        &self,
        origin: &str,
        request: Request<Body>,
    ) -> Result<Response, StatusCode> {
        let site = origin.to_owned();
        let manifest = self
            .store
            .run(false, move |store, db| {
                let document: Option<Vec<u8>> = db
                    .query_row(
                        "SELECT manifest FROM amplifygen3_compute WHERE origin=?1",
                        [&site],
                        |row| row.get(0),
                    )
                    .optional()?;
                document
                    .map(|sealed| {
                        let bytes =
                            store.open_payload(&[SERVICE, "compute-manifest", &site], &sealed)?;
                        manifest::HostingManifest::parse(&bytes).map_err(|_| Error::Internal)
                    })
                    .transpose()
            })
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        match manifest
            .as_ref()
            .map(|manifest| manifest.target(request.uri().path()))
        {
            Some(Some(manifest::Target::Compute { .. })) => {
                self.compute_asset(origin, request).await
            }
            None | Some(Some(manifest::Target::Static)) => {
                self.artifact_asset(origin, request).await
            }
            Some(None) => Err(StatusCode::NOT_FOUND),
        }
    }

    async fn compute_asset(
        &self,
        origin: &str,
        request: Request<Body>,
    ) -> Result<Response, StatusCode> {
        let runtime = self.ssr.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let permit = runtime
            .admit()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let site = origin.to_owned();
        let compute = self
            .store
            .run(false, move |store, db| {
                let sealed: Vec<u8> = db
                    .query_row(
                        "SELECT archive FROM amplifygen3_compute WHERE origin=?1",
                        [&site],
                        |row| row.get(0),
                    )
                    .optional()?
                    .ok_or(Error::NotFound)?;
                let bytes = store.open_payload(&[SERVICE, "compute-archive", &site], &sealed)?;
                artifact::read(&bytes)
                    .map_err(|_| Error::Internal)?
                    .compute
                    .ok_or(Error::Internal)
            })
            .await
            .map_err(|error| match error {
                Error::NotFound => StatusCode::NOT_FOUND,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            })?;
        runtime.serve(compute, request, permit).await
    }

    async fn upload_artifact(&self, request: Request<Body>) -> Result<Response, StatusCode> {
        let hash = upload_token_hash(request.uri())?;
        let permit = self.hosting.permit()?;
        let lookup = hash.clone();
        let pending = self
            .store
            .run(false, move |_, db| source::accepts(db, &lookup))
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if !pending {
            return Err(StatusCode::FORBIDDEN);
        }
        let body = upload_body(request.into_body()).await?;
        self.store
            .run(true, move |store, db| {
                let _permit = permit;
                source::put(store, db, &hash, &body)
            })
            .await
            .map(IntoResponse::into_response)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }

    async fn artifact_asset(
        &self,
        origin: &str,
        request: Request<Body>,
    ) -> Result<Response, StatusCode> {
        let asset = AssetRequest::new(&request)?;
        let path = asset.path.clone();
        let origin = origin.to_owned();
        let data = self
            .store
            .run(false, move |store, db| {
                let data: Vec<u8> = db
                    .query_row(
                        "SELECT payload FROM amplifygen3_assets WHERE origin=?1 AND path=?2",
                        params![origin, path],
                        |row| row.get(0),
                    )
                    .optional()?
                    .ok_or(Error::NotFound)?;
                Ok(store
                    .open_payload(&[SERVICE, "asset", &origin, &path], &data)?
                    .to_vec())
            })
            .await
            .map_err(|err| match err {
                Error::NotFound => StatusCode::NOT_FOUND,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            })?;
        asset.respond(data)
    }
}

fn require_https(port: Option<NonZeroU16>) -> Result<NonZeroU16, Error> {
    port.ok_or_else(|| Error::Unsupported("Deployments require automatic LocallyCloud TLS".into()))
}

fn publish(
    store: &Store,
    db: &Transaction<'_>,
    target: &Target,
    create: Create,
    prepared: Prepared,
    migration: Option<migrations::Step>,
    started_at: f64,
) -> Result<Value, Error> {
    prepared.confirm_environment(store, db, target)?;
    let id: String = mint_token().chars().take(DEPLOYMENT_ID_LENGTH).collect();
    let origin = mint_token();
    let arn = deployment_arn(target, &id);
    let migration_failure = migration.as_ref().and_then(|step| step.failure.as_deref());
    let reason = migration_failure.or_else(|| prepared.artifact.as_ref().err().copied());
    let status = if reason.is_none() { SUCCEEDED } else { FAILED };
    let mut details = json!({
        "AppName": target.app, "EnvironmentName": target.environment, "DeploymentId": id,
        "DeploymentArn": arn, "Status": status, "CreatedAt": started_at,
        "StartedAt": started_at, "EndedAt": crate::timestamp(),
        "SourceConfig": {"ManualUploadSource": {"SourceUploadId": create.upload, "SourceType": SOURCE_TYPE}},
    });
    if let Some(description) = create.description {
        details["Description"] = json!(description);
    }
    if let Some(reason) = reason {
        details["StatusReason"] = json!(reason);
    }
    if migration_failure.is_some() {
        details["StatusReasonCode"] = json!("MIGRATION_FAILED");
    }
    if let Some(backend) = prepared.backend {
        details["Backend"] = json!({"MigrationsDirectory": backend.migrations_directory});
    }
    if let Some(branch) = prepared.branch {
        details["Branch"] = branch;
    }
    if let Some(step) = &migration {
        details["Steps"] = json!({"Migration": step.details()});
    }
    let bytes = serde_json::to_vec(&details).map_err(|_| Error::Internal)?;
    let sealed = store.seal(&deployment_context(target, &id), &bytes)?;
    db.execute(
        "INSERT INTO amplifygen3_deployments(account,region,app,environment,id,origin,created,payload)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![target.account,target.region,target.app,target.environment,id,origin,started_at,sealed],
    )?;
    if let (None, Ok(artifact)) = (reason, prepared.artifact) {
        let mut insert =
            db.prepare("INSERT INTO amplifygen3_assets(origin,path,payload) VALUES(?1,?2,?3)")?;
        for (path, bytes) in artifact.files {
            let payload = store.seal(&[SERVICE, "asset", &origin, &path], &bytes)?;
            insert.execute(params![origin, path, payload])?;
        }
        if let Some(manifest) = artifact.manifest {
            let manifest = store.seal(&[SERVICE, "compute-manifest", &origin], &manifest)?;
            let archive = store.seal(&[SERVICE, "compute-archive", &origin], &prepared.zip)?;
            db.execute(
                "INSERT INTO amplifygen3_compute(origin,manifest,archive) VALUES(?1,?2,?3)",
                params![origin, manifest, archive],
            )?;
        }
    }
    Ok(json!({"DeploymentId": id, "DeploymentArn": arn, "Status": status}))
}

fn details(
    store: &Store,
    target: &Target,
    id: &str,
    origin: &str,
    bytes: &[u8],
    port: Option<NonZeroU16>,
) -> Result<Value, Error> {
    let bytes = store.open_payload(&deployment_context(target, id), bytes)?;
    let mut value: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Internal)?;
    if let Some(port) = port.filter(|_| value["Status"] == SUCCEEDED) {
        value["DomainName"] = json!(gen3_domain(port, origin));
    }
    Ok(value)
}

fn is_trusted_release(
    store: &Store,
    db: &Transaction<'_>,
    backend_id: uuid::Uuid,
    site_id: &str,
) -> Result<bool, Error> {
    let backend_key = backend_id.simple().to_string();
    let candidate = db
        .query_row(
            "SELECT d.account,d.region,d.app,d.environment,d.id,d.payload
             FROM amplifygen3_deployments AS d
             JOIN amplifygen3_backends AS b USING (account,region,app,environment)
             WHERE d.origin=?1 AND b.id=?2",
            params![site_id, backend_key],
            |row| {
                let target = Target {
                    account: row.get(0)?,
                    region: row.get(1)?,
                    app: row.get(2)?,
                    environment: row.get(3)?,
                };
                Ok((target, row.get::<_, String>(4)?, row.get::<_, Vec<u8>>(5)?))
            },
        )
        .optional()?;
    let Some((target, id, payload)) = candidate else {
        return Ok(false);
    };
    let record = details(store, &target, &id, site_id, &payload, None)?;
    if record["Status"] != SUCCEEDED
        || record
            .pointer("/Branch/Backend/PublishableKeyId")
            .and_then(Value::as_str)
            != Some(backend_key.as_str())
    {
        return Ok(false);
    }

    // Publishing an artifact writes its assets or compute row in the same transaction.
    // Limit release rows before filtering successes so failed deployments cannot grow
    // the work an unauthenticated browser preflight makes SQLite perform.
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM (
            SELECT recent.origin FROM (
                SELECT origin,created,id FROM amplifygen3_deployments
                WHERE account=?1 AND region=?2 AND app=?3 AND environment=?4
                ORDER BY created DESC,id DESC LIMIT ?5
            ) AS recent
            WHERE EXISTS (SELECT 1 FROM amplifygen3_assets WHERE origin=recent.origin)
                OR EXISTS (SELECT 1 FROM amplifygen3_compute WHERE origin=recent.origin)
            ORDER BY recent.created DESC,recent.id DESC LIMIT ?6
        ) WHERE origin=?7)",
        params![
            target.account,
            target.region,
            target.app,
            target.environment,
            RECENT_DEPLOYMENT_LOOKUP_LIMIT,
            MAX_TRUSTED_RELEASE_ORIGINS,
            site_id
        ],
        |row| row.get(0),
    )?)
}

fn get(
    store: &Store,
    db: &Transaction<'_>,
    target: &Target,
    id: &str,
    port: Option<NonZeroU16>,
) -> Result<Value, Error> {
    let (origin, bytes): (String, Vec<u8>) = db
        .query_row(
            "SELECT origin,payload FROM amplifygen3_deployments
         WHERE account=?1 AND region=?2 AND app=?3 AND environment=?4 AND id=?5",
            params![
                target.account,
                target.region,
                target.app,
                target.environment,
                id
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    details(store, target, id, &origin, &bytes, port)
}

fn delete(db: &Transaction<'_>, t: &Target, id: &str) -> Result<Value, Error> {
    if db.execute(
        "DELETE FROM amplifygen3_deployments
         WHERE account=?1 AND region=?2 AND app=?3 AND environment=?4 AND id=?5",
        params![t.account, t.region, t.app, t.environment, id],
    )? == 0
    {
        return Err(Error::NotFound);
    }
    Ok(json!({}))
}

fn list(
    store: &Store,
    db: &Transaction<'_>,
    t: &Target,
    page: Page,
    port: Option<NonZeroU16>,
) -> Result<Value, Error> {
    let scope = [
        SERVICE,
        "deployment-page",
        &t.account,
        &t.region,
        &t.app,
        &t.environment,
    ];
    let (created, id): (Option<f64>, Option<String>) =
        page.next.as_deref().map_or(Ok((None, None)), |token| {
            let invalid = || Error::validation("Invalid nextToken");
            let token = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
            let value = store.open_payload(&scope, &token).map_err(|_| invalid())?;
            serde_json::from_slice(&value).map_err(|_| invalid())
        })?;
    let mut statement = db.prepare(
        "SELECT id,origin,created,payload FROM amplifygen3_deployments
         WHERE account=?1 AND region=?2 AND app=?3 AND environment=?4
           AND (?5 IS NULL OR (created,id)<(?5,?6))
         ORDER BY created DESC,id DESC LIMIT ?7",
    )?;
    let mut rows = statement.query(params![
        t.account,
        t.region,
        t.app,
        t.environment,
        created,
        id,
        page.size + 1
    ])?;
    let mut deployments = Vec::new();
    let mut last = (None::<f64>, None::<String>);
    let mut next = None;
    while let Some(row) = rows.next()? {
        if deployments.len() == page.size as usize {
            let cursor = serde_json::to_vec(&last).map_err(|_| Error::Internal)?;
            next = Some(URL_SAFE_NO_PAD.encode(store.seal(&scope, &cursor)?));
            break;
        }
        let id: String = row.get(0)?;
        let origin: String = row.get(1)?;
        let mut deployment = details(store, t, &id, &origin, &row.get::<_, Vec<u8>>(3)?, port)?;
        let fields = deployment.as_object_mut().ok_or(Error::Internal)?;
        fields.remove("Backend");
        fields.remove("Steps");
        if let Some(Value::Object(mut branch)) = fields.remove("Branch") {
            for name in ["BranchName", "BranchArn"] {
                if let Some(value) = branch.remove(name) {
                    fields.insert(name.into(), value);
                }
            }
        }
        deployments.push(deployment);
        last = (Some(row.get(2)?), Some(id));
    }
    let mut response = json!({"Deployments": deployments});
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

#[cfg(test)]
mod tests;
