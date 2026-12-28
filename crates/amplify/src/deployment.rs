//! Durable ZIP reservations and atomic static releases.
use std::collections::BTreeMap;
use std::num::NonZeroU16;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::response::{IntoResponse, Response};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::{header, Method, Request, StatusCode};
use locallycloud_core::integration::amplify::{
    hosting_site_id, HostingOrigin, CAPABILITY_LEN, HOSTING_SITE_PREFIX as SITE_PREFIX, SITE_SUFFIX,
};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::{
    archive::{self, Archive},
    file_uploads,
    store::Store,
    timestamp, Error, Handler, Operation, Target,
};

const UPLOAD_ORIGIN: &str = "amplify-upload.aws.localhost";
const GEN3_UPLOAD_ORIGIN: &str = "amplifygen3-upload.aws.localhost";
const GEN3_SITE_PREFIX: &str = "amplifygen3-site-";
const GEN3_BACKEND_PREFIX: &str = "amplifygen3-backend-";
pub(crate) const UPLOAD_WINDOW_SECONDS: f64 = 8.0 * 60.0 * 60.0;
const EXPIRED: &str = "The deployment upload has expired";
const MAX_PARALLEL_UPLOADS: usize = 2;
const UPLOAD_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS amplify_jobs (
        account TEXT NOT NULL, region TEXT NOT NULL, app TEXT NOT NULL, branch TEXT NOT NULL,
        id INTEGER NOT NULL, token_hash TEXT NOT NULL UNIQUE,
        created REAL NOT NULL, expires REAL NOT NULL, start REAL, finish REAL,
        status TEXT NOT NULL, reason TEXT, archive BLOB,
        PRIMARY KEY (account,region,app,branch,id),
        FOREIGN KEY (account,region,app,branch) REFERENCES amplify_resources ON DELETE CASCADE
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS amplify_sites (
        origin TEXT PRIMARY KEY, account TEXT NOT NULL, region TEXT NOT NULL, app TEXT NOT NULL,
        branch TEXT NOT NULL,
        FOREIGN KEY (account,region,app,branch) REFERENCES amplify_resources ON DELETE CASCADE
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS amplify_site_parent ON amplify_sites(account,region,app,branch);
    CREATE TABLE IF NOT EXISTS amplify_assets (
        origin TEXT NOT NULL REFERENCES amplify_sites ON DELETE CASCADE,
        path TEXT NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (origin,path)
    ) WITHOUT ROWID;";

#[derive(Clone, Copy)]
pub enum PublicOrigin<'a> {
    Upload,
    Site(&'a str),
    Gen3Upload,
    Gen3Site(&'a str),
    Gen3Backend(uuid::Uuid),
}

pub fn public_origin(host: &str) -> Option<PublicOrigin<'_>> {
    if host.eq_ignore_ascii_case(UPLOAD_ORIGIN) {
        return Some(PublicOrigin::Upload);
    }
    if host.eq_ignore_ascii_case(GEN3_UPLOAD_ORIGIN) {
        return Some(PublicOrigin::Gen3Upload);
    }
    if let Some(id) = host
        .strip_prefix(GEN3_BACKEND_PREFIX)
        .and_then(|id| id.strip_suffix(SITE_SUFFIX))
    {
        if valid_capability(id) {
            return uuid::Uuid::parse_str(id)
                .ok()
                .map(PublicOrigin::Gen3Backend);
        }
        return None;
    }
    if let Some(id) = host
        .strip_prefix(GEN3_SITE_PREFIX)
        .and_then(|id| id.strip_suffix(SITE_SUFFIX))
    {
        return valid_capability(id).then_some(PublicOrigin::Gen3Site(id));
    }
    hosting_site_id(host).map(PublicOrigin::Site)
}

fn valid_capability(value: &str) -> bool {
    value.len() == CAPABILITY_LEN && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadKind {
    Zip,
    File,
}

impl UploadKind {
    fn path(self) -> &'static str {
        match self {
            Self::Zip => "/zip",
            Self::File => "/file",
        }
    }
}

pub(crate) fn mint_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

pub(crate) fn upload_url(port: NonZeroU16, kind: UploadKind, token: &str) -> String {
    format!(
        "https://{UPLOAD_ORIGIN}:{port}{}?token={token}",
        kind.path()
    )
}

pub(crate) fn gen3_domain(port: NonZeroU16, id: &str) -> String {
    format!("{GEN3_SITE_PREFIX}{id}{SITE_SUFFIX}:{port}")
}

pub(crate) fn gen3_backend_domain(port: NonZeroU16, id: uuid::Uuid) -> String {
    format!("{GEN3_BACKEND_PREFIX}{}{SITE_SUFFIX}:{port}", id.simple())
}

pub(crate) fn gen3_upload_url(port: NonZeroU16, token: &str) -> String {
    format!("https://{GEN3_UPLOAD_ORIGIN}:{port}/zip?token={token}")
}

fn site_id(t: &Target) -> String {
    let identity = format!("{}/{}/{}/{}", t.account, t.region, t.app, t.branch);
    digest(identity.as_bytes())
        .chars()
        .take(CAPABILITY_LEN)
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Pending,
    Succeeded,
    Failed,
}

impl Status {
    fn from_db(value: &str) -> Result<Self, Error> {
        match value {
            "PENDING" => Ok(Self::Pending),
            "SUCCEED" => Ok(Self::Succeeded),
            "FAILED" => Ok(Self::Failed),
            _ => Err(Error::Internal),
        }
    }
    fn wire(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Succeeded => "SUCCEED",
            Self::Failed => "FAILED",
        }
    }
}

struct Job {
    id: i64,
    created: f64,
    expires: f64,
    start: Option<f64>,
    finish: Option<f64>,
    status: Status,
    reason: Option<String>,
    token_hash: String,
}

impl Job {
    fn row(row: &rusqlite::Row<'_>) -> Result<Self, Error> {
        Ok(Self {
            id: row.get(0)?,
            created: row.get(1)?,
            expires: row.get(2)?,
            start: row.get(3)?,
            finish: row.get(4)?,
            status: Status::from_db(&row.get::<_, String>(5)?)?,
            reason: row.get(6)?,
            token_hash: row.get(7)?,
        })
    }
    fn summary(&self, target: &Target) -> Value {
        let mut summary = json!({
            "jobArn": format!("{}/jobs/{}", target.arn(), self.id), "jobId": self.id.to_string(),
            "commitId": "", "commitMessage": "", "commitTime": self.created,
            "startTime": self.start.unwrap_or(self.created), "status": self.status.wire(),
            "jobType": "MANUAL"
        });
        if let Some(end) = self.finish {
            summary["endTime"] = json!(end);
        }
        summary
    }
    fn details(&self, target: &Target, port: Option<NonZeroU16>) -> Value {
        let mut steps = Vec::new();
        if let Some(end) = self.finish {
            let mut step = json!({"stepName":"DEPLOY", "startTime":self.start.unwrap_or(self.created),
                "endTime":end, "status":self.status.wire()});
            if let Some(reason) = &self.reason {
                step["statusReason"] = json!(reason);
            }
            if let (Status::Succeeded, Some(port)) = (self.status, port) {
                step["context"] = json!(format!(
                    "https://{SITE_PREFIX}{}{SITE_SUFFIX}:{port}/",
                    site_id(target)
                ));
            }
            steps.push(step);
        }
        json!({"job":{"summary":self.summary(target),"steps":steps}})
    }
}

const JOB_FIELDS: &str = "id,created,expires,start,finish,status,reason,token_hash";

fn get_job(db: &Transaction<'_>, t: &Target, id: i64) -> Result<Job, Error> {
    let sql = format!(
        "SELECT {JOB_FIELDS} FROM amplify_jobs
                      WHERE account=?1 AND region=?2 AND app=?3 AND branch=?4 AND id=?5"
    );
    let mut query = db.prepare(&sql)?;
    let mut rows = query.query(params![t.account, t.region, t.app, t.branch, id])?;
    rows.next()?
        .map(Job::row)
        .transpose()?
        .ok_or(Error::NotFound)
}

pub(crate) fn parse_id(value: &str) -> Result<i64, Error> {
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return value
            .parse::<i64>()
            .ok()
            .filter(|id| *id > 0)
            .ok_or(Error::NotFound);
    }
    Err(Error::BadRequest("Invalid jobId".into()))
}

pub(crate) fn payload(operation: Operation, body: &[u8]) -> Result<Map<String, Value>, Error> {
    let fields: Map<String, Value> = if body.is_empty() {
        Map::new()
    } else {
        serde_json::from_slice(body)
            .map_err(|_| Error::BadRequest("Invalid JSON request".into()))?
    };
    let supported = match operation {
        Operation::CreateDeployment => fields.keys().all(|key| key == "fileMap"),
        Operation::StartDeployment => fields.keys().all(|key| key == "jobId"),
        _ => false,
    };
    if !supported {
        return Err(Error::Unsupported(
            "Only manual uploads are supported".into(),
        ));
    }
    Ok(fields)
}

pub(crate) struct Hosting {
    pub(crate) port: Option<NonZeroU16>,
    permits: Arc<tokio::sync::Semaphore>,
}

impl Hosting {
    pub(crate) fn new(port: Option<NonZeroU16>) -> Self {
        Self {
            port,
            permits: Arc::new(tokio::sync::Semaphore::new(MAX_PARALLEL_UPLOADS)),
        }
    }

    pub(crate) fn permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, StatusCode> {
        self.permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }
}

pub(crate) fn upload_token_hash(uri: &http::Uri) -> Result<String, StatusCode> {
    let capability = uri
        .query()
        .and_then(|query| query.strip_prefix("token="))
        .filter(|value| valid_capability(value))
        .ok_or(StatusCode::FORBIDDEN)?;
    Ok(digest(capability.as_bytes()))
}

pub(crate) async fn upload_body(body: Body) -> Result<axum::body::Bytes, StatusCode> {
    tokio::time::timeout(UPLOAD_READ_TIMEOUT, to_bytes(body, archive::MAX_UPLOAD))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)
}

impl Handler {
    pub(crate) async fn deployments(
        &self,
        operation: Operation,
        t: Target,
        path_job: Option<i64>,
        fields: Map<String, Value>,
        size: u32,
        token: Option<String>,
    ) -> Result<Value, Error> {
        match operation {
            Operation::CreateDeployment => {
                let port = self.hosting.port.ok_or_else(|| {
                    Error::Unsupported("Manual deployments require automatic TLS".into())
                })?;
                let files = file_uploads::file_map(fields.get("fileMap"))?;
                self.store.run(true, move |store, db| {
                    store.get(db, &t)?;
                    let now = timestamp();
                    db.execute("UPDATE amplify_jobs SET status=?6, reason=?7, finish=?5, archive=NULL
                        WHERE account=?1 AND region=?2 AND app=?3 AND branch=?4 AND expires<=?5 AND status=?8",
                        params![t.account,t.region,t.app,t.branch,now,Status::Failed.wire(),EXPIRED,Status::Pending.wire()])?;
                    file_uploads::clear_expired(db, &t, now)?;
                    let (last,pending): (i64,i64) = db.query_row(
                        "SELECT coalesce(max(id),0), count(CASE WHEN status=?5 THEN 1 END) FROM amplify_jobs
                         WHERE account=?1 AND region=?2 AND app=?3 AND branch=?4",
                        params![t.account,t.region,t.app,t.branch,Status::Pending.wire()], |row| Ok((row.get(0)?,row.get(1)?)))?;
                    if pending != 0 {
                        return Err(Error::BadRequest("The branch already has a pending deployment".into()));
                    }
                    let id = last.checked_add(1).ok_or(Error::Internal)?;
                    let capability = mint_token();
                    let job_hash = digest(capability.as_bytes());
                    db.execute("INSERT INTO amplify_jobs(account,region,app,branch,id,token_hash,created,expires,status)
                         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                        params![t.account,t.region,t.app,t.branch,id,job_hash,now,now + UPLOAD_WINDOW_SECONDS,Status::Pending.wire()])?;
                    if files.is_empty() {
                        Ok(json!({"jobId":id.to_string(),"fileUploadUrls":{},
                            "zipUploadUrl":upload_url(port, UploadKind::Zip, &capability)}))
                    } else {
                        let urls = file_uploads::reserve(db, &job_hash, files, port)?;
                        Ok(json!({"jobId":id.to_string(),"fileUploadUrls":urls}))
                    }
                }).await
            }
            Operation::StartDeployment => {
                let id = fields
                    .get("jobId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| Error::BadRequest("jobId is required".into()))
                    .and_then(parse_id)?;
                let permit = self
                    .hosting
                    .permits
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Error::Busy)?;
                let prepare_target = t.clone();
                let (prepared, permit) = self
                    .store
                    .run(false, move |store, db| {
                        Ok((prepare(store, db, &prepare_target, id)?, permit))
                    })
                    .await?;
                let job = self
                    .store
                    .run(true, move |store, db| {
                        let _permit = permit;
                        let job = publish(store, db, &t, id, prepared)?;
                        Ok((job.summary(&t), job.reason))
                    })
                    .await?;
                if job.1.as_deref() == Some(EXPIRED) {
                    return Err(Error::BadRequest(EXPIRED.into()));
                }
                Ok(json!({"jobSummary":job.0}))
            }
            Operation::GetJob => {
                let id = path_job.ok_or(Error::Internal)?;
                let port = self.hosting.port;
                self.store
                    .run(false, move |_, db| {
                        Ok(get_job(db, &t, id)?.details(&t, port))
                    })
                    .await
            }
            Operation::ListJobs => {
                self.store
                    .run(false, move |store, db| {
                        store.get(db, &t)?;
                        list_jobs(store, db, &t, token.as_deref(), size)
                    })
                    .await
            }
            _ => Err(Error::Internal),
        }
    }

    pub async fn serve_public(&self, origin: PublicOrigin<'_>, request: Request<Body>) -> Response {
        let result = match origin {
            PublicOrigin::Upload => self.upload(request).await,
            PublicOrigin::Site(id) => self.asset(id, request).await,
            PublicOrigin::Gen3Upload | PublicOrigin::Gen3Site(_) | PublicOrigin::Gen3Backend(_) => {
                Err(StatusCode::NOT_FOUND)
            }
        };
        result.unwrap_or_else(|status| status.into_response())
    }

    async fn upload(&self, request: Request<Body>) -> Result<Response, StatusCode> {
        let kind = match (request.method(), request.uri().path()) {
            (&Method::PUT, "/zip") => UploadKind::Zip,
            (&Method::PUT, "/file") => UploadKind::File,
            _ => return Err(StatusCode::NOT_FOUND),
        };
        let hash = upload_token_hash(request.uri())?;
        let permit = self.hosting.permit()?;
        let body = upload_body(request.into_body()).await?;
        let status = self
            .store
            .run(true, move |store, db| {
                let _permit = permit;
                let now = timestamp();
                match kind {
                    UploadKind::Zip => upload_zip(store, db, &hash, now, &body),
                    UploadKind::File => {
                        file_uploads::put(store, db, &hash, now, Status::Pending.wire(), &body)
                    }
                }
            })
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Ok(status.into_response())
    }

    async fn asset(&self, id: &str, request: Request<Body>) -> Result<Response, StatusCode> {
        let asset = AssetRequest::new(&request)?;
        let id = id.to_owned();
        let path = asset.path.clone();
        let data = self
            .store
            .run(false, move |store, db| {
                let data: Vec<u8> = db
                    .query_row(
                        "SELECT payload FROM amplify_assets WHERE origin=?1 AND path=?2",
                        params![id, path],
                        |row| row.get(0),
                    )
                    .optional()?
                    .ok_or(Error::NotFound)?;
                store.open_payload(&["asset", &id, &path], &data)
            })
            .await
            .map_err(|error| match error {
                Error::NotFound => StatusCode::NOT_FOUND,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            })?;
        asset.respond(data)
    }
}

#[async_trait::async_trait]
impl HostingOrigin for Handler {
    async fn asset(&self, site_id: &str, request: Request<Body>) -> Response {
        if !valid_capability(site_id) {
            return StatusCode::NOT_FOUND.into_response();
        }
        self.serve_public(PublicOrigin::Site(site_id), request)
            .await
    }
}

pub(crate) struct AssetRequest {
    pub(crate) path: String,
    head: bool,
}

impl AssetRequest {
    pub(crate) fn new(request: &Request<Body>) -> Result<Self, StatusCode> {
        let head = request.method() == Method::HEAD;
        if !head && request.method() != Method::GET {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let raw = request
            .uri()
            .path()
            .strip_prefix('/')
            .ok_or(StatusCode::NOT_FOUND)?;
        let decoded = percent_encoding::percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| StatusCode::NOT_FOUND)?;
        let path = if decoded.is_empty() {
            "index.html"
        } else {
            &decoded
        };
        if !archive::valid_path(path) {
            return Err(StatusCode::NOT_FOUND);
        }
        Ok(Self {
            path: path.into(),
            head,
        })
    }

    pub(crate) fn respond(self, data: Vec<u8>) -> Result<Response, StatusCode> {
        let mime = content_type(&self.path);
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, mime)
            .header(header::CONTENT_LENGTH, data.len())
            .header("x-content-type-options", "nosniff")
            .header(header::CACHE_CONTROL, "no-cache")
            .body(if self.head {
                Body::empty()
            } else {
                Body::from(data)
            })
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }
}

fn upload_zip(
    store: &Store,
    db: &Transaction<'_>,
    hash: &str,
    now: f64,
    body: &[u8],
) -> Result<StatusCode, Error> {
    if body.is_empty() {
        return Ok(StatusCode::BAD_REQUEST);
    }
    let vacant = db
        .query_row(
            "SELECT 1 FROM amplify_jobs j
         WHERE j.token_hash=?1 AND j.archive IS NULL AND j.expires>?2 AND j.status=?3
         AND NOT EXISTS (SELECT 1 FROM amplify_file_uploads f WHERE f.job_hash=j.token_hash)",
            params![hash, now, Status::Pending.wire()],
            |_| Ok(()),
        )
        .optional()?;
    if vacant.is_none() {
        return Ok(StatusCode::FORBIDDEN);
    }
    let data = store.seal(&["upload", hash], body)?;
    db.execute(
        "UPDATE amplify_jobs SET archive=?2 WHERE token_hash=?1",
        params![hash, data],
    )?;
    Ok(StatusCode::OK)
}

pub(crate) type Files = BTreeMap<String, Vec<u8>>;

struct Prepared {
    token_hash: String,
    release: Option<Result<Files, &'static str>>,
    uploaded_files: Option<usize>,
}

fn prepare(store: &Store, db: &Transaction<'_>, t: &Target, id: i64) -> Result<Prepared, Error> {
    let job = get_job(db, t, id)?;
    let mut uploaded_files = None;
    let release = if job.status != Status::Pending || job.expires <= timestamp() {
        None
    } else if let Some(files) = file_uploads::read(store, db, &job.token_hash)? {
        if files.is_empty() {
            return Err(Error::BadRequest(
                "Deployment file has not been uploaded".into(),
            ));
        }
        uploaded_files = Some(files.len());
        Some(if files.contains_key("index.html") {
            Ok(files)
        } else {
            Err("Manual deployment must contain index.html at its root")
        })
    } else {
        let upload: Option<Vec<u8>> = db.query_row(
            "SELECT archive FROM amplify_jobs WHERE account=?1 AND region=?2 AND app=?3 AND branch=?4 AND id=?5",
            params![t.account,t.region,t.app,t.branch,id], |row| row.get(0))?;
        let upload = upload
            .ok_or_else(|| Error::BadRequest("Deployment file has not been uploaded".into()))?;
        Some(Archive::read(
            &store.open_payload(&["upload", &job.token_hash], &upload)?,
        ))
    };
    Ok(Prepared {
        token_hash: job.token_hash,
        release,
        uploaded_files,
    })
}

fn publish(
    store: &Store,
    db: &Transaction<'_>,
    t: &Target,
    id: i64,
    prepared: Prepared,
) -> Result<Job, Error> {
    let mut job = get_job(db, t, id)?;
    if job.token_hash != prepared.token_hash {
        return Err(Error::NotFound);
    }
    if job.status != Status::Pending {
        return Ok(job);
    }
    let now = timestamp();
    job.start = Some(now);
    let release = if job.expires <= now {
        Err(EXPIRED)
    } else {
        // Uploads can complete between the read snapshot and this writer transaction.
        if let Some(expected) = prepared.uploaded_files {
            if file_uploads::uploaded_count(db, &job.token_hash)? != expected {
                return Err(Error::BadRequest(
                    "Uploads changed during deployment. Retry StartDeployment".into(),
                ));
            }
        }
        prepared.release.ok_or(Error::Internal)?
    };
    match release {
        Ok(files) => {
            activate(store, db, t, files)?;
            job.status = Status::Succeeded;
            let mut branch = store.get(db, t)?;
            branch.insert("activeJobId".into(), json!(id.to_string()));
            branch.insert("totalNumberOfJobs".into(), json!(id.to_string()));
            store.put(db, t, &branch, false)?;
        }
        Err(reason) => {
            job.status = Status::Failed;
            job.reason = Some(reason.into());
        }
    }
    job.finish = Some(timestamp());
    db.execute(
        "UPDATE amplify_jobs SET start=?6,finish=?7,status=?8,reason=?9,archive=NULL
        WHERE account=?1 AND region=?2 AND app=?3 AND branch=?4 AND id=?5",
        params![
            t.account,
            t.region,
            t.app,
            t.branch,
            id,
            job.start,
            job.finish,
            job.status.wire(),
            job.reason
        ],
    )?;
    file_uploads::clear(db, &job.token_hash)?;
    Ok(job)
}

fn activate(store: &Store, db: &Transaction<'_>, t: &Target, files: Files) -> Result<(), Error> {
    let id = site_id(t);
    let owned = db.execute(
        "INSERT INTO amplify_sites(origin,account,region,app,branch) VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT(origin) DO UPDATE SET origin=excluded.origin
         WHERE account=excluded.account AND region=excluded.region AND app=excluded.app AND branch=excluded.branch",
        params![id,t.account,t.region,t.app,t.branch],
    )?;
    if owned == 0 {
        return Err(Error::Internal);
    }
    db.execute("DELETE FROM amplify_assets WHERE origin=?1", params![id])?;
    let mut insert =
        db.prepare("INSERT INTO amplify_assets(origin,path,payload) VALUES(?1,?2,?3)")?;
    for (path, bytes) in files {
        let sealed = store.seal(&["asset", &id, &path], &bytes)?;
        insert.execute(params![id, path, sealed])?;
    }
    Ok(())
}

fn list_jobs(
    store: &Store,
    db: &Transaction<'_>,
    t: &Target,
    token: Option<&str>,
    size: u32,
) -> Result<Value, Error> {
    let context = ["jobs", &t.account, &t.region, &t.app, &t.branch];
    let cursor = token
        .map(|token| {
            let invalid = || Error::BadRequest("Invalid nextToken".into());
            let token = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
            let cursor = store
                .open_payload(&context, &token)
                .map_err(|_| invalid())?;
            std::str::from_utf8(&cursor)
                .ok()
                .and_then(|id| id.parse::<i64>().ok())
                .ok_or_else(invalid)
        })
        .transpose()?;
    let sql = format!(
        "SELECT {JOB_FIELDS} FROM amplify_jobs
        WHERE account=?1 AND region=?2 AND app=?3 AND branch=?4 AND (?5 IS NULL OR id<?5)
        ORDER BY id DESC LIMIT ?6"
    );
    let mut statement = db.prepare(&sql)?;
    let mut rows = statement.query(params![
        t.account,
        t.region,
        t.app,
        t.branch,
        cursor,
        size + 1
    ])?;
    let mut summaries = Vec::new();
    let mut last = 0;
    let mut next = None;
    while let Some(row) = rows.next()? {
        if summaries.len() == size as usize {
            next = Some(URL_SAFE_NO_PAD.encode(store.seal(&context, last.to_string().as_bytes())?));
            break;
        }
        let job = Job::row(row)?;
        last = job.id;
        summaries.push(job.summary(t));
    }
    let mut page = json!({"jobSummaries":summaries});
    if let Some(next) = next {
        page["nextToken"] = json!(next);
    }
    Ok(page)
}

fn content_type(path: &str) -> &'static str {
    match path
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("mjs" | "js") => "text/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
