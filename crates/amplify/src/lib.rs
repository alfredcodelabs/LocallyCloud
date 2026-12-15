//! Amplify Hosting control plane for repository-free static apps.
//! Wire contract: AWS Amplify API 2017-07-25 (REST-JSON).
mod archive;
mod deployment;
mod file_uploads;
pub mod gen3;
mod store;

pub use deployment::{public_origin, PublicOrigin};

use async_trait::async_trait;
use axum::response::{IntoResponse, Response};
use http::Method;
use locallycloud_core::{
    error_mapping::AwsError,
    handler::{NativeHandler, ServiceRequest},
    integration::{
        authorization::{verified_caller, AuthorizationRequest},
        request_context::verified_request_context,
    },
    registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry},
};
use locallycloud_state::{StateCipher, StateDb};
use percent_encoding::percent_decode_str;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Weak};
use store::Store;

const SERVICE: &str = "amplify";
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_APP_ID: usize = 20;
const MAX_NAME: usize = 255;
const MAX_DESCRIPTION: usize = 1000;
const MAX_ENV_VALUE: usize = 5500;
const MAX_TOKEN_BYTES: usize = 2000;
const MAX_APPS_PAGE: u32 = 100;
const MAX_BRANCHES_PAGE: u32 = 50;
const STATIC_PLATFORM: &str = "WEB";
const DEFAULT_BRANCH_STAGE: &str = "NONE";
const DEFAULT_BRANCH_TTL: &str = "5";

#[derive(Debug)]
enum Error {
    BadRequest(String),
    NotFound,
    Unauthorized,
    Unsupported(String),
    Busy,
    Limit(String),
    Internal,
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Internal
    }
}

impl Error {
    fn response(self, request_id: String) -> Response {
        let error = match self {
            Self::BadRequest(message) => AwsError::new("BadRequestException", message, 400),
            Self::NotFound => AwsError::new("NotFoundException", "Resource not found", 404),
            Self::Unauthorized => AwsError::new("UnauthorizedException", "Access denied", 401),
            Self::Unsupported(message) => AwsError::new("UnsupportedOperation", message, 501),
            Self::Limit(message) => AwsError::new("LimitExceededException", message, 429),
            Self::Busy => AwsError::new(
                "LimitExceededException",
                "Too many concurrent uploads or deployments",
                429,
            ),
            Self::Internal => {
                AwsError::new("InternalFailureException", "Internal service failure", 500)
            }
        };
        error
            .with_request_id(request_id)
            .render(AwsProtocol::RestJson)
            .into_response()
    }
}

#[derive(Clone, Copy)]
enum Operation {
    CreateApp,
    GetApp,
    ListApps,
    UpdateApp,
    DeleteApp,
    CreateBranch,
    GetBranch,
    ListBranches,
    UpdateBranch,
    DeleteBranch,
    CreateDeployment,
    StartDeployment,
    GetJob,
    ListJobs,
}

impl Operation {
    fn action(self) -> &'static str {
        match self {
            Self::CreateApp => "amplify:CreateApp",
            Self::GetApp => "amplify:GetApp",
            Self::ListApps => "amplify:ListApps",
            Self::UpdateApp => "amplify:UpdateApp",
            Self::DeleteApp => "amplify:DeleteApp",
            Self::CreateBranch => "amplify:CreateBranch",
            Self::GetBranch => "amplify:GetBranch",
            Self::ListBranches => "amplify:ListBranches",
            Self::UpdateBranch => "amplify:UpdateBranch",
            Self::DeleteBranch => "amplify:DeleteBranch",
            Self::CreateDeployment => "amplify:CreateDeployment",
            Self::StartDeployment => "amplify:StartDeployment",
            Self::GetJob => "amplify:GetJob",
            Self::ListJobs => "amplify:ListJobs",
        }
    }

    fn writes(self) -> bool {
        matches!(
            self,
            Self::CreateApp
                | Self::UpdateApp
                | Self::DeleteApp
                | Self::CreateBranch
                | Self::UpdateBranch
                | Self::DeleteBranch
        )
    }

    fn response_member(self) -> &'static str {
        match self {
            Self::CreateApp | Self::GetApp | Self::ListApps | Self::UpdateApp | Self::DeleteApp => {
                "app"
            }
            Self::CreateBranch
            | Self::GetBranch
            | Self::ListBranches
            | Self::UpdateBranch
            | Self::DeleteBranch => "branch",
            Self::CreateDeployment | Self::StartDeployment | Self::GetJob | Self::ListJobs => "job",
        }
    }

    fn is_deployment(self) -> bool {
        matches!(
            self,
            Self::CreateDeployment | Self::StartDeployment | Self::GetJob | Self::ListJobs
        )
    }

    fn patch(self, request: &ServiceRequest) -> Result<Map<String, Value>, Error> {
        if request.body.len() > MAX_REQUEST_BYTES {
            return Err(Error::BadRequest(
                "Request body exceeds the local limit".into(),
            ));
        }
        if matches!(self, Self::CreateDeployment | Self::StartDeployment) {
            return deployment::payload(self, &request.body);
        }
        if !matches!(
            self,
            Self::CreateApp | Self::UpdateApp | Self::CreateBranch | Self::UpdateBranch
        ) {
            if request.body.is_empty() {
                return Ok(Map::new());
            }
            return Err(Error::BadRequest("Unexpected request body".into()));
        }
        let fields: Map<String, Value> = serde_json::from_slice(&request.body)
            .map_err(|_| Error::BadRequest("Invalid JSON request".into()))?;
        for (field, value) in &fields {
            let valid = match (self.response_member(), field.as_str()) {
                ("app", "name") | ("branch", "branchName")
                    if field == "name" || matches!(self, Self::CreateBranch) =>
                {
                    value.as_str().is_some_and(|v| valid_text(v, 1, MAX_NAME))
                }
                (_, "description") => value
                    .as_str()
                    .is_some_and(|v| valid_text(v, 0, MAX_DESCRIPTION)),
                ("app", "platform") if value == STATIC_PLATFORM => true,
                ("app", "platform") => {
                    return Err(Error::Unsupported(
                        "Only the WEB platform is supported".into(),
                    ))
                }
                ("app", "repository") if value.as_str() == Some("") => true,
                ("app", "repository") => {
                    return Err(Error::Unsupported(
                        "Repository integration is unsupported".into(),
                    ))
                }
                ("branch", "displayName" | "framework") => {
                    value.as_str().is_some_and(|v| valid_text(v, 0, MAX_NAME))
                }
                ("branch", "stage") => matches!(
                    value.as_str(),
                    Some("PRODUCTION" | "BETA" | "DEVELOPMENT" | "EXPERIMENTAL" | "PULL_REQUEST")
                ),
                (_, "environmentVariables") => value.as_object().is_some_and(|map| {
                    map.iter().all(|(key, value)| {
                        valid_text(key, 0, MAX_NAME)
                            && value
                                .as_str()
                                .is_some_and(|v| valid_text(v, 0, MAX_ENV_VALUE))
                    })
                }),
                ("branch", "enableAutoBuild")
                | ("app", "enableBranchAutoBuild")
                | (_, "enableBasicAuth") => {
                    if value.as_bool() == Some(true) {
                        return Err(Error::Unsupported(format!("{field} is unsupported")));
                    }
                    value.is_boolean()
                }
                _ => {
                    return Err(Error::Unsupported(format!(
                        "Unsupported request member: {field}"
                    )))
                }
            };
            if !valid {
                return Err(Error::BadRequest(format!(
                    "Invalid request member: {field}"
                )));
            }
        }
        Ok(fields)
    }
}

#[derive(Clone)]
struct Target {
    account: String,
    region: String,
    app: String,
    branch: String,
}

impl Target {
    fn app_target(&self) -> Self {
        Self {
            branch: String::new(),
            ..self.clone()
        }
    }

    fn arn(&self) -> String {
        if self.app.is_empty() {
            return "*".into();
        }
        let app = format!(
            "arn:aws:amplify:{}:{}:apps/{}",
            self.region, self.account, self.app
        );
        if self.branch.is_empty() {
            app
        } else {
            format!("{app}/branches/{}", self.branch)
        }
    }
}

fn valid_text(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.chars().count()) && !value.chars().any(char::is_control)
}

fn valid_app_id(id: &str) -> bool {
    id.len() <= MAX_APP_ID
        && id.strip_prefix('d').is_some_and(|tail| {
            !tail.is_empty()
                && tail
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

fn branch_label(label: &str) -> Result<String, Error> {
    let bytes = label.as_bytes();
    if bytes.iter().enumerate().any(|(index, byte)| {
        *byte == b'%'
            && !bytes
                .get(index + 1..index + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    }) {
        return Err(Error::BadRequest("Invalid branchName encoding".into()));
    }
    let name = percent_decode_str(label)
        .decode_utf8()
        .map_err(|_| Error::BadRequest("Invalid branchName encoding".into()))?;
    if !valid_text(&name, 1, MAX_NAME) {
        return Err(Error::BadRequest("Invalid branchName".into()));
    }
    Ok(name.into_owned())
}

fn route(request: &ServiceRequest) -> Result<(Operation, Target, Option<i64>), Error> {
    use Operation::*;
    let path: Vec<_> = request.uri.path().splitn(9, '/').collect();
    let (operation, app, branch, job) = match (&request.method, path.as_slice()) {
        (&Method::POST, ["", "apps"]) => (CreateApp, "", None, None),
        (&Method::GET, ["", "apps"]) => (ListApps, "", None, None),
        (&Method::GET, ["", "apps", app]) => (GetApp, *app, None, None),
        (&Method::POST, ["", "apps", app]) => (UpdateApp, *app, None, None),
        (&Method::DELETE, ["", "apps", app]) => (DeleteApp, *app, None, None),
        (&Method::POST, ["", "apps", app, "branches"]) => (CreateBranch, *app, None, None),
        (&Method::GET, ["", "apps", app, "branches"]) => (ListBranches, *app, None, None),
        (&Method::GET, ["", "apps", app, "branches", name]) => (GetBranch, *app, Some(*name), None),
        (&Method::POST, ["", "apps", app, "branches", name]) => {
            (UpdateBranch, *app, Some(*name), None)
        }
        (&Method::DELETE, ["", "apps", app, "branches", name]) => {
            (DeleteBranch, *app, Some(*name), None)
        }
        (&Method::POST, ["", "apps", app, "branches", name, "deployments"]) => {
            (CreateDeployment, *app, Some(*name), None)
        }
        (&Method::POST, ["", "apps", app, "branches", name, "deployments", "start"]) => {
            (StartDeployment, *app, Some(*name), None)
        }
        (&Method::GET, ["", "apps", app, "branches", name, "jobs"]) => {
            (ListJobs, *app, Some(*name), None)
        }
        (&Method::GET, ["", "apps", app, "branches", name, "jobs", job]) => {
            (GetJob, *app, Some(*name), Some(*job))
        }
        _ => {
            return Err(Error::Unsupported(
                "Amplify operation is unsupported".into(),
            ))
        }
    };
    if !matches!(operation, CreateApp | ListApps) && !valid_app_id(app) {
        return Err(Error::BadRequest("Invalid appId".into()));
    }
    let branch = branch.map(branch_label).transpose()?.unwrap_or_default();
    Ok((
        operation,
        Target {
            account: request.account_id.clone(),
            region: request.region.clone(),
            app: app.into(),
            branch,
        },
        job.map(deployment::parse_id).transpose()?,
    ))
}

fn pagination(operation: Operation, query: Option<&str>) -> Result<(u32, Option<String>), Error> {
    let max = match operation {
        Operation::ListApps => MAX_APPS_PAGE,
        Operation::ListBranches | Operation::ListJobs => MAX_BRANCHES_PAGE,
        _ if query.is_none_or(str::is_empty) => return Ok((0, None)),
        _ => return Err(Error::BadRequest("Unexpected query parameters".into())),
    };
    let mut size = None;
    let mut token = None;
    for (key, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "maxResults" if size.is_none() => {
                let value = value
                    .parse::<u32>()
                    .ok()
                    .filter(|&value| value <= max)
                    .ok_or_else(|| {
                        Error::BadRequest(format!("maxResults must be between 0 and {max}"))
                    })?;
                size = Some(if value == 0 { max } else { value });
            }
            "nextToken" if token.is_none() && value.len() <= MAX_TOKEN_BYTES => {
                token = Some(value.into_owned())
            }
            _ => return Err(Error::BadRequest("Invalid pagination parameters".into())),
        }
    }
    Ok((size.unwrap_or(max), token.filter(|token| !token.is_empty())))
}

fn defaults(target: &Target, now: f64) -> Value {
    if target.branch.is_empty() {
        json!({
            "appId": target.app, "appArn": target.arn(), "description": "", "repository": "",
            "platform": STATIC_PLATFORM, "createTime": now, "updateTime": now,
            "environmentVariables": {}, "defaultDomain": format!("{}.amplifyapp.com", target.app),
            "enableBranchAutoBuild": false, "enableBasicAuth": false,
        })
    } else {
        json!({
            "branchArn": target.arn(), "branchName": target.branch, "description": "",
            "displayName": target.branch.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect::<String>(),
            "stage": DEFAULT_BRANCH_STAGE, "enableNotification": false, "createTime": now,
            "updateTime": now, "environmentVariables": {}, "enableAutoBuild": true,
            "customDomains": [], "framework": "", "activeJobId": "", "totalNumberOfJobs": "0",
            "enableBasicAuth": false, "ttl": DEFAULT_BRANCH_TTL, "enablePullRequestPreview": false,
        })
    }
}

pub struct Handler {
    store: Arc<Store>,
    hosting: deployment::Hosting,
    registry: Weak<ServiceRegistry>,
}

impl Handler {
    fn authorize(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        target: &Target,
        job: Option<i64>,
    ) -> Result<(), Error> {
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .filter(|evaluator| evaluator.strict_sigv4_required());
        let Some(evaluator) = evaluator else {
            return Ok(());
        };
        let (request_identity, delegated_identity) =
            verified_caller(evaluator.as_ref(), request).map_err(|_| Error::Unauthorized)?;
        let mut context = verified_request_context(request);
        if !target.app.is_empty() {
            context.insert("aws:resourceaccount".into(), vec![target.account.clone()]);
        }
        evaluator
            .authorize(AuthorizationRequest {
                request_identity,
                delegated_identity,
                source_service: SERVICE.into(),
                action: operation.action().into(),
                resource: job
                    .map_or_else(|| target.arn(), |id| format!("{}/jobs/{id}", target.arn())),
                context,
            })
            .map_err(|_| Error::Unauthorized)
    }

    async fn dispatch(&self, request: &ServiceRequest) -> Result<Value, Error> {
        use Operation::*;
        let (operation, mut target, job) = route(request)?;
        let patch = operation.patch(request)?;
        match operation {
            CreateApp if !patch.contains_key("name") => {
                return Err(Error::BadRequest("name is required".into()))
            }
            CreateBranch => {
                target.branch = patch
                    .get("branchName")
                    .and_then(Value::as_str)
                    .ok_or_else(|| Error::BadRequest("branchName is required".into()))?
                    .into();
            }
            _ => {}
        }
        let (size, token) = pagination(operation, request.uri.query())?;
        self.authorize(request, operation, &target, job)?;
        if operation.is_deployment() {
            return self
                .deployments(operation, target, job, patch, size, token)
                .await;
        }
        if matches!(operation, CreateApp) {
            target.app = format!("d{:.19}", uuid::Uuid::new_v4().simple().to_string());
        }
        self.store
            .run(operation.writes(), move |store, db| {
                if matches!(operation, CreateBranch | ListBranches) {
                    store.get(db, &target.app_target())?;
                }
                let value = match operation {
                    ListApps | ListBranches => {
                        return store.list(db, &target, token.as_deref(), size)
                    }
                    CreateApp | CreateBranch => {
                        let now = timestamp();
                        let mut value = defaults(&target, now)
                            .as_object()
                            .cloned()
                            .ok_or(Error::Internal)?;
                        value.extend(patch);
                        store.put(db, &target, &value, true)?;
                        value
                    }
                    UpdateApp | UpdateBranch => {
                        let mut value = store.get(db, &target)?;
                        value.extend(patch);
                        value.insert("updateTime".into(), json!(timestamp()));
                        store.put(db, &target, &value, false)?;
                        value
                    }
                    DeleteApp | DeleteBranch => {
                        let value = store.get(db, &target)?;
                        store.delete(db, &target)?;
                        value
                    }
                    GetApp | GetBranch => store.get(db, &target)?,
                    CreateDeployment | StartDeployment | GetJob | ListJobs => {
                        return Err(Error::Internal)
                    }
                };
                Ok(json!({(operation.response_member()): value}))
            })
            .await
    }
}

fn timestamp() -> f64 {
    (time::OffsetDateTime::now_utc() - time::OffsetDateTime::UNIX_EPOCH).as_seconds_f64()
}

#[async_trait]
impl NativeHandler for Handler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let account = account.to_owned();
        self.store
            .run(false, move |_, txn| {
                crate::store::resource_regions(
                    txn,
                    "SELECT DISTINCT region FROM amplify_resources WHERE account = ?1 ORDER BY region",
                    &account,
                ).map_err(Error::from)
            })
            .await
            .map_err(|_| "Amplify inventory unavailable")
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        match self.dispatch(&request).await {
            Ok(value) => {
                let mut response = axum::Json(value).into_response();
                if let Ok(id) = http::HeaderValue::from_str(&request.request_id) {
                    response.headers_mut().insert("x-amzn-requestid", id);
                }
                response
            }
            Err(error) => error.response(request.request_id),
        }
    }
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    db: Arc<StateDb>,
    port: Option<std::num::NonZeroU16>,
) -> Result<Arc<Handler>, &'static str> {
    let cipher = StateCipher::from_env().map_err(|_| "Amplify state key is unavailable")?;
    let store = Store::open(db, cipher)
        .map_err(|_| "Amplify state initialization failed; check the database and master key")?;
    let handler = Arc::new(Handler {
        store: Arc::new(store),
        hosting: deployment::Hosting::new(port),
        registry: Arc::downgrade(registry),
    });
    registry.register_native(
        ServiceName::new(SERVICE),
        ServiceMetadata::new(AwsProtocol::RestJson, None),
        handler.clone(),
    );
    Ok(handler)
}

#[cfg(test)]
mod tests;
