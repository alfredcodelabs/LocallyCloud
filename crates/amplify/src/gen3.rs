//! The Amplify Gen 3 REST-JSON control plane (API version 2025-09-18).

mod backend;
mod backend_proxy;
mod backend_runtime;
mod guest_http;
mod model;
mod oci;
mod release;
mod storage;

use std::collections::BTreeMap;
use std::num::NonZeroU16;
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use axum::response::{IntoResponse, Response};
use http::{Method, StatusCode};
use locallycloud_core::{
    error_mapping::AwsError,
    handler::{NativeHandler, ServiceRequest},
    integration::{
        amplifygen3::{APP_PREFIX, ENVIRONMENT_SEPARATOR, SERVICE, SERVICE_PRINCIPAL},
        arn::Arn,
        authorization::{
            verified_caller, AuthorizationEvaluator, AuthorizationRequest,
            ServiceRoleAuthorizationRequest,
        },
        identity::CallerIdentity,
        request_context::verified_request_context,
        RequestIdentity,
    },
    registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry},
};
use locallycloud_state::{StateCipher, StateDb};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use tokio::sync::{OnceCell, Semaphore};

use model::{
    AppBackend, DefaultEnvironment, Document, EnvironmentType, PermissionMode, Permissions,
};
use storage::Store;

use crate::deployment::Hosting;

pub use backend_runtime::BackendRuntime;
pub use release::SsrRuntime;

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_RESULTS: u32 = 50;
const MAX_NEXT_TOKEN: usize = 2000;

#[derive(Debug)]
enum Error {
    Validation(String),
    Denied,
    NotFound,
    Conflict(&'static str),
    Busy,
    BackendBusy,
    Unsupported(String),
    Internal,
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Internal
    }
}

impl Error {
    fn validation(message: impl Into<String>) -> Self {
        Self::Validation(message.into())
    }

    fn response(self, request_id: String) -> Response {
        match self {
            Self::Validation(message) => AwsError::new("ValidationException", message, 400),
            Self::Denied => AwsError::new("AccessDeniedException", "Access denied", 403),
            Self::NotFound => AwsError::new("ResourceNotFoundException", "Resource not found", 404),
            Self::Conflict(message) => AwsError::new("ConflictException", message, 409),
            Self::Busy => AwsError::new(
                "ThrottlingException",
                "Local source upload or deployment capacity reached",
                429,
            ),
            Self::BackendBusy => AwsError::new(
                "ThrottlingException",
                "Local backend operation capacity reached",
                429,
            ),
            Self::Unsupported(message) => AwsError::new("UnsupportedOperation", message, 501),
            Self::Internal => {
                AwsError::new("InternalServerException", "Internal service failure", 500)
            }
        }
        .with_request_id(request_id)
        .render(AwsProtocol::RestJson)
        .into_response()
    }
}

#[derive(Clone)]
struct Target {
    account: String,
    region: String,
    app: String,
    environment: String,
}

impl Target {
    fn app(&self) -> Self {
        Self {
            environment: String::new(),
            ..self.clone()
        }
    }

    fn environment(&self, name: &str) -> Self {
        Self {
            environment: name.into(),
            ..self.clone()
        }
    }

    fn arn(&self) -> String {
        if self.app.is_empty() {
            return "*".into();
        }
        let resource = if self.environment.is_empty() {
            format!("{APP_PREFIX}{}", self.app)
        } else {
            format!(
                "{APP_PREFIX}{}{ENVIRONMENT_SEPARATOR}{}",
                self.app, self.environment
            )
        };
        Arn::for_resource(SERVICE, &self.region, &self.account, &resource).to_arn_string()
    }

    fn new_environment(&self, kind: EnvironmentType, permissions: Permissions) -> Value {
        json!({
            "AppName": self.app,
            "EnvironmentName": self.environment,
            "EnvironmentArn": self.arn(),
            "Type": kind.wire(),
            "EnvironmentRoleArn": permissions.execution_role_arn,
            "EnvironmentRolePermissionMode": permissions.permission_mode.wire(),
            "CreatedAt": crate::timestamp(),
        })
    }
}

enum Command {
    CreateApp {
        defaults: Box<[DefaultEnvironment; 2]>,
        build: Document,
        backend: Option<AppBackend>,
    },
    UpdateApp {
        patch: Document,
        backend: Option<AppBackend>,
    },
    GetApp,
    ListApps(Page),
    DeleteApp,
    DeleteBackend,
    CreateEnvironment {
        permissions: Permissions,
        backend: bool,
    },
    UpdateEnvironment {
        role: Option<String>,
        mode: Option<PermissionMode>,
    },
    GetEnvironment,
    ListEnvironments(Page),
    DeleteEnvironment,
    BackendRead(backend::Read),
    Release(release::Command),
}

impl Command {
    fn action(&self) -> &'static str {
        match self {
            Self::CreateApp { .. } => "amplifygen3:CreateApp",
            Self::UpdateApp { .. } => "amplifygen3:UpdateApp",
            Self::GetApp => "amplifygen3:GetApp",
            Self::ListApps(_) => "amplifygen3:ListApps",
            Self::DeleteApp => "amplifygen3:DeleteApp",
            Self::DeleteBackend => "amplifygen3:DeleteBackendFromApp",
            Self::CreateEnvironment { .. } => "amplifygen3:CreateEnvironment",
            Self::UpdateEnvironment { .. } => "amplifygen3:UpdateEnvironment",
            Self::GetEnvironment => "amplifygen3:GetEnvironment",
            Self::ListEnvironments(_) => "amplifygen3:ListEnvironments",
            Self::DeleteEnvironment => "amplifygen3:DeleteEnvironment",
            Self::BackendRead(command) => command.action(),
            Self::Release(command) => command.action(),
        }
    }

    fn writes(&self) -> bool {
        !matches!(
            self,
            Self::GetApp
                | Self::GetEnvironment
                | Self::ListApps(_)
                | Self::ListEnvironments(_)
                | Self::BackendRead(_)
        )
    }
}

struct Page {
    size: u32,
    next: Option<String>,
}

impl Page {
    fn parse(query: Option<&str>) -> Result<Self, Error> {
        Self::from_parameters(form_urlencoded::parse(query.unwrap_or_default().as_bytes()))
    }

    fn from_parameters<'a>(
        parameters: impl IntoIterator<Item = (std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>)>,
    ) -> Result<Self, Error> {
        let mut size = None;
        let mut next = None;
        for (key, value) in parameters {
            match key.as_ref() {
                "maxResults" if size.is_none() => {
                    size = Some(
                        value
                            .parse::<u32>()
                            .ok()
                            .filter(|value| (1..=MAX_RESULTS).contains(value))
                            .ok_or_else(|| {
                                Error::validation(format!(
                                    "maxResults must be between 1 and {MAX_RESULTS}"
                                ))
                            })?,
                    );
                }
                "nextToken" if next.is_none() && (1..=MAX_NEXT_TOKEN).contains(&value.len()) => {
                    next = Some(value.into_owned());
                }
                _ => return Err(Error::validation("Invalid pagination parameters")),
            }
        }
        Ok(Self {
            size: size.unwrap_or(MAX_RESULTS),
            next,
        })
    }
}

fn label(value: &str, field: &str) -> Result<String, Error> {
    let decoded = percent_decode_str(value)
        .decode_utf8()
        .map_err(|_| Error::validation(format!("Invalid {field} encoding")))?;
    model::name(&decoded, field)?;
    Ok(decoded.into_owned())
}

fn document(request: &ServiceRequest) -> Result<Document, Error> {
    if request.body.len() > MAX_BODY_BYTES {
        return Err(Error::validation("Request body exceeds the local limit"));
    }
    if request.body.is_empty() {
        return Ok(Document::new());
    }
    serde_json::from_slice(&request.body).map_err(|_| Error::validation("Expected a JSON object"))
}

fn route(request: &ServiceRequest) -> Result<(Command, Target), Error> {
    use Command::*;
    let mut target = Target {
        account: request.account_id.clone(),
        region: request.region.clone(),
        app: String::new(),
        environment: String::new(),
    };
    let segments: Vec<_> = request.uri.path().splitn(7, '/').collect();
    let query = request.uri.query();
    let command = match (&request.method, segments.as_slice()) {
        (&Method::POST, ["", "apps"]) => {
            let mut body = document(request)?;
            target.app = model::required_string(&mut body, "AppName")?;
            model::name(&target.app, "AppName")?;
            let defaults = body
                .remove("DefaultEnvironmentsConfiguration")
                .ok_or_else(|| Error::validation("DefaultEnvironmentsConfiguration is required"))?;
            let defaults = Box::new(model::defaults(defaults)?);
            let build = model::build_config(&mut body, false)?;
            let backend = model::app_backend(&mut body)?;
            if backend.is_none() && defaults.iter().any(DefaultEnvironment::requests_backend) {
                return Err(Error::validation(
                    "Environment backend settings require an app backend",
                ));
            }
            model::unsupported(&body, &["Tags", "SourceConfig"])?;
            CreateApp {
                defaults,
                build,
                backend,
            }
        }
        (&Method::GET, ["", "apps"]) => ListApps(Page::parse(query)?),
        (method, ["", "apps", app]) => {
            target.app = label(app, "AppName")?;
            match *method {
                Method::GET => GetApp,
                Method::DELETE => DeleteApp,
                Method::PATCH => {
                    let mut body = document(request)?;
                    let patch = model::build_config(&mut body, true)?;
                    let backend = model::app_backend(&mut body)?;
                    model::unsupported(&body, &["SourceConfig"])?;
                    UpdateApp { patch, backend }
                }
                _ => return Err(unknown_operation()),
            }
        }
        (&Method::DELETE, ["", "apps", app, "backend"]) => {
            target.app = label(app, "AppName")?;
            DeleteBackend
        }
        (method, ["", "apps", app, "environments"]) => {
            target.app = label(app, "AppName")?;
            match *method {
                Method::GET => ListEnvironments(Page::parse(query)?),
                Method::POST => {
                    let mut body = document(request)?;
                    target.environment = model::required_string(&mut body, "EnvironmentName")?;
                    model::name(&target.environment, "EnvironmentName")?;
                    let role = model::required_string(&mut body, "EnvironmentRoleArn")?;
                    model::validate_role(&role)?;
                    let mode = model::mode(&mut body)?.unwrap_or_default();
                    let backend = model::environment_backend(&mut body)?;
                    model::unsupported(
                        &body,
                        &[
                            "Tags",
                            "SourceConfig",
                            "Web",
                            "NetworkConfig",
                            "GradualRolloutConfig",
                        ],
                    )?;
                    CreateEnvironment {
                        permissions: Permissions {
                            execution_role_arn: role,
                            permission_mode: mode,
                        },
                        backend,
                    }
                }
                _ => return Err(unknown_operation()),
            }
        }
        (method, ["", "apps", app, "environments", environment, "branches", rest @ ..]) => {
            target.app = label(app, "AppName")?;
            target.environment = label(environment, "EnvironmentName")?;
            BackendRead(backend::branch_route(method, rest, query)?)
        }
        (method, ["", "branches", "api-keys", rest @ ..]) => {
            BackendRead(backend::key_route(method, rest, query, &mut target)?)
        }
        (method, ["", "apps", app, "environments", environment]) => {
            target.app = label(app, "AppName")?;
            target.environment = label(environment, "EnvironmentName")?;
            match *method {
                Method::GET => GetEnvironment,
                Method::DELETE => DeleteEnvironment,
                Method::PATCH => {
                    let mut body = document(request)?;
                    let role = model::optional_string(&mut body, "EnvironmentRoleArn")?;
                    if let Some(role) = role.as_deref() {
                        model::validate_role(role)?;
                    }
                    let mode = model::mode(&mut body)?;
                    model::unsupported(
                        &body,
                        &[
                            "SourceConfig",
                            "Web",
                            "NetworkConfig",
                            "GradualRolloutConfig",
                            "WafLogConfigs",
                        ],
                    )?;
                    UpdateEnvironment { role, mode }
                }
                _ => return Err(unknown_operation()),
            }
        }
        _ => release::route(request, &segments, &mut target)?
            .map(Release)
            .ok_or_else(unknown_operation)?,
    };
    if !matches!(
        command,
        ListApps(_)
            | ListEnvironments(_)
            | Release(release::Command::List(_))
            | BackendRead(
                backend::Read::Branches(_) | backend::Read::Key { .. } | backend::Read::Keys { .. }
            )
    ) && query.is_some_and(|query| !query.is_empty())
    {
        return Err(Error::validation("Unexpected query parameters"));
    }
    if matches!(request.method, Method::GET | Method::DELETE) && !request.body.is_empty() {
        return Err(Error::validation("Unexpected request body"));
    }
    Ok((command, target))
}

fn unknown_operation() -> Error {
    Error::Unsupported("Amplify Gen 3 operation is unsupported".into())
}

struct Caller {
    evaluator: Arc<dyn AuthorizationEvaluator>,
    identity: RequestIdentity,
    delegated: Option<CallerIdentity>,
    context: BTreeMap<String, Vec<String>>,
}

impl Caller {
    fn assign(&self, target: &Target, role: &str) -> Result<(), Error> {
        self.evaluator
            .authorize_service_role_assignment(ServiceRoleAuthorizationRequest {
                execution_region: Some(target.region.clone()),
                delegated_caller: self.delegated.clone(),
                caller_context: self.context.clone(),
                source_arn: Some(target.arn()),
                caller: self.identity.clone(),
                role_arn: role.into(),
                service_principal: SERVICE_PRINCIPAL.into(),
                action: "iam:PassRole".into(),
                resource: role.into(),
            })
            .map_err(|_| Error::Denied)
    }
}

fn assign(caller: Option<&Caller>, target: &Target, role: &str) -> Result<(), Error> {
    let arn = Arn::parse(role).map_err(|_| Error::Internal)?;
    if target.account != arn.account_id {
        return Err(Error::Denied);
    }
    if let Some(caller) = caller {
        caller.assign(target, role)?;
    }
    Ok(())
}

pub struct Handler {
    store: Arc<Store>,
    hosting: Hosting,
    registry: Weak<ServiceRegistry>,
    ssr: Option<Arc<SsrRuntime>>,
    gen3_backend: Option<Arc<BackendRuntime>>,
    backend_recovery: OnceCell<()>,
    backend_provisioning: Arc<Semaphore>,
}

impl Handler {
    fn authorize(
        &self,
        request: &ServiceRequest,
        command: &Command,
        target: &Target,
    ) -> Result<Option<Caller>, Error> {
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .filter(|evaluator| evaluator.strict_sigv4_required());
        let Some(evaluator) = evaluator else {
            return Ok(None);
        };
        let (identity, delegated) =
            verified_caller(evaluator.as_ref(), request).map_err(|_| Error::Denied)?;
        let mut context = verified_request_context(request);
        if !target.app.is_empty() {
            context.insert("aws:resourceaccount".into(), vec![target.account.clone()]);
        }
        evaluator
            .authorize(AuthorizationRequest {
                request_identity: identity.clone(),
                delegated_identity: delegated.clone(),
                source_service: SERVICE.into(),
                action: command.action().into(),
                resource: match command {
                    Command::Release(command) => command.resource(target),
                    Command::BackendRead(command) => command.resource(target),
                    _ => target.arn(),
                },
                context: context.clone(),
            })
            .map_err(|_| Error::Denied)?;
        Ok(Some(Caller {
            evaluator,
            identity,
            delegated,
            context,
        }))
    }

    async fn dispatch(&self, request: &ServiceRequest) -> Result<Value, Error> {
        use Command::*;
        let (command, target) = route(request)?;
        let caller = self.authorize(request, &command, &target)?;
        if let Release(command) = command {
            return self.release(command, target).await;
        }
        match &command {
            CreateApp { defaults, .. } => {
                for environment in defaults.iter() {
                    let name = environment
                        .environment_type
                        .default_name()
                        .ok_or(Error::Internal)?;
                    assign(
                        caller.as_ref(),
                        &target.environment(name),
                        &environment
                            .environment_permissions_config
                            .execution_role_arn,
                    )?;
                }
            }
            CreateEnvironment { permissions, .. } => {
                assign(caller.as_ref(), &target, &permissions.execution_role_arn)?
            }
            UpdateEnvironment {
                role: Some(role), ..
            } => assign(caller.as_ref(), &target, role)?,
            UpdateEnvironment { role: None, .. }
            | UpdateApp { .. }
            | GetApp
            | ListApps(_)
            | DeleteApp
            | DeleteBackend
            | GetEnvironment
            | ListEnvironments(_)
            | DeleteEnvironment
            | Release(_)
            | BackendRead(_) => {}
        };
        let command = match command {
            CreateApp {
                defaults,
                build,
                backend: Some(config),
            } => {
                return self
                    .create_backend_app(target, *defaults, build, config)
                    .await;
            }
            UpdateApp {
                patch,
                backend: Some(config),
            } => return self.configure_backend(target, patch, config).await,
            CreateEnvironment {
                permissions,
                backend,
            } => return self.create_environment(target, permissions, backend).await,
            DeleteApp | DeleteEnvironment => return self.delete_with_backend(target, false).await,
            DeleteBackend => return self.delete_with_backend(target, true).await,
            BackendRead(command) => return self.read_backend(command, target).await,
            remaining => remaining,
        };
        self.store
            .run(command.writes(), move |store, db| match command {
                CreateApp {
                    defaults,
                    build,
                    backend: None,
                } => create_app_rows(store, db, &target, &defaults, build, None),
                GetApp | GetEnvironment => store.get(db, &target),
                ListApps(page) => store.list(db, &target, page.size, page.next.as_deref()),
                ListEnvironments(page) => {
                    store.get(db, &target)?;
                    store.list(db, &target, page.size, page.next.as_deref())
                }
                UpdateApp {
                    patch,
                    backend: None,
                } => {
                    let mut app = store.get(db, &target)?;
                    if !patch.is_empty() {
                        update_app_web(&mut app, patch)?;
                        app["UpdatedAt"] = json!(crate::timestamp());
                        store.update(db, &target, &app)?;
                    }
                    Ok(json!({}))
                }
                UpdateEnvironment { role, mode } => {
                    let mut environment = store.get(db, &target)?;
                    if role.is_some() || mode.is_some() {
                        if let Some(role) = role {
                            environment["EnvironmentRoleArn"] = json!(role);
                        } else if matches!(mode, Some(PermissionMode::Full)) {
                            let stored = environment["EnvironmentRoleArn"]
                                .as_str()
                                .ok_or(Error::Internal)?;
                            assign(caller.as_ref(), &target, stored)?;
                        }
                        if let Some(mode) = mode {
                            environment["EnvironmentRolePermissionMode"] = json!(mode.wire());
                        }
                        environment["UpdatedAt"] = json!(crate::timestamp());
                        store.update(db, &target, &environment)?;
                    }
                    Ok(json!({}))
                }
                CreateApp {
                    backend: Some(_), ..
                }
                | UpdateApp {
                    backend: Some(_), ..
                }
                | CreateEnvironment { .. }
                | DeleteApp
                | DeleteBackend
                | DeleteEnvironment
                | BackendRead(_)
                | Release(_) => Err(Error::Internal),
            })
            .await
    }
}

fn create_app_rows(
    store: &Store,
    db: &rusqlite::Transaction<'_>,
    target: &Target,
    defaults: &[DefaultEnvironment; 2],
    build: Document,
    backend: Option<Value>,
) -> Result<Value, Error> {
    let arn = target.arn();
    let mut app = json!({
        "AppName": target.app, "AppArn": arn, "CreatedAt": crate::timestamp(),
        "Web": model::initial_web(build),
    });
    if let Some(backend) = backend {
        app["Backend"] = backend;
    }
    store.create(db, target, &app)?;
    for environment in defaults {
        let name = environment
            .environment_type
            .default_name()
            .ok_or(Error::Internal)?;
        let scope = target.environment(name);
        let value = scope.new_environment(
            environment.environment_type,
            environment.environment_permissions_config.clone(),
        );
        store.create(db, &scope, &value)?;
    }
    Ok(json!({"AppArn": arn}))
}

fn update_app_web(app: &mut Value, patch: Document) -> Result<(), Error> {
    if !patch.is_empty() {
        let config = app
            .pointer_mut("/Web/BuildConfig")
            .and_then(Value::as_object_mut)
            .ok_or(Error::Internal)?;
        config.extend(patch);
        if config.get("RootDirectory").and_then(Value::as_str) == Some("") {
            config.remove("RootDirectory");
        }
    }
    Ok(())
}

#[async_trait]
impl NativeHandler for Handler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let account = account.to_owned();
        self.store
            .run(false, move |_, txn| {
                crate::store::resource_regions(
                    txn,
                    "SELECT DISTINCT region FROM amplifygen3_resources WHERE account = ?1 ORDER BY region",
                    &account,
                ).map_err(Error::from)
            })
            .await
            .map_err(|_| "Amplify inventory unavailable")
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        match self.dispatch(&request).await {
            Ok(value) => {
                let mut response = if value.is_null() {
                    StatusCode::NO_CONTENT.into_response()
                } else {
                    axum::Json(value).into_response()
                };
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
    port: Option<NonZeroU16>,
    ssr: Arc<SsrRuntime>,
    backend: Arc<BackendRuntime>,
) -> Result<Arc<Handler>, &'static str> {
    let cipher = StateCipher::from_env().map_err(|_| "Amplify Gen 3 state key is unavailable")?;
    let store = Store::open(db, cipher).map_err(|_| {
        "Amplify Gen 3 state initialization failed; check the database and master key"
    })?;
    let handler = Arc::new(Handler {
        store: Arc::new(store),
        hosting: Hosting::new(port),
        registry: Arc::downgrade(registry),
        ssr: Some(ssr),
        gen3_backend: Some(backend),
        backend_recovery: OnceCell::new(),
        backend_provisioning: Arc::new(Semaphore::new(backend::MAX_PROVISION_JOBS)),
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
