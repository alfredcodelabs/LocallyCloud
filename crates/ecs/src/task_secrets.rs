use super::{
    CallerIdentity, EcsError, EcsHandler, HeaderMap, IdentityPropagator, Method, RequestIdentity,
    Scope, ServiceRoleAuthorizationRequest, MAX_BODY,
};
use axum::http::{HeaderValue, StatusCode, Uri};
use locallycloud_core::{
    integration::{arn::Arn, authorization::AuthorizationError},
    registry::ServiceName,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap},
    time::Duration,
};

const MAX_SECRETS: usize = 100;
const MAX_REFERENCE_BYTES: usize = 2048;
const MAX_ENV_NAME_BYTES: usize = 256;
const RETRIEVAL_TIMEOUT: Duration = Duration::from_secs(10);
const ECS_TASKS_PRINCIPAL: &str = "ecs-tasks.amazonaws.com";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct TaskSecret {
    name: String,
    value_from: String,
}

enum SecretSource {
    SecretsManager {
        arn: String,
        key: Option<String>,
        version_stage: Option<String>,
        version_id: Option<String>,
    },
    ParameterStore {
        name: String,
        arn: String,
    },
}

enum SecretReadFailure {
    AccessDenied,
    RoleTrustDenied,
    ParameterNotFound,
    InvalidResponse,
    ServiceRejected,
}

impl SecretReadFailure {
    fn into_ecs_error(self, action: &str, arn: &str) -> EcsError {
        let cause = match self {
            Self::AccessDenied => "Access denied",
            Self::RoleTrustDenied => "Execution role trust denied",
            Self::ParameterNotFound => "Parameter not found",
            Self::InvalidResponse => "Invalid secret response",
            Self::ServiceRejected => "Secret service rejected the request",
        };
        EcsError::Client(format!(
            "Unable to retrieve an ECS container secret with the task execution role: {action} on {arn}. {cause}"
        ))
    }
}

fn invalid_reference() -> EcsError {
    EcsError::InvalidParameter("Invalid or unsupported ECS container secret reference".into())
}

fn retrieval_failed() -> EcsError {
    EcsError::Client(
        "Unable to retrieve an ECS container secret with the task execution role".into(),
    )
}

impl SecretSource {
    fn parse(reference: &str, scope: &Scope) -> Result<Self, EcsError> {
        if reference.is_empty()
            || reference.len() > MAX_REFERENCE_BYTES
            || reference
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(invalid_reference());
        }
        if !reference.starts_with("arn:") {
            let path = reference.trim_start_matches('/');
            if path.is_empty()
                || !path
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/_.-".contains(&c))
                || path.starts_with("aws/reference/secretsmanager/")
            {
                return Err(invalid_reference());
            }
            return Ok(Self::ParameterStore {
                name: reference.into(),
                arn: Arn::for_resource(
                    "ssm",
                    &scope.region,
                    &scope.account,
                    &format!("parameter/{path}"),
                )
                .to_arn_string(),
            });
        }
        let mut arn = Arn::parse(reference).map_err(|_| invalid_reference())?;
        if arn.partition != "aws" || arn.account_id != scope.account || arn.region != scope.region {
            return Err(invalid_reference());
        }
        match arn.service.as_str() {
            "ssm"
                if arn.resource.strip_prefix("parameter/").is_some_and(|name| {
                    !name.is_empty() && !name.starts_with("aws/reference/secretsmanager/")
                }) =>
            {
                Ok(Self::ParameterStore {
                    name: reference.into(),
                    arn: reference.into(),
                })
            }
            "secretsmanager" => {
                let tail = arn
                    .resource
                    .strip_prefix("secret:")
                    .ok_or_else(invalid_reference)?;
                let mut parts = tail.split(':');
                let name = parts
                    .next()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(invalid_reference)?
                    .to_owned();
                let mut selector = || {
                    parts
                        .next()
                        .filter(|value| !value.is_empty())
                        .map(str::to_owned)
                };
                let key = selector();
                let version_stage = selector();
                let version_id = selector();
                if parts.next().is_some() || (version_stage.is_some() && version_id.is_some()) {
                    return Err(invalid_reference());
                }
                arn.resource = format!("secret:{name}");
                Ok(Self::SecretsManager {
                    arn: arn.to_arn_string(),
                    key,
                    version_stage,
                    version_id,
                })
            }
            _ => Err(invalid_reference()),
        }
    }

    fn request(&self) -> (&'static str, &'static str, &'static str, &str, Value) {
        match self {
            Self::SecretsManager {
                arn,
                version_stage,
                version_id,
                ..
            } => {
                let mut input = json!({"SecretId":arn});
                if let Some(stage) = version_stage {
                    input["VersionStage"] = stage.clone().into();
                }
                if let Some(id) = version_id {
                    input["VersionId"] = id.clone().into();
                }
                (
                    "secretsmanager",
                    "secretsmanager.GetSecretValue",
                    "secretsmanager:GetSecretValue",
                    arn,
                    input,
                )
            }
            Self::ParameterStore { name, arn } => (
                "ssm",
                "AmazonSSM.GetParameters",
                "ssm:GetParameters",
                arn,
                json!({"Names":[name], "WithDecryption":true}),
            ),
        }
    }

    fn value(&self, output: &Value) -> Result<String, SecretReadFailure> {
        use SecretReadFailure::{InvalidResponse, ParameterNotFound};

        let value = match self {
            Self::SecretsManager { key: Some(key), .. } => {
                let secret = output["SecretString"].as_str().ok_or(InvalidResponse)?;
                let document: Value = serde_json::from_str(secret).map_err(|_| InvalidResponse)?;
                let selected = document.get(key).ok_or(InvalidResponse)?;
                match selected.as_str() {
                    Some(value) => value.to_owned(),
                    None => selected.to_string(),
                }
            }
            Self::SecretsManager { key: None, .. } => output["SecretString"]
                .as_str()
                .ok_or(InvalidResponse)?
                .to_owned(),
            Self::ParameterStore { name, .. } => {
                if output["InvalidParameters"]
                    .as_array()
                    .is_some_and(|parameters| {
                        parameters
                            .iter()
                            .any(|parameter| parameter.as_str() == Some(name.as_str()))
                    })
                {
                    return Err(ParameterNotFound);
                }
                let parameters = output["Parameters"].as_array().ok_or(InvalidResponse)?;
                let [parameter] = parameters.as_slice() else {
                    return Err(InvalidResponse);
                };
                parameter["Value"]
                    .as_str()
                    .ok_or(InvalidResponse)?
                    .to_owned()
            }
        };
        if value.contains('\0') {
            return Err(InvalidResponse);
        }
        Ok(value)
    }
}

pub(super) fn validate_secrets(secrets: &[TaskSecret], scope: &Scope) -> Result<(), EcsError> {
    if secrets.len() > MAX_SECRETS {
        return Err(EcsError::InvalidParameter(format!(
            "At most {MAX_SECRETS} container secrets are supported"
        )));
    }
    let mut names = BTreeSet::new();
    for secret in secrets {
        if secret.name.is_empty()
            || secret.name.len() > MAX_ENV_NAME_BYTES
            || secret.name.chars().any(|c| c == '=' || c.is_control())
            || !names.insert(&secret.name)
        {
            return Err(EcsError::InvalidParameter(
                "Container secret environment names must be valid and unique".into(),
            ));
        }
        SecretSource::parse(&secret.value_from, scope)?;
    }
    Ok(())
}

impl EcsHandler {
    pub(super) async fn resolve_task_secrets(
        &self,
        secrets: &[TaskSecret],
        scope: &Scope,
        execution_role: Option<&str>,
        task_id: &str,
    ) -> Result<HashMap<String, String>, EcsError> {
        if secrets.is_empty() {
            return Ok(HashMap::new());
        }
        validate_secrets(secrets, scope)?;
        let role = execution_role.ok_or_else(retrieval_failed)?;
        let registry = self.registry.upgrade().ok_or_else(retrieval_failed)?;
        let evaluator = registry
            .authorization_evaluator(&ServiceName::new("iam"))
            .ok_or_else(retrieval_failed)?;
        let dispatcher = registry
            .internal_dispatcher()
            .ok_or_else(retrieval_failed)?;
        let role_identity = CallerIdentity::AssumedRole {
            role_arn: role.into(),
            session_name: task_id.into(),
        };
        tokio::time::timeout(RETRIEVAL_TIMEOUT, async {
            let mut resolved = HashMap::new();
            let mut size = 0usize;
            for secret in secrets {
                let source = SecretSource::parse(&secret.value_from, scope)?;
                let (service, target, action, arn, input) = source.request();
                let failed = |cause: SecretReadFailure| cause.into_ecs_error(action, arn);
                registry
                    .native_handler(&ServiceName::new(service))
                    .ok_or_else(retrieval_failed)?;
                // The destination composes identity and resource policies and performs any KMS check.
                evaluator
                    .authorize_service_role_trust(ServiceRoleAuthorizationRequest {
                        execution_region: Some(scope.region.clone()),
                        delegated_caller: None,
                        caller_context: Default::default(),
                        source_arn: None,
                        caller: RequestIdentity {
                            account_id: scope.account.clone(),
                            access_key_id: None,
                            arn: None,
                        },
                        role_arn: role.into(),
                        service_principal: ECS_TASKS_PRINCIPAL.into(),
                        action: action.into(),
                        resource: arn.into(),
                    })
                    .map_err(|error| match error {
                        AuthorizationError::Denied => failed(SecretReadFailure::RoleTrustDenied),
                        AuthorizationError::Unavailable
                        | AuthorizationError::InvalidRequest
                        | AuthorizationError::Internal => retrieval_failed(),
                    })?;
                let mut headers = HeaderMap::new();
                headers.insert(
                    "content-type",
                    HeaderValue::from_static(super::CONTENT_TYPE),
                );
                headers.insert("x-amz-target", HeaderValue::from_static(target));
                IdentityPropagator::attach(&mut headers, &role_identity);
                let response = dispatcher
                    .dispatch_scoped(
                        &Method::POST,
                        &Uri::from_static("/"),
                        &headers,
                        input.to_string().into(),
                        &uuid::Uuid::new_v4().to_string(),
                        &scope.account,
                        &scope.region,
                    )
                    .await;
                match response.status() {
                    status if status.is_success() => {}
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                        return Err(failed(SecretReadFailure::AccessDenied));
                    }
                    _ => return Err(failed(SecretReadFailure::ServiceRejected)),
                }
                let body = axum::body::to_bytes(response.into_body(), MAX_BODY)
                    .await
                    .map_err(|_| failed(SecretReadFailure::InvalidResponse))?;
                let output = serde_json::from_slice(&body)
                    .map_err(|_| failed(SecretReadFailure::InvalidResponse))?;
                let value = source.value(&output).map_err(failed)?;
                size += secret.name.len() + value.len();
                if size > MAX_BODY {
                    return Err(retrieval_failed());
                }
                resolved.insert(secret.name.clone(), value);
            }
            Ok(resolved)
        })
        .await
        .map_err(|_| retrieval_failed())?
    }
}
