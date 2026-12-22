//! Stateless Parameter Store references to Secrets Manager.
use super::*;
use locallycloud_core::integration::authorization::AuthorizationError;

const PREFIX: &str = "aws/reference/secretsmanager/";
const SECRET_NAME_MAX: usize = 512;
const STAGE_MAX: usize = 256;
const VERSION_ID_LENGTH: std::ops::RangeInclusive<usize> = 32..=64;
const MAX_NATIVE_SECRET_RESPONSE_BYTES: usize = 1024 * 1024;
const WITH_DECRYPTION_REQUIRED: &str =
    "WithDecryption flag must be True for retrieving a Secret Manager secret.";
const DEPENDENCY_FAILED: &str = "An error occurred while calling one AWS dependency service.";

pub(super) struct SecretReference<'a> {
    parameter_name: &'a str,
    secret_id: &'a str,
    selector: Option<&'a str>,
}

impl<'a> SecretReference<'a> {
    pub(super) fn parse(name: &'a str) -> Result<Option<Self>, SsmError> {
        let name = name.trim();
        let (parameter_name, selector) = name
            .split_once(':')
            .map_or((name, None), |(name, selector)| (name, Some(selector)));
        let canonical = parameter_name.strip_prefix('/').unwrap_or(parameter_name);
        let Some(secret_id) = canonical.strip_prefix(PREFIX) else {
            return Ok(None);
        };
        super::batch::validate_query_name(name)?;
        if secret_id.is_empty()
            || secret_id.len() > SECRET_NAME_MAX
            || !secret_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/_+=.@-".contains(&byte))
            || selector.is_some_and(|selector| {
                selector.is_empty()
                    || selector.len() > STAGE_MAX
                    || !selector
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            })
        {
            return Err(SsmError::Validation);
        }
        Ok(Some(Self {
            parameter_name,
            secret_id,
            selector,
        }))
    }
}

impl SsmHandler {
    pub(super) async fn get_secret_reference(
        &self,
        reference: SecretReference<'_>,
        with_decryption: Option<bool>,
        scope: &Scope,
        request: &ServiceRequest,
        action: &str,
    ) -> Result<Value, SsmError> {
        self.authorize(
            request,
            action,
            &scope.parameter_arn(reference.parameter_name),
        )?;
        if with_decryption != Some(true) {
            return Err(SsmError::ValidationMessage(WITH_DECRYPTION_REQUIRED));
        }

        let dispatcher = self.dispatcher()?;
        let read = |selector_field: &str, selector: Option<&str>| {
            let mut body = json!({"SecretId":reference.secret_id});
            if let Some(selector) = selector {
                body[selector_field] = selector.into();
            }
            dispatch_secret_read(&dispatcher, body, request)
        };
        let body = match read("VersionStage", reference.selector).await {
            Err(SsmError::ParameterNotFound)
                if reference
                    .selector
                    .is_some_and(|selector| VERSION_ID_LENGTH.contains(&selector.len())) =>
            {
                read("VersionId", reference.selector).await?
            }
            result => result?,
        };
        let secret: Value = serde_json::from_str(&body).map_err(|_| SsmError::Internal)?;
        // The wire response already carries binary secrets as base64.
        let value = secret
            .get("SecretString")
            .or_else(|| secret.get("SecretBinary"))
            .and_then(Value::as_str)
            .ok_or(SsmError::Internal)?;
        let arn = secret
            .get("ARN")
            .and_then(Value::as_str)
            .ok_or(SsmError::Internal)?;
        let created = secret
            .get("CreatedDate")
            .and_then(Value::as_f64)
            .ok_or(SsmError::Internal)?;
        let mut parameter = json!({
            "Name": reference.parameter_name,
            "Type": "SecureString",
            "Version": 0,
            "Value": value,
            "LastModifiedDate": created,
            "ARN": arn,
            "SourceResult": body,
            "DataType": "text",
        });
        if let Some(selector) = reference.selector {
            parameter["Selector"] = format!(":{selector}").into();
        }
        Ok(json!({"Parameter":parameter}))
    }
}

async fn dispatch_secret_read(
    dispatcher: &locallycloud_core::integration::InternalDispatcher,
    body: Value,
    request: &ServiceRequest,
) -> Result<String, SsmError> {
    let response = dispatcher
        .forward_ssm_secret_read(request, body.to_string().into())
        .await
        .map_err(|error| match error {
            AuthorizationError::Denied => SsmError::AccessDenied,
            AuthorizationError::Unavailable => SsmError::ValidationMessage(DEPENDENCY_FAILED),
            _ => SsmError::Internal,
        })?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), MAX_NATIVE_SECRET_RESPONSE_BYTES)
        .await
        .map_err(|_| SsmError::Internal)?;
    if status.is_success() {
        return String::from_utf8(body.to_vec()).map_err(|_| SsmError::Internal);
    }
    let error: Value = serde_json::from_slice(&body).map_err(|_| SsmError::Internal)?;
    match error.get("__type").and_then(Value::as_str) {
        Some("ResourceNotFoundException" | "InvalidRequestException") => {
            Err(SsmError::ParameterNotFound)
        }
        _ if status.is_client_error() => Err(SsmError::ValidationMessage(DEPENDENCY_FAILED)),
        _ => Err(SsmError::Internal),
    }
}
