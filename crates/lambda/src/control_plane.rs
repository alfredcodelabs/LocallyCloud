//! Lambda control-plane operations (REST-JSON).
//!
//! Each operation returns `(http_status, optional_json_body)` or a [`LambdaError`]. The
//! service handler turns these into HTTP responses. Region and account come from the
//! resolved request context, never hardcoded.

use serde_json::Value;
use uuid::Uuid;

use crate::error::LambdaError;
use crate::image::{FunctionImage, ImageConfig};
use crate::model::{
    compute_zip_code, function_arn, function_url_id, is_supported_runtime, layer_arn,
    resolve_function_name, Alias, ApplicationLogLevel, FunctionStore, FunctionUrlConfig,
    LambdaFunction, LayerStore, LayerVersion, LogFormat, LoggingConfig, SystemLogLevel,
    TracingMode, VpcConfig, DEFAULT_EPHEMERAL_MB, DEFAULT_MEMORY_MB, DEFAULT_TIMEOUT_SECS,
    MAX_EPHEMERAL_MB, MAX_MEMORY_MB, MAX_TIMEOUT_SECS, MIN_EPHEMERAL_MB, MIN_MEMORY_MB,
    MIN_TIMEOUT_SECS,
};

type OpResult = Result<(u16, Option<Value>), LambdaError>;

/// `CreateFunction` — validates, stores, and returns HTTP 201 with the configuration.
pub fn create_function(
    store: &FunctionStore,
    region: &str,
    account: &str,
    input: &Value,
    vpc_config: Option<Option<VpcConfig>>,
) -> OpResult {
    create_function_with_image(store, region, account, input, vpc_config, None)
}

/// `CreateFunction` with the image an Image package request already resolved in ECR.
pub fn create_function_with_image(
    store: &FunctionStore,
    region: &str,
    account: &str,
    input: &Value,
    vpc_config: Option<Option<VpcConfig>>,
    image: Option<FunctionImage>,
) -> OpResult {
    if input.get("VpcConfig").is_some() && vpc_config.is_none() {
        return Err(LambdaError::InvalidParameterValue(
            "VpcConfig requires a valid EC2 network selection".into(),
        ));
    }
    let reference = require_str(input, "FunctionName")?;
    crate::model::validate_function_scope(reference, region, account)?;
    let name = resolve_function_name(reference, region)?;
    let role = require_str(input, "Role")?;

    let package_type = input
        .get("PackageType")
        .and_then(Value::as_str)
        .unwrap_or("Zip");
    let is_image = match package_type {
        "Zip" => false,
        "Image" => true,
        other => {
            return Err(LambdaError::InvalidParameterValue(format!(
                "invalid PackageType: {other}"
            )))
        }
    };
    validate_env(input)?;
    let publish = optional_bool(input, "Publish")?;
    let environment = environment_variables(input);
    let tracing_mode = tracing_mode(input)?.unwrap_or_default();
    let mut logging_config = LoggingConfig::default();
    if let Some(patch) = logging_config_patch(input)? {
        patch.apply(&mut logging_config);
    }

    let (runtime, handler, code_sha256, code_size, code_zip) = if is_image {
        validate_image_fields(input)?;
        let resolved = image.as_ref().ok_or_else(|| {
            LambdaError::InvalidParameterValue(
                "Code.ImageUri is required for Image packages".into(),
            )
        })?;
        (None, None, resolved.code_sha256(), 0, None)
    } else {
        if input.get("ImageConfig").is_some() {
            return Err(image_config_requires_image());
        }
        let runtime = require_str(input, "Runtime")?;
        if !is_supported_runtime(runtime) {
            return Err(LambdaError::InvalidParameterValue(format!(
                "Value {runtime} at 'runtime' failed to satisfy constraint: a supported runtime"
            )));
        }
        let handler = require_str(input, "Handler")?;
        let (code_sha256, code_size) = resolve_code(input)?;
        let code_zip = input
            .get("Code")
            .and_then(|c| c.get("ZipFile"))
            .and_then(Value::as_str)
            .and_then(crate::model::decode_inline_zip)
            .map(std::sync::Arc::<[u8]>::from);
        (
            Some(runtime.to_string()),
            Some(handler.to_string()),
            code_sha256,
            code_size,
            code_zip,
        )
    };

    let timeout = timeout_field(input)?.unwrap_or(DEFAULT_TIMEOUT_SECS);
    let memory_size = memory_field(input)?.unwrap_or(DEFAULT_MEMORY_MB);
    let ephemeral_storage = ephemeral_field(input)?.unwrap_or(DEFAULT_EPHEMERAL_MB);

    let architectures = parse_architectures(input)?.unwrap_or_else(|| vec!["x86_64".to_string()]);
    let description = input
        .get("Description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let dead_letter_arn = input
        .get("DeadLetterConfig")
        .and_then(|d| d.get("TargetArn"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let func = LambdaFunction {
        function_arn: function_arn(region, account, &name),
        function_name: name,
        runtime,
        role: role.to_string(),
        handler,
        package_type: package_type.to_string(),
        code_sha256,
        code_size,
        description,
        timeout,
        memory_size,
        ephemeral_storage,
        architectures,
        environment,
        layers: parse_layers(input)?,
        version: "$LATEST".to_string(),
        last_modified: now_iso8601(),
        revision_id: Uuid::new_v4().to_string(),
        state: "Active".to_string(),
        code_zip,
        dead_letter_arn,
        vpc_config: vpc_config.flatten(),
        tracing_mode,
        logging_config,
        image: image.filter(|_| is_image),
    };
    store.create(account, region, func.clone())?;
    if publish {
        return publish_version(store, region, account, &func.function_name);
    }
    Ok((201, Some(func.to_configuration_json())))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LoggingConfigPatch {
    log_format: Option<LogFormat>,
    application_log_level: Option<ApplicationLogLevel>,
    system_log_level: Option<SystemLogLevel>,
    log_group: Option<String>,
}

impl LoggingConfigPatch {
    fn apply(self, config: &mut LoggingConfig) {
        if let Some(format) = self.log_format {
            config.log_format = format;
            if format == LogFormat::Text {
                config.application_log_level = None;
                config.system_log_level = None;
            }
        }
        if let Some(level) = self.application_log_level {
            config.application_log_level = Some(level);
        }
        if let Some(level) = self.system_log_level {
            config.system_log_level = Some(level);
        }
        if let Some(group) = self.log_group {
            config.log_group = Some(group);
        }
    }
}

fn logging_config_patch(input: &Value) -> Result<Option<LoggingConfigPatch>, LambdaError> {
    let Some(value) = input.get("LoggingConfig") else {
        return Ok(None);
    };
    if !value.is_object() {
        return Err(LambdaError::InvalidParameterValue(
            "LoggingConfig must be an object".into(),
        ));
    }
    if [
        "LogFormat",
        "ApplicationLogLevel",
        "SystemLogLevel",
        "LogGroup",
    ]
    .iter()
    .any(|field| value.get(field).is_some_and(Value::is_null))
    {
        return Err(LambdaError::InvalidParameterValue(
            "LoggingConfig fields cannot be null".into(),
        ));
    }
    let patch: LoggingConfigPatch = serde_json::from_value(value.clone()).map_err(|error| {
        LambdaError::InvalidParameterValue(format!("Invalid LoggingConfig: {error}"))
    })?;
    if let Some(group) = &patch.log_group {
        if group.is_empty()
            || group.len() > 512
            || !group.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'/' | b'#')
            })
        {
            return Err(LambdaError::InvalidParameterValue(
                "LoggingConfig.LogGroup must contain 1 to 512 characters from [._/#A-Za-z0-9-]"
                    .into(),
            ));
        }
    }
    Ok(Some(patch))
}

/// `TracingConfig.Mode` when supplied; `Mode` is optional within `TracingConfig`.
fn tracing_mode(input: &Value) -> Result<Option<TracingMode>, LambdaError> {
    let Some(config) = input.get("TracingConfig") else {
        return Ok(None);
    };
    let config = config.as_object().ok_or_else(|| {
        LambdaError::InvalidParameterValue("TracingConfig must be an object".into())
    })?;
    match config.get("Mode") {
        None => Ok(None),
        Some(Value::String(mode)) => TracingMode::parse(mode).map(Some).ok_or_else(|| {
            LambdaError::InvalidParameterValue(format!(
                "Value {mode} at 'tracingConfig.mode' failed to satisfy constraint: Member must satisfy enum value set: [Active, PassThrough]"
            ))
        }),
        Some(_) => Err(LambdaError::InvalidParameterValue(
            "TracingConfig.Mode must be a string".into(),
        )),
    }
}

/// Reject a user `Environment` that sets a reserved variable (Requirement 21.7).
fn validate_env(input: &Value) -> Result<(), LambdaError> {
    crate::exec_env::validate_environment(&environment_variables(input))
}

fn environment_variables(input: &Value) -> std::collections::BTreeMap<String, String> {
    input
        .get("Environment")
        .and_then(|environment| environment.get("Variables"))
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| value.as_str().map(|value| (key.clone(), value.to_string())))
        .collect()
}

// ---- Provisioned concurrency ----

/// Confirm a qualifier names an existing published version or alias (not `$LATEST`).
fn require_qualifier(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    qualifier: &str,
) -> Result<(), LambdaError> {
    if qualifier.is_empty() || qualifier == "$LATEST" {
        return Err(LambdaError::InvalidParameterValue(
            "provisioned concurrency requires a version or alias qualifier, not $LATEST".into(),
        ));
    }
    let exists = store.version_exists(account, region, name, qualifier)
        || store.get_alias(account, region, name, qualifier).is_some();
    if exists {
        Ok(())
    } else {
        Err(not_found(name))
    }
}

/// `PutProvisionedConcurrencyConfig` (HTTP 202).
pub fn put_provisioned_concurrency(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    qualifier: &str,
    input: &Value,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    require_qualifier(store, region, account, &name, qualifier)?;
    let requested = ranged_u32(
        input.get("ProvisionedConcurrentExecutions"),
        "ProvisionedConcurrentExecutions",
        1,
        u32::MAX,
    )?
    .ok_or_else(|| {
        LambdaError::InvalidParameterValue("ProvisionedConcurrentExecutions is required".into())
    })?;
    let config = crate::model::ProvisionedConfig {
        requested,
        last_modified: now_iso8601(),
    };
    store.set_provisioned(account, region, &name, qualifier, config.clone());
    Ok((202, Some(config.to_json())))
}

/// `GetProvisionedConcurrencyConfig` (HTTP 200).
pub fn get_provisioned_concurrency(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    qualifier: &str,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let config = store
        .get_provisioned(account, region, &name, qualifier)
        .ok_or_else(|| not_found(&name))?;
    Ok((200, Some(config.to_json())))
}

/// `DeleteProvisionedConcurrencyConfig` (HTTP 204).
pub fn delete_provisioned_concurrency(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    qualifier: &str,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    store.delete_provisioned(account, region, &name, qualifier);
    Ok((204, None))
}

/// `ListProvisionedConcurrencyConfigs` (HTTP 200).
pub fn list_provisioned_concurrency(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let base = store
        .function_base_arn(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let configs = store
        .list_provisioned(account, region, &name)
        .unwrap_or_default();
    let list: Vec<Value> = configs
        .into_iter()
        .map(|(qualifier, c)| {
            let mut obj = c.to_json();
            obj["FunctionArn"] = Value::String(format!("{base}:{qualifier}"));
            obj
        })
        .collect();
    Ok((
        200,
        Some(serde_json::json!({ "ProvisionedConcurrencyConfigs": list })),
    ))
}

/// `GetFunction` — returns the configuration plus a `Code` location.
pub fn get_function(store: &FunctionStore, region: &str, account: &str, name: &str) -> OpResult {
    let f = lookup(store, region, account, name)?;
    let code = match &f.image {
        Some(image) => image.code_location(),
        None => serde_json::json!({
            "RepositoryType": "S3",
            "Location": format!("{}/code", f.function_arn)
        }),
    };
    let mut body = serde_json::json!({
        "Configuration": f.to_configuration_json(),
        "Code": code,
    });
    if let Some(Some(value)) = store.get_reserved_concurrency(account, region, &f.function_name) {
        body["Concurrency"] = serde_json::json!({"ReservedConcurrentExecutions": value});
    }
    Ok((200, Some(body)))
}

/// `GetFunctionConfiguration` — returns the configuration only.
pub fn get_function_configuration(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    let f = lookup(store, region, account, name)?;
    Ok((200, Some(f.to_configuration_json())))
}

/// AWS `ListFunctions`: `MaxItems` accepts 1–10,000 and a page holds at most 50 functions.
const LIST_FUNCTIONS_MAX_ITEMS: usize = 10_000;
const LIST_FUNCTIONS_PAGE: usize = 50;

/// `ListFunctions` — one page of the scope's functions sorted by name; `NextMarker` is the
/// last returned name.
pub fn list_functions(
    store: &FunctionStore,
    region: &str,
    account: &str,
    marker: Option<&str>,
    max_items: Option<&str>,
) -> OpResult {
    let limit = match max_items {
        None => LIST_FUNCTIONS_PAGE,
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|items| (1..=LIST_FUNCTIONS_MAX_ITEMS).contains(items))
            .ok_or_else(|| {
                LambdaError::InvalidParameterValue(format!(
                    "MaxItems must be an integer between 1 and {LIST_FUNCTIONS_MAX_ITEMS}"
                ))
            })?
            .min(LIST_FUNCTIONS_PAGE),
    };
    let functions = store.list(account, region);
    let start = marker.map_or(0, |marker| {
        functions.partition_point(|function| function.function_name.as_str() <= marker)
    });
    let page: Vec<&LambdaFunction> = functions.iter().skip(start).take(limit).collect();
    let mut body = serde_json::json!({
        "Functions": page.iter().map(|function| function.to_configuration_json()).collect::<Vec<_>>()
    });
    if start + page.len() < functions.len() {
        if let Some(last) = page.last() {
            body["NextMarker"] = Value::String(last.function_name.clone());
        }
    }
    Ok((200, Some(body)))
}

/// `DeleteFunction` — removes the function, returning HTTP 204.
pub fn delete_function(store: &FunctionStore, region: &str, account: &str, name: &str) -> OpResult {
    crate::model::validate_function_scope(name, region, account)?;
    if crate::model::function_qualifier(name).is_some() {
        return Err(LambdaError::NotImplemented(
            "Deleting a qualified Lambda function is not supported".into(),
        ));
    }

    let name = resolve_function_name(name, region)?;
    if store.delete(account, region, &name)? {
        Ok((204, None))
    } else {
        Err(not_found(&name))
    }
}

fn policy_target(
    store: &FunctionStore,
    region: &str,
    account: &str,
    reference: &str,
    qualifier: Option<&str>,
) -> Result<(String, String), LambdaError> {
    crate::model::validate_function_scope(reference, region, account)?;
    let name = resolve_function_name(reference, region)?;
    let resource = store
        .function_base_arn(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let combined = crate::event_invoke::reference(reference, qualifier)?;
    if qualifier.is_none() && crate::model::function_qualifier(reference).is_none() {
        return Ok((name, resource));
    }
    let qualifier = crate::model::function_qualifier(&combined)
        .ok_or_else(|| LambdaError::InvalidParameterValue("Invalid policy qualifier".into()))?;
    if qualifier == "$LATEST" {
        return Err(LambdaError::InvalidParameterValue(
            "Policies cannot be attached to version $LATEST".into(),
        ));
    }
    let exists = if qualifier.bytes().all(|byte| byte.is_ascii_digit()) {
        store.version_exists(account, region, &name, qualifier)
    } else {
        store.get_alias(account, region, &name, qualifier).is_some()
    };
    if !exists {
        return Err(LambdaError::ResourceNotFound(format!(
            "Function qualifier not found: {qualifier}"
        )));
    }
    Ok((name, format!("{resource}:{qualifier}")))
}

/// `AddPermission` — add one statement to the function resource policy.
pub fn add_permission(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    input: &Value,
) -> OpResult {
    add_permission_qualified(store, region, account, name, None, input)
}

pub(crate) fn add_permission_qualified(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    qualifier: Option<&str>,
    input: &Value,
) -> OpResult {
    if input.get("Qualifier").is_some() {
        return Err(LambdaError::InvalidParameterValue(
            "Qualifier must be supplied in the request URI".into(),
        ));
    }
    let (name, resource) = policy_target(store, region, account, name, qualifier)?;
    for field in [
        "PrincipalOrgID",
        "FunctionUrlAuthType",
        "InvokedViaFunctionUrl",
        "EventSourceToken",
        "RevisionId",
    ] {
        if input.get(field).is_some() {
            return Err(LambdaError::NotImplemented(format!(
                "AddPermission.{field} is not supported"
            )));
        }
    }
    let statement_id = require_str(input, "StatementId")?;
    if statement_id.len() > 100
        || !statement_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    {
        return Err(LambdaError::InvalidParameterValue(
            "Invalid StatementId".into(),
        ));
    }
    let action = require_str(input, "Action")?;
    if action != "*"
        && !action.strip_prefix("lambda:").is_some_and(|verb| {
            verb == "*" || (!verb.is_empty() && verb.bytes().all(|byte| byte.is_ascii_alphabetic()))
        })
    {
        return Err(LambdaError::InvalidParameterValue(
            "Invalid Lambda permission action".into(),
        ));
    }
    let principal = require_str(input, "Principal")?;
    if principal.chars().any(char::is_whitespace) {
        return Err(LambdaError::InvalidParameterValue(
            "Invalid Principal".into(),
        ));
    }
    let source_arn = input
        .get("SourceArn")
        .map(|_| require_str(input, "SourceArn"))
        .transpose()?;
    if let Some(source) = source_arn {
        let arn = locallycloud_core::integration::arn::Arn::parse(source)
            .map_err(|_| LambdaError::InvalidParameterValue("Invalid SourceArn".into()))?;
        if source.len() > 1024
            || source.chars().any(char::is_control)
            || !arn.partition.starts_with("aws")
            || !arn
                .partition
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || !arn
                .service
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || (!arn.account_id.is_empty()
                && (arn.account_id.len() != 12
                    || !arn.account_id.bytes().all(|byte| byte.is_ascii_digit())))
        {
            return Err(LambdaError::InvalidParameterValue(
                "Invalid SourceArn".into(),
            ));
        }
    }
    let source_account = input
        .get("SourceAccount")
        .map(|_| require_str(input, "SourceAccount"))
        .transpose()?;
    if source_account.is_some_and(|account| {
        account.len() != 12 || !account.bytes().all(|byte| byte.is_ascii_digit())
    }) {
        return Err(LambdaError::InvalidParameterValue(
            "SourceAccount must be a 12-digit account ID".into(),
        ));
    }
    let principal = if principal.ends_with(".amazonaws.com") {
        serde_json::json!({ "Service": principal })
    } else {
        serde_json::json!({ "AWS": principal })
    };
    let mut statement = serde_json::json!({
        "Sid": statement_id,
        "Effect": "Allow",
        "Principal": principal,
        "Action": action,
        "Resource": resource,
    });
    let mut condition = serde_json::Map::new();
    if let Some(source_arn) = source_arn {
        condition.insert(
            "ArnLike".into(),
            serde_json::json!({ "AWS:SourceArn": source_arn }),
        );
    }
    if let Some(source_account) = source_account {
        condition.insert(
            "StringEquals".into(),
            serde_json::json!({ "AWS:SourceAccount": source_account }),
        );
    }
    if !condition.is_empty() {
        statement["Condition"] = Value::Object(condition);
    }
    if !store.add_permission(account, region, &name, statement_id, statement.clone())? {
        return Err(not_found(&name));
    }
    Ok((
        201,
        Some(serde_json::json!({ "Statement": statement.to_string() })),
    ))
}

/// `GetPolicy` — return the serialized resource policy for a function.
pub fn get_policy(store: &FunctionStore, region: &str, account: &str, name: &str) -> OpResult {
    get_policy_qualified(store, region, account, name, None)
}

pub(crate) fn get_policy_qualified(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    qualifier: Option<&str>,
) -> OpResult {
    let (name, resource) = policy_target(store, region, account, name, qualifier)?;
    let statements = store
        .permissions_for_resource(account, region, &name, &resource)
        .filter(|statements| !statements.is_empty())
        .ok_or_else(|| {
            LambdaError::ResourceNotFound("The resource policy does not exist".into())
        })?;
    let policy = serde_json::json!({
        "Version": "2012-10-17",
        "Id": "default",
        "Statement": statements,
    });
    Ok((
        200,
        Some(serde_json::json!({ "Policy": policy.to_string() })),
    ))
}

/// `RemovePermission` — remove one statement from the function resource policy.
pub fn remove_permission(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    statement_id: &str,
) -> OpResult {
    remove_permission_qualified(store, region, account, name, statement_id, None)
}

pub(crate) fn remove_permission_qualified(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    statement_id: &str,
    qualifier: Option<&str>,
) -> OpResult {
    let (name, resource) = policy_target(store, region, account, name, qualifier)?;
    match store.remove_permission_for_resource(account, region, &name, &resource, statement_id) {
        Some(true) => Ok((204, None)),
        Some(false) => Err(LambdaError::ResourceNotFound(format!(
            "Statement not found: {statement_id}"
        ))),
        None => Err(not_found(&name)),
    }
}

/// `UpdateFunctionConfiguration` — updates supplied fields, leaving the rest unchanged, and
/// assigns a new revision id and last-modified time.
pub fn update_function_configuration(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    input: &Value,
    vpc_config: Option<Option<VpcConfig>>,
) -> OpResult {
    if input.get("VpcConfig").is_some() && vpc_config.is_none() {
        return Err(LambdaError::InvalidParameterValue(
            "VpcConfig requires a valid EC2 network selection".into(),
        ));
    }
    let name = resolve_function_name(name, region)?;
    validate_env(input)?;
    let tracing_mode = tracing_mode(input)?;
    let logging_config = logging_config_patch(input)?;
    let image_config = ImageConfig::from_input(input)?;
    let current = store
        .get(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let is_image = current.image.is_some();
    match (is_image, image_config.is_some()) {
        (true, _) => validate_image_fields(input)?,
        (false, true) => return Err(image_config_requires_image()),
        (false, false) => {}
    }

    // Validate supplied fields before mutating anything.
    if let Some(runtime) = input.get("Runtime").and_then(Value::as_str) {
        if !is_supported_runtime(runtime) {
            return Err(LambdaError::InvalidParameterValue(format!(
                "Value {runtime} at 'runtime' failed to satisfy constraint: a supported runtime"
            )));
        }
    }
    let timeout = timeout_field(input)?;
    let memory = memory_field(input)?;
    let ephemeral = ephemeral_field(input)?;

    let runtime = input
        .get("Runtime")
        .and_then(Value::as_str)
        .map(String::from);
    let handler = input
        .get("Handler")
        .and_then(Value::as_str)
        .map(String::from);
    let role = input.get("Role").and_then(Value::as_str).map(String::from);
    let description = input
        .get("Description")
        .and_then(Value::as_str)
        .map(String::from);
    let environment = input
        .get("Environment")
        .map(|_| environment_variables(input));
    let layers = input
        .get("Layers")
        .map(|_| parse_layers(input))
        .transpose()?;
    check_revision(input, &current)?;

    let updated = store
        .update(account, region, &name, |f| {
            if let (Some(config), Some(image)) = (image_config, f.image.as_mut()) {
                image.config = config;
            }
            if let Some(v) = runtime {
                f.runtime = Some(v);
            }
            if let Some(v) = handler {
                f.handler = Some(v);
            }
            if let Some(v) = role {
                f.role = v;
            }
            if let Some(v) = description {
                f.description = v;
            }
            if let Some(v) = timeout {
                f.timeout = v;
            }
            if let Some(v) = memory {
                f.memory_size = v;
            }
            if let Some(v) = ephemeral {
                f.ephemeral_storage = v;
            }
            if let Some(v) = environment {
                f.environment = v;
            }
            if let Some(v) = layers {
                f.layers = v;
            }
            if let Some(v) = vpc_config {
                f.vpc_config = v;
            }
            if let Some(v) = tracing_mode {
                f.tracing_mode = v;
            }
            if let Some(patch) = logging_config {
                patch.apply(&mut f.logging_config);
            }
            f.last_modified = now_iso8601();
            f.revision_id = Uuid::new_v4().to_string();
        })
        .ok_or_else(|| not_found(&name))?;
    Ok((200, Some(updated.to_configuration_json())))
}

fn parse_architectures(input: &Value) -> Result<Option<Vec<String>>, LambdaError> {
    let Some(value) = input.get("Architectures") else {
        return Ok(None);
    };
    match value.as_array().map(Vec::as_slice) {
        Some([Value::String(architecture)])
            if matches!(architecture.as_str(), "arm64" | "x86_64") =>
        {
            Ok(Some(vec![architecture.clone()]))
        }
        _ => Err(LambdaError::InvalidParameterValue(
            "Architectures must contain exactly one of arm64 or x86_64".into(),
        )),
    }
}

/// `UpdateFunctionCode` — replaces the code, recomputing `CodeSha256`/`CodeSize`.
pub fn update_function_code(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    input: &Value,
) -> OpResult {
    update_function_code_with_image(store, region, account, name, input, None)
}

/// `UpdateFunctionCode` with the image an Image package request already resolved in ECR.
pub fn update_function_code_with_image(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    input: &Value,
    image: Option<FunctionImage>,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let architectures = parse_architectures(input)?;
    let current = store
        .get(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let (code_sha256, code_size, code_zip) = if current.image.is_some() {
        if input.get("ZipFile").is_some() || input.get("S3Bucket").is_some() {
            return Err(LambdaError::InvalidParameterValue(
                "Please provide ImageUri when updating a function with packageType Image.".into(),
            ));
        }
        let resolved = image.as_ref().ok_or_else(|| {
            LambdaError::InvalidParameterValue(
                "Please provide ImageUri when updating a function with packageType Image.".into(),
            )
        })?;
        (resolved.code_sha256(), 0, None)
    } else {
        let (code_sha256, code_size) = resolve_update_code(input)?;
        let code_zip = input
            .get("ZipFile")
            .and_then(Value::as_str)
            .and_then(crate::model::decode_inline_zip)
            .map(std::sync::Arc::<[u8]>::from);
        (code_sha256, code_size, code_zip)
    };
    check_revision(input, &current)?;
    let publish = optional_bool(input, "Publish")?;
    if dry_run(input)? {
        return Ok((200, Some(current.to_configuration_json())));
    }
    let updated = store
        .update(account, region, &name, |f| {
            f.code_sha256 = code_sha256;
            f.code_size = code_size;
            if let Some(architectures) = architectures {
                f.architectures = architectures;
            }
            if code_zip.is_some() {
                f.code_zip = code_zip.clone();
            }
            if let (Some(mut resolved), Some(previous)) = (image, f.image.as_ref()) {
                // ImageConfig belongs to the function configuration, not to the image.
                resolved.config = previous.config.clone();
                f.image = Some(resolved);
            }
            f.last_modified = now_iso8601();
            f.revision_id = Uuid::new_v4().to_string();
        })
        .ok_or_else(|| not_found(&name))?;
    if publish {
        let (_, version) = publish_version(store, region, account, &name)?;
        return Ok((200, version));
    }
    Ok((200, Some(updated.to_configuration_json())))
}

const REVISION_MISMATCH: &str = "The Revision Id provided does not match the latest Revision Id. Call the GetFunction/GetAlias API to retrieve the latest Revision Id";

/// `RevisionId`: update only when it names the function's current revision.
fn check_revision(input: &Value, current: &LambdaFunction) -> Result<(), LambdaError> {
    match input.get("RevisionId") {
        None => Ok(()),
        Some(Value::String(revision)) if *revision == current.revision_id => Ok(()),
        Some(Value::String(_)) => Err(LambdaError::PreconditionFailed(REVISION_MISMATCH.into())),
        Some(_) => Err(LambdaError::InvalidParameterValue(
            "RevisionId must be a string".into(),
        )),
    }
}

/// `UpdateFunctionCode.DryRun`: validate the request without modifying the function.
pub(crate) fn dry_run(input: &Value) -> Result<bool, LambdaError> {
    optional_bool(input, "DryRun")
}

fn optional_bool(input: &Value, field: &str) -> Result<bool, LambdaError> {
    match input.get(field) {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(LambdaError::InvalidParameterValue(format!(
            "{field} must be a boolean"
        ))),
    }
}

fn lookup(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> Result<LambdaFunction, LambdaError> {
    let name = resolve_function_name(name, region)?;
    store
        .get(account, region, &name)
        .ok_or_else(|| not_found(&name))
}

// ---- Versions ----

/// `PublishVersion` — snapshots `$LATEST` into the next immutable version (HTTP 201).
pub fn publish_version(store: &FunctionStore, region: &str, account: &str, name: &str) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let published = store
        .publish_version(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    Ok((201, Some(published.to_configuration_json())))
}

/// `ListVersionsByFunction` — `$LATEST` plus all published versions.
pub fn list_versions_by_function(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let versions = store
        .list_versions(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let versions: Vec<Value> = versions
        .iter()
        .map(LambdaFunction::to_configuration_json)
        .collect();
    Ok((200, Some(serde_json::json!({ "Versions": versions }))))
}

// ---- Aliases ----

/// `CreateAlias` — points an alias at an existing version (HTTP 201).
pub fn create_alias(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    input: &Value,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let base_arn = store
        .function_base_arn(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let alias_name = require_str(input, "Name")?.to_string();
    let function_version = require_str(input, "FunctionVersion")?.to_string();
    let description = input
        .get("Description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if !store.version_exists(account, region, &name, &function_version) {
        return Err(LambdaError::InvalidParameterValue(format!(
            "Function version {function_version} does not exist"
        )));
    }
    if store
        .get_alias(account, region, &name, &alias_name)
        .is_some()
    {
        return Err(LambdaError::ResourceConflict(format!(
            "Alias already exists: {alias_name}"
        )));
    }
    let alias = Alias {
        name: alias_name,
        function_version,
        description,
        revision_id: Uuid::new_v4().to_string(),
    };
    store.put_alias(account, region, &name, alias.clone());
    Ok((201, Some(alias.to_json(&base_arn))))
}

/// `GetAlias`.
pub fn get_alias(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    alias: &str,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let base_arn = store
        .function_base_arn(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let alias = store
        .get_alias(account, region, &name, alias)
        .ok_or_else(|| LambdaError::ResourceNotFound(format!("Alias not found: {alias}")))?;
    Ok((200, Some(alias.to_json(&base_arn))))
}

/// `UpdateAlias` — updates the target version and/or description.
pub fn update_alias(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    alias_name: &str,
    input: &Value,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let base_arn = store
        .function_base_arn(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let mut alias = store
        .get_alias(account, region, &name, alias_name)
        .ok_or_else(|| LambdaError::ResourceNotFound(format!("Alias not found: {alias_name}")))?;

    if let Some(version) = input.get("FunctionVersion").and_then(Value::as_str) {
        if !store.version_exists(account, region, &name, version) {
            return Err(LambdaError::InvalidParameterValue(format!(
                "Function version {version} does not exist"
            )));
        }
        alias.function_version = version.to_string();
    }
    if let Some(description) = input.get("Description").and_then(Value::as_str) {
        alias.description = description.to_string();
    }
    alias.revision_id = Uuid::new_v4().to_string();
    store.put_alias(account, region, &name, alias.clone());
    Ok((200, Some(alias.to_json(&base_arn))))
}

/// `DeleteAlias` (HTTP 204).
pub fn delete_alias(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    alias: &str,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    match store.delete_alias(account, region, &name, alias) {
        Some(_) => Ok((204, None)),
        None => Err(LambdaError::ResourceNotFound(format!(
            "Alias not found: {alias}"
        ))),
    }
}

/// `ListAliases`.
pub fn list_aliases(store: &FunctionStore, region: &str, account: &str, name: &str) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let base_arn = store
        .function_base_arn(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let aliases = store
        .list_aliases(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let aliases: Vec<Value> = aliases.iter().map(|a| a.to_json(&base_arn)).collect();
    Ok((200, Some(serde_json::json!({ "Aliases": aliases }))))
}

// ---- Tags ----

fn tag_function_name(arn: &str, region: &str, account: &str) -> Result<String, LambdaError> {
    if !arn.starts_with("arn:") {
        return Err(LambdaError::InvalidParameterValue(
            "A Lambda function ARN is required".into(),
        ));
    }
    crate::model::validate_function_scope(arn, region, account)?;
    resolve_function_name(arn, region)
}

/// `TagResource` — merges tags onto the function named by the resource ARN (HTTP 204).
pub fn tag_resource(
    store: &FunctionStore,
    region: &str,
    account: &str,
    arn: &str,
    input: &Value,
) -> OpResult {
    let name = tag_function_name(arn, region, account)?;
    if crate::model::function_qualifier(arn).is_some() {
        return Err(LambdaError::InvalidParameterValue(
            "Tags apply only to an unqualified function ARN".into(),
        ));
    }
    let tags = input
        .get("Tags")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect::<std::collections::BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    if store.set_tags(account, region, &name, tags) {
        Ok((204, None))
    } else {
        Err(not_found(&name))
    }
}

/// `UntagResource` — removes the named tag keys (HTTP 204).
pub fn untag_resource(
    store: &FunctionStore,
    region: &str,
    account: &str,
    arn: &str,
    tag_keys: &[String],
) -> OpResult {
    let name = tag_function_name(arn, region, account)?;
    if crate::model::function_qualifier(arn).is_some() {
        return Err(LambdaError::InvalidParameterValue(
            "Tags apply only to an unqualified function ARN".into(),
        ));
    }
    if store.remove_tags(account, region, &name, tag_keys) {
        Ok((204, None))
    } else {
        Err(not_found(&name))
    }
}

/// `ListTags`.
pub fn list_tags(store: &FunctionStore, region: &str, account: &str, arn: &str) -> OpResult {
    let name = tag_function_name(arn, region, account)?;
    if crate::model::function_qualifier(arn).is_some() {
        return Err(LambdaError::NotImplemented(
            "Listing tags for a qualified function ARN is not supported".into(),
        ));
    }
    let tags = store
        .get_tags(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let map: serde_json::Map<String, Value> = tags
        .into_iter()
        .map(|(k, v)| (k, Value::String(v)))
        .collect();
    Ok((200, Some(serde_json::json!({ "Tags": map }))))
}

// ---- Reserved concurrency ----

/// `PutFunctionConcurrency` — set the reserved concurrent executions (HTTP 200).
pub fn put_function_concurrency(
    store: &FunctionStore,
    concurrency: &crate::concurrency::ConcurrencyLimiter,
    region: &str,
    account: &str,
    name: &str,
    input: &Value,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let value = input
        .get("ReservedConcurrentExecutions")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value <= i32::MAX as u32)
        .ok_or_else(|| {
            LambdaError::InvalidParameterValue(
                "ReservedConcurrentExecutions must be a nonnegative integer from 0 to 2147483647"
                    .into(),
            )
        })?;
    if store
        .get_reserved_concurrency(account, region, &name)
        .is_none()
    {
        return Err(not_found(&name));
    }
    concurrency.validate_reserved(&function_arn(region, account, &name), value)?;
    if store.set_reserved_concurrency(account, region, &name, value) {
        Ok((
            200,
            Some(serde_json::json!({ "ReservedConcurrentExecutions": value })),
        ))
    } else {
        Err(not_found(&name))
    }
}

/// `GetFunctionConcurrency` — returns the reservation, or `{}` when unset (HTTP 200).
pub fn get_function_concurrency(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    let reference = name;
    let name = resolve_function_name(reference, region)?;
    let referenced_account = if reference.starts_with("arn:") {
        reference.split(':').nth(4)
    } else {
        reference
            .split_once(":function:")
            .map(|(account, _)| account)
    };
    if referenced_account.is_some_and(|referenced_account| referenced_account != account) {
        return Err(not_found(reference));
    }
    match store.get_reserved_concurrency(account, region, &name) {
        Some(Some(value)) => Ok((
            200,
            Some(serde_json::json!({ "ReservedConcurrentExecutions": value })),
        )),
        Some(None) => Ok((200, Some(serde_json::json!({})))),
        None => Err(not_found(&name)),
    }
}

/// `DeleteFunctionConcurrency` — clears the reservation (HTTP 204).
pub fn delete_function_concurrency(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    if store.delete_reserved_concurrency(account, region, &name) {
        Ok((204, None))
    } else {
        Err(not_found(&name))
    }
}

// ---- Function URL config ----

/// Validate an `AuthType` value (`NONE` or `AWS_IAM`).
fn validate_auth_type(auth: &str) -> Result<(), LambdaError> {
    match auth {
        "NONE" | "AWS_IAM" => Ok(()),
        other => Err(LambdaError::InvalidParameterValue(format!(
            "Value {other} at 'authType' failed to satisfy constraint: one of NONE, AWS_IAM"
        ))),
    }
}

/// `CreateFunctionUrlConfig` — create the (single) URL config for a function (HTTP 201).
pub fn create_function_url_config(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    input: &Value,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let arn = store
        .function_base_arn(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    if store.get_url_config(account, region, &name).is_some() {
        return Err(LambdaError::ResourceConflict(format!(
            "FunctionUrlConfig already exists for function {name}"
        )));
    }
    let auth_type = require_str(input, "AuthType")?;
    validate_auth_type(auth_type)?;
    let invoke_mode = input
        .get("InvokeMode")
        .and_then(Value::as_str)
        .unwrap_or("BUFFERED")
        .to_string();
    let now = now_iso8601();
    let config = FunctionUrlConfig {
        function_url: format!(
            "https://{}.lambda-url.{region}.on.aws/",
            function_url_id(&arn)
        ),
        auth_type: auth_type.to_string(),
        invoke_mode,
        cors: input.get("Cors").cloned(),
        creation_time: now.clone(),
        last_modified_time: now,
    };
    store.set_url_config(account, region, &name, config.clone());
    Ok((201, Some(config.to_json(&arn))))
}

/// `GetFunctionUrlConfig`.
pub fn get_function_url_config(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let arn = store
        .function_base_arn(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let config = store
        .get_url_config(account, region, &name)
        .ok_or_else(|| url_config_not_found(&name))?;
    Ok((200, Some(config.to_json(&arn))))
}

/// `UpdateFunctionUrlConfig` — updates supplied fields (HTTP 200).
pub fn update_function_url_config(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    input: &Value,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    let arn = store
        .function_base_arn(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    let mut config = store
        .get_url_config(account, region, &name)
        .ok_or_else(|| url_config_not_found(&name))?;

    if let Some(auth) = input.get("AuthType").and_then(Value::as_str) {
        validate_auth_type(auth)?;
        config.auth_type = auth.to_string();
    }
    if let Some(mode) = input.get("InvokeMode").and_then(Value::as_str) {
        config.invoke_mode = mode.to_string();
    }
    if input.get("Cors").is_some() {
        config.cors = input.get("Cors").cloned();
    }
    config.last_modified_time = now_iso8601();
    store.set_url_config(account, region, &name, config.clone());
    Ok((200, Some(config.to_json(&arn))))
}

/// `DeleteFunctionUrlConfig` (HTTP 204).
pub fn delete_function_url_config(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    if store.function_base_arn(account, region, &name).is_none() {
        return Err(not_found(&name));
    }
    if store.delete_url_config(account, region, &name) {
        Ok((204, None))
    } else {
        Err(url_config_not_found(&name))
    }
}

// ---- Event-invoke config ----

pub fn put_function_event_invoke_config(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    input: &Value,
) -> OpResult {
    crate::event_invoke::handle(
        store,
        region,
        account,
        name,
        crate::event_invoke::Operation::Put,
        input,
    )
}
pub fn update_function_event_invoke_config(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
    input: &Value,
) -> OpResult {
    crate::event_invoke::handle(
        store,
        region,
        account,
        name,
        crate::event_invoke::Operation::Update,
        input,
    )
}
pub fn get_function_event_invoke_config(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    crate::event_invoke::handle(
        store,
        region,
        account,
        name,
        crate::event_invoke::Operation::Get,
        &Value::Null,
    )
}
pub fn delete_function_event_invoke_config(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    crate::event_invoke::handle(
        store,
        region,
        account,
        name,
        crate::event_invoke::Operation::Delete,
        &Value::Null,
    )
}
pub fn list_function_event_invoke_configs(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    crate::event_invoke::list(store, region, account, name, None, None)
}

pub(crate) fn parse_layers(input: &Value) -> Result<Vec<String>, LambdaError> {
    let Some(raw) = input.get("Layers") else {
        return Ok(Vec::new());
    };
    let entries = raw
        .as_array()
        .ok_or_else(|| LambdaError::InvalidParameterValue("Layers must be an array".into()))?;
    if entries.len() > 5 {
        return Err(LambdaError::InvalidParameterValue(
            "Layers exceeds maximum of 5".into(),
        ));
    }
    entries
        .iter()
        .map(|value| {
            value
                .as_str()
                .filter(|arn| !arn.is_empty())
                .map(str::to_string)
                .ok_or_else(|| {
                    LambdaError::InvalidParameterValue(
                        "Layers entries must be non-empty ARNs".into(),
                    )
                })
        })
        .collect()
}

// ---- Layers ----

/// `PublishLayerVersion` — publish the next version of a layer (HTTP 201).
pub fn publish_layer_version(
    store: &LayerStore,
    region: &str,
    account: &str,
    name: &str,
    input: &Value,
) -> OpResult {
    let license_info = layer_license_info(input)?;
    let (code_sha256, code_size) = resolve_layer_code(input)?;
    let code_zip = input["Content"]["ZipFile"]
        .as_str()
        .and_then(crate::model::decode_inline_zip)
        .ok_or_else(|| LambdaError::InvalidParameterValue("Content.ZipFile is required".into()))?;
    let description = input
        .get("Description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let compatible_runtimes = string_array(input, "CompatibleRuntimes");
    let compatible_architectures = string_array(input, "CompatibleArchitectures");
    let published = store.publish(
        account,
        region,
        name,
        LayerVersion {
            version: 0, // assigned by the store
            description,
            created_date: now_iso8601(),
            code_sha256,
            code_size,
            code_zip,
            compatible_runtimes,
            compatible_architectures,
            license_info,
        },
    );
    Ok((201, Some(published.to_json(region, account, name))))
}

fn layer_license_info(input: &Value) -> Result<Option<String>, LambdaError> {
    let maximum = crate::model::MAX_LAYER_LICENSE_CHARACTERS;
    match input.get("LicenseInfo") {
        None => Ok(None),
        Some(Value::String(value)) if value.chars().take(maximum + 1).count() <= maximum => {
            Ok(Some(value.clone()))
        }
        _ => Err(LambdaError::InvalidParameterValue(format!(
            "LicenseInfo must be a string with at most {maximum} characters"
        ))),
    }
}

/// `GetLayerVersion`.
pub fn get_layer_version(
    store: &LayerStore,
    region: &str,
    account: &str,
    name: &str,
    version: &str,
) -> OpResult {
    let version = parse_layer_version(version)?;
    let layer_version = store
        .get_version(account, region, name, version)
        .ok_or_else(|| layer_not_found(name, version))?;
    Ok((200, Some(layer_version.to_json(region, account, name))))
}

/// `DeleteLayerVersion` (HTTP 204).
pub fn delete_layer_version(
    store: &LayerStore,
    region: &str,
    account: &str,
    name: &str,
    version: &str,
) -> OpResult {
    let version = parse_layer_version(version)?;
    if store.delete_version(account, region, name, version) {
        Ok((204, None))
    } else {
        Err(layer_not_found(name, version))
    }
}

/// `ListLayers` — each layer with its latest version (HTTP 200).
pub fn list_layers(store: &LayerStore, region: &str, account: &str) -> OpResult {
    let layers: Vec<Value> = store
        .list_layers(account, region)
        .into_iter()
        .map(|(layer_name, latest)| {
            serde_json::json!({
                "LayerName": layer_name,
                "LayerArn": layer_arn(region, account, &layer_name),
                "LatestMatchingVersion": latest.detail_json(region, account, &layer_name),
            })
        })
        .collect();
    Ok((200, Some(serde_json::json!({ "Layers": layers }))))
}

/// `ListLayerVersions` — all versions of a layer in descending order (HTTP 200).
pub fn list_layer_versions(
    store: &LayerStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    let versions: Vec<Value> = store
        .list_versions(account, region, name)
        .iter()
        .map(|lv| lv.detail_json(region, account, name))
        .collect();
    Ok((200, Some(serde_json::json!({ "LayerVersions": versions }))))
}

/// An optional integer member; a non-integer or out-of-range value is rejected, never truncated.
fn ranged_u32(
    value: Option<&Value>,
    field: &str,
    min: u32,
    max: u32,
) -> Result<Option<u32>, LambdaError> {
    let Some(value) = value else {
        return Ok(None);
    };
    match value.as_u64().and_then(|value| u32::try_from(value).ok()) {
        Some(parsed) if (min..=max).contains(&parsed) => Ok(Some(parsed)),
        _ => Err(LambdaError::InvalidParameterValue(format!(
            "{field} value {value} is outside the valid range [{min}, {max}]"
        ))),
    }
}

/// Resolve the code package for `UpdateFunctionCode` (fields at the request top level).
fn resolve_update_code(input: &Value) -> Result<(String, u64), LambdaError> {
    if let Some(zip) = input.get("ZipFile").and_then(Value::as_str) {
        return compute_zip_code(zip);
    }
    if input.get("S3Bucket").is_some() {
        return Err(LambdaError::NotImplemented(
            "Code.S3Bucket source is not yet supported".into(),
        ));
    }
    if input.get("ImageUri").is_some() {
        return Err(LambdaError::InvalidParameterValue(
            "Please don't provide ImageUri when updating a function with packageType Zip.".into(),
        ));
    }
    Err(LambdaError::InvalidParameterValue(
        "ZipFile is required".into(),
    ))
}

/// `GetFunctionCodeSigningConfig` — a function created without code signing reports no
/// `CodeSigningConfigArn` (HTTP 200). Terraform's `aws_lambda_function` reads this on refresh.
/// Served at `/2020-06-30/functions/{name}/code-signing-config`.
pub fn get_function_code_signing_config(
    store: &FunctionStore,
    region: &str,
    account: &str,
    name: &str,
) -> OpResult {
    let name = resolve_function_name(name, region)?;
    store
        .function_base_arn(account, region, &name)
        .ok_or_else(|| not_found(&name))?;
    Ok((200, Some(serde_json::json!({ "FunctionName": name }))))
}

fn not_found(name: &str) -> LambdaError {
    LambdaError::ResourceNotFound(format!("Function not found: {name}"))
}

fn url_config_not_found(name: &str) -> LambdaError {
    LambdaError::ResourceNotFound(format!("FunctionUrlConfig not found for function {name}"))
}

fn layer_not_found(name: &str, version: u64) -> LambdaError {
    LambdaError::ResourceNotFound(format!("Layer version {name}:{version} not found"))
}

/// Parse a layer version path segment into a numeric version.
fn parse_layer_version(version: &str) -> Result<u64, LambdaError> {
    version.parse::<u64>().map_err(|_| {
        LambdaError::InvalidParameterValue(format!("invalid layer version: {version}"))
    })
}

/// Collect a JSON array of strings field into a `Vec<String>` (empty if absent).
fn string_array(input: &Value, field: &str) -> Vec<String> {
    input
        .get(field)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Resolve the layer code package from inline `Content.ZipFile`.
fn resolve_layer_code(input: &Value) -> Result<(String, u64), LambdaError> {
    let content = input
        .get("Content")
        .ok_or_else(|| LambdaError::InvalidParameterValue("Content is required".into()))?;
    if let Some(zip) = content.get("ZipFile").and_then(Value::as_str) {
        return compute_zip_code(zip);
    }
    if content.get("S3Bucket").is_some() {
        return Err(LambdaError::NotImplemented(
            "Content.S3Bucket source is not yet supported".into(),
        ));
    }
    Err(LambdaError::InvalidParameterValue(
        "Content.ZipFile is required".into(),
    ))
}

fn require_str<'a>(input: &'a Value, field: &str) -> Result<&'a str, LambdaError> {
    input
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LambdaError::InvalidParameterValue(format!("{field} is required")))
}

fn timeout_field(input: &Value) -> Result<Option<u32>, LambdaError> {
    ranged_u32(
        input.get("Timeout"),
        "Timeout",
        MIN_TIMEOUT_SECS,
        MAX_TIMEOUT_SECS,
    )
}

fn memory_field(input: &Value) -> Result<Option<u32>, LambdaError> {
    ranged_u32(
        input.get("MemorySize"),
        "MemorySize",
        MIN_MEMORY_MB,
        MAX_MEMORY_MB,
    )
}

fn ephemeral_field(input: &Value) -> Result<Option<u32>, LambdaError> {
    let size = input.get("EphemeralStorage").and_then(|e| e.get("Size"));
    ranged_u32(size, "EphemeralStorage", MIN_EPHEMERAL_MB, MAX_EPHEMERAL_MB)
}

/// Fields that only apply to Zip packages are rejected for Image packages.
fn validate_image_fields(input: &Value) -> Result<(), LambdaError> {
    if input.get("Runtime").is_some() || input.get("Handler").is_some() {
        return Err(LambdaError::InvalidParameterValue(
            "Runtime and Handler are not valid for Image package functions".into(),
        ));
    }
    if input
        .get("Layers")
        .and_then(Value::as_array)
        .is_some_and(|layers| !layers.is_empty())
    {
        return Err(LambdaError::InvalidParameterValue(
            "Layers are not supported for functions with packageType Image".into(),
        ));
    }
    Ok(())
}

fn image_config_requires_image() -> LambdaError {
    LambdaError::InvalidParameterValue(
        "ImageConfig is only supported for functions with packageType Image".into(),
    )
}

/// Resolve the code package, returning `(code_sha256, code_size)`. Only inline zip is
/// supported in this slice; S3 and image sources are deferred.
fn resolve_code(input: &Value) -> Result<(String, u64), LambdaError> {
    let code = input
        .get("Code")
        .ok_or_else(|| LambdaError::InvalidParameterValue("Code is required".into()))?;
    if let Some(zip) = code.get("ZipFile").and_then(Value::as_str) {
        return compute_zip_code(zip);
    }
    if code.get("S3Bucket").is_some() {
        return Err(LambdaError::NotImplemented(
            "Code.S3Bucket source is not yet supported".into(),
        ));
    }
    if code.get("ImageUri").is_some() {
        return Err(LambdaError::InvalidParameterValue(
            "Code.ImageUri requires PackageType Image".into(),
        ));
    }
    Err(LambdaError::InvalidParameterValue(
        "Code.ZipFile is required".into(),
    ))
}

fn now_iso8601() -> String {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use std::io::{Cursor, Write};

    fn zip_base64(contents: &[u8]) -> String {
        let mut bytes = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(Cursor::new(&mut bytes));
            writer
                .start_file("index.js", zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(contents).unwrap();
            writer.finish().unwrap();
        }
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn create_input(name: &str) -> Value {
        serde_json::json!({
            "FunctionName": name,
            "Role": "arn:aws:iam::000000000000:role/svc",
            "Runtime": "nodejs22.x",
            "Handler": "index.handler",
            "Code": { "ZipFile": zip_base64(b"exports.handler=async()=>({})") }
        })
    }

    fn resolved_image(tag: &str, digest: char) -> FunctionImage {
        let uri = format!("000000000000.dkr.ecr.us-east-1.amazonaws.com/app:{tag}");
        let parsed = crate::image::ImageUri::parse(&uri).unwrap();
        FunctionImage::from_ecr(
            &uri,
            &parsed,
            locallycloud_core::integration::ecr::EcrImage {
                manifest_digest: format!("sha256:{}", digest.to_string().repeat(64)),
                config:
                    serde_json::json!({"architecture":"amd64","config":{"Cmd":["app.handler"]}})
                        .to_string()
                        .into(),
                layers: Vec::new(),
            },
            ImageConfig::default(),
        )
        .unwrap()
    }

    fn image_input(name: &str) -> Value {
        serde_json::json!({
            "FunctionName": name,
            "Role": "arn:aws:iam::000000000000:role/svc",
            "PackageType": "Image",
            "Code": { "ImageUri": "000000000000.dkr.ecr.us-east-1.amazonaws.com/app:v1" },
            "ImageConfig": { "Command": ["app.override"], "WorkingDirectory": "/var/task" }
        })
    }

    #[test]
    fn on_demand_timeout_bounds_apply_to_create_and_update_without_partial_mutation() {
        // https://aws.amazon.com/about-aws/whats-new/2026/11/aws-lambda-30-minute-ondemand-event-functions/
        let store = FunctionStore::new();
        let (region, account) = ("us-east-1", "000000000000");
        for seconds in [1, 900, 901, 1800] {
            let name = format!("timeout-{seconds}");
            let mut input = create_input(&name);
            input["Timeout"] = serde_json::json!(seconds);
            let (_, body) = create_function(&store, region, account, &input, None).unwrap();
            assert_eq!(body.unwrap()["Timeout"], seconds);
            let (_, body) = update_function_configuration(
                &store,
                region,
                account,
                &name,
                &serde_json::json!({"Timeout":1800}),
                None,
            )
            .unwrap();
            assert_eq!(body.unwrap()["Timeout"], 1800);
        }
        for invalid in [
            serde_json::json!(0),
            serde_json::json!(1801),
            serde_json::json!(5400),
            serde_json::json!(4294969096_u64),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("1800"),
            serde_json::Value::Null,
        ] {
            let mut input = create_input("invalid-timeout");
            input["Timeout"] = invalid.clone();
            assert!(matches!(
                create_function(&store, region, account, &input, None),
                Err(LambdaError::InvalidParameterValue(_))
            ));
            assert!(get_function(&store, region, account, "invalid-timeout").is_err());
            assert!(matches!(
                update_function_configuration(
                    &store,
                    region,
                    account,
                    "timeout-1",
                    &serde_json::json!({"Timeout":invalid,"Description":"must not persist"}),
                    None,
                ),
                Err(LambdaError::InvalidParameterValue(_))
            ));
            let (_, body) = get_function(&store, region, account, "timeout-1").unwrap();
            let body = body.unwrap();
            assert_eq!(body["Configuration"]["Timeout"], 1800);
            assert_eq!(body["Configuration"]["Description"], "");
        }
    }

    #[test]
    fn python315_create_and_upgrade_preserve_code() {
        // https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
        let store = FunctionStore::new();
        let (region, account) = ("us-east-1", "000000000000");
        let mut input = create_input("python315");
        input["Runtime"] = serde_json::json!("python3.15");
        let (_, body) = create_function(&store, region, account, &input, None).unwrap();
        assert_eq!(body.unwrap()["Runtime"], "python3.15");
        input["FunctionName"] = serde_json::json!("python-upgrade");
        input["Runtime"] = serde_json::json!("python3.14");
        let (_, before) = create_function(&store, region, account, &input, None).unwrap();
        let (_, after) = update_function_configuration(
            &store,
            region,
            account,
            "python-upgrade",
            &serde_json::json!({"Runtime":"python3.15"}),
            None,
        )
        .unwrap();
        let after = after.unwrap();
        assert_eq!(after["Runtime"], "python3.15");
        assert_eq!(after["CodeSha256"], before.unwrap()["CodeSha256"]);
    }

    #[test]
    fn node26_create_and_upgrade_preserve_code_and_reject_unknown_runtime() {
        // https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
        let store = FunctionStore::new();
        let (region, account) = ("us-east-1", "000000000000");
        let mut input = create_input("node26");
        input["Runtime"] = serde_json::json!("nodejs26.x");
        let (_, output) = create_function(&store, region, account, &input, None).unwrap();
        assert_eq!(output.unwrap()["Runtime"], "nodejs26.x");
        input["FunctionName"] = serde_json::json!("upgrade");
        input["Runtime"] = serde_json::json!("nodejs24.x");
        let (_, before) = create_function(&store, region, account, &input, None).unwrap();
        let before = before.unwrap();
        let (_, after) = update_function_configuration(
            &store,
            region,
            account,
            "upgrade",
            &serde_json::json!({"Runtime":"nodejs26.x"}),
            None,
        )
        .unwrap();
        let after = after.unwrap();
        assert_eq!(after["Runtime"], "nodejs26.x");
        assert_eq!(after["CodeSha256"], before["CodeSha256"]);
        assert!(update_function_configuration(
            &store,
            region,
            account,
            "upgrade",
            &serde_json::json!({"Runtime":"nodejs999.x"}),
            None
        )
        .is_err());
        assert_eq!(
            get_function(&store, region, account, "upgrade")
                .unwrap()
                .1
                .unwrap()["Configuration"]["Runtime"],
            "nodejs26.x"
        );
    }

    #[test]
    fn image_functions_report_ecr_code_and_keep_image_config_across_updates() {
        let store = FunctionStore::new();
        let (region, account) = ("us-east-1", "000000000000");
        let mut image = resolved_image("v1", 'a');
        image.config = ImageConfig::from_input(&image_input("img"))
            .unwrap()
            .unwrap();
        let (status, body) = create_function_with_image(
            &store,
            region,
            account,
            &image_input("img"),
            None,
            Some(image),
        )
        .unwrap();
        assert_eq!(status, 201);
        let body = body.unwrap();
        assert_eq!(body["PackageType"], "Image");
        assert_eq!(body["CodeSha256"], "a".repeat(64));
        assert_eq!(body["CodeSize"], 0);
        assert!(body.get("Runtime").is_none() && body.get("Handler").is_none());
        assert_eq!(
            body["ImageConfigResponse"]["ImageConfig"],
            serde_json::json!({"Command":["app.override"],"WorkingDirectory":"/var/task"})
        );
        let code = get_function(&store, region, account, "img")
            .unwrap()
            .1
            .unwrap()["Code"]
            .clone();
        assert_eq!(code["RepositoryType"], "ECR");
        assert_eq!(
            code["ImageUri"],
            "000000000000.dkr.ecr.us-east-1.amazonaws.com/app:v1"
        );
        assert_eq!(
            code["ResolvedImageUri"],
            format!(
                "000000000000.dkr.ecr.us-east-1.amazonaws.com/app@sha256:{}",
                "a".repeat(64)
            )
        );

        let updated = update_function_code_with_image(
            &store,
            region,
            account,
            "img",
            &serde_json::json!({"ImageUri":"000000000000.dkr.ecr.us-east-1.amazonaws.com/app:v2"}),
            Some(resolved_image("v2", 'b')),
        )
        .unwrap()
        .1
        .unwrap();
        assert_eq!(updated["CodeSha256"], "b".repeat(64));
        assert_eq!(
            updated["ImageConfigResponse"]["ImageConfig"]["Command"][0],
            "app.override"
        );
        let reconfigured = update_function_configuration(
            &store,
            region,
            account,
            "img",
            &serde_json::json!({"ImageConfig":{"EntryPoint":["/bin/app"]}}),
            None,
        )
        .unwrap()
        .1
        .unwrap();
        assert_eq!(
            reconfigured["ImageConfigResponse"]["ImageConfig"],
            serde_json::json!({"EntryPoint":["/bin/app"]})
        );
        let published = publish_version(&store, region, account, "img")
            .unwrap()
            .1
            .unwrap();
        assert_eq!(published["PackageType"], "Image");
        assert_eq!(published["CodeSha256"], "b".repeat(64));
    }

    #[test]
    fn package_types_reject_each_others_fields() {
        let store = FunctionStore::new();
        let (region, account) = ("us-east-1", "000000000000");
        let invalid = |result: OpResult| {
            assert!(
                matches!(result, Err(LambdaError::InvalidParameterValue(_))),
                "{result:?}"
            );
        };
        let mut with_runtime = image_input("img");
        with_runtime["Runtime"] = "nodejs22.x".into();
        invalid(create_function_with_image(
            &store,
            region,
            account,
            &with_runtime,
            None,
            Some(resolved_image("v1", 'a')),
        ));
        let mut with_layers = image_input("img");
        with_layers["Layers"] =
            serde_json::json!(["arn:aws:lambda:us-east-1:000000000000:layer:l:1"]);
        invalid(create_function_with_image(
            &store,
            region,
            account,
            &with_layers,
            None,
            Some(resolved_image("v1", 'a')),
        ));
        invalid(create_function(
            &store,
            region,
            account,
            &image_input("img"),
            None,
        ));
        let mut zip_with_config = create_input("zip");
        zip_with_config["ImageConfig"] = serde_json::json!({"Command":["x"]});
        invalid(create_function(
            &store,
            region,
            account,
            &zip_with_config,
            None,
        ));
        let mut zip_with_image = create_input("zip");
        zip_with_image["Code"] =
            serde_json::json!({"ImageUri":"000000000000.dkr.ecr.us-east-1.amazonaws.com/app:v1"});
        invalid(create_function(
            &store,
            region,
            account,
            &zip_with_image,
            None,
        ));

        create_function(&store, region, account, &create_input("zip"), None).unwrap();
        create_function_with_image(
            &store,
            region,
            account,
            &image_input("img"),
            None,
            Some(resolved_image("v1", 'a')),
        )
        .unwrap();
        invalid(update_function_code_with_image(
            &store,
            region,
            account,
            "zip",
            &serde_json::json!({"ImageUri":"000000000000.dkr.ecr.us-east-1.amazonaws.com/app:v2"}),
            None,
        ));
        invalid(update_function_code(
            &store,
            region,
            account,
            "img",
            &serde_json::json!({"ZipFile": zip_base64(b"x")}),
        ));
        invalid(update_function_configuration(
            &store,
            region,
            account,
            "zip",
            &serde_json::json!({"ImageConfig":{}}),
            None,
        ));
        invalid(update_function_configuration(
            &store,
            region,
            account,
            "img",
            &serde_json::json!({"Handler":"x.y"}),
            None,
        ));
    }

    #[test]
    fn resource_policy_limit_rejects_addition_without_mutating_permissions() {
        let store = FunctionStore::new();
        let account = "000000000000";
        create_function(&store, "us-east-1", account, &create_input("limited"), None).unwrap();
        for index in 0..100 {
            let before = store.permissions(account, "us-east-1", "limited").unwrap();
            let result = add_permission(
                &store,
                "us-east-1",
                account,
                "limited",
                &serde_json::json!({
                    "StatementId":format!("statement-{index}"), "Action":"lambda:InvokeFunction",
                    "Principal":"events.amazonaws.com",
                    "SourceArn":format!("arn:aws:events:us-east-1:{account}:rule/{}", "x".repeat(200))
                }),
            );
            if matches!(result, Err(LambdaError::PolicyLengthExceeded(_))) {
                assert_eq!(
                    store.permissions(account, "us-east-1", "limited").unwrap(),
                    before
                );
                return;
            }
            result.unwrap();
        }
        panic!("resource policy exceeded its size limit without a rejection");
    }

    #[test]
    fn policy_limit_and_duplicate_ids_are_scoped_to_the_resource_arn() {
        let store = FunctionStore::new();
        let account = "000000000000";
        create_function(&store, "us-east-1", account, &create_input("scoped"), None).unwrap();
        publish_version(&store, "us-east-1", account, "scoped").unwrap();
        create_alias(
            &store,
            "us-east-1",
            account,
            "scoped",
            &serde_json::json!({"Name":"prod","FunctionVersion":"1"}),
        )
        .unwrap();
        for qualifier in [None, Some("prod")] {
            let resource = qualifier.map_or_else(
                || function_arn("us-east-1", account, "scoped"),
                |q| format!("{}:{q}", function_arn("us-east-1", account, "scoped")),
            );
            let mut reached_limit = false;
            for index in 0..100 {
                let before = store
                    .permissions_for_resource(account, "us-east-1", "scoped", &resource)
                    .unwrap();
                let result = add_permission_qualified(
                    &store,
                    "us-east-1",
                    account,
                    "scoped",
                    qualifier,
                    &serde_json::json!({"StatementId":format!("same-{index}"),"Action":"lambda:InvokeFunction","Principal":"events.amazonaws.com",
                        "SourceArn":format!("arn:aws:events:us-east-1:{account}:rule/{}", "x".repeat(900))}),
                );
                if matches!(result, Err(LambdaError::PolicyLengthExceeded(_))) {
                    assert_eq!(
                        store
                            .permissions_for_resource(account, "us-east-1", "scoped", &resource)
                            .unwrap(),
                        before
                    );
                    reached_limit = true;
                    break;
                }
                result.unwrap();
            }
            assert!(reached_limit);
        }
        assert!(
            store
                .permissions(account, "us-east-1", "scoped")
                .unwrap()
                .len()
                > 1
        );
        assert!(
            store
                .permissions_for_resource(
                    account,
                    "us-east-1",
                    "scoped",
                    &format!("{}:prod", function_arn("us-east-1", account, "scoped"))
                )
                .unwrap()
                .len()
                > 1
        );
    }

    #[test]
    fn reserved_region_environment_is_rejected_on_create_and_update() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("valid"),
            None,
        )
        .unwrap();
        for key in ["AWS_REGION", "AWS_DEFAULT_REGION"] {
            let environment = serde_json::json!({"Variables": {key: "eu-west-1"}});
            let mut input = create_input("invalid");
            input["Environment"] = environment.clone();
            let error =
                create_function(&store, "us-east-1", "000000000000", &input, None).unwrap_err();
            assert_eq!(error.code(), "InvalidParameterValueException");
            assert_eq!(error.http_status(), 400);
            assert!(get_function(&store, "us-east-1", "000000000000", "invalid").is_err());
            let error = update_function_configuration(
                &store,
                "us-east-1",
                "000000000000",
                "valid",
                &serde_json::json!({"Environment": environment}),
                None,
            )
            .unwrap_err();
            assert_eq!(error.code(), "InvalidParameterValueException");
            let (_, config) = get_function(&store, "us-east-1", "000000000000", "valid").unwrap();
            assert!(config.unwrap()["Configuration"]["Environment"]["Variables"]
                .get(key)
                .is_none());
        }
    }

    #[test]
    fn create_then_get_round_trips() {
        let store = FunctionStore::new();
        let (status, body) = create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        assert_eq!(status, 201);
        let cfg = body.unwrap();
        assert_eq!(
            cfg["FunctionArn"],
            "arn:aws:lambda:us-east-1:000000000000:function:fn"
        );
        assert_eq!(cfg["Runtime"], "nodejs22.x");
        assert_eq!(cfg["State"], "Active");
        assert_eq!(cfg["Version"], "$LATEST");
        assert_eq!(cfg["MemorySize"], 128);
        assert!(cfg["CodeSize"].as_u64().unwrap() > 0);

        let (status, body) = get_function(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(status, 200);
        assert_eq!(body.unwrap()["Configuration"]["FunctionName"], "fn");
    }

    #[test]
    fn create_duplicate_is_conflict() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        let err = create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, LambdaError::ResourceConflict(_)));
    }

    #[test]
    fn create_missing_required_fields() {
        let store = FunctionStore::new();
        let err = create_function(
            &store,
            "us-east-1",
            "000000000000",
            &serde_json::json!({}),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, LambdaError::InvalidParameterValue(_)));
    }

    #[test]
    fn create_rejects_base64_that_is_not_a_zip_before_mutation() {
        let store = FunctionStore::new();
        let mut input = create_input("fn");
        input["Code"]["ZipFile"] =
            serde_json::json!(base64::engine::general_purpose::STANDARD.encode(b"not a zip"));
        let err = create_function(&store, "us-east-1", "000000000000", &input, None).unwrap_err();
        assert!(matches!(err, LambdaError::InvalidParameterValue(_)));
        assert!(store.get("000000000000", "us-east-1", "fn").is_none());
    }

    #[test]
    fn create_unsupported_runtime_rejected() {
        let store = FunctionStore::new();
        let mut input = create_input("fn");
        input["Runtime"] = serde_json::json!("go1.x");
        let err = create_function(&store, "us-east-1", "000000000000", &input, None).unwrap_err();
        assert!(matches!(err, LambdaError::InvalidParameterValue(_)));
    }

    #[test]
    fn get_missing_is_not_found() {
        let store = FunctionStore::new();
        let err = get_function(&store, "us-east-1", "000000000000", "nope").unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));
    }

    #[test]
    fn delete_then_get_is_not_found() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        let (status, _) = delete_function(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(status, 204);
        assert!(get_function(&store, "us-east-1", "000000000000", "fn").is_err());
        let err = delete_function(&store, "us-east-1", "000000000000", "fn").unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));
    }

    #[test]
    fn create_rejects_out_of_range_memory() {
        let store = FunctionStore::new();
        let mut input = create_input("fn");
        input["MemorySize"] = serde_json::json!(64);
        let err = create_function(&store, "us-east-1", "000000000000", &input, None).unwrap_err();
        assert!(matches!(err, LambdaError::InvalidParameterValue(_)));
    }

    #[test]
    fn vpc_configuration_round_trips_and_versions_are_immutable() {
        let store = FunctionStore::new();
        let mut input = create_input("fn");
        input["VpcConfig"] = serde_json::json!({
            "SubnetIds": ["subnet-a"], "SecurityGroupIds": ["sg-a"]
        });
        let vpc = VpcConfig {
            subnet_ids: vec!["subnet-a".into()],
            security_group_ids: vec!["sg-a".into()],
            vpc_id: "vpc-a".into(),
            ipv6_allowed_for_dual_stack: false,
            lease: None,
        };
        let (_, created) =
            create_function(&store, "us-east-1", "000000000000", &input, Some(Some(vpc))).unwrap();
        assert_eq!(created.unwrap()["VpcConfig"]["VpcId"], "vpc-a");
        let (_, published) = publish_version(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(published.unwrap()["VpcConfig"]["VpcId"], "vpc-a");
        let patch = serde_json::json!({"VpcConfig": {"SubnetIds": [], "SecurityGroupIds": []}});
        let (_, updated) = update_function_configuration(
            &store,
            "us-east-1",
            "000000000000",
            "fn",
            &patch,
            Some(None),
        )
        .unwrap();
        assert!(updated.unwrap().get("VpcConfig").is_none());
        assert!(store
            .get_version("000000000000", "us-east-1", "fn", 1)
            .unwrap()
            .vpc_config
            .is_some());
    }

    #[test]
    fn update_configuration_changes_fields_and_revision() {
        let store = FunctionStore::new();
        let (_, body) = create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        let rev0 = body.unwrap()["RevisionId"].as_str().unwrap().to_string();

        let patch =
            serde_json::json!({ "Timeout": 60, "MemorySize": 256, "Description": "updated" });
        let (status, body) =
            update_function_configuration(&store, "us-east-1", "000000000000", "fn", &patch, None)
                .unwrap();
        assert_eq!(status, 200);
        let cfg = body.unwrap();
        assert_eq!(cfg["Timeout"], 60);
        assert_eq!(cfg["MemorySize"], 256);
        assert_eq!(cfg["Description"], "updated");
        // unchanged fields preserved, revision rotated
        assert_eq!(cfg["Runtime"], "nodejs22.x");
        assert_ne!(cfg["RevisionId"].as_str().unwrap(), rev0);
    }

    #[test]
    fn logging_configuration_merges_updates_and_preserves_versions_and_legacy_state() {
        let store = FunctionStore::new();
        let mut input = create_input("logging");
        input["LoggingConfig"] = serde_json::json!({
            "LogFormat": "JSON", "LogGroup": "custom/group", "ApplicationLogLevel": "DEBUG", "SystemLogLevel": "WARN"
        });
        let (_, created) =
            create_function(&store, "us-east-1", "000000000000", &input, None).unwrap();
        assert_eq!(created.unwrap()["LoggingConfig"], input["LoggingConfig"]);
        publish_version(&store, "us-east-1", "000000000000", "logging").unwrap();
        let (_, updated) = update_function_configuration(
            &store,
            "us-east-1",
            "000000000000",
            "logging",
            &serde_json::json!({
                "LoggingConfig": {"LogGroup": "next-group"}
            }),
            None,
        )
        .unwrap();
        let updated = updated.unwrap();
        assert_eq!(updated["LoggingConfig"]["LogFormat"], "JSON");
        assert_eq!(updated["LoggingConfig"]["LogGroup"], "next-group");
        assert_eq!(updated["LoggingConfig"]["ApplicationLogLevel"], "DEBUG");
        assert_eq!(updated["LoggingConfig"]["SystemLogLevel"], "WARN");
        let old = store
            .get_version("000000000000", "us-east-1", "logging", 1)
            .unwrap();
        assert_eq!(
            old.to_configuration_json()["LoggingConfig"]["LogGroup"],
            "custom/group"
        );
        let (_, text) = update_function_configuration(
            &store,
            "us-east-1",
            "000000000000",
            "logging",
            &serde_json::json!({
                "LoggingConfig": {"LogFormat": "Text"}
            }),
            None,
        )
        .unwrap();
        assert_eq!(
            text.unwrap()["LoggingConfig"],
            serde_json::json!({"LogFormat":"Text","LogGroup":"next-group"})
        );
        let (_, json) = update_function_configuration(
            &store,
            "us-east-1",
            "000000000000",
            "logging",
            &serde_json::json!({
                "LoggingConfig": {"LogFormat": "JSON"}
            }),
            None,
        )
        .unwrap();
        assert_eq!(
            json.unwrap()["LoggingConfig"],
            serde_json::json!({
                "LogFormat":"JSON", "LogGroup":"next-group", "ApplicationLogLevel":"INFO", "SystemLogLevel":"INFO"
            })
        );
        let function = store.get("000000000000", "us-east-1", "logging").unwrap();
        let mut persisted = serde_json::to_value(&function).unwrap();
        let restored: LambdaFunction = serde_json::from_value(persisted.clone()).unwrap();
        assert_eq!(restored.logging_config, function.logging_config);
        persisted.as_object_mut().unwrap().remove("logging_config");
        let legacy: LambdaFunction = serde_json::from_value(persisted).unwrap();
        assert_eq!(
            legacy.to_configuration_json()["LoggingConfig"],
            serde_json::json!({
                "LogFormat":"Text", "LogGroup":"/aws/lambda/logging"
            })
        );
    }

    #[test]
    fn architectures_validate_before_mutation_and_update_with_code_only() {
        let store = FunctionStore::new();
        let mut input = create_input("architecture");
        input["Architectures"] = serde_json::json!(["arm64"]);
        let (_, created) =
            create_function(&store, "us-east-1", "000000000000", &input, None).unwrap();
        assert_eq!(
            created.unwrap()["Architectures"],
            serde_json::json!(["arm64"])
        );
        let (_, unchanged) = update_function_code(
            &store,
            "us-east-1",
            "000000000000",
            "architecture",
            &input["Code"],
        )
        .unwrap();
        assert_eq!(
            unchanged.unwrap()["Architectures"],
            serde_json::json!(["arm64"])
        );
        publish_version(&store, "us-east-1", "000000000000", "architecture").unwrap();
        let mut code = input["Code"].clone();
        code["Architectures"] = serde_json::json!(["x86_64"]);
        let (_, updated) =
            update_function_code(&store, "us-east-1", "000000000000", "architecture", &code)
                .unwrap();
        assert_eq!(
            updated.unwrap()["Architectures"],
            serde_json::json!(["x86_64"])
        );
        assert_eq!(
            store
                .get_version("000000000000", "us-east-1", "architecture", 1)
                .unwrap()
                .architectures,
            ["arm64"]
        );
        let before = store
            .get("000000000000", "us-east-1", "architecture")
            .unwrap()
            .to_configuration_json();
        for invalid in [
            serde_json::json!(null),
            serde_json::json!("arm64"),
            serde_json::json!([]),
            serde_json::json!(["arm64", "x86_64"]),
            serde_json::json!(["riscv64"]),
            serde_json::json!([42]),
        ] {
            input["FunctionName"] = serde_json::json!("invalid-architecture");
            input["Architectures"] = invalid.clone();
            assert!(matches!(
                create_function(&store, "us-east-1", "000000000000", &input, None),
                Err(LambdaError::InvalidParameterValue(_))
            ));
            assert!(store
                .get("000000000000", "us-east-1", "invalid-architecture")
                .is_none());
            code["Architectures"] = invalid;
            assert!(matches!(
                update_function_code(&store, "us-east-1", "000000000000", "architecture", &code),
                Err(LambdaError::InvalidParameterValue(_))
            ));
            assert_eq!(
                store
                    .get("000000000000", "us-east-1", "architecture")
                    .unwrap()
                    .to_configuration_json(),
                before
            );
        }
        code.as_object_mut().unwrap().remove("Architectures");
        let (_, updated) =
            update_function_code(&store, "us-east-1", "000000000000", "architecture", &code)
                .unwrap();
        assert_eq!(
            updated.unwrap()["Architectures"],
            serde_json::json!(["x86_64"])
        );
    }

    #[test]
    fn invalid_logging_configuration_cannot_create_or_change_functions() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("logging"),
            None,
        )
        .unwrap();
        let before = store
            .get("000000000000", "us-east-1", "logging")
            .unwrap()
            .to_configuration_json();
        for logging in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!({"LogFormat":"xml"}),
            serde_json::json!({"LogFormat":17}),
            serde_json::json!({"ApplicationLogLevel":"VERBOSE"}),
            serde_json::json!({"SystemLogLevel":"ERROR"}),
            serde_json::json!({"LogGroup":null}),
            serde_json::json!({"LogGroup":false}),
            serde_json::json!({"LogGroup":""}),
            serde_json::json!({"LogGroup":"a".repeat(513)}),
            serde_json::json!({"LogGroup":"name with space"}),
            serde_json::json!({"LogGroup":"invalid\nname"}),
        ] {
            let patch = serde_json::json!({"LoggingConfig":logging});
            assert!(matches!(
                update_function_configuration(
                    &store,
                    "us-east-1",
                    "000000000000",
                    "logging",
                    &patch,
                    None
                ),
                Err(LambdaError::InvalidParameterValue(_))
            ));
            let mut input = create_input("invalid");
            input["LoggingConfig"] = patch["LoggingConfig"].clone();
            assert!(matches!(
                create_function(&store, "us-east-1", "000000000000", &input, None),
                Err(LambdaError::InvalidParameterValue(_))
            ));
            assert!(store.get("000000000000", "us-east-1", "invalid").is_none());
            assert_eq!(
                store
                    .get("000000000000", "us-east-1", "logging")
                    .unwrap()
                    .to_configuration_json(),
                before
            );
        }
    }

    #[test]
    fn update_configuration_rejects_bad_runtime_without_mutating() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        let patch = serde_json::json!({ "Runtime": "go1.x" });
        let err =
            update_function_configuration(&store, "us-east-1", "000000000000", "fn", &patch, None)
                .unwrap_err();
        assert!(matches!(err, LambdaError::InvalidParameterValue(_)));
        // original runtime intact
        let (_, body) = get_function(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(body.unwrap()["Configuration"]["Runtime"], "nodejs22.x");
    }

    #[test]
    fn update_code_recomputes_sha_and_size() {
        let store = FunctionStore::new();
        let (_, body) = create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        let sha0 = body.unwrap()["CodeSha256"].as_str().unwrap().to_string();
        let patch = serde_json::json!({
            "ZipFile": zip_base64(b"exports.handler=async()=>({updated:true})")
        });
        let (status, body) =
            update_function_code(&store, "us-east-1", "000000000000", "fn", &patch).unwrap();
        assert_eq!(status, 200);
        let cfg = body.unwrap();
        assert!(cfg["CodeSize"].as_u64().unwrap() > 0);
        assert_ne!(cfg["CodeSha256"].as_str().unwrap(), sha0);
        assert_eq!(cfg["LastUpdateStatus"], "Successful");
        let (_, read) =
            get_function_configuration(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(read.unwrap()["LastUpdateStatus"], "Successful");
        let (_, configured) = update_function_configuration(
            &store,
            "us-east-1",
            "000000000000",
            "fn",
            &serde_json::json!({"Timeout": 15}),
            None,
        )
        .unwrap();
        assert_eq!(configured.unwrap()["LastUpdateStatus"], "Successful");
        // Rejected requests never start an asynchronous update or alter stored code.
        assert!(update_function_code(
            &store,
            "us-east-1",
            "000000000000",
            "fn",
            &serde_json::json!({"ZipFile":"not-base64"})
        )
        .is_err());
        let (_, read) = get_function(&store, "us-east-1", "000000000000", "fn").unwrap();
        let read = read.unwrap();
        assert_eq!(read["Configuration"]["LastUpdateStatus"], "Successful");
        assert_eq!(read["Configuration"]["CodeSha256"], cfg["CodeSha256"]);
    }

    #[test]
    fn get_resolves_full_arn() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        let (status, _) = get_function(
            &store,
            "us-east-1",
            "000000000000",
            "arn:aws:lambda:us-east-1:000000000000:function:fn",
        )
        .unwrap();
        assert_eq!(status, 200);
    }

    #[test]
    fn publish_and_list_versions() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        let (status, body) = publish_version(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(status, 201);
        let v = body.unwrap();
        assert_eq!(v["Version"], "1");
        assert_eq!(
            v["FunctionArn"],
            "arn:aws:lambda:us-east-1:000000000000:function:fn:1"
        );

        let (_, body) =
            list_versions_by_function(&store, "us-east-1", "000000000000", "fn").unwrap();
        let versions = body.unwrap();
        let labels: Vec<&str> = versions["Versions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["Version"].as_str().unwrap())
            .collect();
        assert_eq!(labels, vec!["$LATEST", "1"]);
    }

    #[test]
    fn alias_lifecycle() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        publish_version(&store, "us-east-1", "000000000000", "fn").unwrap();

        let create =
            serde_json::json!({ "Name": "prod", "FunctionVersion": "1", "Description": "live" });
        let (status, body) =
            create_alias(&store, "us-east-1", "000000000000", "fn", &create).unwrap();
        assert_eq!(status, 201);
        let alias = body.unwrap();
        assert_eq!(alias["Name"], "prod");
        assert_eq!(alias["FunctionVersion"], "1");
        assert_eq!(
            alias["AliasArn"],
            "arn:aws:lambda:us-east-1:000000000000:function:fn:prod"
        );

        // duplicate -> conflict
        let err = create_alias(&store, "us-east-1", "000000000000", "fn", &create).unwrap_err();
        assert!(matches!(err, LambdaError::ResourceConflict(_)));

        // unknown version -> invalid
        let bad = serde_json::json!({ "Name": "x", "FunctionVersion": "99" });
        let err = create_alias(&store, "us-east-1", "000000000000", "fn", &bad).unwrap_err();
        assert!(matches!(err, LambdaError::InvalidParameterValue(_)));

        let (status, _) = get_alias(&store, "us-east-1", "000000000000", "fn", "prod").unwrap();
        assert_eq!(status, 200);
        let (status, _) = delete_alias(&store, "us-east-1", "000000000000", "fn", "prod").unwrap();
        assert_eq!(status, 204);
        assert!(get_alias(&store, "us-east-1", "000000000000", "fn", "prod").is_err());
    }

    #[test]
    fn tag_round_trip() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        let arn = "arn:aws:lambda:us-east-1:000000000000:function:fn";
        let tags = serde_json::json!({ "Tags": { "team": "core", "env": "dev" } });
        let (status, _) = tag_resource(&store, "us-east-1", "000000000000", arn, &tags).unwrap();
        assert_eq!(status, 204);

        let (_, body) = list_tags(&store, "us-east-1", "000000000000", arn).unwrap();
        let listed = body.unwrap();
        assert_eq!(listed["Tags"]["team"], "core");
        assert_eq!(listed["Tags"]["env"], "dev");

        let (status, _) = untag_resource(
            &store,
            "us-east-1",
            "000000000000",
            arn,
            &["team".to_string()],
        )
        .unwrap();
        assert_eq!(status, 204);
        let (_, body) = list_tags(&store, "us-east-1", "000000000000", arn).unwrap();
        let listed = body.unwrap();
        assert!(listed["Tags"].get("team").is_none());
        assert_eq!(listed["Tags"]["env"], "dev");
    }

    #[test]
    fn list_returns_created_functions_sorted() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("b"),
            None,
        )
        .unwrap();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("a"),
            None,
        )
        .unwrap();
        let (_, body) = list_functions(&store, "us-east-1", "000000000000", None, None).unwrap();
        let body = body.unwrap();
        let names: Vec<&str> = body["Functions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["FunctionName"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["a", "b"]);
        assert!(body.get("NextMarker").is_none());
    }

    #[test]
    fn list_functions_pages_with_max_items_and_marker() {
        let store = FunctionStore::new();
        for name in ["a", "b", "c"] {
            create_function(
                &store,
                "us-east-1",
                "000000000000",
                &create_input(name),
                None,
            )
            .unwrap();
        }
        let page = |marker: Option<&str>| {
            list_functions(&store, "us-east-1", "000000000000", marker, Some("2"))
                .unwrap()
                .1
                .unwrap()
        };
        let names = |body: &Value| -> Vec<String> {
            body["Functions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f["FunctionName"].as_str().unwrap().to_string())
                .collect()
        };
        let first = page(None);
        assert_eq!(names(&first), ["a", "b"]);
        assert_eq!(first["NextMarker"], "b");
        let second = page(Some("b"));
        assert_eq!(names(&second), ["c"]);
        assert!(second.get("NextMarker").is_none());
        for invalid in ["0", "10001", "x"] {
            assert!(matches!(
                list_functions(&store, "us-east-1", "000000000000", None, Some(invalid)),
                Err(LambdaError::InvalidParameterValue(_))
            ));
        }
    }

    #[test]
    fn numeric_members_are_rejected_instead_of_truncated() {
        use serde_json::json;
        let store = FunctionStore::new();
        let wrapped_to_128 = (1_u64 << 32) + 128;
        for (field, value) in [
            ("MemorySize", json!(wrapped_to_128)),
            ("MemorySize", json!("128")),
            ("Timeout", json!(-1)),
        ] {
            let mut input = create_input("f");
            input[field] = value.clone();
            assert!(
                matches!(
                    create_function(&store, "us-east-1", "000000000000", &input, None),
                    Err(LambdaError::InvalidParameterValue(_))
                ),
                "{field}={value}"
            );
        }
        let mut input = create_input("f");
        input["EphemeralStorage"] = json!({"Size": (1_u64 << 32) + 512});
        assert!(create_function(&store, "us-east-1", "000000000000", &input, None).is_err());
        assert!(store.get("000000000000", "us-east-1", "f").is_none());
    }

    #[test]
    fn environment_over_four_kilobytes_is_rejected() {
        use serde_json::json;
        let store = FunctionStore::new();
        let mut input = create_input("f");
        input["Environment"] = json!({"Variables": {"K": "v".repeat(4 * 1024)}});
        assert!(matches!(
            create_function(&store, "us-east-1", "000000000000", &input, None),
            Err(LambdaError::InvalidParameterValue(message)) if message.contains("4KB")
        ));
        input["Environment"] = json!({"Variables": {"K": "v".repeat(4 * 1024 - 16)}});
        assert!(create_function(&store, "us-east-1", "000000000000", &input, None).is_ok());
    }

    #[test]
    fn publish_creates_a_version_on_create_and_code_update() {
        use serde_json::json;
        let store = FunctionStore::new();
        let mut input = create_input("f");
        input["Publish"] = json!(true);
        let (status, body) =
            create_function(&store, "us-east-1", "000000000000", &input, None).unwrap();
        assert_eq!(status, 201);
        assert_eq!(body.unwrap()["Version"], "1");

        let mut update = json!({"ZipFile": create_input("f")["Code"]["ZipFile"].clone()});
        update["Publish"] = json!(true);
        let (status, body) = update_function_code_with_image(
            &store,
            "us-east-1",
            "000000000000",
            "f",
            &update,
            None,
        )
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(body.unwrap()["Version"], "2");
        update["Publish"] = json!("yes");
        assert!(update_function_code_with_image(
            &store,
            "us-east-1",
            "000000000000",
            "f",
            &update,
            None
        )
        .is_err());
    }

    // ---- Reserved concurrency ----

    #[test]
    fn concurrency_put_get_delete_round_trip() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();

        // unset -> {}
        let (status, body) =
            get_function_concurrency(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(status, 200);
        assert_eq!(body.unwrap(), serde_json::json!({}));

        let put = serde_json::json!({ "ReservedConcurrentExecutions": 5 });
        let (status, body) = put_function_concurrency(
            &store,
            &crate::concurrency::ConcurrencyLimiter::new(1000),
            "us-east-1",
            "000000000000",
            "fn",
            &put,
        )
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(body.unwrap()["ReservedConcurrentExecutions"], 5);

        let (_, body) =
            get_function_concurrency(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(body.unwrap()["ReservedConcurrentExecutions"], 5);

        let (status, _) =
            delete_function_concurrency(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(status, 204);
        let (_, body) =
            get_function_concurrency(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(body.unwrap(), serde_json::json!({}));
    }

    #[test]
    fn concurrency_missing_function_is_not_found() {
        let store = FunctionStore::new();
        let put = serde_json::json!({ "ReservedConcurrentExecutions": 1 });
        let err = put_function_concurrency(
            &store,
            &crate::concurrency::ConcurrencyLimiter::new(1000),
            "us-east-1",
            "000000000000",
            "nope",
            &put,
        )
        .unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));
        let err =
            get_function_concurrency(&store, "us-east-1", "000000000000", "nope").unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));
        let err =
            delete_function_concurrency(&store, "us-east-1", "000000000000", "nope").unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));
    }

    // ---- Function URL config ----

    #[test]
    fn url_config_lifecycle() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();

        let create = serde_json::json!({ "AuthType": "NONE" });
        let (status, body) =
            create_function_url_config(&store, "us-east-1", "000000000000", "fn", &create).unwrap();
        assert_eq!(status, 201);
        let cfg = body.unwrap();
        assert_eq!(cfg["AuthType"], "NONE");
        assert_eq!(cfg["InvokeMode"], "BUFFERED");
        assert!(cfg["FunctionUrl"]
            .as_str()
            .unwrap()
            .ends_with(".lambda-url.us-east-1.on.aws/"));
        assert_eq!(
            cfg["FunctionArn"],
            "arn:aws:lambda:us-east-1:000000000000:function:fn"
        );
        let url = cfg["FunctionUrl"].as_str().unwrap().to_string();

        // deterministic url on get
        let (status, body) =
            get_function_url_config(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(status, 200);
        assert_eq!(body.unwrap()["FunctionUrl"].as_str().unwrap(), url);

        // duplicate create -> conflict
        let err = create_function_url_config(&store, "us-east-1", "000000000000", "fn", &create)
            .unwrap_err();
        assert!(matches!(err, LambdaError::ResourceConflict(_)));

        let update = serde_json::json!({ "AuthType": "AWS_IAM", "InvokeMode": "RESPONSE_STREAM" });
        let (status, body) =
            update_function_url_config(&store, "us-east-1", "000000000000", "fn", &update).unwrap();
        assert_eq!(status, 200);
        let cfg = body.unwrap();
        assert_eq!(cfg["AuthType"], "AWS_IAM");
        assert_eq!(cfg["InvokeMode"], "RESPONSE_STREAM");

        let (status, _) =
            delete_function_url_config(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(status, 204);
        let err = get_function_url_config(&store, "us-east-1", "000000000000", "fn").unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));
    }

    #[test]
    fn url_config_rejects_bad_auth_type() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        let create = serde_json::json!({ "AuthType": "BOGUS" });
        let err = create_function_url_config(&store, "us-east-1", "000000000000", "fn", &create)
            .unwrap_err();
        assert!(matches!(err, LambdaError::InvalidParameterValue(_)));
    }

    #[test]
    fn url_config_missing_function_is_not_found() {
        let store = FunctionStore::new();
        let create = serde_json::json!({ "AuthType": "NONE" });
        let err = create_function_url_config(&store, "us-east-1", "000000000000", "nope", &create)
            .unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));
    }

    // ---- Event-invoke config ----

    #[test]
    fn event_invoke_config_lifecycle() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();

        let put = serde_json::json!({ "MaximumRetryAttempts": 1, "MaximumEventAgeInSeconds": 120 });
        let (status, body) =
            put_function_event_invoke_config(&store, "us-east-1", "000000000000", "fn", &put)
                .unwrap();
        assert_eq!(status, 200);
        let cfg = body.unwrap();
        assert_eq!(cfg["MaximumRetryAttempts"], 1);
        assert_eq!(cfg["MaximumEventAgeInSeconds"], 120);
        assert_eq!(
            cfg["FunctionArn"],
            "arn:aws:lambda:us-east-1:000000000000:function:fn:$LATEST"
        );

        // update merges: only change retries, age preserved
        let update = serde_json::json!({ "MaximumRetryAttempts": 2 });
        let (_, body) =
            update_function_event_invoke_config(&store, "us-east-1", "000000000000", "fn", &update)
                .unwrap();
        let cfg = body.unwrap();
        assert_eq!(cfg["MaximumRetryAttempts"], 2);
        assert_eq!(cfg["MaximumEventAgeInSeconds"], 120);

        let (status, _) =
            get_function_event_invoke_config(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(status, 200);

        let (_, body) =
            list_function_event_invoke_configs(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(
            body.unwrap()["FunctionEventInvokeConfigs"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let (status, _) =
            delete_function_event_invoke_config(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert_eq!(status, 204);
        let err = get_function_event_invoke_config(&store, "us-east-1", "000000000000", "fn")
            .unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));

        // list now empty (function still exists)
        let (_, body) =
            list_function_event_invoke_configs(&store, "us-east-1", "000000000000", "fn").unwrap();
        assert!(body.unwrap()["FunctionEventInvokeConfigs"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn event_invoke_config_validates_ranges() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();

        let bad_retry = serde_json::json!({ "MaximumRetryAttempts": 3 });
        let err =
            put_function_event_invoke_config(&store, "us-east-1", "000000000000", "fn", &bad_retry)
                .unwrap_err();
        assert!(matches!(err, LambdaError::InvalidParameterValue(_)));

        let bad_age = serde_json::json!({ "MaximumEventAgeInSeconds": 30 });
        let err =
            put_function_event_invoke_config(&store, "us-east-1", "000000000000", "fn", &bad_age)
                .unwrap_err();
        assert!(matches!(err, LambdaError::InvalidParameterValue(_)));
    }

    #[test]
    fn event_invoke_update_without_existing_is_not_found() {
        let store = FunctionStore::new();
        create_function(
            &store,
            "us-east-1",
            "000000000000",
            &create_input("fn"),
            None,
        )
        .unwrap();
        let update = serde_json::json!({ "MaximumRetryAttempts": 1 });
        let err =
            update_function_event_invoke_config(&store, "us-east-1", "000000000000", "fn", &update)
                .unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));
    }

    // ---- Layers ----

    fn layer_input() -> Value {
        serde_json::json!({
            "Description": "shared deps",
            "Content": { "ZipFile": zip_base64(b"module.exports={}") },
            "CompatibleRuntimes": ["nodejs22.x"],
            "CompatibleArchitectures": ["x86_64"]
        })
    }

    #[test]
    fn layer_publish_increments_versions() {
        let store = LayerStore::new();
        let (status, body) =
            publish_layer_version(&store, "us-east-1", "000000000000", "libs", &layer_input())
                .unwrap();
        assert_eq!(status, 201);
        let v1 = body.unwrap();
        assert_eq!(v1["Version"], 1);
        assert_eq!(
            v1["LayerArn"],
            "arn:aws:lambda:us-east-1:000000000000:layer:libs"
        );
        assert_eq!(
            v1["LayerVersionArn"],
            "arn:aws:lambda:us-east-1:000000000000:layer:libs:1"
        );
        assert!(v1["Content"]["CodeSize"].as_u64().unwrap() > 0);

        let (_, body) =
            publish_layer_version(&store, "us-east-1", "000000000000", "libs", &layer_input())
                .unwrap();
        assert_eq!(body.unwrap()["Version"], 2);

        let (status, body) =
            get_layer_version(&store, "us-east-1", "000000000000", "libs", "1").unwrap();
        assert_eq!(status, 200);
        assert_eq!(body.unwrap()["Version"], 1);

        let (_, body) = list_layer_versions(&store, "us-east-1", "000000000000", "libs").unwrap();
        let versions = body.unwrap();
        let labels: Vec<u64> = versions["LayerVersions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["Version"].as_u64().unwrap())
            .collect();
        assert_eq!(labels, vec![2, 1]);

        let (_, body) = list_layers(&store, "us-east-1", "000000000000").unwrap();
        let layers = body.unwrap();
        assert_eq!(layers["Layers"].as_array().unwrap().len(), 1);
        assert_eq!(layers["Layers"][0]["LayerName"], "libs");
        assert_eq!(layers["Layers"][0]["LatestMatchingVersion"]["Version"], 2);
    }

    #[test]
    fn layer_delete_then_get_is_not_found() {
        let store = LayerStore::new();
        publish_layer_version(&store, "us-east-1", "000000000000", "libs", &layer_input()).unwrap();
        let (status, _) =
            delete_layer_version(&store, "us-east-1", "000000000000", "libs", "1").unwrap();
        assert_eq!(status, 204);
        let err = get_layer_version(&store, "us-east-1", "000000000000", "libs", "1").unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));
        assert!(store
            .get_version("000000000000", "us-east-1", "libs", 1)
            .is_none());
        assert!(store
            .get_version_for_execution("000000000000", "us-east-1", "libs", 1)
            .is_some());
        let (_, listed) = list_layer_versions(&store, "us-east-1", "000000000000", "libs").unwrap();
        assert!(listed.unwrap()["LayerVersions"]
            .as_array()
            .unwrap()
            .is_empty());
        let err =
            delete_layer_version(&store, "us-east-1", "000000000000", "libs", "1").unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));
    }

    #[test]
    fn layer_get_missing_version_is_not_found() {
        let store = LayerStore::new();
        let err = get_layer_version(&store, "us-east-1", "000000000000", "libs", "9").unwrap_err();
        assert!(matches!(err, LambdaError::ResourceNotFound(_)));
    }

    #[test]
    fn layer_publish_requires_content() {
        let store = LayerStore::new();
        let err = publish_layer_version(
            &store,
            "us-east-1",
            "000000000000",
            "libs",
            &serde_json::json!({ "Description": "no content" }),
        )
        .unwrap_err();
        assert!(matches!(err, LambdaError::InvalidParameterValue(_)));
    }
}
