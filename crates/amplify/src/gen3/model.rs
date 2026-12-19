use locallycloud_core::integration::{
    amplifygen3::{
        valid_name, DEFAULT_BUILD_COMMAND, DEFAULT_INSTALL_COMMAND, DEFAULT_OUTPUT_DIRECTORY,
        DEFAULT_PERMISSION_MODE, FULL_PERMISSION_MODE, MAX_NAME, PREVIEW_ENVIRONMENT,
        PRODUCTION_ENVIRONMENT,
    },
    arn::Arn,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::Error;

const MAX_ROLE_ARN: usize = 2048;
const MAX_BUILD_COMMAND: usize = 1024;
const MAX_BUILD_DIRECTORY: usize = 256;
const MAX_MIGRATIONS_DIRECTORY: usize = 256;

pub(super) type Document = Map<String, Value>;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub(super) enum EnvironmentType {
    Production,
    Preview,
    Custom,
}

impl EnvironmentType {
    pub(super) fn wire(self) -> &'static str {
        match self {
            Self::Production => "PRODUCTION",
            Self::Preview => "PREVIEW",
            Self::Custom => "CUSTOM",
        }
    }

    pub(super) fn default_name(self) -> Option<&'static str> {
        match self {
            Self::Production => Some(PRODUCTION_ENVIRONMENT),
            Self::Preview => Some(PREVIEW_ENVIRONMENT),
            Self::Custom => None,
        }
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(super) enum PermissionMode {
    #[default]
    Scoped,
    Full,
}

impl PermissionMode {
    pub(super) fn wire(self) -> &'static str {
        match self {
            Self::Scoped => DEFAULT_PERMISSION_MODE,
            Self::Full => FULL_PERMISSION_MODE,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Permissions {
    pub(super) execution_role_arn: String,
    #[serde(default)]
    pub(super) permission_mode: PermissionMode,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct DefaultEnvironment {
    pub(super) environment_type: EnvironmentType,
    pub(super) environment_permissions_config: Permissions,
    #[serde(flatten)]
    remaining: Document,
}

impl DefaultEnvironment {
    pub(super) fn validate(&self) -> Result<(), Error> {
        let mut remaining = self.remaining.clone();
        environment_backend(&mut remaining)?;
        unsupported(&remaining, &["EnvironmentNetworkConfig"])?;
        validate_role(&self.environment_permissions_config.execution_role_arn)
    }

    pub(super) fn requests_backend(&self) -> bool {
        self.remaining.contains_key("Backend")
    }
}

pub(super) fn defaults(value: Value) -> Result<[DefaultEnvironment; 2], Error> {
    let configurations: [DefaultEnvironment; 2] = serde_json::from_value(value).map_err(|_| {
        Error::validation(
            "DefaultEnvironmentsConfiguration requires production and preview permissions",
        )
    })?;
    let [first, second] = &configurations;
    if first.environment_type == second.environment_type
        || configurations
            .iter()
            .any(|config| config.environment_type.default_name().is_none())
    {
        return Err(Error::validation(
            "DefaultEnvironmentsConfiguration must specify PRODUCTION and PREVIEW once each",
        ));
    }
    for config in &configurations {
        config.validate()?;
    }
    Ok(configurations)
}

pub(super) fn name(value: &str, field: &str) -> Result<(), Error> {
    if valid_name(value) {
        return Ok(());
    }
    Err(Error::validation(format!(
        "{field} must be 1 to {MAX_NAME} characters with alphanumeric ends and only letters, digits, hyphens or underscores"
    )))
}

pub(super) fn required_string(body: &mut Document, field: &str) -> Result<String, Error> {
    optional_string(body, field)?.ok_or_else(|| Error::validation(format!("{field} is required")))
}

pub(super) fn optional_string(body: &mut Document, field: &str) -> Result<Option<String>, Error> {
    match body.remove(field) {
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(Error::validation(format!("{field} must be a string"))),
        None => Ok(None),
    }
}

pub(super) fn validate_role(value: &str) -> Result<(), Error> {
    if value.len() <= MAX_ROLE_ARN
        && Arn::parse(value).ok().is_some_and(|arn| {
            arn.service == "iam"
                && arn.region.is_empty()
                && arn.has_valid_account()
                && arn
                    .resource
                    .strip_prefix("role/")
                    .is_some_and(|role| !role.is_empty())
                && !value.chars().any(char::is_whitespace)
        })
    {
        return Ok(());
    }
    Err(Error::validation(
        "EnvironmentRoleArn must be an IAM role ARN",
    ))
}

pub(super) fn mode(body: &mut Document) -> Result<Option<PermissionMode>, Error> {
    body.remove("EnvironmentRolePermissionMode")
        .map(|mode| {
            serde_json::from_value(mode).map_err(|_| {
                Error::validation("EnvironmentRolePermissionMode must be SCOPED or FULL")
            })
        })
        .transpose()
}

pub(super) fn unsupported(body: &Document, empty_defaults: &[&str]) -> Result<(), Error> {
    for (field, value) in body {
        if empty_defaults.contains(&field.as_str())
            && (value.as_object().is_some_and(Map::is_empty)
                || value.as_array().is_some_and(Vec::is_empty))
        {
            continue;
        }
        return Err(Error::Unsupported(format!(
            "Unsupported request member: {field}"
        )));
    }
    Ok(())
}

#[derive(Clone)]
pub(super) struct AppBackend {
    pub(super) migrations_directory: Option<String>,
}

pub(super) fn app_backend(body: &mut Document) -> Result<Option<AppBackend>, Error> {
    let Some(mut backend) = backend_document(body)? else {
        return Ok(None);
    };
    let migrations_directory = optional_string(&mut backend, "MigrationsDirectory")?;
    if migrations_directory.as_ref().is_some_and(|value| {
        value.chars().count() > MAX_MIGRATIONS_DIRECTORY
            || value.contains(['\0', '\\'])
            || value.starts_with('/')
            || value.split('/').any(|part| part == "..")
    }) {
        return Err(Error::validation(format!(
            "MigrationsDirectory must be a source-relative path of at most {MAX_MIGRATIONS_DIRECTORY} characters"
        )));
    }
    unsupported(&backend, &[])?;
    Ok(Some(AppBackend {
        migrations_directory,
    }))
}

pub(super) fn environment_backend(body: &mut Document) -> Result<bool, Error> {
    let Some(backend) = backend_document(body)? else {
        return Ok(false);
    };
    unsupported(&backend, &["Database"])?;
    Ok(true)
}

fn backend_document(body: &mut Document) -> Result<Option<Document>, Error> {
    match body.remove("Backend") {
        None => Ok(None),
        Some(Value::Object(backend)) => Ok(Some(backend)),
        Some(_) => Err(Error::validation("Backend must be an object")),
    }
}

pub(super) fn build_config(body: &mut Document, update: bool) -> Result<Document, Error> {
    let Some(web) = body.remove("Web") else {
        return Ok(Map::new());
    };
    let Value::Object(mut web) = web else {
        return Err(Error::validation("Web must be an object"));
    };
    let build = web.remove("BuildConfig").unwrap_or_else(|| json!({}));
    unsupported(&web, &[])?;
    let Value::Object(build) = build else {
        return Err(Error::validation("BuildConfig must be an object"));
    };
    for (field, value) in &build {
        let (min, max) = match field.as_str() {
            "InstallCommand" | "BuildCommand" => (1, MAX_BUILD_COMMAND),
            "RootDirectory" if update => (0, MAX_BUILD_DIRECTORY),
            "RootDirectory" | "OutputDirectory" => (1, MAX_BUILD_DIRECTORY),
            _ => {
                return Err(Error::Unsupported(format!(
                    "Unsupported BuildConfig member: {field}"
                )))
            }
        };
        if !value
            .as_str()
            .is_some_and(|value| (min..=max).contains(&value.chars().count()))
        {
            return Err(Error::validation(format!(
                "{field} must contain {min} to {max} characters"
            )));
        }
    }
    Ok(build)
}

pub(super) fn initial_web(build: Document) -> Value {
    let mut config = Map::from_iter([
        ("InstallCommand".into(), json!(DEFAULT_INSTALL_COMMAND)),
        ("BuildCommand".into(), json!(DEFAULT_BUILD_COMMAND)),
        ("OutputDirectory".into(), json!(DEFAULT_OUTPUT_DIRECTORY)),
    ]);
    config.extend(build);
    json!({"BuildConfig": config})
}
