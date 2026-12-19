//! CloudFormation's frontend-only Amplify Gen 3 resource adapters.

use locallycloud_core::integration::{
    amplifygen3::{
        valid_name, APP_PREFIX, DEFAULT_BUILD_COMMAND, DEFAULT_INSTALL_COMMAND,
        DEFAULT_OUTPUT_DIRECTORY, DEFAULT_PERMISSION_MODE, ENVIRONMENT_SEPARATOR,
        FULL_PERMISSION_MODE, PREVIEW_ENVIRONMENT, PRODUCTION_ENVIRONMENT, SERVICE,
    },
    arn::Arn,
};
use serde_json::Map;
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

use super::*;

pub(crate) const APP: &str = "AWS::AmplifyGen3::App";
pub(crate) const ENVIRONMENT: &str = "AWS::AmplifyGen3::Environment";
const APPS_PATH: &str = "/apps";

const DEFAULT_ENVIRONMENTS: [(&str, &str, &str); 2] = [
    (
        "ProductionEnvironment",
        PRODUCTION_ENVIRONMENT,
        "PRODUCTION",
    ),
    ("PreviewEnvironment", PREVIEW_ENVIRONMENT, "PREVIEW"),
];
const EMPTY_ENVIRONMENT_SETTINGS: &[&str] = &[
    "EnvironmentVariables",
    "GradualRolloutConfig",
    "NetworkConfig",
    "SourceConfig",
    "Tags",
    "WafLogConfigs",
    "Web",
];

#[derive(Clone, Copy)]
pub(super) enum Resource {
    App,
    Environment,
}

struct Target {
    app: String,
    environment: Option<String>,
}

impl Target {
    fn parse(provisioner: &Provisioner, resource: Resource, arn: &str) -> Result<Self, CfnError> {
        let invalid = || CfnError::ResourceFailed("Invalid Amplify Gen 3 resource ARN".into());
        let arn = Arn::parse(arn).map_err(|_| invalid())?;
        if arn.service != SERVICE
            || arn.account_id != provisioner.account
            || arn.region != provisioner.region
        {
            return Err(invalid());
        }
        let payload = arn.resource.strip_prefix(APP_PREFIX).ok_or_else(invalid)?;
        match resource {
            Resource::App if valid_name(payload) => Ok(Self {
                app: payload.into(),
                environment: None,
            }),
            Resource::Environment => {
                let (app, environment) = payload
                    .split_once(ENVIRONMENT_SEPARATOR)
                    .filter(|(app, environment)| valid_name(app) && valid_name(environment))
                    .ok_or_else(invalid)?;
                Ok(Self {
                    app: app.into(),
                    environment: Some(environment.into()),
                })
            }
            Resource::App => Err(invalid()),
        }
    }

    fn path(&self) -> String {
        match &self.environment {
            Some(environment) => format!("{APPS_PATH}/{}/environments/{environment}", self.app),
            None => format!("{APPS_PATH}/{}", self.app),
        }
    }

    fn environment(&self, name: &str) -> Self {
        Self {
            app: self.app.clone(),
            environment: Some(name.into()),
        }
    }
}

#[derive(PartialEq, Eq)]
struct Permissions {
    role: String,
    mode: String,
}

impl Permissions {
    fn parse(logical_id: &str, props: &Value) -> Result<Self, CfnError> {
        let role = required_property(props, "EnvironmentRoleArn", logical_id)?;
        let mode = match props.get("EnvironmentRolePermissionMode") {
            None => DEFAULT_PERMISSION_MODE,
            Some(value) => value
                .as_str()
                .filter(|mode| matches!(*mode, DEFAULT_PERMISSION_MODE | FULL_PERMISSION_MODE))
                .ok_or_else(|| {
                    CfnError::Validation(format!(
                        "{logical_id} requires EnvironmentRolePermissionMode to be SCOPED or FULL"
                    ))
                })?,
        };
        Ok(Self {
            role,
            mode: mode.into(),
        })
    }

    fn patch_against(&self, current: &Self) -> Value {
        let mut patch = Map::new();
        if self.role != current.role {
            patch.insert("EnvironmentRoleArn".into(), json!(self.role));
        }
        if self.mode != current.mode {
            patch.insert("EnvironmentRolePermissionMode".into(), json!(self.mode));
        }
        Value::Object(patch)
    }
}

struct AppConfig {
    name: String,
    build: Value,
    environments: [Permissions; 2],
}

impl AppConfig {
    fn parse(logical_id: &str, props: &Value) -> Result<Self, CfnError> {
        supported(
            logical_id,
            props,
            &[
                "AppName",
                "ProductionEnvironment",
                "PreviewEnvironment",
                "Web",
            ],
            &["SourceConfig", "Tags"],
        )?;
        let name = resource_name(logical_id, props, "AppName")?;
        let [production, preview] = DEFAULT_ENVIRONMENTS.map(|(key, _, _)| {
            let environment = required_object(logical_id, props, key)?;
            supported(
                logical_id,
                environment,
                &["EnvironmentRoleArn", "EnvironmentRolePermissionMode"],
                EMPTY_ENVIRONMENT_SETTINGS,
            )?;
            Permissions::parse(logical_id, environment)
        });
        let build = match props.get("Web") {
            Some(web) if web.is_object() => {
                supported(logical_id, web, &["BuildConfig"], &[])?;
                match web.get("BuildConfig") {
                    Some(build) if build.is_object() => {
                        supported(
                            logical_id,
                            build,
                            &[
                                "InstallCommand",
                                "BuildCommand",
                                "RootDirectory",
                                "OutputDirectory",
                            ],
                            &[],
                        )?;
                        let mut settings = json!({
                            "InstallCommand": required_property(build, "InstallCommand", logical_id)?,
                            "BuildCommand": required_property(build, "BuildCommand", logical_id)?,
                            "OutputDirectory": required_property(build, "OutputDirectory", logical_id)?,
                        });
                        if build.get("RootDirectory").is_some() {
                            settings["RootDirectory"] =
                                json!(required_property(build, "RootDirectory", logical_id)?);
                        }
                        settings
                    }
                    Some(_) => return Err(invalid_object(logical_id, "BuildConfig")),
                    None => default_build(),
                }
            }
            Some(_) => return Err(invalid_object(logical_id, "Web")),
            None => default_build(),
        };
        Ok(Self {
            name,
            build,
            environments: [production?, preview?],
        })
    }

    fn create_body(&self) -> Value {
        let defaults: Vec<_> = DEFAULT_ENVIRONMENTS
            .iter()
            .zip(&self.environments)
            .map(|((_, _, kind), perms)| {
                json!({
                    "EnvironmentType": kind,
                    "EnvironmentPermissionsConfig": {
                        "ExecutionRoleArn": perms.role, "PermissionMode": perms.mode,
                    }
                })
            })
            .collect();
        json!({
            "AppName": self.name,
            "Web": {"BuildConfig": self.build},
            "DefaultEnvironmentsConfiguration": defaults,
        })
    }
}

fn default_build() -> Value {
    json!({
        "InstallCommand": DEFAULT_INSTALL_COMMAND,
        "BuildCommand": DEFAULT_BUILD_COMMAND,
        "OutputDirectory": DEFAULT_OUTPUT_DIRECTORY,
    })
}

fn build_patch(build: &Value) -> Value {
    let mut build = build.clone();
    // UpdateApp removes an explicit root when sent the empty string.
    if build.get("RootDirectory").is_none() {
        build["RootDirectory"] = json!("");
    }
    json!({"Web": {"BuildConfig": build}})
}

fn resource_name(logical_id: &str, props: &Value, field: &str) -> Result<String, CfnError> {
    let name = required_property(props, field, logical_id)?;
    if !valid_name(&name) {
        return Err(CfnError::Validation(format!(
            "{logical_id} has invalid {field}"
        )));
    }
    Ok(name)
}

fn invalid_object(logical_id: &str, field: &str) -> CfnError {
    CfnError::Validation(format!("{logical_id} requires {field} to be an object"))
}

fn required_object<'a>(
    logical_id: &str,
    props: &'a Value,
    field: &str,
) -> Result<&'a Value, CfnError> {
    props
        .get(field)
        .filter(|value| value.is_object())
        .ok_or_else(|| invalid_object(logical_id, field))
}

fn supported(
    logical_id: &str,
    props: &Value,
    fields: &[&str],
    defaults: &[&str],
) -> Result<(), CfnError> {
    for (name, value) in props.as_object().into_iter().flatten() {
        if fields.contains(&name.as_str()) {
            continue;
        }
        let empty = match name.as_str() {
            "Tags" | "EnvironmentVariables" | "WafLogConfigs" => {
                value.as_array().is_some_and(Vec::is_empty)
            }
            "SourceConfig" | "NetworkConfig" | "GradualRolloutConfig" | "Web" => {
                value.as_object().is_some_and(Map::is_empty)
            }
            _ => false,
        };
        if !defaults.contains(&name.as_str()) || !empty {
            return Err(CfnError::ResourceFailed(format!(
                "{logical_id} Amplify Gen 3 property {name} is unsupported"
            )));
        }
    }
    Ok(())
}

struct EnvironmentConfig {
    target: Target,
    permissions: Permissions,
}

impl EnvironmentConfig {
    fn parse(logical_id: &str, props: &Value) -> Result<Self, CfnError> {
        supported(
            logical_id,
            props,
            &[
                "AppName",
                "EnvironmentName",
                "EnvironmentRoleArn",
                "EnvironmentRolePermissionMode",
            ],
            EMPTY_ENVIRONMENT_SETTINGS,
        )?;
        let target = Target {
            app: resource_name(logical_id, props, "AppName")?,
            environment: Some(resource_name(logical_id, props, "EnvironmentName")?),
        };
        Ok(Self {
            target,
            permissions: Permissions::parse(logical_id, props)?,
        })
    }
}

fn created_at(value: &Value, logical_id: &str) -> Result<String, CfnError> {
    value
        .get("CreatedAt")
        .and_then(Value::as_f64)
        .and_then(Duration::checked_seconds_f64)
        .and_then(|duration| OffsetDateTime::UNIX_EPOCH.checked_add(duration))
        .and_then(|instant| instant.format(&Rfc3339).ok())
        .ok_or_else(|| {
            CfnError::ResourceFailed(format!(
                "provisioning {logical_id} returned no valid CreatedAt"
            ))
        })
}

struct Change {
    path: String,
    patch: Value,
    undo: Value,
}

impl Provisioner {
    async fn read_amplifygen3(&self, path: &str, logical_id: &str) -> Result<Value, CfnError> {
        let (status, data) = self
            .call(SERVICE, Method::GET, path, json_host(), Bytes::new())
            .await?;
        provisioning_json_response(SERVICE, logical_id, status, &data)
    }

    async fn resolve_amplifygen3(
        &self,
        logical_id: &str,
        resource: Resource,
        arn: &str,
    ) -> Result<ResolvedResource, CfnError> {
        let target = Target::parse(self, resource, arn)?;
        let value = self.read_amplifygen3(&target.path(), logical_id).await?;
        let arn_field = match resource {
            Resource::App => "AppArn",
            Resource::Environment => "EnvironmentArn",
        };
        if required_response_string(&value, arn_field, logical_id)? != arn {
            return Err(CfnError::ResourceFailed(format!(
                "provisioning {logical_id} returned an unexpected ARN"
            )));
        }
        let mut attributes = BTreeMap::from([
            (arn_field.into(), arn.into()),
            ("CreatedAt".into(), created_at(&value, logical_id)?),
        ]);
        match resource {
            Resource::App => {
                for (property, name, _) in DEFAULT_ENVIRONMENTS {
                    let env = self
                        .read_amplifygen3(&target.environment(name).path(), logical_id)
                        .await?;
                    for key in ["EnvironmentName", "EnvironmentArn"] {
                        attributes.insert(
                            format!("{property}.{key}"),
                            required_response_string(&env, key, logical_id)?,
                        );
                    }
                    attributes.insert(
                        format!("{property}.CreatedAt"),
                        created_at(&env, logical_id)?,
                    );
                }
            }
            Resource::Environment => {
                attributes.insert(
                    "Type".into(),
                    required_response_string(&value, "Type", logical_id)?,
                );
            }
        }
        Ok(ResolvedResource {
            ref_value: arn.into(),
            attributes,
        })
    }

    pub(super) async fn create_amplifygen3(
        &self,
        logical_id: &str,
        resource: Resource,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let (path, body, arn_field) = match resource {
            Resource::App => (
                APPS_PATH.into(),
                AppConfig::parse(logical_id, props)?.create_body(),
                "AppArn",
            ),
            Resource::Environment => {
                let env = EnvironmentConfig::parse(logical_id, props)?;
                (
                    format!("{APPS_PATH}/{}/environments", env.target.app),
                    json!({
                        "EnvironmentName": env.target.environment,
                        "EnvironmentRoleArn": env.permissions.role,
                        "EnvironmentRolePermissionMode": env.permissions.mode,
                    }),
                    "EnvironmentArn",
                )
            }
        };
        let response = self
            .call_json(SERVICE, Method::POST, &path, body, logical_id)
            .await?;
        let arn = required_response_string(&response, arn_field, logical_id)?;
        match self.resolve_amplifygen3(logical_id, resource, &arn).await {
            Ok(resolved) => Ok(resolved),
            Err(error) => match self.delete_amplifygen3(resource, &arn).await {
                Ok(()) => Err(error),
                Err(cleanup) => Err(CfnError::ResourceFailed(format!(
                    "{error}; Amplify Gen 3 cleanup failed: {cleanup}"
                ))),
            },
        }
    }

    pub(super) async fn update_amplifygen3(
        &self,
        logical_id: &str,
        resource: Resource,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let target = Target::parse(self, resource, &current.ref_value)?;
        let mut changes = Vec::new();
        match resource {
            Resource::App => {
                let before = AppConfig::parse(logical_id, previous)?;
                let after = AppConfig::parse(logical_id, props)?;
                if before.build != after.build {
                    let path = target.path();
                    let live = self.read_amplifygen3(&path, logical_id).await?;
                    let build = live
                        .pointer("/Web/BuildConfig")
                        .filter(|build| build.is_object())
                        .ok_or(CfnError::Internal)?;
                    if *build != after.build {
                        changes.push(Change {
                            path,
                            patch: build_patch(&after.build),
                            undo: build_patch(build),
                        });
                    }
                }
                for ((_, name, _), (before, after)) in DEFAULT_ENVIRONMENTS
                    .iter()
                    .zip(before.environments.iter().zip(&after.environments))
                {
                    self.plan_amplifygen3_permissions(
                        logical_id,
                        target.environment(name),
                        before,
                        after,
                        &mut changes,
                    )
                    .await?;
                }
            }
            Resource::Environment => {
                let before = EnvironmentConfig::parse(logical_id, previous)?;
                let after = EnvironmentConfig::parse(logical_id, props)?;
                self.plan_amplifygen3_permissions(
                    logical_id,
                    target,
                    &before.permissions,
                    &after.permissions,
                    &mut changes,
                )
                .await?;
            }
        }
        self.apply_amplifygen3_changes(logical_id, changes).await?;
        Ok(current.clone())
    }

    async fn plan_amplifygen3_permissions(
        &self,
        logical_id: &str,
        target: Target,
        before: &Permissions,
        after: &Permissions,
        changes: &mut Vec<Change>,
    ) -> Result<(), CfnError> {
        if before == after {
            return Ok(());
        }
        let path = target.path();
        let live = self.read_amplifygen3(&path, logical_id).await?;
        let live = Permissions::parse(logical_id, &live)?;
        if live != *after {
            changes.push(Change {
                path,
                patch: after.patch_against(&live),
                undo: live.patch_against(after),
            });
        }
        Ok(())
    }

    async fn apply_amplifygen3_changes(
        &self,
        logical_id: &str,
        changes: Vec<Change>,
    ) -> Result<(), CfnError> {
        let mut applied: Vec<(String, Value)> = Vec::new();
        for change in changes {
            if let Err(error) = self
                .call_json(
                    SERVICE,
                    Method::PATCH,
                    &change.path,
                    change.patch,
                    logical_id,
                )
                .await
            {
                let mut rollback_errors = Vec::new();
                for (path, undo) in applied.into_iter().rev() {
                    if let Err(rollback) = self
                        .call_json(SERVICE, Method::PATCH, &path, undo, logical_id)
                        .await
                    {
                        rollback_errors.push(rollback.to_string());
                    }
                }
                if rollback_errors.is_empty() {
                    return Err(error);
                }
                return Err(CfnError::ResourceFailed(format!(
                    "{error}; Amplify Gen 3 update rollback failed: {}",
                    rollback_errors.join(", ")
                )));
            }
            applied.push((change.path, change.undo));
        }
        Ok(())
    }

    pub(super) async fn delete_amplifygen3(
        &self,
        resource: Resource,
        physical_id: &str,
    ) -> Result<(), CfnError> {
        let target = Target::parse(self, resource, physical_id)?;
        let (status, data) = self
            .call(
                SERVICE,
                Method::DELETE,
                &target.path(),
                json_host(),
                Bytes::new(),
            )
            .await?;
        if status == http::StatusCode::NOT_FOUND.as_u16() {
            return Ok(());
        }
        provisioning_json_response(SERVICE, "Amplify Gen 3 resource", status, &data)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROLE: &str = "arn:aws:iam::000000000000:role/amplify-execution";

    #[test]
    fn app_projects_default_roles_for_create_and_refuses_a_backend() {
        let mut props = json!({
            "AppName": "site",
            "ProductionEnvironment": {"EnvironmentRoleArn": ROLE},
            "PreviewEnvironment": {
                "EnvironmentRoleArn": ROLE, "EnvironmentRolePermissionMode": "FULL",
            },
            "Web": {"BuildConfig": {
                "InstallCommand": "npm ci", "BuildCommand": "npm run build", "OutputDirectory": "dist",
            }},
        });
        let body = AppConfig::parse("App", &props).unwrap().create_body();
        assert_eq!(
            body["DefaultEnvironmentsConfiguration"],
            json!([
                {"EnvironmentType":"PRODUCTION","EnvironmentPermissionsConfig":{"ExecutionRoleArn": ROLE,"PermissionMode":"SCOPED"}},
                {"EnvironmentType":"PREVIEW","EnvironmentPermissionsConfig":{"ExecutionRoleArn": ROLE,"PermissionMode":"FULL"}},
            ])
        );
        assert_eq!(body["Web"]["BuildConfig"]["OutputDirectory"], "dist");
        props["Backend"] = json!({});
        let result = AppConfig::parse("App", &props);
        assert!(
            matches!(result, Err(CfnError::ResourceFailed(reason)) if reason.contains("Backend"))
        );
    }

    #[test]
    fn gen3_uses_iso_attributes_and_reversible_patches() {
        assert_eq!(
            created_at(&json!({"CreatedAt": 1.25}), "App").unwrap(),
            "1970-01-01T00:00:01.25Z"
        );
        let config = build_patch(&default_build());
        assert_eq!(config["Web"]["BuildConfig"]["RootDirectory"], "");
        let original = Permissions {
            role: ROLE.into(),
            mode: DEFAULT_PERMISSION_MODE.into(),
        };
        let changed = Permissions {
            role: ROLE.into(),
            mode: FULL_PERMISSION_MODE.into(),
        };
        assert_eq!(
            changed.patch_against(&original),
            json!({"EnvironmentRolePermissionMode":"FULL"})
        );
        assert_eq!(
            original.patch_against(&changed),
            json!({"EnvironmentRolePermissionMode":"SCOPED"})
        );
    }
}
