//! Native layer lifecycle through the existing Lambda and S3 dispatch adapters.
//! Contracts: AWS::Lambda::LayerVersion and AWS::Lambda::LayerVersionPermission.
use super::*;
use locallycloud_core::integration::arn::Arn;
use serde::Deserialize;

const LAYER: &str = "AWS::Lambda::LayerVersion";
const PERMISSION: &str = "AWS::Lambda::LayerVersionPermission";
const NAME_MAX: usize = 140;
const DESCRIPTION_MAX: usize = 256;
const LICENSE_INFO_MAX_CHARS: usize = 512;
const RUNTIMES_MAX: usize = 15;
const ARCHITECTURES_MAX: usize = 2;
const ACCOUNT_ID_LEN: usize = 12;
const ORGANIZATION_SUFFIX_MIN: usize = 10;
const ORGANIZATION_SUFFIX_MAX: usize = 32;
const STATEMENT_ID_MAX: usize = 100;
const LAYER_PROPERTIES: &[&str] = &[
    "LayerName",
    "Content",
    "Description",
    "LicenseInfo",
    "CompatibleArchitectures",
    "CompatibleRuntimes",
];
const PERMISSION_PROPERTIES: &[&str] =
    &["LayerVersionArn", "Action", "Principal", "OrganizationId"];
const CONTENT_PROPERTIES: &[&str] = &["S3Bucket", "S3Key", "S3ObjectVersion"];

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Content {
    #[serde(rename = "S3Bucket")]
    bucket: String,
    #[serde(rename = "S3Key")]
    key: String,
    #[serde(rename = "S3ObjectVersion")]
    version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct LayerProperties {
    layer_name: Option<String>,
    content: Content,
    description: Option<String>,
    license_info: Option<String>,
    compatible_architectures: Option<Vec<String>>,
    compatible_runtimes: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct PermissionProperties {
    layer_version_arn: String,
    action: String,
    principal: String,
    organization_id: Option<String>,
}

/// Validate property names before resolving intrinsics or creating any stack resource.
pub(crate) fn validate_lambda_layer_properties(
    logical: &str,
    kind: &str,
    props: &Value,
) -> Result<(), CfnError> {
    match kind {
        LAYER => {
            ensure_known_properties(logical, LAYER, props, LAYER_PROPERTIES)?;
            validate_license_info(logical, props.get("LicenseInfo").and_then(Value::as_str))?;
            if let Some(content) = props.get("Content").filter(|content| content.is_object()) {
                if !content.as_object().is_some_and(|fields| {
                    fields
                        .keys()
                        .any(|key| key == "Ref" || key.starts_with("Fn::"))
                }) {
                    ensure_known_properties(logical, LAYER, content, CONTENT_PROPERTIES)?;
                }
            }
        }
        PERMISSION => {
            ensure_known_properties(logical, PERMISSION, props, PERMISSION_PROPERTIES)?;
        }
        _ => {}
    }
    Ok(())
}

fn invalid(logical: &str, field: &str) -> CfnError {
    CfnError::Validation(format!("{logical} has invalid {field}"))
}

fn validate_license_info(logical: &str, license: Option<&str>) -> Result<(), CfnError> {
    if license.is_some_and(|value| value.chars().count() > LICENSE_INFO_MAX_CHARS) {
        return Err(invalid(logical, "LicenseInfo"));
    }
    Ok(())
}

fn layer_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= NAME_MAX
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

fn version_target<'a>(arn: &'a str, owner: &str, region: &str) -> Result<(&'a str, u64), CfnError> {
    let parsed = Arn::parse(arn).map_err(|_| invalid("Layer", "LayerVersionArn"))?;
    if parsed.partition != "aws"
        || parsed.service != "lambda"
        || parsed.account_id != owner
        || parsed.region != region
    {
        return Err(invalid("Layer", "LayerVersionArn scope"));
    }
    let resource = arn
        .splitn(6, ':')
        .nth(5)
        .ok_or_else(|| invalid("Layer", "LayerVersionArn"))?;
    let mut parts = resource.split(':');
    let (Some("layer"), Some(name), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid("Layer", "LayerVersionArn"));
    };
    let version = version
        .parse::<u64>()
        .ok()
        .filter(|version| *version > 0)
        .ok_or_else(|| invalid("Layer", "layer version"))?;
    if !layer_name(name) {
        return Err(invalid("Layer", "LayerName"));
    }
    Ok((name, version))
}

fn version_path(name: &str, version: u64) -> String {
    format!("/2018-10-31/layers/{}/versions/{version}", enc(name))
}

impl Provisioner {
    pub(super) async fn lambda_layer_version(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_lambda_layer_properties(logical, LAYER, props)?;
        let parsed: LayerProperties = serde_json::from_value(props.clone())
            .map_err(|_| invalid(logical, "layer properties"))?;
        validate_license_info(logical, parsed.license_info.as_deref())?;
        if parsed.content.bucket.is_empty()
            || parsed.content.key.is_empty()
            || parsed
                .content
                .version
                .as_ref()
                .is_some_and(String::is_empty)
            || parsed
                .description
                .as_ref()
                .is_some_and(|value| value.len() > DESCRIPTION_MAX)
            || parsed.compatible_runtimes.as_ref().is_some_and(|values| {
                values.len() > RUNTIMES_MAX || values.iter().any(String::is_empty)
            })
            || parsed
                .compatible_architectures
                .as_ref()
                .is_some_and(|values| {
                    values.len() > ARCHITECTURES_MAX
                        || values
                            .iter()
                            .any(|value| !matches!(value.as_str(), "x86_64" | "arm64"))
                })
        {
            return Err(invalid(logical, "layer properties"));
        }
        let name = parsed
            .layer_name
            .unwrap_or_else(|| format!("cfn-{}", uuid::Uuid::new_v4().simple()));
        let name = if name.starts_with("arn:") {
            let arn = Arn::parse(&name).map_err(|_| invalid(logical, "LayerName"))?;
            if name.len() > NAME_MAX
                || arn.partition != "aws"
                || arn.service != "lambda"
                || arn.region != self.region
                || arn.account_id != self.account
            {
                return Err(invalid(logical, "LayerName scope"));
            }
            arn.resource
                .strip_prefix("layer:")
                .filter(|name| layer_name(name))
                .ok_or_else(|| invalid(logical, "LayerName"))?
                .to_owned()
        } else {
            if !layer_name(&name) {
                return Err(invalid(logical, "LayerName"));
            }
            name
        };
        let mut body = mapped_properties(
            props,
            &[
                ("Description", "Description"),
                ("LicenseInfo", "LicenseInfo"),
                ("CompatibleArchitectures", "CompatibleArchitectures"),
                ("CompatibleRuntimes", "CompatibleRuntimes"),
            ],
        );
        let content = props
            .get("Content")
            .ok_or_else(|| invalid(logical, "Content"))?;
        body["Content"] = self.resolve_s3_code(content).await?;
        let response = self
            .call_json(
                "lambda",
                Method::POST,
                &format!("/2018-10-31/layers/{}/versions", enc(&name)),
                body,
                logical,
            )
            .await?;
        let arn = required_response_string(&response, "LayerVersionArn", logical)?;
        version_target(&arn, &self.account, &self.region)?;
        Ok(ResolvedResource {
            ref_value: arn.clone(),
            attributes: BTreeMap::from([("LayerVersionArn".into(), arn)]),
        })
    }

    pub(super) async fn lambda_layer_permission(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_lambda_layer_properties(logical, PERMISSION, props)?;
        let parsed: PermissionProperties = serde_json::from_value(props.clone())
            .map_err(|_| invalid(logical, "layer permission properties"))?;
        let (name, version) =
            version_target(&parsed.layer_version_arn, &self.account, &self.region)?;
        let principal_account = parsed
            .principal
            .strip_prefix("arn:aws:iam::")
            .and_then(|value| value.strip_suffix(":root"))
            .unwrap_or(&parsed.principal);
        let account = principal_account.len() == ACCOUNT_ID_LEN
            && principal_account.bytes().all(|b| b.is_ascii_digit());
        let valid_org = parsed
            .organization_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .is_none_or(|id| {
                id.strip_prefix("o-").is_some_and(|suffix| {
                    (ORGANIZATION_SUFFIX_MIN..=ORGANIZATION_SUFFIX_MAX).contains(&suffix.len())
                        && suffix
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                }) && parsed.principal == "*"
            });
        if parsed.action != "lambda:GetLayerVersion"
            || parsed.layer_version_arn.len() > NAME_MAX
            || !(parsed.principal == "*" || account)
            || !valid_org
        {
            return Err(invalid(logical, "layer permission properties"));
        }
        let statement = format!("cfn-{}", uuid::Uuid::new_v4().simple());
        let mut body = mapped_properties(
            props,
            &[
                ("Action", "Action"),
                ("Principal", "Principal"),
                ("OrganizationId", "OrganizationId"),
            ],
        );
        body["StatementId"] = json!(statement);
        self.call_json(
            "lambda",
            Method::POST,
            &format!("{}/policy", version_path(name, version)),
            body,
            logical,
        )
        .await?;
        Ok(ResolvedResource {
            ref_value: format!("{}#{statement}", parsed.layer_version_arn),
            attributes: BTreeMap::new(),
        })
    }

    pub(super) async fn delete_lambda_layer_version(&self, physical: &str) -> Result<(), CfnError> {
        let (name, version) = version_target(physical, &self.account, &self.region)?;
        self.delete_call("lambda", &version_path(name, version), physical)
            .await
    }

    pub(super) async fn delete_lambda_layer_permission(
        &self,
        physical: &str,
    ) -> Result<(), CfnError> {
        let (arn, statement) = physical
            .rsplit_once('#')
            .ok_or_else(|| invalid("Layer", "permission identity"))?;
        if statement.is_empty()
            || statement.len() > STATEMENT_ID_MAX
            || !statement
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        {
            return Err(invalid("Layer", "StatementId"));
        }
        let (name, version) = version_target(arn, &self.account, &self.region)?;
        self.delete_call(
            "lambda",
            &format!("{}/policy/{}", version_path(name, version), enc(statement)),
            physical,
        )
        .await
    }
}

#[cfg(test)]
mod tests;
