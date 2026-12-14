//! Contract: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ssm-parameter.html
use super::*;
use serde::Deserialize;

const RESOURCE_TYPE: &str = "AWS::SSM::Parameter";
const GENERATED_NAME_LIMIT: usize = 128;
const GENERATED_NAME_PREFIX: &str = "cfn";
const TAG_LIMIT: usize = 50;
const TAG_KEY_LIMIT: usize = 128;
const TAG_VALUE_LIMIT: usize = 256;
const PROPERTIES: &[&str] = &[
    "Name",
    "Type",
    "Value",
    "Description",
    "AllowedPattern",
    "DataType",
    "Tier",
    "Policies",
    "Tags",
];

#[derive(Deserialize)]
enum ParameterType {
    String,
    StringList,
}
impl ParameterType {
    fn name(&self) -> &'static str {
        match self {
            Self::String => "String",
            Self::StringList => "StringList",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct ParameterProperties {
    name: Option<String>,
    #[serde(rename = "Type")]
    kind: ParameterType,
    value: String,
    description: Option<String>,
    allowed_pattern: Option<String>,
    data_type: Option<String>,
    tier: Option<String>,
    policies: Option<String>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

pub(crate) fn validate_ssm_parameter_properties(
    logical: &str,
    resource_type: &str,
    props: &Value,
) -> Result<(), CfnError> {
    if resource_type != RESOURCE_TYPE {
        return Ok(());
    }
    ensure_known_properties(logical, RESOURCE_TYPE, props, PROPERTIES)?;
    if props.get("Type").is_none_or(Value::is_null)
        || props.get("Value").is_none_or(Value::is_null)
        || props
            .get("Value")
            .and_then(Value::as_str)
            .is_some_and(str::is_empty)
    {
        return Err(CfnError::Validation(format!(
            "{RESOURCE_TYPE} {logical} requires Type and a nonempty Value"
        )));
    }
    if props
        .get("Type")
        .and_then(Value::as_str)
        .is_some_and(|kind| !matches!(kind, "String" | "StringList"))
    {
        return Err(CfnError::Validation(format!(
            "{RESOURCE_TYPE} {logical} Type must be String or StringList; SecureString is not supported by CloudFormation"
        )));
    }
    Ok(())
}

fn properties(logical: &str, props: &Value) -> Result<ParameterProperties, CfnError> {
    validate_ssm_parameter_properties(logical, RESOURCE_TYPE, props)?;
    let parsed: ParameterProperties = serde_json::from_value(props.clone()).map_err(|_| {
        CfnError::Validation(format!(
            "{RESOURCE_TYPE} {logical} has invalid property types"
        ))
    })?;
    if parsed.value.is_empty()
        || parsed.name.as_ref().is_some_and(String::is_empty)
        || parsed.tags.len() > TAG_LIMIT
        || parsed.tags.iter().any(|(key, value)| {
            key.is_empty()
                || key.len() > TAG_KEY_LIMIT
                || key.to_ascii_lowercase().starts_with("aws:")
                || value.len() > TAG_VALUE_LIMIT
        })
    {
        return Err(CfnError::Validation(format!(
            "{RESOURCE_TYPE} {logical} has an invalid Name, Value or Tags"
        )));
    }
    Ok(parsed)
}

fn put_body(name: &str, props: &ParameterProperties, overwrite: bool) -> Value {
    let mut body =
        json!({"Name":name,"Type":props.kind.name(),"Value":props.value,"Overwrite":overwrite});
    for (field, value) in [
        ("Description", props.description.as_deref().unwrap_or("")),
        (
            "AllowedPattern",
            props.allowed_pattern.as_deref().unwrap_or(""),
        ),
        ("DataType", props.data_type.as_deref().unwrap_or("text")),
        ("Tier", props.tier.as_deref().unwrap_or("Standard")),
        ("Policies", props.policies.as_deref().unwrap_or("[]")),
    ] {
        body[field] = value.into();
    }
    body
}

fn tag_list(tags: &BTreeMap<String, String>) -> Value {
    tags.iter()
        .map(|(key, value)| json!({"Key":key,"Value":value}))
        .collect()
}

impl Provisioner {
    pub(crate) async fn resolve_ssm_string(&self, key: &str) -> Result<String, CfnError> {
        // CloudFormation's parameter type uses ssm:GetParameters. Never decrypt here.
        let result = self
            .call_aws_json_11(
                "ssm",
                "AmazonSSM.GetParameters",
                json!({"Names": [key], "WithDecryption": false}),
                "stack parameters",
            )
            .await
            .map_err(|_| {
                CfnError::Validation("Unable to read a stack parameter from SSM".into())
            })?;
        let parameter = result
            .get("Parameters")
            .and_then(|items| items.get(0))
            .ok_or_else(|| CfnError::Validation("An SSM stack parameter was not found".into()))?;
        if parameter.get("Type").and_then(Value::as_str) != Some("String") {
            return Err(CfnError::Validation(
                "An SSM stack parameter must be a String".into(),
            ));
        }
        parameter
            .get("Value")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(CfnError::Internal)
    }

    pub(super) async fn ssm_parameter(
        &self,
        logical: &str,
        stack: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let props = properties(logical, props)?;
        let name = props.name.clone().unwrap_or_else(|| {
            generate_name(
                &format!("{GENERATED_NAME_PREFIX}-{stack}"),
                logical,
                GENERATED_NAME_LIMIT,
            )
        });
        self.call_aws_json_11(
            "ssm",
            "AmazonSSM.PutParameter",
            put_body(&name, &props, false),
            logical,
        )
        .await?;
        if let Err(primary) = self
            .update_ssm_tags(logical, &name, &BTreeMap::new(), &props.tags)
            .await
        {
            return Err(match self.delete_ssm_parameter(&name).await {
                Ok(()) => primary,
                Err(cleanup) => with_cleanup_failure(primary, cleanup),
            });
        }
        Ok(self.ssm_parameter_resolution(name, &props))
    }

    fn ssm_parameter_resolution(
        &self,
        name: String,
        props: &ParameterProperties,
    ) -> ResolvedResource {
        let value = match props.kind {
            ParameterType::String => props.value.clone(),
            ParameterType::StringList => props
                .value
                .split(',')
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(","),
        };
        ResolvedResource {
            attributes: BTreeMap::from([
                (
                    "Arn".into(),
                    format!(
                        "arn:aws:ssm:{}:{}:parameter/{}",
                        self.region,
                        self.account,
                        name.trim_start_matches('/')
                    ),
                ),
                ("Type".into(), props.kind.name().into()),
                ("Value".into(), value),
            ]),
            ref_value: name,
        }
    }

    pub(super) async fn update_ssm_parameter(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let before = properties(logical, previous)?;
        let after = properties(logical, props)?;
        if before.name != after.name {
            return Err(CfnError::Validation(format!(
                "{RESOURCE_TYPE} {logical} Name requires replacement"
            )));
        }
        let name = &current.ref_value;
        let previous_body = put_body(name, &before, true);
        let next_body = put_body(name, &after, true);
        let changed = previous_body != next_body;
        let result = async {
            self.update_ssm_tags(logical, name, &before.tags, &after.tags)
                .await?;
            if changed {
                self.call_aws_json_11("ssm", "AmazonSSM.PutParameter", next_body, logical)
                    .await?;
            }
            Ok::<(), CfnError>(())
        }
        .await;
        if let Err(primary) = result {
            return Err(
                match self
                    .update_ssm_tags(logical, name, &after.tags, &before.tags)
                    .await
                {
                    Ok(()) => primary,
                    Err(cleanup) => with_cleanup_failure(primary, cleanup),
                },
            );
        }
        Ok(self.ssm_parameter_resolution(name.clone(), &after))
    }

    async fn update_ssm_tags(
        &self,
        logical: &str,
        name: &str,
        before: &BTreeMap<String, String>,
        after: &BTreeMap<String, String>,
    ) -> Result<(), CfnError> {
        let remove: Vec<_> = before
            .keys()
            .filter(|key| !after.contains_key(*key))
            .collect();
        if !remove.is_empty() {
            self.call_aws_json_11(
                "ssm",
                "AmazonSSM.RemoveTagsFromResource",
                json!({"ResourceType":"Parameter","ResourceId":name,"TagKeys":remove}),
                logical,
            )
            .await?;
        }
        let add = after
            .iter()
            .filter(|(key, value)| before.get(*key) != Some(*value))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<BTreeMap<_, _>>();
        if !add.is_empty() {
            self.call_aws_json_11(
                "ssm",
                "AmazonSSM.AddTagsToResource",
                json!({"ResourceType":"Parameter","ResourceId":name,"Tags":tag_list(&add)}),
                logical,
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn delete_ssm_parameter(&self, name: &str) -> Result<(), CfnError> {
        let mut headers = json_11_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonSSM.DeleteParameter"),
        );
        let (status, body) = self
            .call(
                "ssm",
                Method::POST,
                "/",
                headers,
                Bytes::from(json!({"Name":name}).to_string()),
            )
            .await?;
        if (200..300).contains(&status) || aws_json_error_is(status, &body, "ParameterNotFound") {
            return Ok(());
        }
        Err(CfnError::ResourceFailed(format!(
            "SSM DeleteParameter failed ({status})"
        )))
    }
}

#[cfg(test)]
mod tests;
