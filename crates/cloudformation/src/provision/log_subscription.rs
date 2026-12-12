//! https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-logs-subscriptionfilter.html
use super::*;
use serde::Deserialize;

const RESOURCE_TYPE: &str = "AWS::Logs::SubscriptionFilter";
const FILTER_NAME_MAX: usize = 512;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Properties {
    destination_arn: String,
    filter_pattern: String,
    log_group_name: String,
    filter_name: Option<String>,
    distribution: Option<String>,
    role_arn: Option<String>,
    apply_on_transformed_logs: Option<bool>,
    field_selection_criteria: Option<String>,
    emit_system_fields: Option<Vec<String>>,
}

fn properties(logical: &str, props: &Value) -> Result<Properties, CfnError> {
    let props: Properties = serde_json::from_value(props.clone()).map_err(|_| CfnError::Validation(
        format!("{RESOURCE_TYPE} {logical} requires DestinationArn, FilterPattern and LogGroupName with valid property types")
    ))?;
    if props.destination_arn.is_empty()
        || props.log_group_name.is_empty()
        || props.filter_name.as_ref().is_some_and(String::is_empty)
    {
        return Err(CfnError::Validation(format!(
            "{RESOURCE_TYPE} {logical} requires non-empty resource names and destination"
        )));
    }
    for (field, present) in [
        (
            "RoleArn",
            props
                .role_arn
                .as_ref()
                .is_some_and(|value| !value.is_empty()),
        ),
        (
            "ApplyOnTransformedLogs",
            props.apply_on_transformed_logs == Some(true),
        ),
        (
            "FieldSelectionCriteria",
            props
                .field_selection_criteria
                .as_ref()
                .is_some_and(|value| !value.is_empty()),
        ),
        (
            "EmitSystemFields",
            props
                .emit_system_fields
                .as_ref()
                .is_some_and(|value| !value.is_empty()),
        ),
    ] {
        if present {
            return Err(CfnError::Unsupported(format!(
                "{RESOURCE_TYPE} {field} is not supported by native CloudWatch Logs"
            )));
        }
    }
    Ok(props)
}

impl Provisioner {
    pub(super) async fn logs_subscription(
        &self,
        logical: &str,
        stack: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let props = properties(logical, props)?;
        let name = props
            .filter_name
            .clone()
            .unwrap_or_else(|| generate_name(stack, logical, FILTER_NAME_MAX));
        self.put_logs_subscription(logical, &name, &props).await?;
        Ok(ResolvedResource {
            ref_value: name,
            attributes: BTreeMap::new(),
        })
    }

    pub(super) async fn update_logs_subscription(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let previous = properties(logical, previous)?;
        let props = properties(logical, props)?;
        if previous.filter_name != props.filter_name
            || previous.log_group_name != props.log_group_name
        {
            return Err(CfnError::Unsupported(format!(
                "{RESOURCE_TYPE} FilterName and LogGroupName replacement is not implemented"
            )));
        }
        self.put_logs_subscription(logical, &current.ref_value, &props)
            .await?;
        Ok(current.clone())
    }

    async fn put_logs_subscription(
        &self,
        logical: &str,
        name: &str,
        props: &Properties,
    ) -> Result<(), CfnError> {
        let mut body = json!({"filterName":name,"logGroupName":props.log_group_name,"filterPattern":props.filter_pattern,"destinationArn":props.destination_arn});
        if let Some(distribution) = &props.distribution {
            body["distribution"] = json!(distribution);
        }
        self.call_logs("PutSubscriptionFilter", body, logical)
            .await?;
        Ok(())
    }

    pub(super) async fn delete_logs_subscription(
        &self,
        name: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let group = required_property(props, "LogGroupName", RESOURCE_TYPE)?;
        self.delete_aws_json_11(
            "logs",
            "Logs_20140328.DeleteSubscriptionFilter",
            json!({"logGroupName":group,"filterName":name}),
            name,
            &["ResourceNotFoundException"],
        )
        .await
    }
}
