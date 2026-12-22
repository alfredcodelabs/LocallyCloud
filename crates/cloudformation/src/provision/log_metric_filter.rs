//! https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-logs-metricfilter.html
use super::*;
use serde::{Deserialize, Serialize};

pub(crate) const RESOURCE_TYPE: &str = "AWS::Logs::MetricFilter";
const PROPERTY_NAMES: &[&str] = &[
    "ApplyOnTransformedLogs",
    "EmitSystemFieldDimensions",
    "FieldSelectionCriteria",
    "FilterName",
    "FilterPattern",
    "LogGroupName",
    "MetricTransformations",
];

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Properties {
    filter_name: Option<String>,
    filter_pattern: String,
    log_group_name: String,
    metric_transformations: [Transformation; 1],
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Transformation {
    metric_name: String,
    metric_namespace: String,
    metric_value: String,
    default_value: Option<f64>,
    dimensions: Option<Vec<Dimension>>,
    unit: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Dimension {
    key: String,
    value: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MetricTransformation {
    metric_name: String,
    metric_namespace: String,
    metric_value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dimensions: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unit: Option<String>,
}

fn unsupported_options(props: &Value, resolved: bool) -> Result<(), CfnError> {
    for (field, default) in [
        ("ApplyOnTransformedLogs", json!(false)),
        ("EmitSystemFieldDimensions", json!([])),
        ("FieldSelectionCriteria", json!("")),
    ] {
        if props
            .get(field)
            .is_some_and(|value| *value != default && (resolved || !value.is_object()))
        {
            return Err(CfnError::Unsupported(format!(
                "{RESOURCE_TYPE} {field} is not supported by native CloudWatch Logs"
            )));
        }
    }
    Ok(())
}

pub(crate) fn validate_metric_filter_properties(
    logical: &str,
    resource_type: &str,
    props: &Value,
) -> Result<(), CfnError> {
    if resource_type == RESOURCE_TYPE {
        ensure_known_properties(logical, resource_type, props, PROPERTY_NAMES)?;
        unsupported_options(props, false)?;
    }
    Ok(())
}

fn properties(logical: &str, props: &Value) -> Result<Properties, CfnError> {
    unsupported_options(props, true)?;
    let mut props = props.clone();
    if let Some(props) = props.as_object_mut() {
        for option in [
            "ApplyOnTransformedLogs",
            "EmitSystemFieldDimensions",
            "FieldSelectionCriteria",
        ] {
            props.remove(option);
        }
    }
    serde_json::from_value(props).map_err(|error| {
        CfnError::Validation(format!(
            "{RESOURCE_TYPE} {logical} has invalid properties: {error}"
        ))
    })
}

impl TryFrom<Transformation> for MetricTransformation {
    type Error = CfnError;

    fn try_from(input: Transformation) -> Result<Self, CfnError> {
        let dimensions = input
            .dimensions
            .map(|entries| {
                let mut dimensions = BTreeMap::new();
                for Dimension { key, value } in entries {
                    if dimensions.insert(key, value).is_some() {
                        return Err(CfnError::Validation(format!(
                            "{RESOURCE_TYPE} Dimensions contains duplicate keys"
                        )));
                    }
                }
                Ok(dimensions)
            })
            .transpose()?;
        Ok(Self {
            metric_name: input.metric_name,
            metric_namespace: input.metric_namespace,
            metric_value: input.metric_value,
            default_value: input.default_value,
            dimensions,
            unit: input.unit,
        })
    }
}

impl Provisioner {
    pub(super) async fn logs_metric_filter(
        &self,
        logical: &str,
        stack: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let props = properties(logical, props)?;
        let name =
            super::log_subscription::filter_name(stack, logical, props.filter_name.as_deref());
        let mut headers = json_11_host();
        headers.insert(http::header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        self.put_logs_metric_filter(logical, &name, props, headers)
            .await?;
        Ok(ResolvedResource {
            ref_value: name,
            attributes: BTreeMap::new(),
        })
    }

    pub(super) async fn update_logs_metric_filter(
        &self,
        logical: &str,
        current: &ResolvedResource,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let props = properties(logical, props)?;
        self.put_logs_metric_filter(logical, &current.ref_value, props, json_11_host())
            .await?;
        Ok(current.clone())
    }

    async fn put_logs_metric_filter(
        &self,
        logical: &str,
        name: &str,
        props: Properties,
        headers: HeaderMap,
    ) -> Result<(), CfnError> {
        let [transformation] = props.metric_transformations;
        let body = json!({
            "filterName":name,
            "filterPattern":props.filter_pattern,
            "logGroupName":props.log_group_name,
            "metricTransformations":[MetricTransformation::try_from(transformation)?],
        });
        self.call_logs_with_headers("PutMetricFilter", body, logical, headers)
            .await?;
        Ok(())
    }

    pub(super) async fn delete_logs_metric_filter(
        &self,
        name: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let group = required_property(props, "LogGroupName", RESOURCE_TYPE)?;
        self.delete_aws_json_11(
            "logs",
            "Logs_20140328.DeleteMetricFilter",
            json!({"logGroupName":group,"filterName":name}),
            name,
            &["ResourceNotFoundException"],
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloudformation_dimension_entries_translate_to_logs_selectors() {
        let template = json!({
            "LogGroupName": "/app/requests",
            "FilterPattern": "{ $.status = 500 }",
            "ApplyOnTransformedLogs": false,
            "MetricTransformations": [{
                "MetricName": "Errors",
                "MetricNamespace": "App",
                "MetricValue": "1",
                "Dimensions": [{"Key": "Service", "Value": "$.service"}],
                "Unit": "Count"
            }]
        });
        let [transformation] = properties("Filter", &template)
            .unwrap()
            .metric_transformations;
        let output =
            serde_json::to_value(MetricTransformation::try_from(transformation).unwrap()).unwrap();
        assert_eq!(output["dimensions"], json!({"Service": "$.service"}));
        assert_eq!(output["unit"], "Count");

        let mut invalid = template;
        invalid["EmitSystemFieldDimensions"] = json!(["@aws.account"]);
        assert!(matches!(
            validate_metric_filter_properties("Filter", RESOURCE_TYPE, &invalid),
            Err(CfnError::Unsupported(_))
        ));
    }
}
