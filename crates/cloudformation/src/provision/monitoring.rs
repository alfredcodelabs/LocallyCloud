//! Basic metric alarms use the same scoped Query dispatch as ordinary AWS calls.
use super::*;

const PROPERTIES: &[&str] = &[
    "AlarmName",
    "AlarmDescription",
    "Namespace",
    "MetricName",
    "Dimensions",
    "Statistic",
    "Unit",
    "Period",
    "EvaluationPeriods",
    "DatapointsToAlarm",
    "Threshold",
    "ThresholdMetricId",
    "ComparisonOperator",
    "TreatMissingData",
    "ActionsEnabled",
    "AlarmActions",
    "OKActions",
    "InsufficientDataActions",
    "Metrics",
];

fn alarm_form(logical: &str, name: &str, props: &Value) -> Result<String, CfnError> {
    ensure_known_properties(logical, "AWS::CloudWatch::Alarm", props, PROPERTIES)?;
    let metric_math = props.get("Metrics").is_some();
    if metric_math
        && [
            "Namespace",
            "MetricName",
            "Dimensions",
            "Statistic",
            "Unit",
            "Period",
        ]
        .iter()
        .any(|key| props.get(key).is_some())
    {
        return Err(CfnError::Validation(
            "Alarm Metrics cannot be combined with single-metric properties".into(),
        ));
    }
    for key in if metric_math {
        &["ComparisonOperator"][..]
    } else {
        &["Namespace", "MetricName", "Statistic", "ComparisonOperator"][..]
    } {
        required_property(props, key, logical)?;
    }
    let anomaly_alarm = props.get("ThresholdMetricId").is_some();
    if anomaly_alarm && (!metric_math || props.get("Threshold").is_some()) {
        return Err(CfnError::Validation(
            "Alarm ThresholdMetricId requires Metrics without Threshold".into(),
        ));
    }
    for key in if anomaly_alarm {
        &["EvaluationPeriods"][..]
    } else if metric_math {
        &["EvaluationPeriods", "Threshold"][..]
    } else {
        &["Period", "EvaluationPeriods", "Threshold"][..]
    } {
        if !props.get(key).is_some_and(Value::is_number) {
            return Err(CfnError::Validation(format!(
                "Alarm {logical} requires numeric {key}"
            )));
        }
    }
    if name.is_empty() || name.len() > 255 || name.chars().any(char::is_control) {
        return Err(CfnError::Validation(format!(
            "Alarm {logical} requires a valid AlarmName"
        )));
    }
    let mut form = format!(
        "Action=PutMetricAlarm&Version=2010-08-01&AlarmName={}",
        enc(name)
    );
    for (key, value) in props.as_object().ok_or(CfnError::Internal)? {
        match key.as_str() {
            "AlarmName" => {}
            "Metrics" => {
                let metrics = value
                    .as_array()
                    .filter(|v| !v.is_empty() && v.len() <= 20)
                    .ok_or_else(|| {
                        CfnError::Validation("Alarm Metrics requires 1..20 entries".into())
                    })?;
                for (index, metric) in metrics.iter().enumerate() {
                    append_metric_query(
                        &mut form,
                        &format!("Metrics.member.{}", index + 1),
                        metric,
                        0,
                    )?;
                }
            }
            "Dimensions" => {
                let dimensions = value.as_array().ok_or_else(|| {
                    CfnError::Validation("Alarm Dimensions must be an array".into())
                })?;
                for (index, dimension) in dimensions.iter().enumerate() {
                    ensure_known_properties(
                        logical,
                        "AWS::CloudWatch::Alarm.Dimension",
                        dimension,
                        &["Name", "Value"],
                    )?;
                    for key in ["Name", "Value"] {
                        let value = required_property(dimension, key, logical)?;
                        form.push_str(&format!(
                            "&Dimensions.member.{}.{key}={}",
                            index + 1,
                            enc(&value)
                        ));
                    }
                }
            }
            "AlarmActions" | "OKActions" | "InsufficientDataActions" => {
                let actions = value
                    .as_array()
                    .ok_or_else(|| CfnError::Validation(format!("Alarm {key} must be an array")))?;
                for (index, value) in actions.iter().enumerate() {
                    let value = value.as_str().ok_or_else(|| {
                        CfnError::Validation(format!("Alarm {key} entries must be strings"))
                    })?;
                    form.push_str(&format!("&{key}.member.{}={}", index + 1, enc(value)));
                }
            }
            "ActionsEnabled" => {
                let value = value.as_bool().ok_or_else(|| {
                    CfnError::Validation("Alarm ActionsEnabled must be boolean".into())
                })?;
                form.push_str(&format!("&{key}={value}"));
            }
            "Period" | "EvaluationPeriods" | "DatapointsToAlarm" => {
                let value = value.as_u64().ok_or_else(|| {
                    CfnError::Validation(format!("Alarm {key} must be a non-negative integer"))
                })?;
                form.push_str(&format!("&{key}={value}"));
            }
            "Threshold" => {
                let value = value.as_f64().ok_or_else(|| {
                    CfnError::Validation("Alarm Threshold must be numeric".into())
                })?;
                form.push_str(&format!("&{key}={value}"));
            }
            _ => {
                let value = value
                    .as_str()
                    .ok_or_else(|| CfnError::Validation(format!("Alarm {key} must be a string")))?;
                form.push_str(&format!("&{key}={}", enc(value)));
            }
        }
    }
    Ok(form)
}

fn append_metric_query(
    form: &mut String,
    prefix: &str,
    value: &Value,
    depth: usize,
) -> Result<(), CfnError> {
    if depth > 6 {
        return Err(CfnError::Validation(
            "Alarm Metrics nesting is too deep".into(),
        ));
    }
    match value {
        Value::Object(fields) => {
            for (field, value) in fields {
                if field.is_empty() || !field.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                    return Err(CfnError::Validation(
                        "Invalid Alarm Metrics field name".into(),
                    ));
                }
                append_metric_query(form, &format!("{prefix}.{field}"), value, depth + 1)?;
            }
        }
        Value::Array(values) if prefix.ends_with(".Dimensions") && values.len() <= 30 => {
            for (index, value) in values.iter().enumerate() {
                append_metric_query(
                    form,
                    &format!("{prefix}.member.{}", index + 1),
                    value,
                    depth + 1,
                )?;
            }
        }
        Value::String(value)
            if !prefix.ends_with(".ReturnData") && !prefix.ends_with(".Period") =>
        {
            form.push_str(&format!("&{prefix}={}", enc(value)))
        }
        Value::Bool(value) if prefix.ends_with(".ReturnData") => {
            form.push_str(&format!("&{prefix}={value}"))
        }
        Value::Number(value) if prefix.ends_with(".Period") && value.as_u64().is_some() => {
            form.push_str(&format!("&{prefix}={value}"))
        }
        _ => {
            return Err(CfnError::Validation(
                "Invalid Alarm Metrics property".into(),
            ))
        }
    }
    Ok(())
}

impl Provisioner {
    async fn alarm_call(
        &self,
        logical: &str,
        action: &str,
        form: String,
    ) -> Result<Bytes, CfnError> {
        let (status, body) = self
            .call(
                "monitoring",
                Method::POST,
                "/",
                form_host(),
                Bytes::from(form),
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "CloudWatch {action} for {logical} failed ({status}): {}",
                String::from_utf8_lossy(&body)
            )));
        }
        Ok(body)
    }
    fn alarm_resolution(&self, name: &str) -> ResolvedResource {
        ResolvedResource {
            ref_value: name.into(),
            attributes: [(
                "Arn".into(),
                format!(
                    "arn:aws:cloudwatch:{}:{}:alarm:{name}",
                    self.region, self.account
                ),
            )]
            .into(),
        }
    }
    pub(super) async fn monitoring_alarm(
        &self,
        logical: &str,
        stack: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let name = match props.get("AlarmName") {
            Some(value) => value
                .as_str()
                .ok_or_else(|| CfnError::Validation("AlarmName must be a string".into()))?
                .to_owned(),
            None => generate_name(stack, logical, 255),
        };
        let form = alarm_form(logical, &name, props)?;
        let existing = self
            .alarm_call(
                logical,
                "DescribeAlarms",
                format!(
                    "Action=DescribeAlarms&Version=2010-08-01&AlarmNames.member.1={}",
                    enc(&name)
                ),
            )
            .await?;
        if String::from_utf8_lossy(&existing)
            .contains(&format!("<AlarmName>{}</AlarmName>", xml_escape(&name)))
        {
            return Err(CfnError::ResourceFailed(format!(
                "CloudWatch alarm {name} already exists"
            )));
        }
        self.alarm_call(logical, "PutMetricAlarm", form).await?;
        Ok(self.alarm_resolution(&name))
    }
    pub(super) async fn update_monitoring_alarm(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        if previous.get("AlarmName") != props.get("AlarmName") {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::CloudWatch::Alarm AlarmName requires replacement for {logical}"
            )));
        }
        self.alarm_call(
            logical,
            "PutMetricAlarm",
            alarm_form(logical, &current.ref_value, props)?,
        )
        .await?;
        Ok(self.alarm_resolution(&current.ref_value))
    }
    pub(super) async fn delete_monitoring_alarm(&self, name: &str) -> Result<(), CfnError> {
        self.alarm_call(
            name,
            "DeleteAlarms",
            format!(
                "Action=DeleteAlarms&Version=2010-08-01&AlarmNames.member.1={}",
                enc(name)
            ),
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use locallycloud_core::{
        handler::NativeHandler,
        registry::{AwsProtocol, ServiceMetadata},
    };
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Monitoring {
        calls: Mutex<Vec<String>>,
        fail: Mutex<bool>,
    }
    #[async_trait::async_trait]
    impl NativeHandler for Monitoring {
        async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
            assert_eq!(request.account_id, "123456789012");
            assert_eq!(request.region, "us-west-2");
            assert_eq!(
                request.headers[http::header::CONTENT_TYPE],
                "application/x-www-form-urlencoded"
            );
            let form = String::from_utf8(request.body.to_vec()).unwrap();
            self.calls.lock().unwrap().push(form.clone());
            let body = if form.contains("Action=DescribeAlarms") {
                "<DescribeAlarmsResponse><DescribeAlarmsResult><MetricAlarms/></DescribeAlarmsResult></DescribeAlarmsResponse>"
            } else {
                "<Response/>"
            };
            http::Response::builder()
                .status(if *self.fail.lock().unwrap() { 500 } else { 200 })
                .body(axum::body::Body::from(body))
                .unwrap()
        }
    }
    #[tokio::test]
    async fn anomaly_alarm_provisions_without_static_threshold() {
        let registry = ServiceRegistry::with_known_services();
        let monitoring = Arc::new(Monitoring::default());
        registry.register_native(
            ServiceName::new("monitoring"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            monitoring.clone(),
        );
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-west-2".into(),
            "123456789012".into(),
        );
        let props = json!({
            "Metrics":[
                {"Id":"metric","ReturnData":true,"MetricStat":{"Metric":{"Namespace":"Demo","MetricName":"Latency"},"Period":60,"Stat":"Average"}},
                {"Id":"band","Expression":"ANOMALY_DETECTION_BAND(metric, 3)"}
            ],
            "ThresholdMetricId":"band","EvaluationPeriods":2,"ComparisonOperator":"GreaterThanUpperThreshold"
        });
        provisioner
            .provision("Latency", "demo", "AWS::CloudWatch::Alarm", &props)
            .await
            .unwrap();
        let form = monitoring.calls.lock().unwrap().last().unwrap().clone();
        assert!(form.contains("&ThresholdMetricId=band"));
        assert!(form.contains("&ComparisonOperator=GreaterThanUpperThreshold"));
        assert!(form.contains("ANOMALY_DETECTION_BAND%28metric%2C%203%29"));
        assert!(!form.contains("&Threshold="));
    }

    #[tokio::test]
    async fn math_alarm_lifecycle_serializes_native_query_and_propagates_failure() {
        let registry = ServiceRegistry::with_known_services();
        let monitoring = Arc::new(Monitoring::default());
        registry.register_native(
            ServiceName::new("monitoring"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            monitoring.clone(),
        );
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-west-2".into(),
            "123456789012".into(),
        );
        let mut props = json!({"Metrics":[
            {"Id":"visible","ReturnData":false,"MetricStat":{"Metric":{"Namespace":"AWS/SQS","MetricName":"Visible","Dimensions":[{"Name":"QueueName","Value":"ledger & review"}]},"Period":300,"Stat":"Minimum"}},
            {"Id":"deleted","ReturnData":false,"MetricStat":{"Metric":{"Namespace":"AWS/SQS","MetricName":"Deleted"},"Period":300,"Stat":"Sum"}},
            {"Id":"stalled","ReturnData":true,"Expression":"IF(visible > 0 AND FILL(deleted, 0) == 0, 1, 0)"}
        ],"EvaluationPeriods":3,"Threshold":1,"ComparisonOperator":"GreaterThanOrEqualToThreshold"});
        let resource = provisioner
            .provision("Stalled", "ledger", "AWS::CloudWatch::Alarm", &props)
            .await
            .unwrap();
        let form = monitoring.calls.lock().unwrap().last().unwrap().clone();
        assert!(form.contains("Metrics.member.1.MetricStat.Period=300"));
        assert!(form.contains(
            "Metrics.member.1.MetricStat.Metric.Dimensions.member.1.Value=ledger%20%26%20review"
        ));
        assert!(form.contains("Metrics.member.3.Expression=IF%28visible%20%3E%200%20AND%20FILL"));
        assert!(form.contains("Metrics.member.3.ReturnData=true"));
        let old = props.clone();
        props["Threshold"] = json!(2);
        provisioner
            .update(
                "Stalled",
                "AWS::CloudWatch::Alarm",
                &resource,
                &old,
                &props,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        assert!(monitoring
            .calls
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains("Threshold=2"));
        *monitoring.fail.lock().unwrap() = true;
        assert!(provisioner
            .update(
                "Stalled",
                "AWS::CloudWatch::Alarm",
                &resource,
                &old,
                &props,
                Replacement::Update(ResourcePolicy::Delete)
            )
            .await
            .is_err());
        *monitoring.fail.lock().unwrap() = false;
        provisioner
            .deprovision("AWS::CloudWatch::Alarm", &resource.ref_value, &props)
            .await
            .unwrap();
        assert!(monitoring
            .calls
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains("Action=DeleteAlarms"));
    }

    #[tokio::test]
    async fn basic_alarm_lifecycle_uses_scoped_query_and_rejects_unsupported_fields() {
        let registry = ServiceRegistry::with_known_services();
        let monitoring = Arc::new(Monitoring::default());
        registry.register_native(
            ServiceName::new("monitoring"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            monitoring.clone(),
        );
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-west-2".into(),
            "123456789012".into(),
        );
        let mut props = json!({"AlarmName":"ledger backlog", "Namespace":"AWS/SQS", "MetricName":"ApproximateAgeOfOldestMessage",
            "Dimensions":[{"Name":"QueueName","Value":"ledger & retry"}],"Statistic":"Maximum", "Period":60,"EvaluationPeriods":2,
            "DatapointsToAlarm":1,"Threshold":20,"ComparisonOperator":"GreaterThanThreshold","TreatMissingData":"notBreaching",
            "ActionsEnabled":true,"AlarmActions":["arn:aws:sns:us-west-2:123456789012:alerts"]});
        let resource = provisioner
            .provision("Backlog", "ledger", "AWS::CloudWatch::Alarm", &props)
            .await
            .unwrap();
        assert_eq!(resource.ref_value, "ledger backlog");
        assert_eq!(
            resource.attributes["Arn"],
            "arn:aws:cloudwatch:us-west-2:123456789012:alarm:ledger backlog"
        );
        let calls = monitoring.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert!(calls[0].contains("AlarmNames.member.1=ledger%20backlog"));
        assert!(calls[1].contains("Dimensions.member.1.Value=ledger%20%26%20retry"));
        assert!(calls[1].contains("AlarmActions.member.1=arn%3Aaws%3Asns"));
        let previous = props.clone();
        props["Threshold"] = json!(50);
        props["AlarmActions"] = json!([]);
        provisioner
            .update(
                "Backlog",
                "AWS::CloudWatch::Alarm",
                &resource,
                &previous,
                &props,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        let updated = monitoring.calls.lock().unwrap().last().unwrap().clone();
        assert!(updated.contains("Threshold=50"));
        assert!(!updated.contains("AlarmActions.member"));
        for key in [
            "Metrics",
            "ExtendedStatistic",
            "EvaluateLowSampleCountPercentile",
            "Tags",
        ] {
            let mut unsupported = props.clone();
            unsupported[key] = json!([]);
            let before = monitoring.calls.lock().unwrap().len();
            let error = provisioner
                .provision("Bad", "ledger", "AWS::CloudWatch::Alarm", &unsupported)
                .await
                .unwrap_err();
            if key != "Metrics" {
                assert!(matches!(
                    error,
                    CfnError::ResourceFailed(message)
                        if message.ends_with(&format!("unsupported property {key}"))
                ));
            }
            assert_eq!(monitoring.calls.lock().unwrap().len(), before);
        }
        // AlarmName is create-only: a rename creates the replacement alarm; the stack
        // deletes the previous one only after the update succeeds.
        let mut renamed = props.clone();
        renamed["AlarmName"] = json!("replacement");
        let replaced = provisioner
            .update(
                "Backlog",
                "AWS::CloudWatch::Alarm",
                &resource,
                &props,
                &renamed,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        assert_eq!(replaced.ref_value, "replacement");
        let calls = monitoring.calls.lock().unwrap().clone();
        assert!(calls.last().unwrap().contains("AlarmName=replacement"));
        assert!(!calls
            .iter()
            .any(|call| call.contains("Action=DeleteAlarms")));
        provisioner
            .deprovision("AWS::CloudWatch::Alarm", &resource.ref_value, &props)
            .await
            .unwrap();
        assert!(monitoring
            .calls
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains("Action=DeleteAlarms"));
        *monitoring.fail.lock().unwrap() = true;
        assert!(provisioner
            .deprovision("AWS::CloudWatch::Alarm", &resource.ref_value, &props)
            .await
            .is_err());
    }
}
