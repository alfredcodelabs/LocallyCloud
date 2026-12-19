//! https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-events-eventbuspolicy.html
use super::*;

pub(super) const RESOURCE_TYPE: &str = "AWS::Events::EventBusPolicy";
pub(super) const DEFAULT_BUS: &str = "default";
const MAX_BUS_NAME_BYTES: usize = 256;
const MAX_STATEMENT_ID_BYTES: usize = 64;

fn statement(logical: &str, props: &Value) -> Result<(String, String, Value), CfnError> {
    ensure_known_properties(
        logical,
        RESOURCE_TYPE,
        props,
        &["EventBusName", "StatementId", "Statement"],
    )?;
    let bus = match props.get("EventBusName") {
        None => DEFAULT_BUS,
        Some(value) => value
            .as_str()
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= MAX_BUS_NAME_BYTES
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            })
            .ok_or_else(|| CfnError::Validation(format!("{RESOURCE_TYPE} invalid EventBusName")))?,
    };
    let sid = props
        .get("StatementId")
        .and_then(Value::as_str)
        .filter(|id| {
            !id.is_empty()
                && id.len() <= MAX_STATEMENT_ID_BYTES
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        })
        .ok_or_else(|| CfnError::Validation(format!("{RESOURCE_TYPE} invalid StatementId")))?;
    let statement = match props.get("Statement") {
        Some(Value::String(raw)) => serde_json::from_str(raw).ok(),
        Some(Value::Object(statement)) => Some(Value::Object(statement.clone())),
        _ => None,
    };
    let Some(Value::Object(mut statement)) = statement else {
        return Err(CfnError::Validation(format!(
            "{RESOURCE_TYPE} requires one policy Statement for {logical}"
        )));
    };
    if statement.contains_key("Statement")
        || statement
            .get("Sid")
            .is_some_and(|value| value.as_str() != Some(sid))
    {
        return Err(CfnError::Validation(format!(
            "{RESOURCE_TYPE} Statement must be a single statement with Sid matching StatementId"
        )));
    }
    statement.insert("Sid".into(), json!(sid));
    Ok((bus.into(), sid.into(), Value::Object(statement)))
}

impl Provisioner {
    pub(super) async fn event_bus_policy(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let (bus, sid, statement) = statement(logical, props)?;
        self.call_aws_json(
            "events",
            "AWSEvents.PutPermission",
            json!({"EventBusName": bus, "Policy": statement.to_string()}),
            logical,
        )
        .await?;
        Ok(ResolvedResource {
            ref_value: format!("{bus}|{sid}"),
            attributes: BTreeMap::new(),
        })
    }

    pub(super) async fn delete_event_bus_policy(&self, physical_id: &str) -> Result<(), CfnError> {
        let (bus, sid) = physical_id.split_once('|').ok_or_else(|| {
            CfnError::ResourceFailed(format!("{RESOURCE_TYPE} invalid physical identifier"))
        })?;
        let mut headers = json_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AWSEvents.RemovePermission"),
        );
        let (status, response) = self
            .call(
                "events",
                Method::POST,
                "/",
                headers,
                Bytes::from(json!({"EventBusName": bus, "StatementId": sid}).to_string()),
            )
            .await?;
        if (200..300).contains(&status)
            || aws_json_error_is(status, &response, "ResourceNotFoundException")
        {
            return Ok(());
        }
        Err(CfnError::ResourceFailed(format!(
            "{RESOURCE_TYPE} removal failed ({status})"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_ingress_shape_injects_statement_id_without_overwriting_policy_fields() {
        let props = json!({
            "EventBusName": "ingress",
            "StatementId": "PartnerEvents",
            "Statement": {
                "Effect": "Allow",
                "Principal": {"AWS": "111122223333"},
                "Action": "events:PutEvents",
                "Resource": "arn:aws:events:us-east-1:000000000000:event-bus/ingress"
            }
        });
        let (bus, sid, actual) = statement("BusPolicy", &props).unwrap();
        assert_eq!(bus, "ingress");
        assert_eq!(sid, "PartnerEvents");
        let mut expected = props["Statement"].clone();
        expected["Sid"] = json!(sid);
        assert_eq!(actual, expected);
        let mut mismatched = props;
        mismatched["Statement"]["Sid"] = json!("Other");
        assert!(statement("BusPolicy", &mismatched).is_err());
    }
}
