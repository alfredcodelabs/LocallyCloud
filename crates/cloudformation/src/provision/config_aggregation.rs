//! CloudFormation lifecycle for AWS Config aggregation authorizations.
use super::*;
use std::borrow::Cow;

pub(crate) const RESOURCE_TYPE: &str = "AWS::Config::AggregationAuthorization";
const PROPERTIES: &[&str] = &["AuthorizedAccountId", "AuthorizedAwsRegion", "Tags"];
const TAG_LIMIT: usize = 50;

pub(super) fn validate_property_names(logical: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(logical, RESOURCE_TYPE, props, PROPERTIES)
}

pub(super) fn authorized_account(props: &Value) -> Option<Cow<'_, str>> {
    match props.get("AuthorizedAccountId")? {
        Value::String(account) => Some(Cow::Borrowed(account)),
        Value::Number(account) => account
            .as_u64()
            .map(|account| Cow::Owned(account.to_string())),
        _ => None,
    }
}

fn selector(logical: &str, props: &Value) -> Result<Value, CfnError> {
    validate_property_names(logical, props)?;
    let account = authorized_account(props).ok_or_else(|| {
        CfnError::Validation(format!(
            "{RESOURCE_TYPE} {logical} requires a 12-digit AuthorizedAccountId"
        ))
    })?;
    let region = required_property(props, "AuthorizedAwsRegion", logical)?;
    Ok(json!({"AuthorizedAccountId": account, "AuthorizedAwsRegion": region}))
}

fn tags(logical: &str, props: &Value) -> Result<BTreeMap<String, String>, CfnError> {
    let tags = parse_cfn_tags(logical, RESOURCE_TYPE, props)?;
    if tags.len() > TAG_LIMIT {
        return Err(CfnError::Validation(format!(
            "{RESOURCE_TYPE} {logical} supports up to {TAG_LIMIT} tags"
        )));
    }
    Ok(tags)
}

fn tag_entries<'a>(entries: impl Iterator<Item = (&'a String, &'a String)>) -> Vec<Value> {
    entries
        .map(|(key, value)| json!({"Key": key, "Value": value}))
        .collect()
}

impl Provisioner {
    pub(super) async fn create_config_aggregation_authorization(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let mut request = selector(logical, props)?;
        let tags = tags(logical, props)?;
        if !tags.is_empty() {
            request["Tags"] = json!(tag_entries(tags.iter()));
        }
        let mut headers = json_11_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("{CONFIG_TARGET}.PutAggregationAuthorization"))
                .map_err(|_| CfnError::Internal)?,
        );
        headers.insert(http::header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        let (status, response) = self
            .call(
                CONFIG_SERVICE,
                Method::POST,
                "/",
                headers,
                Bytes::from(request.to_string()),
            )
            .await?;
        let response = provisioning_json_response(CONFIG_SERVICE, logical, status, &response)?;
        let arn = required_response_string(
            &response["AggregationAuthorization"],
            "AggregationAuthorizationArn",
            logical,
        )?;
        Ok(ResolvedResource {
            ref_value: arn.clone(),
            attributes: [("AggregationAuthorizationArn".into(), arn)].into(),
        })
    }

    pub(super) async fn update_config_aggregation_authorization(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let (before, after) = (tags(logical, previous)?, tags(logical, props)?);
        let removed: Vec<_> = before
            .keys()
            .filter(|key| !after.contains_key(*key))
            .collect();
        let written = tag_entries(
            after
                .iter()
                .filter(|(key, value)| before.get(*key) != Some(*value)),
        );
        let arn = &current.ref_value;
        let restored = if removed.is_empty() {
            Vec::new()
        } else {
            // Capture the current values so a failed tag update does not restore stale template values.
            let response = self
                .config_aggregation_call("ListTagsForResource", logical, json!({"ResourceArn":arn}))
                .await?;
            let live = parse_cfn_tags(logical, RESOURCE_TYPE, &response)?;
            let restore = tag_entries(
                live.iter()
                    .filter(|(key, _)| before.contains_key(*key) && !after.contains_key(*key)),
            );
            self.config_aggregation_call(
                "UntagResource",
                logical,
                json!({"ResourceArn":arn,"TagKeys":removed}),
            )
            .await?;
            restore
        };
        if !written.is_empty() {
            if let Err(error) = self
                .write_config_aggregation_tags(logical, arn, written)
                .await
            {
                return Err(
                    match self
                        .write_config_aggregation_tags(logical, arn, restored)
                        .await
                    {
                        Ok(()) => error,
                        Err(cleanup) => with_cleanup_failure(error, cleanup),
                    },
                );
            }
        }
        Ok(current.clone())
    }

    pub(super) async fn delete_config_aggregation_authorization(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let request = selector(logical, props)?;
        self.config_aggregation_call("DeleteAggregationAuthorization", logical, request)
            .await?;
        Ok(())
    }

    async fn write_config_aggregation_tags(
        &self,
        logical: &str,
        arn: &str,
        tags: Vec<Value>,
    ) -> Result<(), CfnError> {
        if !tags.is_empty() {
            self.config_aggregation_call(
                "TagResource",
                logical,
                json!({"ResourceArn":arn,"Tags":tags}),
            )
            .await?;
        }
        Ok(())
    }

    async fn config_aggregation_call(
        &self,
        action: &str,
        logical: &str,
        body: Value,
    ) -> Result<Value, CfnError> {
        self.call_aws_json_11(
            CONFIG_SERVICE,
            &format!("{CONFIG_TARGET}.{action}"),
            body,
            logical,
        )
        .await
    }
}
