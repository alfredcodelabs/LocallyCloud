//! Multi-account stacks own one local replica, unlike the classic same-account region list.
//! https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-globaltable.html
use super::*;

const MAX_RESOURCE_POLICY_BYTES: usize = 20 * 1024;

pub(super) fn is_multi_account(props: &Value) -> bool {
    props.get("GlobalTableSourceArn").is_some()
        || props
            .get("Replicas")
            .and_then(Value::as_array)
            .is_some_and(|replicas| {
                replicas
                    .iter()
                    .any(|replica| replica.get("GlobalTableSettingsReplicationMode").is_some())
            })
}

pub(super) fn policy_document(logical: &str, props: &Value) -> Result<Option<String>, CfnError> {
    let Some(policy) = props.get("ResourcePolicy") else {
        return Ok(None);
    };
    dynamodb_known_object_fields(logical, "ResourcePolicy", policy, &["PolicyDocument"])?;
    let document = policy
        .get("PolicyDocument")
        .filter(|document| document.is_object())
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "{logical} ResourcePolicy.PolicyDocument must be a JSON object"
            ))
        })?
        .to_string();
    if document.len() > MAX_RESOURCE_POLICY_BYTES {
        return Err(CfnError::Validation(format!(
            "{logical} ResourcePolicy.PolicyDocument exceeds {MAX_RESOURCE_POLICY_BYTES} bytes"
        )));
    }
    Ok(Some(document))
}

pub(super) struct MultiAccountProperties {
    table: Value,
    replication: Value,
}

impl Provisioner {
    pub(super) fn dynamodb_resource_policy(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<Option<String>, CfnError> {
        let document = policy_document(logical, props)?;
        if let Some(document) = &document {
            let evaluator = self.registry.upgrade().and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam"))).ok_or_else(|| {
                CfnError::ResourceFailed(format!("{logical} DynamoDB resource policy validation requires the native IAM evaluator"))
            })?;
            evaluator.validate_resource_policy(document).map_err(|_| {
                CfnError::Validation(format!(
                    "{logical} ResourcePolicy.PolicyDocument is invalid or unsupported"
                ))
            })?;
        }
        Ok(document)
    }

    pub(super) async fn update_dynamodb_resource_policy(
        &self,
        logical: &str,
        arn: &str,
        old: &Value,
        next: &Value,
    ) -> Result<(), CfnError> {
        if old.get("ResourcePolicy") == next.get("ResourcePolicy") {
            return Ok(());
        }
        let (operation, body) = match self.dynamodb_resource_policy(logical, next)? {
            Some(document) => (
                "DynamoDB_20120810.PutResourcePolicy",
                json!({"ResourceArn":arn,"Policy":document}),
            ),
            None => (
                "DynamoDB_20120810.DeleteResourcePolicy",
                json!({"ResourceArn":arn}),
            ),
        };
        self.call_aws_json("dynamodb", operation, body, logical)
            .await?;
        Ok(())
    }

    pub(super) fn multi_account_properties(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<MultiAccountProperties, CfnError> {
        ensure_known_properties(
            logical,
            "AWS::DynamoDB::GlobalTable",
            props,
            &[
                "TableName",
                "AttributeDefinitions",
                "KeySchema",
                "BillingMode",
                "Replicas",
                "StreamSpecification",
                "MultiRegionConsistency",
                "GlobalSecondaryIndexes",
                "LocalSecondaryIndexes",
                "SSESpecification",
                "TimeToLiveSpecification",
                "GlobalTableSourceArn",
            ],
        )?;
        let entries = dynamodb_required_array(logical, props, "Replicas")?;
        let [replica] = entries else {
            return Err(CfnError::Validation(format!(
                "{logical} multi-account GlobalTable must contain only the local replica"
            )));
        };
        validate_dynamodb_replica_encryption(logical, replica, false)?;
        dynamodb_known_object_fields(
            logical,
            "Replica",
            replica,
            &[
                "Region",
                "GlobalTableSettingsReplicationMode",
                "ResourcePolicy",
                "Tags",
                "PointInTimeRecoverySpecification",
            ],
        )?;
        if required_property(replica, "Region", logical)? != self.region {
            return Err(CfnError::Validation(format!(
                "{logical} multi-account GlobalTable replica must use the stack Region"
            )));
        }
        if replica
            .get("GlobalTableSettingsReplicationMode")
            .and_then(Value::as_str)
            != Some("ENABLED")
        {
            return Err(CfnError::Unsupported(format!("{logical} multi-account GlobalTable requires GlobalTableSettingsReplicationMode ENABLED")));
        }
        let mut replication = json!({"GlobalTableSettingsReplicationMode":"ENABLED"});
        let inherited = if let Some(source) = props.get("GlobalTableSourceArn") {
            let source = source
                .as_str()
                .filter(|source| !source.is_empty())
                .ok_or_else(|| {
                    CfnError::Validation(format!(
                        "{logical} GlobalTableSourceArn must be a non-empty string"
                    ))
                })?;
            let parts = source.split(':').collect::<Vec<_>>();
            if !matches!(parts.as_slice(), ["arn","aws","dynamodb",region,account,resource]
                if !region.is_empty() && *region != self.region && account.len()==12 && account.bytes().all(|byte| byte.is_ascii_digit()) && *account != self.account && resource.strip_prefix("table/").is_some_and(|name| !name.is_empty() && !name.contains(['/', '*', '?'])))
            {
                return Err(CfnError::Validation(format!("{logical} GlobalTableSourceArn must identify a DynamoDB table in another account and Region")));
            }
            replication["GlobalTableSourceArn"] = json!(source);
            true
        } else {
            false
        };
        if props
            .get("MultiRegionConsistency")
            .is_some_and(|mode| mode.as_str() != Some("EVENTUAL"))
        {
            return Err(CfnError::Unsupported(format!(
                "{logical} multi-account GlobalTable supports only EVENTUAL consistency"
            )));
        }
        if !inherited && props.get("BillingMode").and_then(Value::as_str) != Some("PAY_PER_REQUEST")
        {
            return Err(CfnError::Unsupported(format!(
                "{logical} multi-account GlobalTable source requires PAY_PER_REQUEST billing"
            )));
        }
        let mut table = props.clone();
        let table_object = table.as_object_mut().ok_or(CfnError::Internal)?;
        for name in ["Replicas", "MultiRegionConsistency", "GlobalTableSourceArn"] {
            table_object.remove(name);
        }
        for name in ["Tags", "PointInTimeRecoverySpecification", "ResourcePolicy"] {
            if let Some(value) = replica.get(name) {
                table_object.insert(name.into(), value.clone());
            }
        }
        validate_dynamodb_table_properties_inner(logical, &table, inherited)?;
        Ok(MultiAccountProperties { table, replication })
    }

    pub(super) async fn dynamodb_multi_account_table(
        &self,
        logical: &str,
        stack: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let parsed = self.multi_account_properties(logical, props)?;
        self.dynamodb_table_with_replication(
            logical,
            stack,
            &parsed.table,
            Some(&parsed.replication),
        )
        .await
    }

    pub(super) async fn update_dynamodb_multi_account_table(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        next: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let old = self.multi_account_properties(logical, previous)?;
        let new = self.multi_account_properties(logical, next)?;
        let mut old_settings = old.table.clone();
        let mut new_settings = new.table.clone();
        for field in ["ResourcePolicy", "Tags", "PointInTimeRecoverySpecification"] {
            old_settings
                .as_object_mut()
                .ok_or(CfnError::Internal)?
                .remove(field);
            new_settings
                .as_object_mut()
                .ok_or(CfnError::Internal)?
                .remove(field);
        }
        if old.replication != new.replication || old_settings != new_settings {
            return Err(CfnError::Unsupported(format!("{logical} multi-account GlobalTable updates support only local policy, tags and point-in-time recovery; source, mode and synchronized settings cannot change")));
        }
        self.dynamodb_resource_policy(logical, &new.table)?;
        self.configure_global_table_replicas(logical, &current.ref_value, Some(previous), next)
            .await?;
        let arn = format!(
            "arn:aws:dynamodb:{}:{}:table/{}",
            self.region, self.account, current.ref_value
        );
        self.update_dynamodb_resource_policy(logical, &arn, &old.table, &new.table)
            .await?;
        self.describe_dynamodb_table(&current.ref_value, logical)
            .await
    }
}

#[cfg(test)]
#[path = "dynamodb_multi_account_tests.rs"]
mod tests;
