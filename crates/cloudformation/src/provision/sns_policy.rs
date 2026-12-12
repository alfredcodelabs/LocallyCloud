//! Contract: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-topicpolicy.html
use super::*;

const RESOURCE_TYPE: &str = "AWS::SNS::TopicPolicy";
const MAX_POLICY_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy)]
enum PolicyWrite<'a> {
    Set(&'a str),
    Remove,
}

struct TopicPolicy<'a> {
    topics: Vec<&'a str>,
    document: String,
}

fn properties<'a>(logical: &str, props: &'a Value) -> Result<TopicPolicy<'a>, CfnError> {
    ensure_known_properties(logical, RESOURCE_TYPE, props, &["Topics", "PolicyDocument"])?;
    let invalid = || {
        CfnError::Validation(format!(
            "{RESOURCE_TYPE} {logical} requires non-empty topic ARNs and an object PolicyDocument"
        ))
    };
    let topics = props
        .get("Topics")
        .and_then(Value::as_array)
        .filter(|topics| !topics.is_empty())
        .ok_or_else(invalid)?;
    let topics = topics
        .iter()
        .map(|topic| {
            topic
                .as_str()
                .filter(|topic| !topic.is_empty())
                .ok_or_else(invalid)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let document = props
        .get("PolicyDocument")
        .filter(|value| value.is_object())
        .ok_or_else(invalid)?
        .to_string();
    Ok(TopicPolicy { topics, document })
}

impl Provisioner {
    pub(super) async fn sns_topic_policy(
        &self,
        logical: &str,
        props: &Value,
        current: Option<(&ResolvedResource, &Value)>,
    ) -> Result<ResolvedResource, CfnError> {
        let next = properties(logical, props)?;
        let mut changes = BTreeMap::new();
        if let Some((_, previous)) = current {
            for topic in properties(logical, previous)?.topics {
                changes.insert(topic, "");
            }
        }
        for topic in next.topics {
            changes.insert(topic, next.document.as_str());
        }
        // Read every target before writing any of them, including newly attached topics.
        let mut snapshots = Vec::with_capacity(changes.len());
        let mut snapshot_bytes: usize = 0;
        for topic in changes.keys() {
            let attributes = self
                .call_aws_json(
                    "sns",
                    "AmazonSimpleNotificationService.GetTopicAttributes",
                    json!({"TopicArn": topic}),
                    logical,
                )
                .await?;
            let policy = attributes
                .pointer("/Attributes/Policy")
                .and_then(Value::as_str)
                .ok_or(CfnError::Internal)?;
            snapshot_bytes = snapshot_bytes.saturating_add(policy.len());
            if snapshot_bytes > MAX_POLICY_SNAPSHOT_BYTES {
                return Err(CfnError::Unsupported(format!(
                    "{RESOURCE_TYPE} {logical} exceeds the local policy snapshot budget of {MAX_POLICY_SNAPSHOT_BYTES} bytes"
                )));
            }
            snapshots.push((*topic, policy.to_string()));
        }
        let mut applied: Vec<(&str, &str)> = Vec::new();
        for ((topic, document), (_, snapshot)) in changes.iter().zip(&snapshots) {
            if let Err(primary) = self
                .set_sns_policy(logical, topic, PolicyWrite::Set(document))
                .await
            {
                let mut cleanup = Vec::new();
                for (topic, snapshot) in applied.iter().rev() {
                    if let Err(error) = self
                        .set_sns_policy(logical, topic, PolicyWrite::Set(snapshot))
                        .await
                    {
                        cleanup.push(error.to_string());
                    }
                }
                return Err(if cleanup.is_empty() {
                    primary
                } else {
                    with_cleanup_failure(primary, CfnError::ResourceFailed(cleanup.join("; ")))
                });
            }
            applied.push((*topic, snapshot.as_str()));
        }
        Ok(current
            .map(|(resource, _)| resource.clone())
            .unwrap_or_else(|| {
                let id = uuid::Uuid::new_v4().to_string();
                ResolvedResource {
                    ref_value: id.clone(),
                    attributes: BTreeMap::from([("Id".into(), id)]),
                }
            }))
    }

    pub(super) async fn delete_sns_topic_policy(&self, props: &Value) -> Result<(), CfnError> {
        let props = properties(RESOURCE_TYPE, props)?;
        let mut failures = Vec::new();
        for topic in props.topics {
            if let Err(error) = self
                .set_sns_policy(RESOURCE_TYPE, topic, PolicyWrite::Remove)
                .await
            {
                failures.push(error.to_string());
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(CfnError::ResourceFailed(failures.join("; ")))
        }
    }

    async fn set_sns_policy(
        &self,
        logical: &str,
        topic: &str,
        write: PolicyWrite<'_>,
    ) -> Result<(), CfnError> {
        let document = match write {
            PolicyWrite::Set(document) => document,
            PolicyWrite::Remove => "",
        };
        let mut headers = json_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonSimpleNotificationService.SetTopicAttributes"),
        );
        let (status, _) = self
            .call(
                "sns",
                Method::POST,
                "/",
                headers,
                Bytes::from(
                    json!({
                        "TopicArn": topic, "AttributeName": "Policy", "AttributeValue": document
                    })
                    .to_string(),
                ),
            )
            .await?;
        let status = http::StatusCode::from_u16(status).map_err(|_| CfnError::Internal)?;
        if status.is_success()
            || (matches!(write, PolicyWrite::Remove) && status == http::StatusCode::NOT_FOUND)
        {
            Ok(())
        } else {
            Err(CfnError::ResourceFailed(format!(
                "{RESOURCE_TYPE} {logical} policy write failed ({status})"
            )))
        }
    }
}
