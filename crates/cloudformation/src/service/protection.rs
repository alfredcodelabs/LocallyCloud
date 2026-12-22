//! Stack safety controls. Policies are evaluated before resource side effects.
use super::*;
use serde::Deserialize;

#[derive(Clone, Copy)]
pub(super) enum UpdateKind {
    Modify,
    Replace,
    Delete,
}
impl UpdateKind {
    fn name(self) -> &'static str {
        match self {
            Self::Modify => "Update:Modify",
            Self::Replace => "Update:Replace",
            Self::Delete => "Update:Delete",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Document {
    #[serde(default)]
    version: Option<String>,
    statement: Vec<Statement>,
}
#[derive(Deserialize)]
enum Effect {
    Allow,
    Deny,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Strings {
    One(String),
    Many(Vec<String>),
}
impl Strings {
    fn values(&self) -> Vec<&str> {
        match self {
            Self::One(value) => vec![value.as_str()],
            Self::Many(values) => values.iter().map(String::as_str).collect(),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Statement {
    effect: Effect,
    principal: String,
    action: Option<Strings>,
    not_action: Option<Strings>,
    resource: Option<Strings>,
    not_resource: Option<Strings>,
    #[serde(default)]
    condition: BTreeMap<String, BTreeMap<String, Strings>>,
}
struct Selector {
    patterns: Vec<regex::Regex>,
    inverted: bool,
}
impl Selector {
    fn parse(positive: Option<&Strings>, negative: Option<&Strings>) -> Result<Self, CfnError> {
        let (values, inverted) = match (positive, negative) {
            (Some(values), None) => (values, false),
            (None, Some(values)) => (values, true),
            _ => return Err(invalid()),
        };
        Ok(Self {
            patterns: patterns(values, true)?,
            inverted,
        })
    }
    fn matches(&self, value: &str) -> bool {
        self.patterns.iter().any(|pattern| pattern.is_match(value)) != self.inverted
    }
}
struct Rule {
    effect: Effect,
    action: Selector,
    resource: Selector,
    conditions: Vec<Vec<regex::Regex>>,
}
pub(super) struct Policy {
    rules: Vec<Rule>,
}
impl Policy {
    pub(super) fn parse(value: &Value) -> Result<Self, CfnError> {
        let document: Document = serde_json::from_value(value.clone()).map_err(|_| invalid())?;
        if document.statement.is_empty()
            || document
                .version
                .as_ref()
                .is_some_and(|version| version.is_empty())
        {
            return Err(invalid());
        }
        let mut rules = Vec::new();
        for statement in document.statement {
            if statement.principal != "*" {
                return Err(invalid());
            }
            for values in [&statement.action, &statement.not_action]
                .into_iter()
                .flatten()
            {
                if values.values().iter().any(|action| {
                    !matches!(
                        *action,
                        "Update:*" | "Update:Modify" | "Update:Replace" | "Update:Delete"
                    )
                }) {
                    return Err(invalid());
                }
            }
            let mut conditions = Vec::new();
            for (operator, entries) in statement.condition {
                if !matches!(operator.as_str(), "StringEquals" | "StringLike") || entries.is_empty()
                {
                    return Err(invalid());
                }
                for (key, values) in entries {
                    if key != "ResourceType" {
                        return Err(invalid());
                    }
                    conditions.push(patterns(&values, operator == "StringLike")?);
                }
            }
            rules.push(Rule {
                effect: statement.effect,
                action: Selector::parse(statement.action.as_ref(), statement.not_action.as_ref())?,
                resource: Selector::parse(
                    statement.resource.as_ref(),
                    statement.not_resource.as_ref(),
                )?,
                conditions,
            });
        }
        Ok(Self { rules })
    }
    pub(super) fn authorize(
        &self,
        id: &str,
        kind: &str,
        action: UpdateKind,
    ) -> Result<(), CfnError> {
        // AWS evaluates logical IDs and resource types independently; Allow/NotResource is not an explicit deny.
        let mut allowed = false;
        for rule in &self.rules {
            if !rule.action.matches(action.name())
                || !(rule.resource.matches(&format!("LogicalResourceId/{id}"))
                    || rule.resource.matches(&format!("ResourceType/{kind}")))
                || !rule
                    .conditions
                    .iter()
                    .all(|patterns| patterns.iter().any(|pattern| pattern.is_match(kind)))
            {
                continue;
            }
            match rule.effect {
                Effect::Deny => return Err(denied(id, action)),
                Effect::Allow => allowed = true,
            }
        }
        if allowed {
            Ok(())
        } else {
            Err(denied(id, action))
        }
    }
}
fn patterns(values: &Strings, wildcard: bool) -> Result<Vec<regex::Regex>, CfnError> {
    let values = values.values();
    if values.is_empty() || values.iter().any(|value| value.is_empty()) {
        return Err(invalid());
    }
    values
        .iter()
        .map(|value| {
            let escaped = regex::escape(value);
            let pattern = if wildcard {
                escaped.replace("\\*", ".*").replace("\\?", ".")
            } else {
                escaped
            };
            regex::Regex::new(&format!("\\A{pattern}\\z")).map_err(|_| invalid())
        })
        .collect()
}
fn invalid() -> CfnError {
    CfnError::Validation("Invalid stack policy document".into())
}
fn denied(id: &str, action: UpdateKind) -> CfnError {
    CfnError::ResourceFailed(format!(
        "Stack policy prevents {} on resource {id}",
        action.name()
    ))
}

pub(super) fn update_kind(kind: &str, previous: &Value, next: &Value) -> UpdateKind {
    if matches!(
        kind,
        "AWS::Logs::SubscriptionFilter"
            | crate::provision::ecs_alb::ASSOCIATION
            | crate::provision::amplify::BRANCH
            | crate::provision::amplifygen3::APP
            | crate::provision::amplifygen3::ENVIRONMENT
    ) && crate::provision::changes_create_only_properties(kind, previous, next)
    {
        return UpdateKind::Replace;
    }
    let keys: &[&str] = match kind {
        "AWS::Lambda::Version"
        | "AWS::Lambda::Permission"
        | "AWS::ApiGateway::Deployment"
        | "AWS::ApiGateway::Resource"
        | "AWS::ECS::TaskDefinition" => return UpdateKind::Replace,
        "AWS::S3::Bucket" => &["BucketName"],
        "AWS::SQS::Queue" => &["QueueName", "FifoQueue"],
        "AWS::SES::EmailIdentity" => &["EmailIdentity"],
        "AWS::Route53::RecordSet" => &[
            "Name",
            "Type",
            "HostedZoneId",
            "HostedZoneName",
            "SetIdentifier",
        ],
        "AWS::ApiGateway::Method" => &["RestApiId", "ResourceId", "HttpMethod"],
        "AWS::ApiGatewayV2::Integration" | "AWS::ApiGatewayV2::Route" => &["ApiId"],
        "AWS::ApiGatewayV2::Stage" => &["ApiId", "StageName"],
        "AWS::EC2::NatGateway" => &[
            "SubnetId",
            "AllocationId",
            "ConnectivityType",
            "AvailabilityMode",
            "VpcId",
        ],
        "AWS::EC2::Route" => &["RouteTableId", "DestinationCidrBlock"],
        "AWS::EC2::VPCGatewayAttachment" => &["VpcId", "InternetGatewayId"],
        _ => &[],
    };
    if keys.iter().any(|key| previous.get(*key) != next.get(*key)) {
        UpdateKind::Replace
    } else {
        UpdateKind::Modify
    }
}

#[derive(Clone, Copy)]
pub(super) enum StackControl {
    Policy,
    TerminationProtection,
}

impl CfnHandler {
    pub(super) async fn get_stack_policy(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let stack = self.named_stack(q, region, account)?;
        Ok(stack
            .stack_policy
            .as_ref()
            .map(|policy| text_el("StackPolicyBody", &policy.to_string()))
            .unwrap_or_default())
    }
    pub(super) async fn set_stack_control(
        self,
        q: &Query,
        region: &str,
        account: &str,
        control: StackControl,
    ) -> Result<String, CfnError> {
        let mut stack = self.named_stack(q, region, account)?;
        let _permit = self.store.operation(account, region, &stack.stack_name)?;
        stack = self
            .store
            .get(account, region, &stack.stack_name)
            .ok_or(CfnError::Internal)?;
        if stack.status.is_in_progress() || stack.status == StackStatus::DeleteComplete {
            return Err(CfnError::Validation(
                "Stack has an operation in progress or has been deleted".into(),
            ));
        }
        match control {
            StackControl::TerminationProtection => {
                if !q.params.contains_key("EnableTerminationProtection") {
                    return Err(CfnError::Validation(
                        "EnableTerminationProtection is required".into(),
                    ));
                }
                stack.termination_protection =
                    documents::boolean(q, "EnableTerminationProtection", false)?;
            }
            StackControl::Policy => {
                stack.stack_policy = Some(
                    self.policy_document(q, region, account, documents::PolicySlot::Permanent)
                        .await?
                        .ok_or_else(|| {
                            CfnError::Validation(
                                "StackPolicyBody or StackPolicyURL is required".into(),
                            )
                        })?,
                );
            }
        }
        let result = match control {
            StackControl::TerminationProtection => text_el("StackId", &stack.stack_id),
            StackControl::Policy => String::new(),
        };
        self.store.save(account, region, stack).await?;
        Ok(result)
    }
    fn named_stack(&self, q: &Query, region: &str, account: &str) -> Result<Stack, CfnError> {
        let name = q
            .get("StackName")
            .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
        self.store
            .find(account, region, &name)
            .ok_or_else(|| CfnError::Validation(format!("Stack [{name}] does not exist")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_selectors_conditions_and_deny_precedence_are_enforced() {
        let policy=Policy::parse(&serde_json::json!({"Statement":[
            {"Effect":"Allow","NotAction":"Update:Delete","Principal":"*","NotResource":"LogicalResourceId/Excluded"},
            {"Effect":"Deny","Action":"Update:Replace","Principal":"*","Resource":"*","Condition":{"StringLike":{"ResourceType":["AWS::S3::*"]}}}
        ]})).unwrap();
        assert!(policy
            .authorize("Bucket", "AWS::S3::Bucket", UpdateKind::Modify)
            .is_ok());
        assert!(policy
            .authorize("Bucket", "AWS::S3::Bucket", UpdateKind::Replace)
            .is_err());
        assert!(policy
            .authorize("Queue", "AWS::SQS::Queue", UpdateKind::Replace)
            .is_ok());
        assert!(policy
            .authorize("Queue", "AWS::SQS::Queue", UpdateKind::Delete)
            .is_err());
        assert!(policy
            .authorize("Excluded", "AWS::SQS::Queue", UpdateKind::Modify)
            .is_ok());
        let invalid = serde_json::json!({"Statement":[{"Effect":"Allow","Action":"Update:*","Principal":"another-user","Resource":"*"}]});
        assert!(Policy::parse(&invalid).is_err());
        assert!(matches!(
            update_kind(
                "AWS::S3::Bucket",
                &serde_json::json!({"BucketName":"old"}),
                &serde_json::json!({"BucketName":"new"})
            ),
            UpdateKind::Replace
        ));
    }
}
