//! Create-only properties (AWS resource schemas): changing one replaces the resource. The
//! stack keeps the previous physical resource until the update succeeds, so a rollback
//! re-adopts it unchanged.

use super::*;

struct Rule {
    resource_type: &'static str,
    /// Physical name property; a custom name that does not change cannot be replaced.
    name: Option<&'static str>,
    /// JSON pointers of create-only properties, with the value an absent property means.
    create_only: &'static [(&'static str, Option<&'static str>)],
}

const RULES: &[Rule] = &[
    Rule {
        resource_type: super::ecs_alb::DEFINITION,
        // Updating a task definition registers a revision, including in the same family.
        name: None,
        create_only: &[("", None)],
    },
    Rule {
        resource_type: super::ecs_alb::ASSOCIATION,
        name: None,
        create_only: &[("/Cluster", None)],
    },
    Rule {
        resource_type: super::amplify::BRANCH,
        name: None,
        create_only: &[("/AppId", None), ("/BranchName", None)],
    },
    Rule {
        resource_type: super::amplifygen3::APP,
        name: Some("/AppName"),
        create_only: &[
            ("/AppName", None),
            ("/SourceConfig/GitHubSource/ProductionBranch", None),
            ("/SourceConfig/GitLabSource/ProductionBranch", None),
        ],
    },
    Rule {
        resource_type: super::amplifygen3::ENVIRONMENT,
        name: None,
        create_only: &[("/AppName", None), ("/EnvironmentName", None)],
    },
    Rule {
        resource_type: "AWS::Lambda::Function",
        name: Some("/FunctionName"),
        create_only: &[("/FunctionName", None), ("/PackageType", Some("Zip"))],
    },
    Rule {
        resource_type: "AWS::Lambda::LayerVersion",
        name: None,
        create_only: &[
            ("/LayerName", None),
            ("/Content", None),
            ("/Description", None),
            ("/CompatibleArchitectures", None),
            ("/CompatibleRuntimes", None),
            ("/LicenseInfo", None),
        ],
    },
    Rule {
        resource_type: "AWS::Lambda::LayerVersionPermission",
        name: None,
        create_only: &[
            ("/LayerVersionArn", None),
            ("/Action", None),
            ("/Principal", None),
            ("/OrganizationId", None),
        ],
    },
    Rule {
        resource_type: "AWS::SSM::Parameter",
        name: Some("/Name"),
        create_only: &[("/Name", None)],
    },
    Rule {
        resource_type: "AWS::Athena::WorkGroup",
        name: Some("/Name"),
        create_only: &[("/Name", None)],
    },
    Rule {
        resource_type: "AWS::SQS::Queue",
        name: Some("/QueueName"),
        create_only: &[("/QueueName", None), ("/FifoQueue", None)],
    },
    Rule {
        resource_type: "AWS::SNS::Topic",
        name: Some("/TopicName"),
        create_only: &[("/TopicName", None), ("/FifoTopic", None)],
    },
    Rule {
        resource_type: "AWS::SNS::Subscription",
        name: None,
        create_only: &[
            ("/TopicArn", None),
            ("/Protocol", None),
            ("/Endpoint", None),
            ("/Region", None),
        ],
    },
    Rule {
        resource_type: "AWS::Events::Endpoint",
        name: Some("/Name"),
        create_only: &[("/Name", None)],
    },
    Rule {
        resource_type: "AWS::S3::MultiRegionAccessPoint",
        name: Some("/Name"),
        create_only: &[
            ("/Name", None),
            ("/Regions", None),
            ("/PublicAccessBlockConfiguration", None),
        ],
    },
    Rule {
        resource_type: "AWS::S3::MultiRegionAccessPointPolicy",
        name: Some("/MrapName"),
        create_only: &[("/MrapName", None)],
    },
    Rule {
        resource_type: "AWS::Events::Rule",
        name: Some("/Name"),
        create_only: &[("/Name", None), ("/EventBusName", Some("default"))],
    },
    Rule {
        resource_type: "AWS::Events::EventBus",
        name: Some("/Name"),
        create_only: &[("/Name", None), ("/EventSourceName", None)],
    },
    Rule {
        resource_type: super::event_bus_policy::RESOURCE_TYPE,
        name: None,
        create_only: &[
            ("/EventBusName", Some(super::event_bus_policy::DEFAULT_BUS)),
            ("/StatementId", None),
        ],
    },
    Rule {
        resource_type: "AWS::Pipes::Pipe",
        name: Some("/Name"),
        create_only: &[("/Name", None), ("/Source", None)],
    },
    Rule {
        resource_type: "AWS::Scheduler::Schedule",
        name: Some("/Name"),
        create_only: &[("/Name", None)],
    },
    Rule {
        resource_type: super::schedule_group::RESOURCE_TYPE,
        name: Some("/Name"),
        create_only: &[("/Name", None)],
    },
    Rule {
        resource_type: super::secret::RESOURCE_TYPE,
        name: Some("/Name"),
        create_only: &[("/Name", None)],
    },
    Rule {
        resource_type: super::log_metric_filter::RESOURCE_TYPE,
        name: None,
        create_only: &[("/FilterName", None), ("/LogGroupName", None)],
    },
    Rule {
        resource_type: "AWS::KMS::Alias",
        name: Some("/AliasName"),
        create_only: &[("/AliasName", None)],
    },
    Rule {
        resource_type: "AWS::Glue::Database",
        name: Some("/DatabaseInput/Name"),
        create_only: &[("/CatalogId", None), ("/DatabaseInput/Name", None)],
    },
    Rule {
        resource_type: "AWS::Glue::Table",
        name: Some("/TableInput/Name"),
        create_only: &[
            ("/CatalogId", None),
            ("/DatabaseName", None),
            ("/TableInput/Name", None),
        ],
    },
    Rule {
        resource_type: super::managed_policy::RESOURCE_TYPE,
        name: Some("/ManagedPolicyName"),
        create_only: &[
            ("/Description", None),
            ("/ManagedPolicyName", None),
            ("/Path", Some("/")),
        ],
    },
    Rule {
        resource_type: "AWS::IAM::Role",
        name: Some("/RoleName"),
        create_only: &[("/RoleName", None), ("/Path", Some("/"))],
    },
    Rule {
        resource_type: "AWS::Lambda::EventSourceMapping",
        name: None,
        create_only: &[
            ("/EventSourceArn", None),
            ("/StartingPosition", None),
            ("/StartingPositionTimestamp", None),
        ],
    },
    Rule {
        resource_type: "AWS::CloudWatch::Alarm",
        name: Some("/AlarmName"),
        create_only: &[("/AlarmName", None)],
    },
    Rule {
        resource_type: super::log_subscription::RESOURCE_TYPE,
        name: None,
        create_only: &[("/FilterName", None), ("/LogGroupName", None)],
    },
    Rule {
        resource_type: "AWS::ApiGateway::Authorizer",
        name: None,
        create_only: &[("/RestApiId", None)],
    },
    Rule {
        resource_type: "AWS::ApiGatewayV2::Authorizer",
        name: None,
        create_only: &[("/ApiId", None)],
    },
    Rule {
        resource_type: super::config_aggregation::RESOURCE_TYPE,
        name: None,
        create_only: &[
            ("/AuthorizedAccountId", None),
            ("/AuthorizedAwsRegion", None),
        ],
    },
    Rule {
        resource_type: super::dhcp::OPTIONS,
        name: None,
        create_only: &[
            ("/DomainName", None),
            ("/DomainNameServers", None),
            ("/Ipv6AddressPreferredLeaseTime", None),
            ("/NetbiosNameServers", None),
            ("/NetbiosNodeType", None),
            ("/NtpServers", None),
        ],
    },
    Rule {
        resource_type: super::dhcp::ASSOCIATION,
        name: None,
        create_only: &[("/DhcpOptionsId", None), ("/VpcId", None)],
    },
    Rule {
        resource_type: "AWS::EC2::SecurityGroupIngress",
        name: None,
        create_only: &[
            ("/GroupId", None),
            ("/GroupName", None),
            ("/IpProtocol", None),
            ("/FromPort", None),
            ("/ToPort", None),
            ("/CidrIp", None),
            ("/CidrIpv6", None),
            ("/SourcePrefixListId", None),
            ("/SourceSecurityGroupId", None),
            ("/SourceSecurityGroupName", None),
            ("/SourceSecurityGroupOwnerId", None),
        ],
    },
    Rule {
        resource_type: "AWS::EC2::SecurityGroupEgress",
        name: None,
        create_only: &[
            ("/GroupId", None),
            ("/IpProtocol", None),
            ("/FromPort", None),
            ("/ToPort", None),
            ("/CidrIp", None),
            ("/CidrIpv6", None),
            ("/DestinationPrefixListId", None),
            ("/DestinationSecurityGroupId", None),
        ],
    },
];

fn rule(resource_type: &str) -> Option<&'static Rule> {
    RULES
        .iter()
        .find(|rule| rule.resource_type == resource_type)
}

/// Types whose replaced physical resource is deleted only after the update succeeds.
pub(crate) fn defers_replacement(resource_type: &str) -> bool {
    matches!(
        resource_type,
        "AWS::SES::EmailIdentity"
            | "AWS::EC2::NatGateway"
            | "AWS::EC2::Route"
            | "AWS::EC2::VPCGatewayAttachment"
            | "AWS::Kinesis::Stream"
    ) || is_custom_resource(resource_type)
        || rule(resource_type).is_some()
}

fn effective(props: &Value, pointer: &str, default: Option<&str>) -> Option<Value> {
    props
        .pointer(pointer)
        .cloned()
        .or_else(|| default.map(Value::from))
}

pub(crate) fn same_physical_resource(
    resource_type: &str,
    prior_id: &str,
    prior_properties: Option<&Value>,
    next_id: &str,
    next_properties: Option<&Value>,
) -> bool {
    if resource_type == super::iam_policy::RESOURCE_TYPE {
        // An inline policy is updated in place even when its Ref (PolicyName) changes.
        return true;
    }
    let group_scoped = matches!(
        resource_type,
        super::log_subscription::RESOURCE_TYPE | super::log_metric_filter::RESOURCE_TYPE
    );
    prior_id == next_id
        && (!group_scoped
            || prior_properties
                .and_then(|props| props.get("LogGroupName"))
                .zip(next_properties.and_then(|props| props.get("LogGroupName")))
                .is_none_or(|(prior, next)| prior == next))
}

pub(crate) fn changes_create_only_properties(
    resource_type: &str,
    previous: &Value,
    props: &Value,
) -> bool {
    rule(resource_type).is_some_and(|rule| {
        rule.create_only.iter().any(|(pointer, default)| {
            if resource_type == super::config_aggregation::RESOURCE_TYPE
                && *pointer == "/AuthorizedAccountId"
            {
                return super::config_aggregation::authorized_account(previous)
                    != super::config_aggregation::authorized_account(props);
            }
            if resource_type == super::ecs_alb::ASSOCIATION
                && *pointer == "/Cluster"
                && previous["Cluster"]
                    .as_str()
                    .zip(props["Cluster"].as_str())
                    .is_some_and(|(previous, next)| {
                        ecs_cluster_arn_name(previous) == Some(next)
                            || ecs_cluster_arn_name(next) == Some(previous)
                    })
            {
                // The in-place ECS call checks that the ARN belongs to the signed scope.
                return false;
            }
            effective(previous, pointer, *default) != effective(props, pointer, *default)
        })
    })
}

fn ecs_cluster_arn_name(arn: &str) -> Option<&str> {
    arn.strip_prefix("arn:aws:ecs:")?
        .split_once(":cluster/")
        .map(|(_, name)| name)
}

impl Provisioner {
    /// `Some` when a create-only property changed: a forward update creates the replacement;
    /// a rollback has nothing to undo because the stack still owns the previous resource.
    pub(super) async fn replace_if_required(
        &self,
        logical_id: &str,
        resource_type: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
        replacement: Replacement,
    ) -> Option<Result<ResolvedResource, CfnError>> {
        let rule = rule(resource_type)?;
        if !changes_create_only_properties(resource_type, previous, props) {
            return None;
        }
        if matches!(replacement, Replacement::Rollback) {
            return Some(Ok(current.clone()));
        }
        if resource_type == super::dhcp::ASSOCIATION {
            return Some(
                self.create_dhcp_association(logical_id, props, Some(previous))
                    .await,
            );
        }
        if resource_type == super::log_subscription::RESOURCE_TYPE
            && props.get("LogGroupName") == previous.get("LogGroupName")
            && super::log_subscription::filter_name(
                &self.stack_name(),
                logical_id,
                props.get("FilterName").and_then(Value::as_str),
            ) == current.ref_value
        {
            return None;
        }
        let kept_name = rule.name.and_then(|pointer| {
            props
                .pointer(pointer)
                .filter(|name| previous.pointer(pointer) == Some(*name))
        });
        if let Some(name) = kept_name {
            return Some(Err(CfnError::ResourceFailed(format!(
                "CloudFormation cannot update a stack when a custom-named resource requires replacing. Rename {} and update the stack again.",
                name.as_str().unwrap_or(logical_id)
            ))));
        }
        Some(
            self.provision(logical_id, &self.stack_name(), resource_type, props)
                .await,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amplify_replacements_match_the_public_schemas() {
        for fixture in [
            include_str!("../../tests/fixtures/aws-amplify-branch-identifiers.json"),
            include_str!("../../tests/fixtures/aws-amplifygen3-app-identifiers.json"),
            include_str!("../../tests/fixtures/aws-amplifygen3-environment-identifiers.json"),
        ] {
            let schema: Value = serde_json::from_str(fixture).unwrap();
            let kind = schema["typeName"].as_str().unwrap();
            let properties: Vec<_> = rule(kind)
                .unwrap()
                .create_only
                .iter()
                .map(|(pointer, _)| format!("/properties{pointer}"))
                .collect();
            assert_eq!(json!(properties), schema["createOnlyProperties"]);
            assert!(defers_replacement(kind));
        }
    }
}
