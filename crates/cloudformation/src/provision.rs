//! Resource provisioning: translate a CloudFormation resource into real calls against the
//! owning native service (S3, IAM, Lambda, …) dispatched through the Core registry.
//!
//! The explicit allowlist below plus Lambda-backed custom resources is the supported surface. Every stack entry
//! is validated against it before lifecycle side effects; the provision fallback remains an
//! error as a defensive backstop. `AWS::Logs::LogGroup` and `AWS::Logs::LogStream` are
//! provisioned through the registered native CloudWatch Logs handler so stack status always
//! reflects owning-service state.

use std::collections::BTreeMap;
use std::sync::Weak;

use base64::Engine;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method};
use serde_json::{json, Value};

use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::dynamodb::TTL_ATTRIBUTE_NAME_MAX_BYTES;
use locallycloud_core::integration::identity::{CallerIdentity, IdentityPropagator};
use locallycloud_core::integration::lambda::read_s3_deployment_package;
use locallycloud_core::registry::{ServiceName, ServiceRegistry};

use crate::error::CfnError;
use crate::template::{ResolvedResource, ResourcePolicy};

pub(crate) mod amplify;
pub(crate) mod amplifygen3;
mod authorizer;
pub(crate) mod config_aggregation;
pub(crate) mod config_recording;
use config_recording::{
    Kind as ConfigRecordingKind, CHANNEL as CONFIG_CHANNEL, RECORDER as CONFIG_RECORDER,
};
mod custom_domains;
mod custom_resources;
pub(crate) use custom_resources::{is_custom_resource, validate_custom_resource};
pub(crate) mod dhcp;
mod ec2;
pub(crate) mod ecs_alb;
mod ecs_sg;
pub(crate) use ecs_alb::validate_ecs_alb_property_names;
mod dynamodb_multi_account;
mod event_bus_policy;
mod event_invoke_config;
mod firehose;
mod global_endpoints;
#[cfg(test)]
mod glue_tests;
pub(crate) mod iam_policy;
mod kinesis;
#[cfg(test)]
mod kms_rotation_tests;
#[cfg(test)]
mod lambda_esm_tests;
mod lambda_layers;
pub(crate) use lambda_layers::validate_lambda_layer_properties;
pub(crate) mod managed_policy;
mod monitoring;
mod replacement;
pub(crate) use replacement::{
    changes_create_only_properties, defers_replacement, same_physical_resource,
};
mod athena;
mod s3_configuration;
pub(crate) mod schedule_group;
mod scheduler;
pub(crate) mod secret;
mod ssm;
pub(crate) use ssm::validate_ssm_parameter_properties;
pub(crate) mod log_metric_filter;
mod log_subscription;
mod ses;
mod sns_policy;
pub(crate) use ec2::validate_network_property_names;

/// How an update that changes a resource's physical identity must handle the old instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replacement {
    /// Forward replacement during an update. A `Retain` policy keeps the old physical resource.
    Update(ResourcePolicy),
    /// Rollback of a failed update: restore the previous physical resource (adopting it when the
    /// forward replacement retained it) and delete the physical resource the update created.
    Rollback,
}

enum GlobalTableChange {
    ReplicaSettings,
    AddReplica(String),
    RemoveReplica(String),
    Stream(Value),
}

const CONFIG_SERVICE: &str = "config";
const CONFIG_TARGET: &str = "StarlingDoveService";
const REPLICA_SSE_FIELD: &str = "SSESpecification";
const LEGACY_REPLICA_SSE_FIELD: &str = "ReplicaSSESpecification";

/// Built-in resource types supported by this provisioner; custom types are checked separately.
pub const SUPPORTED_RESOURCE_TYPES: &[&str] = &[
    amplify::APP,
    amplify::BRANCH,
    amplifygen3::APP,
    amplifygen3::ENVIRONMENT,
    "AWS::EC2::SecurityGroupIngress",
    "AWS::EC2::SecurityGroupEgress",
    "AWS::ECS::Cluster",
    ecs_alb::ASSOCIATION,
    "AWS::ECS::TaskDefinition",
    "AWS::ECS::Service",
    "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "AWS::ElasticLoadBalancingV2::TargetGroup",
    "AWS::ElasticLoadBalancingV2::Listener",
    "AWS::Route53::HostedZone",
    "AWS::ApiGateway::DomainName",
    "AWS::ApiGateway::BasePathMapping",
    "AWS::ApiGatewayV2::DomainName",
    "AWS::ApiGatewayV2::ApiMapping",
    "AWS::Route53::HealthCheck",
    "AWS::Route53::RecordSet",
    "AWS::S3::Bucket",
    "AWS::S3::BucketPolicy",
    config_aggregation::RESOURCE_TYPE,
    CONFIG_RECORDER,
    CONFIG_CHANNEL,
    "AWS::S3::MultiRegionAccessPoint",
    "AWS::S3::MultiRegionAccessPointPolicy",
    "AWS::Kinesis::Stream",
    "AWS::KinesisFirehose::DeliveryStream",
    "AWS::SQS::Queue",
    "AWS::SQS::QueuePolicy",
    "AWS::DynamoDB::Table",
    "AWS::DynamoDB::GlobalTable",
    "AWS::Glue::Database",
    "AWS::Glue::Table",
    "AWS::Athena::WorkGroup",
    "AWS::SSM::Parameter",
    secret::RESOURCE_TYPE,
    "AWS::KMS::Key",
    "AWS::KMS::Alias",
    "AWS::SES::EmailIdentity",
    "AWS::SNS::Topic",
    "AWS::SNS::TopicPolicy",
    "AWS::SNS::Subscription",
    "AWS::Events::Endpoint",
    "AWS::Events::EventBus",
    event_bus_policy::RESOURCE_TYPE,
    "AWS::Events::Rule",
    "AWS::Pipes::Pipe",
    "AWS::Scheduler::Schedule",
    schedule_group::RESOURCE_TYPE,
    "AWS::CloudWatch::Alarm",
    "AWS::Logs::LogGroup",
    "AWS::Logs::LogStream",
    log_metric_filter::RESOURCE_TYPE,
    "AWS::Logs::SubscriptionFilter",
    "AWS::StepFunctions::StateMachine",
    "AWS::IAM::Role",
    iam_policy::RESOURCE_TYPE,
    managed_policy::RESOURCE_TYPE,
    "AWS::Lambda::Function",
    "AWS::Lambda::Version",
    "AWS::Lambda::Permission",
    "AWS::Lambda::LayerVersion",
    "AWS::Lambda::LayerVersionPermission",
    "AWS::Lambda::EventInvokeConfig",
    "AWS::Lambda::EventSourceMapping",
    "AWS::EC2::VPC",
    dhcp::OPTIONS,
    dhcp::ASSOCIATION,
    "AWS::EC2::Subnet",
    "AWS::EC2::SecurityGroup",
    "AWS::EC2::RouteTable",
    "AWS::EC2::SubnetRouteTableAssociation",
    "AWS::EC2::VPCEndpoint",
    "AWS::EC2::EIP",
    "AWS::EC2::NatGateway",
    "AWS::EC2::InternetGateway",
    "AWS::EC2::VPCGatewayAttachment",
    "AWS::EC2::Route",
    "AWS::ApiGateway::RestApi",
    "AWS::ApiGateway::Authorizer",
    "AWS::ApiGateway::Resource",
    "AWS::ApiGateway::Method",
    "AWS::ApiGateway::Deployment",
    "AWS::ApiGatewayV2::Api",
    "AWS::ApiGatewayV2::Authorizer",
    "AWS::ApiGatewayV2::Integration",
    "AWS::ApiGatewayV2::Route",
    "AWS::ApiGatewayV2::Stage",
];

pub fn is_supported_resource_type(resource_type: &str) -> bool {
    SUPPORTED_RESOURCE_TYPES.contains(&resource_type) || is_custom_resource(resource_type)
}

pub(crate) fn validate_added_resource_properties(
    logical: &str,
    resource_type: &str,
    props: &Value,
) -> Result<(), CfnError> {
    match resource_type {
        iam_policy::RESOURCE_TYPE => {
            ensure_known_properties(logical, resource_type, props, iam_policy::PROPERTIES)
        }
        managed_policy::RESOURCE_TYPE => {
            ensure_known_properties(logical, resource_type, props, managed_policy::PROPERTIES)
        }
        log_metric_filter::RESOURCE_TYPE => {
            log_metric_filter::validate_metric_filter_properties(logical, resource_type, props)
        }
        config_aggregation::RESOURCE_TYPE => {
            config_aggregation::validate_property_names(logical, props)
        }
        CONFIG_RECORDER | CONFIG_CHANNEL => {
            ConfigRecordingKind::parse(resource_type)?.validate_properties(logical, props)
        }
        schedule_group::RESOURCE_TYPE => schedule_group::validate_property_names(logical, props),
        dhcp::OPTIONS | dhcp::ASSOCIATION => {
            dhcp::validate_property_names(logical, resource_type, props)
        }
        secret::RESOURCE_TYPE => secret::validate_secret_properties(logical, resource_type, props),
        _ => Ok(()),
    }
}

/// Reject unsupported in-place changes before recording work that would need rollback.
pub(crate) fn validate_resource_update(
    logical: &str,
    resource_type: &str,
    previous: &Value,
    props: &Value,
) -> Result<(), CfnError> {
    if matches!(resource_type, CONFIG_RECORDER | CONFIG_CHANNEL) {
        return ConfigRecordingKind::parse(resource_type)?
            .validate_update(logical, previous, props);
    }
    if resource_type == secret::RESOURCE_TYPE
        && !changes_create_only_properties(resource_type, previous, props)
    {
        return secret::validate_update(logical, previous, props);
    }
    Ok(())
}

#[derive(Clone)]
pub struct Provisioner {
    registry: Weak<ServiceRegistry>,
    region: String,
    account: String,
    caller_access_key: Option<String>,
    delegated_caller: Option<CallerIdentity>,
    execution_role: Option<String>,
    source_stack_arn: Option<String>,
    stack_id: Option<String>,
    response_endpoint: String,
    custom_resource_poll_interval: std::time::Duration,
    permissive_s3_sources: std::sync::Arc<locallycloud_s3::S3CredentialSources>,
}

impl Provisioner {
    pub fn new(registry: Weak<ServiceRegistry>, region: String, account: String) -> Self {
        Provisioner {
            registry,
            region,
            account,
            caller_access_key: None,
            delegated_caller: None,
            execution_role: None,
            source_stack_arn: None,
            stack_id: None,
            response_endpoint: crate::config::DEFAULT_RESPONSE_ENDPOINT.into(),
            custom_resource_poll_interval: std::time::Duration::from_millis(
                crate::CloudFormationConfig::default().custom_resource_poll_interval_ms,
            ),
            permissive_s3_sources: Default::default(),
        }
    }

    pub(crate) fn with_config(mut self, config: crate::CloudFormationConfig) -> Self {
        self.custom_resource_poll_interval =
            std::time::Duration::from_millis(config.custom_resource_poll_interval_ms);
        self
    }

    pub(crate) fn with_s3_sources(
        mut self,
        sources: std::sync::Arc<locallycloud_s3::S3CredentialSources>,
    ) -> Self {
        self.permissive_s3_sources = sources;
        self
    }

    /// Stack name for generated physical names, from the `with_stack` ARN.
    pub(crate) fn stack_name(&self) -> String {
        self.stack_id
            .as_deref()
            .and_then(|arn| arn.split_once(":stack/"))
            .and_then(|(_, resource)| resource.split('/').next())
            .unwrap_or_default()
            .to_string()
    }

    pub(crate) fn with_stack(mut self, stack_id: &str, endpoint: &str) -> Self {
        self.stack_id = Some(stack_id.into());
        self.response_endpoint = endpoint.into();
        self
    }

    pub(crate) fn with_caller_access_key(mut self, caller_access_key: Option<String>) -> Self {
        self.caller_access_key = caller_access_key;
        self
    }

    pub(crate) fn with_delegated_caller(mut self, caller: Option<CallerIdentity>) -> Self {
        self.delegated_caller = caller;
        self
    }

    pub(crate) fn with_execution_role(
        mut self,
        role: Option<String>,
        source: Option<String>,
    ) -> Self {
        self.execution_role = role;
        self.source_stack_arn = source;
        self
    }

    /// Provision one resource whose `properties` are already intrinsic-resolved. Returns the
    /// `Ref`/`Fn::GetAtt` facts other resources and outputs resolve against.
    pub async fn provision(
        &self,
        logical_id: &str,
        stack_name: &str,
        resource_type: &str,
        properties: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        tracing::debug!(
            logical_id,
            resource_type,
            "provisioning CloudFormation resource"
        );
        match resource_type {
            kind if is_custom_resource(kind) => {
                self.custom_resource(logical_id, kind, properties, None, None)
                    .await
            }
            "AWS::EC2::SecurityGroupIngress" | "AWS::EC2::SecurityGroupEgress" => {
                self.ecs_sg_rule(logical_id, resource_type, properties, false)
                    .await
            }
            ecs_alb::ASSOCIATION
            | "AWS::ECS::Cluster"
            | "AWS::ECS::TaskDefinition"
            | "AWS::ECS::Service"
            | "AWS::ElasticLoadBalancingV2::LoadBalancer"
            | "AWS::ElasticLoadBalancingV2::TargetGroup"
            | "AWS::ElasticLoadBalancingV2::Listener" => {
                self.ecs_alb_resource(logical_id, stack_name, resource_type, properties)
                    .await
            }
            "AWS::Route53::HostedZone" => {
                self.custom_domain_resource(logical_id, resource_type, properties)
                    .await
            }
            "AWS::ApiGateway::DomainName" => {
                self.custom_domain_resource(logical_id, resource_type, properties)
                    .await
            }
            "AWS::ApiGateway::BasePathMapping" => {
                self.custom_domain_resource(logical_id, resource_type, properties)
                    .await
            }
            "AWS::ApiGatewayV2::DomainName" => {
                self.custom_domain_resource(logical_id, resource_type, properties)
                    .await
            }
            "AWS::ApiGatewayV2::ApiMapping" => {
                self.custom_domain_resource(logical_id, resource_type, properties)
                    .await
            }
            "AWS::Route53::HealthCheck" => self.route53_health_check(logical_id, properties).await,
            "AWS::Route53::RecordSet" => {
                self.route53_record_set(logical_id, properties, "CREATE")
                    .await
            }
            "AWS::Events::Endpoint" => {
                self.global_events_endpoint(logical_id, stack_name, properties, None)
                    .await
            }
            "AWS::S3::MultiRegionAccessPoint" => {
                self.global_s3_endpoint(logical_id, stack_name, properties)
                    .await
            }
            "AWS::S3::MultiRegionAccessPointPolicy" => {
                self.global_s3_policy(logical_id, properties).await
            }
            "AWS::S3::Bucket" => self.s3_bucket(logical_id, stack_name, properties).await,
            "AWS::S3::BucketPolicy" => self.s3_bucket_policy(properties).await,
            "AWS::Kinesis::Stream" => {
                self.kinesis_stream(logical_id, stack_name, properties)
                    .await
            }
            "AWS::KinesisFirehose::DeliveryStream" => {
                self.firehose_stream(logical_id, stack_name, properties)
                    .await
            }
            "AWS::SQS::Queue" => self.sqs_queue(logical_id, stack_name, properties).await,
            "AWS::SQS::QueuePolicy" => {
                self.sqs_queue_policy(logical_id, stack_name, properties)
                    .await
            }
            "AWS::DynamoDB::Table" => {
                self.dynamodb_table(logical_id, stack_name, properties)
                    .await
            }
            "AWS::DynamoDB::GlobalTable" => {
                self.dynamodb_global_table(logical_id, stack_name, properties)
                    .await
            }
            "AWS::Glue::Database" => self.glue_database(logical_id, properties).await,
            "AWS::Glue::Table" => self.glue_table(logical_id, properties).await,
            secret::RESOURCE_TYPE => self.secret(logical_id, stack_name, properties).await,
            "AWS::SSM::Parameter" => self.ssm_parameter(logical_id, stack_name, properties).await,
            "AWS::Athena::WorkGroup" => self.athena_workgroup(logical_id, properties).await,
            "AWS::KMS::Key" => self.kms_key(logical_id, properties).await,
            "AWS::KMS::Alias" => self.kms_alias(logical_id, properties).await,
            "AWS::SES::EmailIdentity" => self.ses_identity(logical_id, properties).await,
            "AWS::SNS::Topic" => self.sns_topic(logical_id, stack_name, properties).await,
            "AWS::SNS::TopicPolicy" => self.sns_topic_policy(logical_id, properties, None).await,
            "AWS::SNS::Subscription" => self.sns_subscription(logical_id, properties).await,
            "AWS::Events::EventBus" => self.events_event_bus(logical_id, properties).await,
            event_bus_policy::RESOURCE_TYPE => self.event_bus_policy(logical_id, properties).await,
            "AWS::Events::Rule" => self.events_rule(logical_id, stack_name, properties).await,
            "AWS::Pipes::Pipe" => self.pipes_pipe(logical_id, stack_name, properties).await,
            schedule_group::RESOURCE_TYPE => {
                self.scheduler_schedule_group(logical_id, stack_name, properties)
                    .await
            }
            "AWS::Scheduler::Schedule" => {
                self.scheduler_schedule(logical_id, stack_name, properties)
                    .await
            }
            "AWS::CloudWatch::Alarm" => {
                self.monitoring_alarm(logical_id, stack_name, properties)
                    .await
            }
            "AWS::Logs::LogGroup" => self.logs_group(logical_id, stack_name, properties).await,
            log_metric_filter::RESOURCE_TYPE => {
                self.logs_metric_filter(logical_id, stack_name, properties)
                    .await
            }
            "AWS::Logs::LogStream" => self.logs_stream(logical_id, stack_name, properties).await,
            "AWS::Logs::SubscriptionFilter" => {
                self.logs_subscription(logical_id, stack_name, properties)
                    .await
            }
            "AWS::StepFunctions::StateMachine" => {
                self.stepfunctions_state_machine(logical_id, stack_name, properties)
                    .await
            }
            config_aggregation::RESOURCE_TYPE => {
                self.create_config_aggregation_authorization(logical_id, properties)
                    .await
            }
            CONFIG_RECORDER | CONFIG_CHANNEL => {
                self.put_config_recording_resource(
                    logical_id,
                    ConfigRecordingKind::parse(resource_type)?,
                    properties,
                    config_recording::Put::Create { stack: stack_name },
                )
                .await
            }
            iam_policy::RESOURCE_TYPE => self.iam_policy(logical_id, properties).await,
            managed_policy::RESOURCE_TYPE => {
                self.managed_policy(logical_id, stack_name, properties)
                    .await
            }
            "AWS::IAM::Role" => self.iam_role(logical_id, stack_name, properties).await,
            "AWS::Lambda::Function" => {
                self.lambda_function(logical_id, stack_name, properties)
                    .await
            }
            "AWS::Lambda::Version" => self.lambda_version(properties).await,
            "AWS::Lambda::Permission" => self.lambda_permission(logical_id, properties).await,
            "AWS::Lambda::LayerVersion" => self.lambda_layer_version(logical_id, properties).await,
            "AWS::Lambda::LayerVersionPermission" => {
                self.lambda_layer_permission(logical_id, properties).await
            }
            "AWS::Lambda::EventInvokeConfig" => {
                self.event_invoke_config(logical_id, properties, false)
                    .await
            }
            "AWS::Lambda::EventSourceMapping" => {
                self.lambda_event_source_mapping(logical_id, properties)
                    .await
            }
            "AWS::EC2::VPC" => self.ec2_vpc(logical_id, properties).await,
            dhcp::OPTIONS => self.create_dhcp_options(logical_id, properties).await,
            dhcp::ASSOCIATION => {
                self.create_dhcp_association(logical_id, properties, None)
                    .await
            }
            "AWS::EC2::Subnet" => self.ec2_subnet(logical_id, properties).await,
            "AWS::EC2::SecurityGroup" => {
                self.ec2_security_group(logical_id, stack_name, properties)
                    .await
            }
            "AWS::EC2::RouteTable" => self.ec2_route_table(logical_id, properties).await,
            "AWS::EC2::SubnetRouteTableAssociation" => {
                self.ec2_route_association(logical_id, properties).await
            }
            "AWS::EC2::VPCEndpoint" => self.ec2_vpc_endpoint(logical_id, properties).await,
            "AWS::EC2::EIP" => self.ec2_eip(logical_id, properties).await,
            "AWS::EC2::NatGateway" => self.ec2_nat_gateway(logical_id, properties).await,
            "AWS::EC2::InternetGateway" => self.ec2_internet_gateway(logical_id, properties).await,
            "AWS::EC2::VPCGatewayAttachment" => {
                self.ec2_gateway_attachment(logical_id, properties).await
            }
            "AWS::EC2::Route" => self.ec2_route(logical_id, properties).await,
            "AWS::ApiGateway::RestApi" => self.apigateway_rest_api(logical_id, properties).await,
            "AWS::ApiGateway::Authorizer" => {
                self.apigateway_authorizer(logical_id, properties).await
            }
            "AWS::ApiGateway::Resource" => self.apigateway_resource(logical_id, properties).await,
            "AWS::ApiGateway::Method" => self.apigateway_method(logical_id, properties).await,
            "AWS::ApiGateway::Deployment" => {
                self.apigateway_deployment(logical_id, properties).await
            }
            "AWS::ApiGatewayV2::Api" => self.apigateway_v2_api(logical_id, properties).await,
            "AWS::ApiGatewayV2::Authorizer" => {
                self.apigateway_v2_authorizer(logical_id, properties).await
            }
            "AWS::ApiGatewayV2::Integration" => {
                self.apigateway_v2_integration(logical_id, properties).await
            }
            "AWS::ApiGatewayV2::Route" => self.apigateway_v2_route(logical_id, properties).await,
            "AWS::ApiGatewayV2::Stage" => self.apigateway_v2_stage(logical_id, properties).await,
            amplify::APP => {
                self.create_amplify(logical_id, amplify::Resource::App, properties)
                    .await
            }
            amplify::BRANCH => {
                self.create_amplify(logical_id, amplify::Resource::Branch, properties)
                    .await
            }
            amplifygen3::APP => {
                self.create_amplifygen3(logical_id, amplifygen3::Resource::App, properties)
                    .await
            }
            amplifygen3::ENVIRONMENT => {
                self.create_amplifygen3(logical_id, amplifygen3::Resource::Environment, properties)
                    .await
            }
            other => Err(CfnError::ResourceFailed(format!(
                "resource type {other} is not supported"
            ))),
        }
    }

    /// Apply mutable properties to an existing resource and return its current resolution.
    /// `replacement` governs physical-resource identity changes; resource types without
    /// replacement semantics ignore it.
    pub async fn update(
        &self,
        logical_id: &str,
        resource_type: &str,
        current: &ResolvedResource,
        previous_properties: &Value,
        properties: &Value,
        replacement: Replacement,
    ) -> Result<ResolvedResource, CfnError> {
        if previous_properties == properties {
            return Ok(current.clone());
        }
        if let Some(replaced) = self
            .replace_if_required(
                logical_id,
                resource_type,
                current,
                previous_properties,
                properties,
                replacement,
            )
            .await
        {
            return replaced;
        }
        match resource_type {
            amplify::APP => {
                self.update_amplify(
                    logical_id,
                    amplify::Resource::App,
                    current,
                    previous_properties,
                    properties,
                    replacement,
                )
                .await
            }
            amplify::BRANCH => {
                self.update_amplify(
                    logical_id,
                    amplify::Resource::Branch,
                    current,
                    previous_properties,
                    properties,
                    replacement,
                )
                .await
            }
            amplifygen3::APP => {
                self.update_amplifygen3(
                    logical_id,
                    amplifygen3::Resource::App,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            amplifygen3::ENVIRONMENT => {
                self.update_amplifygen3(
                    logical_id,
                    amplifygen3::Resource::Environment,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            kind if is_custom_resource(kind) => {
                self.custom_resource(
                    logical_id,
                    kind,
                    properties,
                    Some(current),
                    Some(previous_properties),
                )
                .await
            }
            "AWS::EC2::SecurityGroupIngress" | "AWS::EC2::SecurityGroupEgress" => {
                Err(CfnError::ResourceFailed(format!(
                    "{resource_type} {logical_id} rule replacement is unsupported"
                )))
            }
            ecs_alb::ASSOCIATION
            | "AWS::ECS::Cluster"
            | "AWS::ECS::TaskDefinition"
            | "AWS::ECS::Service"
            | "AWS::ElasticLoadBalancingV2::LoadBalancer"
            | "AWS::ElasticLoadBalancingV2::TargetGroup"
            | "AWS::ElasticLoadBalancingV2::Listener" => {
                self.update_ecs_alb(
                    logical_id,
                    resource_type,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::Route53::HostedZone" => {
                self.update_custom_domain_resource(
                    logical_id,
                    resource_type,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::ApiGateway::DomainName" => {
                self.update_custom_domain_resource(
                    logical_id,
                    resource_type,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::ApiGateway::BasePathMapping" => {
                self.update_custom_domain_resource(
                    logical_id,
                    resource_type,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::ApiGatewayV2::DomainName" => {
                self.update_custom_domain_resource(
                    logical_id,
                    resource_type,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::ApiGatewayV2::ApiMapping" => {
                self.update_custom_domain_resource(
                    logical_id,
                    resource_type,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::EC2::EIP"
            | "AWS::EC2::NatGateway"
            | "AWS::EC2::InternetGateway"
            | "AWS::EC2::VPCGatewayAttachment"
            | "AWS::EC2::Route" => {
                self.update_ec2_network(
                    logical_id,
                    resource_type,
                    current,
                    previous_properties,
                    properties,
                    replacement,
                )
                .await
            }

            "AWS::Route53::HealthCheck" => {
                validate_route53_health_check(logical_id, previous_properties)?;
                validate_route53_health_check(logical_id, properties)?;
                if previous_properties != properties {
                    return Err(CfnError::ResourceFailed(format!(
                        "AWS::Route53::HealthCheck configuration cannot be changed for {logical_id}"
                    )));
                }
                Ok(current.clone())
            }
            "AWS::Route53::RecordSet" => {
                self.update_route53_record_set(
                    logical_id,
                    current,
                    previous_properties,
                    properties,
                    replacement,
                )
                .await
            }
            "AWS::S3::Bucket" => {
                self.update_s3_bucket(
                    logical_id,
                    current,
                    previous_properties,
                    properties,
                    replacement,
                )
                .await
            }
            "AWS::Kinesis::Stream" => {
                self.update_kinesis_stream(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::KinesisFirehose::DeliveryStream" => {
                self.update_firehose_stream(
                    logical_id,
                    current,
                    previous_properties,
                    properties,
                    replacement,
                )
                .await
            }
            "AWS::DynamoDB::Table" => {
                self.update_dynamodb_table(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::DynamoDB::GlobalTable" => {
                self.update_dynamodb_global_table(
                    logical_id,
                    current,
                    previous_properties,
                    properties,
                    replacement,
                )
                .await
            }
            "AWS::Glue::Database" => {
                self.update_glue_database(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::Glue::Table" => {
                self.update_glue_table(logical_id, current, previous_properties, properties)
                    .await
            }
            secret::RESOURCE_TYPE => {
                self.update_secret(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::SSM::Parameter" => {
                self.update_ssm_parameter(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::Athena::WorkGroup" => {
                self.update_athena_workgroup(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::KMS::Key" => {
                self.update_kms_key(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::KMS::Alias" => {
                self.update_kms_alias(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::SQS::QueuePolicy" => {
                self.update_sqs_queue_policy(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::SQS::Queue" => {
                self.update_sqs_queue(
                    logical_id,
                    &current.ref_value,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::SES::EmailIdentity" => {
                if previous_properties.get("EmailIdentity") != properties.get("EmailIdentity") {
                    self.ses_identity(logical_id, properties).await
                } else {
                    self.update_ses_identity_tags(
                        logical_id,
                        current,
                        previous_properties,
                        properties,
                    )
                    .await
                }
            }
            "AWS::SNS::Topic" => {
                self.update_sns_topic(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::SNS::TopicPolicy" => {
                self.sns_topic_policy(logical_id, properties, Some((current, previous_properties)))
                    .await
            }
            "AWS::SNS::Subscription" => {
                self.update_sns_subscription(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::Events::Endpoint" => {
                self.global_events_endpoint(
                    logical_id,
                    &self.stack_name(),
                    properties,
                    Some(current),
                )
                .await
            }
            "AWS::S3::MultiRegionAccessPointPolicy" => {
                self.global_s3_policy(logical_id, properties).await
            }
            "AWS::Events::EventBus" => {
                self.update_events_event_bus(logical_id, current, previous_properties, properties)
                    .await
            }
            event_bus_policy::RESOURCE_TYPE => self.event_bus_policy(logical_id, properties).await,
            "AWS::Events::Rule" => {
                self.update_events_rule(
                    logical_id,
                    &current.ref_value,
                    previous_properties,
                    properties,
                )
                .await
            }
            schedule_group::RESOURCE_TYPE => {
                self.update_scheduler_schedule_group(
                    logical_id,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::Scheduler::Schedule" => {
                self.update_scheduler_schedule(
                    logical_id,
                    &current.ref_value,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::CloudWatch::Alarm" => {
                self.update_monitoring_alarm(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::Pipes::Pipe" => {
                self.update_pipes_pipe(
                    logical_id,
                    &current.ref_value,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::Logs::LogGroup" => {
                self.update_logs_group(logical_id, current, previous_properties, properties)
                    .await
            }
            log_metric_filter::RESOURCE_TYPE => {
                self.update_logs_metric_filter(logical_id, current, properties)
                    .await
            }
            "AWS::Logs::LogStream" => {
                self.update_logs_stream(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::Logs::SubscriptionFilter" => {
                self.update_logs_subscription(logical_id, current, properties)
                    .await
            }
            "AWS::StepFunctions::StateMachine" => {
                self.update_stepfunctions_state_machine(
                    logical_id,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            managed_policy::RESOURCE_TYPE => {
                self.update_managed_policy(logical_id, current, previous_properties, properties)
                    .await
            }
            config_aggregation::RESOURCE_TYPE => {
                self.update_config_aggregation_authorization(
                    logical_id,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            CONFIG_RECORDER | CONFIG_CHANNEL => {
                self.put_config_recording_resource(
                    logical_id,
                    ConfigRecordingKind::parse(resource_type)?,
                    properties,
                    config_recording::Put::Update {
                        physical_id: &current.ref_value,
                    },
                )
                .await
            }
            iam_policy::RESOURCE_TYPE => {
                self.update_iam_policy(logical_id, previous_properties, properties, current)
                    .await
            }
            dhcp::OPTIONS => {
                self.update_dhcp_tags(logical_id, current, previous_properties, properties)
                    .await
            }
            "AWS::IAM::Role" => {
                self.update_iam_role(
                    logical_id,
                    &current.ref_value,
                    previous_properties,
                    properties,
                )
                .await?;
                Ok(current.clone())
            }
            "AWS::Lambda::Function" => {
                self.update_lambda_function(
                    logical_id,
                    &current.ref_value,
                    previous_properties,
                    properties,
                )
                .await?;
                Ok(current.clone())
            }
            "AWS::Lambda::EventInvokeConfig" => {
                self.update_event_invoke_config(
                    logical_id,
                    current,
                    previous_properties,
                    properties,
                    replacement,
                )
                .await
            }
            "AWS::Lambda::Version" => self.lambda_version(properties).await,
            "AWS::Lambda::LayerVersion" | "AWS::Lambda::LayerVersionPermission" => {
                Ok(current.clone())
            }
            "AWS::Lambda::Permission" => {
                ensure_only_supported_changes(
                    logical_id,
                    resource_type,
                    previous_properties,
                    properties,
                    &[
                        "FunctionName",
                        "Action",
                        "Principal",
                        "SourceArn",
                        "SourceAccount",
                        "EventSourceToken",
                        "FunctionUrlAuthType",
                        "PrincipalOrgID",
                    ],
                )?;
                self.delete_lambda_permission(&current.ref_value).await?;
                self.lambda_permission(logical_id, properties).await
            }
            "AWS::Lambda::EventSourceMapping" => {
                self.update_lambda_event_source_mapping(
                    logical_id,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::ApiGateway::Authorizer" => {
                self.update_apigateway_authorizer(
                    logical_id,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::ApiGateway::RestApi" => {
                self.update_apigateway_rest_api(
                    logical_id,
                    &current.ref_value,
                    previous_properties,
                    properties,
                )
                .await?;
                Ok(current.clone())
            }
            "AWS::ApiGateway::Resource" => {
                ensure_only_supported_changes(
                    logical_id,
                    resource_type,
                    previous_properties,
                    properties,
                    &["RestApiId", "ParentId", "PathPart"],
                )?;
                self.delete_apigateway_resource(&current.ref_value, previous_properties)
                    .await?;
                self.apigateway_resource(logical_id, properties).await
            }
            "AWS::ApiGateway::Method" => {
                ensure_only_supported_changes(
                    logical_id,
                    resource_type,
                    previous_properties,
                    properties,
                    &[
                        "RestApiId",
                        "ResourceId",
                        "HttpMethod",
                        "AuthorizationType",
                        "AuthorizerId",
                        "ApiKeyRequired",
                        "RequestParameters",
                        "RequestModels",
                        "RequestValidatorId",
                        "Integration",
                        "MethodResponses",
                    ],
                )?;
                let previous_id = apigateway_method_id(previous_properties);
                let next_id = apigateway_method_id(properties);
                if previous_id != next_id {
                    self.delete_apigateway_method(&current.ref_value).await?;
                }
                self.apigateway_method(logical_id, properties).await
            }
            "AWS::ApiGateway::Deployment" => {
                ensure_only_supported_changes(
                    logical_id,
                    resource_type,
                    previous_properties,
                    properties,
                    &["RestApiId", "StageName", "StageDescription", "Description"],
                )?;
                self.delete_apigateway_deployment(&current.ref_value, previous_properties)
                    .await?;
                self.apigateway_deployment(logical_id, properties).await
            }
            "AWS::ApiGatewayV2::Api" => {
                let response = self
                    .update_apigateway_v2_api(
                        logical_id,
                        &current.ref_value,
                        previous_properties,
                        properties,
                    )
                    .await?;
                let mut updated = current.clone();
                updated.attributes.insert(
                    "ApiEndpoint".into(),
                    required_response_string(&response, "apiEndpoint", logical_id)?,
                );
                Ok(updated)
            }
            "AWS::ApiGatewayV2::Authorizer" => {
                self.update_apigateway_v2_authorizer(
                    logical_id,
                    current,
                    previous_properties,
                    properties,
                )
                .await
            }
            "AWS::ApiGatewayV2::Integration" => {
                ensure_only_supported_changes(
                    logical_id,
                    resource_type,
                    previous_properties,
                    properties,
                    &[
                        "ApiId",
                        "IntegrationType",
                        "IntegrationUri",
                        "IntegrationMethod",
                        "IntegrationSubtype",
                        "PayloadFormatVersion",
                        "TimeoutInMillis",
                        "RequestParameters",
                    ],
                )?;
                if api_id(previous_properties, "ApiId") != api_id(properties, "ApiId") {
                    self.delete_apigateway_v2_integration(&current.ref_value, previous_properties)
                        .await?;
                    self.apigateway_v2_integration(logical_id, properties).await
                } else {
                    self.update_apigateway_v2_integration(
                        logical_id,
                        &current.ref_value,
                        previous_properties,
                        properties,
                    )
                    .await?;
                    Ok(current.clone())
                }
            }
            "AWS::ApiGatewayV2::Route" => {
                ensure_only_supported_changes(
                    logical_id,
                    resource_type,
                    previous_properties,
                    properties,
                    &[
                        "ApiId",
                        "RouteKey",
                        "Target",
                        "AuthorizationType",
                        "AuthorizerId",
                        "AuthorizationScopes",
                        "ApiKeyRequired",
                    ],
                )?;
                if api_id(previous_properties, "ApiId") != api_id(properties, "ApiId") {
                    self.delete_apigateway_v2_route(&current.ref_value, previous_properties)
                        .await?;
                    self.apigateway_v2_route(logical_id, properties).await
                } else {
                    self.update_apigateway_v2_route(
                        logical_id,
                        &current.ref_value,
                        previous_properties,
                        properties,
                    )
                    .await?;
                    Ok(current.clone())
                }
            }
            "AWS::ApiGatewayV2::Stage" => {
                ensure_only_supported_changes(
                    logical_id,
                    resource_type,
                    previous_properties,
                    properties,
                    &[
                        "ApiId",
                        "StageName",
                        "AutoDeploy",
                        "DeploymentId",
                        "Description",
                        "StageVariables",
                        "DefaultRouteSettings",
                        "AccessLogSettings",
                    ],
                )?;
                let previous_api = api_id(previous_properties, "ApiId");
                let next_api = api_id(properties, "ApiId");
                let previous_name = api_id(previous_properties, "StageName");
                let next_name = api_id(properties, "StageName");
                if previous_api != next_api || previous_name != next_name {
                    self.delete_apigateway_v2_stage(&current.ref_value, previous_properties)
                        .await?;
                    self.apigateway_v2_stage(logical_id, properties).await
                } else {
                    self.update_apigateway_v2_stage(
                        logical_id,
                        &current.ref_value,
                        previous_properties,
                        properties,
                    )
                    .await?;
                    Ok(current.clone())
                }
            }
            _ => Err(CfnError::ResourceFailed(format!(
                "updates for {resource_type} resource {logical_id} are not supported"
            ))),
        }
    }

    /// Tear down one provisioned resource, propagating backend failures to the caller.
    pub async fn deprovision(
        &self,
        resource_type: &str,
        physical_id: &str,
        properties: &Value,
    ) -> Result<(), CfnError> {
        match resource_type {
            "AWS::EC2::SecurityGroupIngress" | "AWS::EC2::SecurityGroupEgress" => {
                self.ecs_sg_rule(physical_id, resource_type, properties, true)
                    .await?;
                Ok(())
            }
            ecs_alb::ASSOCIATION
            | "AWS::ECS::Cluster"
            | "AWS::ECS::TaskDefinition"
            | "AWS::ECS::Service"
            | "AWS::ElasticLoadBalancingV2::LoadBalancer"
            | "AWS::ElasticLoadBalancingV2::TargetGroup"
            | "AWS::ElasticLoadBalancingV2::Listener" => {
                self.delete_ecs_alb(resource_type, physical_id, properties)
                    .await
            }
            "AWS::Route53::HostedZone" => {
                self.delete_custom_domain_resource(resource_type, physical_id, properties)
                    .await
            }
            "AWS::ApiGateway::DomainName" => {
                self.delete_custom_domain_resource(resource_type, physical_id, properties)
                    .await
            }
            "AWS::ApiGateway::BasePathMapping" => {
                self.delete_custom_domain_resource(resource_type, physical_id, properties)
                    .await
            }
            "AWS::ApiGatewayV2::DomainName" => {
                self.delete_custom_domain_resource(resource_type, physical_id, properties)
                    .await
            }
            "AWS::ApiGatewayV2::ApiMapping" => {
                self.delete_custom_domain_resource(resource_type, physical_id, properties)
                    .await
            }
            "AWS::EC2::EIP" => self.delete_ec2_eip(physical_id).await,
            "AWS::EC2::NatGateway" => {
                self.delete_ec2("DeleteNatGateway", "NatGatewayId", physical_id)
                    .await
            }
            "AWS::EC2::InternetGateway" => {
                self.delete_ec2("DeleteInternetGateway", "InternetGatewayId", physical_id)
                    .await
            }
            "AWS::EC2::VPCGatewayAttachment" => {
                self.delete_ec2_gateway_attachment(properties).await
            }
            "AWS::EC2::Route" => self.delete_ec2_route(properties).await,

            "AWS::Route53::HealthCheck" => self.delete_route53_health_check(physical_id).await,
            "AWS::Route53::RecordSet" => {
                self.change_route53_record_set(physical_id, properties, "DELETE")
                    .await
            }
            "AWS::Events::Endpoint" => self.delete_global_events_endpoint(physical_id).await,
            "AWS::S3::MultiRegionAccessPoint" => self.delete_global_s3_endpoint(physical_id).await,
            "AWS::S3::MultiRegionAccessPointPolicy" => {
                self.delete_global_s3_policy(physical_id).await
            }
            "AWS::S3::Bucket" => self.delete_bucket(physical_id).await,
            "AWS::S3::BucketPolicy" => self.delete_bucket_policy(physical_id).await,
            "AWS::Kinesis::Stream" => self.delete_kinesis_stream(physical_id).await,
            "AWS::KinesisFirehose::DeliveryStream" => {
                self.delete_firehose_stream(physical_id).await
            }
            "AWS::SQS::Queue" => self.delete_sqs_queue(physical_id).await,
            "AWS::SQS::QueuePolicy" => self.delete_sqs_queue_policy(properties).await,
            "AWS::SNS::TopicPolicy" => self.delete_sns_topic_policy(properties).await,
            "AWS::DynamoDB::Table" => self.delete_dynamodb_table(physical_id).await,
            "AWS::DynamoDB::GlobalTable" => {
                self.delete_dynamodb_global_table(physical_id, properties)
                    .await
            }
            "AWS::Glue::Database" => self.delete_glue_database(physical_id, properties).await,
            "AWS::Glue::Table" => self.delete_glue_table(physical_id, properties).await,
            secret::RESOURCE_TYPE => self.delete_secret(physical_id).await,
            "AWS::SSM::Parameter" => self.delete_ssm_parameter(physical_id).await,
            "AWS::Athena::WorkGroup" => self.delete_athena_workgroup(physical_id, properties).await,
            "AWS::KMS::Key" => self.delete_kms_key(physical_id, properties).await,
            "AWS::KMS::Alias" => self.delete_kms_alias(physical_id).await,
            "AWS::SES::EmailIdentity" => self.delete_ses_identity(physical_id).await,
            "AWS::SNS::Topic" => self.delete_sns_topic(physical_id).await,
            "AWS::SNS::Subscription" => self.delete_sns_subscription(physical_id).await,
            "AWS::Events::EventBus" => self.delete_events_event_bus(physical_id).await,
            event_bus_policy::RESOURCE_TYPE => self.delete_event_bus_policy(physical_id).await,
            "AWS::Events::Rule" => self.delete_events_rule(physical_id, properties).await,
            "AWS::Pipes::Pipe" => self.delete_pipes_pipe(physical_id).await,
            schedule_group::RESOURCE_TYPE => {
                self.delete_scheduler_schedule_group(physical_id).await
            }
            "AWS::Scheduler::Schedule" => {
                self.delete_scheduler_schedule(physical_id, properties)
                    .await
            }
            "AWS::CloudWatch::Alarm" => self.delete_monitoring_alarm(physical_id).await,
            "AWS::Logs::LogGroup" => self.delete_logs_group(physical_id).await,
            log_metric_filter::RESOURCE_TYPE => {
                self.delete_logs_metric_filter(physical_id, properties)
                    .await
            }
            "AWS::Logs::LogStream" => {
                self.delete_logs_stream(logs_stream_group(properties)?, physical_id)
                    .await
            }
            "AWS::Logs::SubscriptionFilter" => {
                self.delete_logs_subscription(physical_id, properties).await
            }
            "AWS::StepFunctions::StateMachine" => {
                self.delete_stepfunctions_state_machine(physical_id).await
            }
            config_aggregation::RESOURCE_TYPE => {
                self.delete_config_aggregation_authorization(physical_id, properties)
                    .await
            }
            CONFIG_RECORDER | CONFIG_CHANNEL => {
                self.delete_config_recording_resource(
                    ConfigRecordingKind::parse(resource_type)?,
                    physical_id,
                )
                .await
            }
            iam_policy::RESOURCE_TYPE => self.delete_iam_policy(physical_id, properties).await,
            managed_policy::RESOURCE_TYPE => {
                self.delete_managed_policy(physical_id, properties).await
            }
            "AWS::IAM::Role" => self.delete_role(physical_id, properties).await,
            "AWS::Lambda::Function" => self.delete_function(physical_id).await,
            // The physical id is only the published-version ARN and the current Lambda backend
            // has no viable version-delete API. Treat teardown as explicitly synthetic.
            "AWS::Lambda::Version" => Ok(()),
            "AWS::Lambda::LayerVersion" => self.delete_lambda_layer_version(physical_id).await,
            "AWS::Lambda::LayerVersionPermission" => {
                self.delete_lambda_layer_permission(physical_id).await
            }
            "AWS::Lambda::Permission" => self.delete_lambda_permission(physical_id).await,
            "AWS::Lambda::EventInvokeConfig" => self.delete_event_invoke_config(physical_id).await,
            "AWS::Lambda::EventSourceMapping" => {
                self.delete_lambda_event_source_mapping(physical_id).await
            }
            dhcp::OPTIONS => self.delete_dhcp_options(physical_id).await,
            dhcp::ASSOCIATION => self.delete_dhcp_association(properties).await,
            "AWS::EC2::VPC" => self.delete_ec2("DeleteVpc", "VpcId", physical_id).await,
            "AWS::EC2::Subnet" => {
                self.delete_ec2("DeleteSubnet", "SubnetId", physical_id)
                    .await
            }
            "AWS::EC2::SecurityGroup" => {
                self.delete_ec2("DeleteSecurityGroup", "GroupId", physical_id)
                    .await
            }
            "AWS::EC2::RouteTable" => {
                self.delete_ec2("DeleteRouteTable", "RouteTableId", physical_id)
                    .await
            }
            "AWS::EC2::SubnetRouteTableAssociation" => {
                self.delete_ec2("DisassociateRouteTable", "AssociationId", physical_id)
                    .await
            }
            "AWS::EC2::VPCEndpoint" => {
                self.delete_ec2("DeleteVpcEndpoints", "VpcEndpointId.1", physical_id)
                    .await
            }
            "AWS::ApiGateway::RestApi" => self.delete_apigateway_rest_api(physical_id).await,
            "AWS::ApiGateway::Authorizer" => {
                self.delete_apigateway_authorizer(physical_id, properties)
                    .await
            }
            "AWS::ApiGateway::Resource" => {
                self.delete_apigateway_resource(physical_id, properties)
                    .await
            }
            "AWS::ApiGateway::Method" => self.delete_apigateway_method(physical_id).await,
            "AWS::ApiGateway::Deployment" => {
                self.delete_apigateway_deployment(physical_id, properties)
                    .await
            }
            "AWS::ApiGatewayV2::Api" => self.delete_apigateway_v2_api(physical_id).await,
            "AWS::ApiGatewayV2::Authorizer" => {
                self.delete_apigateway_v2_authorizer(physical_id, properties)
                    .await
            }
            "AWS::ApiGatewayV2::Integration" => {
                self.delete_apigateway_v2_integration(physical_id, properties)
                    .await
            }
            "AWS::ApiGatewayV2::Route" => {
                self.delete_apigateway_v2_route(physical_id, properties)
                    .await
            }
            "AWS::ApiGatewayV2::Stage" => {
                self.delete_apigateway_v2_stage(physical_id, properties)
                    .await
            }
            amplify::APP => {
                self.delete_amplify(amplify::Resource::App, physical_id)
                    .await
            }
            amplify::BRANCH => {
                self.delete_amplify(amplify::Resource::Branch, physical_id)
                    .await
            }
            amplifygen3::APP => {
                self.delete_amplifygen3(amplifygen3::Resource::App, physical_id)
                    .await
            }
            amplifygen3::ENVIRONMENT => {
                self.delete_amplifygen3(amplifygen3::Resource::Environment, physical_id)
                    .await
            }
            other => Err(CfnError::ResourceFailed(format!(
                "resource type {other} is not supported"
            ))),
        }
    }

    async fn route53_health_check(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let arn = validate_route53_health_check(logical_id, props)?;
        let xml = format!("<CreateHealthCheckRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><CallerReference>{}</CallerReference><HealthCheckConfig><Type>RECOVERY_CONTROL</Type><RoutingControlArn>{}</RoutingControlArn></HealthCheckConfig></CreateHealthCheckRequest>",
            uuid::Uuid::new_v4(), xml_escape(arn));
        let response = self
            .call_route53(Method::POST, "/2013-04-01/healthcheck", xml, logical_id)
            .await?;
        let id = route53_xml_id(&response, logical_id)?;
        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert("HealthCheckId".into(), id.clone());
        Ok(ResolvedResource {
            ref_value: id,
            attributes,
        })
    }

    async fn delete_route53_health_check(&self, id: &str) -> Result<(), CfnError> {
        self.delete_call("route53", &format!("/2013-04-01/healthcheck/{id}"), id)
            .await
    }

    async fn route53_record_set(
        &self,
        logical_id: &str,
        props: &Value,
        action: &str,
    ) -> Result<ResolvedResource, CfnError> {
        self.change_route53_record_set(logical_id, props, action)
            .await?;
        let name = required_property(props, "Name", logical_id)?;
        Ok(ResolvedResource {
            ref_value: format!("{}.", name.trim_end_matches('.')),
            attributes: Default::default(),
        })
    }

    async fn change_route53_record_set(
        &self,
        logical_id: &str,
        props: &Value,
        action: &str,
    ) -> Result<(), CfnError> {
        let zone = required_property(props, "HostedZoneId", logical_id)?;
        let zone = zone.strip_prefix("/hostedzone/").unwrap_or(&zone);
        if !zone.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(CfnError::Validation(format!(
                "{logical_id} has invalid HostedZoneId"
            )));
        }
        let record = route53_record_xml(logical_id, props)?;
        let xml = format!("<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>{action}</Action>{record}</Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>");
        self.call_route53(
            Method::POST,
            &format!("/2013-04-01/hostedzone/{zone}/rrset"),
            xml,
            logical_id,
        )
        .await?;
        Ok(())
    }

    async fn update_route53_record_set(
        &self,
        logical_id: &str,
        _current: &ResolvedResource,
        previous: &Value,
        next: &Value,
        replacement: Replacement,
    ) -> Result<ResolvedResource, CfnError> {
        route53_record_xml(logical_id, previous)?;
        route53_record_xml(logical_id, next)?;
        let same_identity = ["HostedZoneId", "Name", "Type", "SetIdentifier"]
            .iter()
            .all(|key| previous.get(*key) == next.get(*key));
        if same_identity {
            return self.route53_record_set(logical_id, next, "UPSERT").await;
        }
        if matches!(replacement, Replacement::Update(ResourcePolicy::Retain)) {
            return self.route53_record_set(logical_id, next, "CREATE").await;
        }
        self.change_route53_record_set(logical_id, previous, "DELETE")
            .await?;
        let action = if matches!(replacement, Replacement::Rollback) {
            "UPSERT"
        } else {
            "CREATE"
        };
        match self.route53_record_set(logical_id, next, action).await {
            Ok(new) => Ok(new),
            Err(primary) => match self
                .change_route53_record_set(logical_id, previous, "UPSERT")
                .await
            {
                Ok(()) => Err(primary),
                Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
            },
        }
    }

    async fn call_route53(
        &self,
        method: Method,
        path: &str,
        xml: String,
        logical_id: &str,
    ) -> Result<Bytes, CfnError> {
        let (status, response) = self
            .call("route53", method, path, HeaderMap::new(), Bytes::from(xml))
            .await?;
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "Route53 provisioning for {logical_id} failed ({status}): {}",
                String::from_utf8_lossy(&response)
            )));
        }
        Ok(response)
    }

    // --- resource types -------------------------------------------------------------------

    async fn glue_database(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_glue_database_properties(logical_id, props)?;
        let name = glue_input_name(logical_id, props, "DatabaseInput", "AWS::Glue::Database")?;
        self.call_aws_json_11(
            "glue",
            "AWSGlue.CreateDatabase",
            json!({
                "CatalogId": props["CatalogId"],
                "DatabaseInput": props["DatabaseInput"],
            }),
            logical_id,
        )
        .await?;
        Ok(ResolvedResource {
            ref_value: name.to_string(),
            attributes: Default::default(),
        })
    }

    async fn update_glue_database(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_glue_database_properties(logical_id, previous)?;
        validate_glue_database_properties(logical_id, props)?;
        let previous_name =
            glue_input_name(logical_id, previous, "DatabaseInput", "AWS::Glue::Database")?;
        let next_name = glue_input_name(logical_id, props, "DatabaseInput", "AWS::Glue::Database")?;
        if previous.get("CatalogId") != props.get("CatalogId")
            || previous_name != next_name
            || next_name != current.ref_value
        {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::Glue::Database catalog and name require replacement for {logical_id}"
            )));
        }
        if previous.get("DatabaseInput") != props.get("DatabaseInput") {
            self.call_aws_json_11(
                "glue",
                "AWSGlue.UpdateDatabase",
                json!({
                    "CatalogId": props["CatalogId"],
                    "Name": current.ref_value,
                    "DatabaseInput": props["DatabaseInput"],
                }),
                logical_id,
            )
            .await?;
        }
        Ok(current.clone())
    }

    async fn glue_table(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_glue_table_properties(logical_id, props)?;
        let name = glue_table_name(logical_id, props)?;
        let mut input = serde_json::Map::new();
        for property in ["CatalogId", "DatabaseName", "Name", "TableInput"] {
            if let Some(value) = props.get(property) {
                input.insert(property.to_owned(), value.clone());
            }
        }
        if let Some(open) = props.get("OpenTableFormatInput") {
            let mut open = open.clone();
            if let Some(iceberg) = open.get_mut("IcebergInput").and_then(Value::as_object_mut) {
                // CloudFormation names this member differently from Glue CreateTable.
                if let Some(table) = iceberg.remove("IcebergTableInput") {
                    iceberg.insert("CreateIcebergTableInput".into(), table);
                }
            }
            input.insert("OpenTableFormatInput".into(), open);
        }
        self.call_aws_json_11(
            "glue",
            "AWSGlue.CreateTable",
            Value::Object(input),
            logical_id,
        )
        .await?;
        Ok(ResolvedResource {
            ref_value: name.to_string(),
            attributes: Default::default(),
        })
    }

    async fn update_glue_table(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_glue_table_properties(logical_id, previous)?;
        validate_glue_table_properties(logical_id, props)?;
        let previous_name = glue_table_name(logical_id, previous)?;
        let next_name = glue_table_name(logical_id, props)?;
        if previous.get("CatalogId") != props.get("CatalogId")
            || previous.get("DatabaseName") != props.get("DatabaseName")
            || previous_name != next_name
            || next_name != current.ref_value
        {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::Glue::Table catalog, database, and name require replacement for {logical_id}"
            )));
        }
        if previous.get("OpenTableFormatInput") != props.get("OpenTableFormatInput")
            || ((previous.get("OpenTableFormatInput").is_some()
                || props.get("OpenTableFormatInput").is_some())
                && previous.get("TableInput") != props.get("TableInput"))
        {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::Glue::Table Iceberg metadata updates are not implemented for {logical_id}"
            )));
        }
        if previous.get("TableInput") != props.get("TableInput") {
            self.call_aws_json_11(
                "glue",
                "AWSGlue.UpdateTable",
                json!({
                    "CatalogId": props["CatalogId"],
                    "DatabaseName": props["DatabaseName"],
                    "TableInput": props["TableInput"],
                }),
                logical_id,
            )
            .await?;
        }
        Ok(current.clone())
    }

    async fn kms_key(&self, logical_id: &str, props: &Value) -> Result<ResolvedResource, CfnError> {
        validate_kms_key_properties(logical_id, props)?;
        let mut body = serde_json::Map::new();
        for property in [
            "Description",
            "KeySpec",
            "KeyUsage",
            "Origin",
            "MultiRegion",
        ] {
            if let Some(value) = props.get(property) {
                body.insert(property.to_string(), value.clone());
            }
        }
        if let Some(policy) = props.get("KeyPolicy") {
            body.insert("Policy".into(), Value::String(policy.to_string()));
        }
        if props.get("Tags").is_some() {
            body.insert("Tags".into(), kms_tags(logical_id, props)?);
        }
        let response = self
            .call_aws_json_11(
                "kms",
                "TrentService.CreateKey",
                Value::Object(body),
                logical_id,
            )
            .await?;
        let metadata = response.get("KeyMetadata").ok_or_else(|| {
            CfnError::ResourceFailed(format!(
                "KMS CreateKey for {logical_id} returned no KeyMetadata"
            ))
        })?;
        let key_id = required_response_string(metadata, "KeyId", logical_id)?;
        let arn = required_response_string(metadata, "Arn", logical_id)?;
        if props.get("EnableKeyRotation").and_then(Value::as_bool) == Some(true) {
            if let Err(primary) = self
                .set_kms_rotation(
                    logical_id,
                    &key_id,
                    true,
                    props
                        .get("RotationPeriodInDays")
                        .and_then(Value::as_u64)
                        .unwrap_or(365),
                )
                .await
            {
                return match self.delete_kms_key(&key_id, props).await {
                    Ok(()) => Err(primary),
                    Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
                };
            }
        }
        Ok(ResolvedResource {
            ref_value: key_id.clone(),
            attributes: std::collections::BTreeMap::from([
                ("Arn".into(), arn),
                ("KeyId".into(), key_id),
            ]),
        })
    }

    async fn update_kms_key(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_kms_key_properties(logical_id, previous)?;
        validate_kms_key_properties(logical_id, props)?;
        ensure_only_supported_changes(
            logical_id,
            "AWS::KMS::Key",
            previous,
            props,
            &[
                "PendingWindowInDays",
                "Tags",
                "EnableKeyRotation",
                "RotationPeriodInDays",
            ],
        )?;
        let changed_rotation = ["EnableKeyRotation", "RotationPeriodInDays"]
            .iter()
            .any(|key| previous.get(*key) != props.get(*key));
        let rotation_snapshot = if changed_rotation {
            let snapshot = self
                .call_aws_json_11(
                    "kms",
                    "TrentService.GetKeyRotationStatus",
                    json!({"KeyId":current.ref_value}),
                    logical_id,
                )
                .await?;
            let enabled = snapshot
                .get("KeyRotationEnabled")
                .and_then(Value::as_bool)
                .ok_or_else(|| {
                    CfnError::ResourceFailed(format!(
                        "KMS GetKeyRotationStatus for {logical_id} returned invalid status"
                    ))
                })?;
            let period = snapshot
                .get("RotationPeriodInDays")
                .and_then(Value::as_u64)
                .unwrap_or(365);
            self.set_kms_rotation(
                logical_id,
                &current.ref_value,
                props
                    .get("EnableKeyRotation")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                props
                    .get("RotationPeriodInDays")
                    .and_then(Value::as_u64)
                    .unwrap_or(365),
            )
            .await?;
            Some((enabled, period))
        } else {
            None
        };
        let tags_result: Result<(), CfnError> = async {
            if previous.get("Tags") != props.get("Tags") {
                let previous_tags = kms_tags(logical_id, previous)?;
                let desired_tags = kms_tags(logical_id, props)?;
                let desired = desired_tags
                    .as_array()
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>();
                let old = previous_tags
                    .as_array()
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>();
                let removed: Vec<_> = old
                    .iter()
                    .filter(|tag| !desired.iter().any(|new| new["TagKey"] == tag["TagKey"]))
                    .map(|tag| tag["TagKey"].clone())
                    .collect();
                let snapshot = self
                    .call_aws_json_11(
                        "kms",
                        "TrentService.ListResourceTags",
                        json!({"KeyId":current.ref_value}),
                        logical_id,
                    )
                    .await?;
                let actual = snapshot
                    .get("Tags")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        CfnError::ResourceFailed(format!(
                            "KMS ListResourceTags for {logical_id} returned no Tags"
                        ))
                    })?;
                let changed: Vec<_> = desired
                    .into_iter()
                    .filter(|tag| !actual.iter().any(|current| current == *tag))
                    .cloned()
                    .collect();
                let restore: Vec<_> = actual
                    .iter()
                    .filter(|tag| removed.contains(&tag["TagKey"]))
                    .cloned()
                    .collect();
                if !removed.is_empty() {
                    self.call_aws_json_11(
                        "kms",
                        "TrentService.UntagResource",
                        json!({"KeyId":current.ref_value,"TagKeys":removed}),
                        logical_id,
                    )
                    .await?;
                }
                if !changed.is_empty() {
                    if let Err(primary) = self
                        .call_aws_json_11(
                            "kms",
                            "TrentService.TagResource",
                            json!({"KeyId":current.ref_value,"Tags":changed}),
                            logical_id,
                        )
                        .await
                    {
                        if !restore.is_empty() {
                            if let Err(cleanup) = self
                                .call_aws_json_11(
                                    "kms",
                                    "TrentService.TagResource",
                                    json!({"KeyId":current.ref_value,"Tags":restore}),
                                    logical_id,
                                )
                                .await
                            {
                                return Err(with_cleanup_failure(primary, cleanup));
                            }
                        }
                        return Err(primary);
                    }
                }
            }
            Ok(())
        }
        .await;
        if let Err(primary) = tags_result {
            if let Some((enabled, period)) = rotation_snapshot {
                if let Err(cleanup) = self
                    .set_kms_rotation(logical_id, &current.ref_value, enabled, period)
                    .await
                {
                    return Err(with_cleanup_failure(primary, cleanup));
                }
            }
            return Err(primary);
        }
        Ok(current.clone())
    }

    async fn set_kms_rotation(
        &self,
        logical_id: &str,
        id: &str,
        enabled: bool,
        period: u64,
    ) -> Result<(), CfnError> {
        let body = if enabled {
            json!({"KeyId":id,"RotationPeriodInDays":period})
        } else {
            json!({"KeyId":id})
        };
        self.call_aws_json_11(
            "kms",
            if enabled {
                "TrentService.EnableKeyRotation"
            } else {
                "TrentService.DisableKeyRotation"
            },
            body,
            logical_id,
        )
        .await?;
        Ok(())
    }

    async fn kms_alias(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_kms_alias_properties(logical_id, props)?;
        let alias_name = required_property(props, "AliasName", logical_id)?;
        self.call_aws_json_11(
            "kms",
            "TrentService.CreateAlias",
            json!({
                "AliasName": alias_name,
                "TargetKeyId": props["TargetKeyId"],
            }),
            logical_id,
        )
        .await?;
        Ok(ResolvedResource {
            ref_value: alias_name,
            attributes: Default::default(),
        })
    }

    async fn update_kms_alias(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_kms_alias_properties(logical_id, previous)?;
        validate_kms_alias_properties(logical_id, props)?;
        if previous.get("AliasName") != props.get("AliasName")
            || props.get("AliasName").and_then(Value::as_str) != Some(&current.ref_value)
        {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::KMS::Alias name requires replacement for {logical_id}"
            )));
        }
        if previous.get("TargetKeyId") != props.get("TargetKeyId") {
            self.call_aws_json_11(
                "kms",
                "TrentService.UpdateAlias",
                json!({
                    "AliasName": current.ref_value,
                    "TargetKeyId": props["TargetKeyId"],
                }),
                logical_id,
            )
            .await?;
        }
        Ok(current.clone())
    }

    async fn events_event_bus(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_event_bus_properties(logical_id, props)?;
        let name = event_bus_resource_name(props, logical_id)?;
        let mut body = mapped_properties(
            props,
            &[
                ("Name", "Name"),
                ("Description", "Description"),
                ("EventSourceName", "EventSourceName"),
                ("KmsKeyIdentifier", "KmsKeyIdentifier"),
                ("DeadLetterConfig", "DeadLetterConfig"),
                ("LogConfig", "LogConfig"),
                ("Tags", "Tags"),
            ],
        );
        body["Name"] = props["Name"].clone();
        self.call_aws_json("events", "AWSEvents.CreateEventBus", body, logical_id)
            .await?;

        let configure = async {
            if let Some(policy) = props.get("Policy") {
                self.set_event_bus_policy(&name, Some(policy), logical_id)
                    .await?;
            }
            self.describe_event_bus(&name, logical_id).await
        }
        .await;
        match configure {
            Ok(resource) => Ok(resource),
            Err(primary) => match self.delete_events_event_bus(&name).await {
                Ok(()) => Err(primary),
                Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
            },
        }
    }

    async fn update_events_event_bus(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_event_bus_properties(logical_id, previous)?;
        validate_event_bus_properties(logical_id, props)?;
        if previous.get("Name") != props.get("Name")
            || previous.get("EventSourceName") != props.get("EventSourceName")
        {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::Events::EventBus name and event source require replacement for {logical_id}"
            )));
        }

        let name = &current.ref_value;
        let mut body = json!({ "Name": name });
        for property in [
            "Description",
            "KmsKeyIdentifier",
            "DeadLetterConfig",
            "LogConfig",
        ] {
            if previous.get(property) != props.get(property) {
                body[property] = props.get(property).cloned().unwrap_or_else(|| {
                    if matches!(property, "Description" | "KmsKeyIdentifier") {
                        Value::String(String::new())
                    } else {
                        Value::Null
                    }
                });
            }
        }
        if body.as_object().is_some_and(|value| value.len() > 1) {
            self.call_aws_json("events", "AWSEvents.UpdateEventBus", body, logical_id)
                .await?;
        }

        if previous.get("Policy") != props.get("Policy") {
            self.set_event_bus_policy(name, props.get("Policy"), logical_id)
                .await?;
        }
        let previous_tags = parse_cfn_tags(logical_id, "AWS::Events::EventBus", previous)?;
        let next_tags = parse_cfn_tags(logical_id, "AWS::Events::EventBus", props)?;
        let arn = current.attributes.get("Arn").ok_or_else(|| {
            CfnError::ResourceFailed(format!(
                "AWS::Events::EventBus resource {logical_id} has no Arn"
            ))
        })?;
        let additions: Vec<Value> = next_tags
            .iter()
            .filter(|(key, value)| previous_tags.get(*key) != Some(*value))
            .map(|(key, value)| json!({ "Key": key, "Value": value }))
            .collect();
        let removals: Vec<Value> = previous_tags
            .keys()
            .filter(|key| !next_tags.contains_key(*key))
            .map(|key| json!(key))
            .collect();
        if !additions.is_empty() {
            self.call_aws_json(
                "events",
                "AWSEvents.TagResource",
                json!({ "ResourceARN": arn, "Tags": additions }),
                logical_id,
            )
            .await?;
        }
        if !removals.is_empty() {
            self.call_aws_json(
                "events",
                "AWSEvents.UntagResource",
                json!({ "ResourceARN": arn, "TagKeys": removals }),
                logical_id,
            )
            .await?;
        }
        self.describe_event_bus(name, logical_id).await
    }

    async fn set_event_bus_policy(
        &self,
        name: &str,
        policy: Option<&Value>,
        logical_id: &str,
    ) -> Result<(), CfnError> {
        match policy {
            Some(policy) => self
                .call_aws_json(
                    "events",
                    "AWSEvents.PutPermission",
                    json!({ "EventBusName": name, "Policy": policy.to_string() }),
                    logical_id,
                )
                .await
                .map(|_| ()),
            None => self
                .call_aws_json(
                    "events",
                    "AWSEvents.RemovePermission",
                    json!({ "EventBusName": name, "RemoveAllPermissions": true }),
                    logical_id,
                )
                .await
                .map(|_| ()),
        }
    }

    async fn describe_event_bus(
        &self,
        name: &str,
        logical_id: &str,
    ) -> Result<ResolvedResource, CfnError> {
        let response = self
            .call_aws_json(
                "events",
                "AWSEvents.DescribeEventBus",
                json!({ "Name": name }),
                logical_id,
            )
            .await?;
        let resolved_name = required_response_string(&response, "Name", logical_id)?;
        let arn = required_response_string(&response, "Arn", logical_id)?;
        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert("Arn".into(), arn);
        attributes.insert("Name".into(), resolved_name.clone());
        Ok(ResolvedResource {
            ref_value: resolved_name,
            attributes,
        })
    }

    async fn dynamodb_table(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        self.dynamodb_table_with_replication(logical_id, stack_name, props, None)
            .await
    }

    async fn dynamodb_table_with_replication(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
        replication: Option<&Value>,
    ) -> Result<ResolvedResource, CfnError> {
        let inherited =
            replication.is_some_and(|value| value.get("GlobalTableSourceArn").is_some());
        validate_dynamodb_table_properties_inner(logical_id, props, inherited)?;
        let policy = self.dynamodb_resource_policy(logical_id, props)?;
        let table_name = match props.get("TableName") {
            Some(Value::String(name)) if !name.is_empty() => name.clone(),
            Some(_) => {
                return Err(CfnError::Validation(format!(
                    "AWS::DynamoDB::Table resource {logical_id} requires TableName to be a non-empty string when specified"
                )))
            }
            None => generate_name(stack_name, logical_id, 255),
        };

        let mut body = json!({"TableName": table_name});
        for name in ["AttributeDefinitions", "KeySchema"] {
            if let Some(value) = props.get(name) {
                body[name] = value.clone();
            }
        }
        if !inherited || props.get("BillingMode").is_some() {
            body["BillingMode"] = json!(dynamodb_billing_mode(props));
        }
        if let Some(replication) = replication.and_then(Value::as_object) {
            for (key, value) in replication {
                body[key] = value.clone();
            }
        }
        if let Some(policy) = policy {
            body["ResourcePolicy"] = json!(policy);
        }
        for name in [
            "LocalSecondaryIndexes",
            "GlobalSecondaryIndexes",
            "Tags",
            "DeletionProtectionEnabled",
        ] {
            if let Some(value) = props.get(name) {
                body[name] = value.clone();
            }
        }
        if let Some(value) = props.get("ProvisionedThroughput") {
            body["ProvisionedThroughput"] = dynamodb_throughput(logical_id, value)?;
        }
        if let Some(value) = props.get("StreamSpecification") {
            body["StreamSpecification"] = dynamodb_stream_specification(logical_id, value)?;
        }
        if let Some(value) = props.get("SSESpecification") {
            body["SSESpecification"] = dynamodb_sse_specification(logical_id, value)?;
        }

        self.call_aws_json(
            "dynamodb",
            "DynamoDB_20120810.CreateTable",
            body,
            logical_id,
        )
        .await?;

        let configure = async {
            if let Some(specification) = props.get("TimeToLiveSpecification") {
                self.call_aws_json(
                    "dynamodb",
                    "DynamoDB_20120810.UpdateTimeToLive",
                    json!({
                        "TableName": table_name,
                        "TimeToLiveSpecification": specification,
                    }),
                    logical_id,
                )
                .await?;
            }
            if let Some(specification) = props.get("PointInTimeRecoverySpecification") {
                self.call_aws_json(
                    "dynamodb",
                    "DynamoDB_20120810.UpdateContinuousBackups",
                    json!({
                        "TableName": table_name,
                        "PointInTimeRecoverySpecification": specification,
                    }),
                    logical_id,
                )
                .await?;
            }
            Ok::<(), CfnError>(())
        }
        .await;

        if let Err(primary) = configure {
            return match self.delete_dynamodb_table(&table_name).await {
                Ok(()) => Err(primary),
                Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
            };
        }

        match self.describe_dynamodb_table(&table_name, logical_id).await {
            Ok(resolution) => Ok(resolution),
            Err(primary) => match self.delete_dynamodb_table(&table_name).await {
                Ok(()) => Err(primary),
                Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
            },
        }
    }

    async fn dynamodb_global_table(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        if dynamodb_multi_account::is_multi_account(props) {
            return self
                .dynamodb_multi_account_table(logical_id, stack_name, props)
                .await;
        }
        let (table_props, replicas) = self.global_table_properties(logical_id, props)?;
        let resolved = self
            .dynamodb_table(logical_id, stack_name, &table_props)
            .await?;
        let mut created: Vec<String> = Vec::new();
        for region in replicas.iter().filter(|region| *region != &self.region) {
            if let Err(primary) = self
                .dynamodb_replica_update(logical_id, &resolved.ref_value, region, Some(props))
                .await
            {
                let mut failure = primary;
                for added in created.iter().rev() {
                    if let Err(cleanup) = self
                        .dynamodb_replica_update(logical_id, &resolved.ref_value, added, None)
                        .await
                    {
                        failure = with_cleanup_failure(failure, cleanup);
                    }
                }
                return match self.delete_dynamodb_table(&resolved.ref_value).await {
                    Ok(()) => Err(failure),
                    Err(cleanup) => Err(with_cleanup_failure(failure, cleanup)),
                };
            }
            created.push((*region).clone());
        }
        if let Err(primary) = self
            .configure_global_table_replicas(logical_id, &resolved.ref_value, None, props)
            .await
        {
            return match self
                .delete_dynamodb_global_table(&resolved.ref_value, props)
                .await
            {
                Ok(()) => Err(primary),
                Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
            };
        }
        self.describe_dynamodb_table(&resolved.ref_value, logical_id)
            .await
    }

    async fn update_dynamodb_global_table(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
        replacement: Replacement,
    ) -> Result<ResolvedResource, CfnError> {
        if dynamodb_multi_account::is_multi_account(previous)
            || dynamodb_multi_account::is_multi_account(props)
        {
            return self
                .update_dynamodb_multi_account_table(logical_id, current, previous, props)
                .await;
        }
        match self.global_table_change(logical_id, previous, props) {
            // The plan validates both templates and checks symmetric constraints before
            // any writes. A refused plan leaves no DynamoDB changes to reverse.
            Err(_) if matches!(replacement, Replacement::Rollback) => return Ok(current.clone()),
            Err(error) => return Err(error),
            Ok(GlobalTableChange::ReplicaSettings) => {}
            Ok(GlobalTableChange::AddReplica(region)) => {
                self.dynamodb_replica_update(logical_id, &current.ref_value, &region, Some(props))
                    .await?;
            }
            Ok(GlobalTableChange::RemoveReplica(region)) => {
                self.dynamodb_replica_update(logical_id, &current.ref_value, &region, None)
                    .await?;
            }
            Ok(GlobalTableChange::Stream(specification)) => {
                self.call_aws_json(
                    "dynamodb",
                    "DynamoDB_20120810.UpdateTable",
                    json!({"TableName": current.ref_value, "StreamSpecification": specification}),
                    logical_id,
                )
                .await?;
            }
        }
        self.configure_global_table_replicas(logical_id, &current.ref_value, Some(previous), props)
            .await?;
        self.update_dynamodb_ttl(logical_id, &current.ref_value, previous, props)
            .await?;
        self.describe_dynamodb_table(&current.ref_value, logical_id)
            .await
    }

    fn global_table_change(
        &self,
        logical_id: &str,
        previous: &Value,
        next: &Value,
    ) -> Result<GlobalTableChange, CfnError> {
        let (old_table, old_replicas) = self.global_table_properties(logical_id, previous)?;
        let (new_table, new_replicas) = self.global_table_properties(logical_id, next)?;
        for region in old_replicas.intersection(&new_replicas) {
            if dynamodb_replica_key(previous, region) != dynamodb_replica_key(next, region) {
                return Err(CfnError::Unsupported(format!(
                    "AWS::DynamoDB::GlobalTable {logical_id} cannot change the KMS key of an existing replica"
                )));
            }
        }
        ensure_only_supported_changes(
            logical_id,
            "AWS::DynamoDB::GlobalTable",
            &old_table,
            &new_table,
            &["StreamSpecification", "TimeToLiveSpecification"],
        )?;
        validate_dynamodb_ttl_update(logical_id, "AWS::DynamoDB::GlobalTable", previous, next)?;
        let old_stream = old_table.get("StreamSpecification");
        let new_stream = new_table.get("StreamSpecification");
        if old_stream != new_stream {
            if old_replicas.len() != 1 || new_replicas.len() != 1 {
                return Err(CfnError::Validation(format!(
                    "AWS::DynamoDB::GlobalTable {logical_id} can change StreamSpecification only in a single-Region update"
                )));
            }
            return dynamodb_stream_update_specification(logical_id, new_stream)
                .map(GlobalTableChange::Stream);
        }
        let mut removed = old_replicas.difference(&new_replicas);
        let mut added = new_replicas.difference(&old_replicas);
        match (removed.next(), added.next()) {
            (None, None) => Ok(GlobalTableChange::ReplicaSettings),
            (Some(region), None) if removed.next().is_none() => {
                Ok(GlobalTableChange::RemoveReplica(region.clone()))
            }
            (None, Some(region)) if added.next().is_none() => {
                Ok(GlobalTableChange::AddReplica(region.clone()))
            }
            _ => Err(CfnError::Validation(format!(
                "AWS::DynamoDB::GlobalTable {logical_id} supports one replica change per update"
            ))),
        }
    }

    async fn delete_dynamodb_global_table(
        &self,
        table_name: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        if dynamodb_multi_account::is_multi_account(props) {
            self.multi_account_properties("delete", props)?;
            return self.delete_dynamodb_table(table_name).await;
        }
        let replicas = self.global_table_replicas("delete", props)?;
        for region in replicas.iter().filter(|region| *region != &self.region) {
            self.dynamodb_replica_update("delete", table_name, region, None)
                .await?;
        }
        self.delete_dynamodb_table(table_name).await
    }

    async fn configure_global_table_replicas(
        &self,
        logical: &str,
        name: &str,
        previous: Option<&Value>,
        props: &Value,
    ) -> Result<(), CfnError> {
        let Some(entries) = props.get("Replicas").and_then(Value::as_array) else {
            return Err(CfnError::Internal);
        };
        for entry in entries {
            let region = required_property(entry, "Region", logical)?;
            let old = previous
                .and_then(|props| props.get("Replicas"))
                .and_then(Value::as_array)
                .and_then(|entries| {
                    entries.iter().find(|entry| {
                        entry.get("Region").and_then(Value::as_str) == Some(region.as_str())
                    })
                });
            let mut regional = self.clone();
            regional.region = region.clone();
            let empty = json!([]);
            let new_tags = entry.get("Tags").unwrap_or(&empty);
            let old_tags = old.and_then(|entry| entry.get("Tags")).unwrap_or(&empty);
            let arn = format!("arn:aws:dynamodb:{region}:{}:table/{name}", self.account);
            if old_tags != new_tags {
                let removed: Vec<_> = old_tags
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|tag| tag.get("Key").and_then(Value::as_str))
                    .filter(|key| {
                        !new_tags
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|tag| tag.get("Key").and_then(Value::as_str) == Some(*key))
                    })
                    .collect();
                if !removed.is_empty() {
                    regional
                        .call_aws_json(
                            "dynamodb",
                            "DynamoDB_20120810.UntagResource",
                            json!({"ResourceArn":arn,"TagKeys":removed}),
                            logical,
                        )
                        .await?;
                }
                if new_tags.as_array().is_some_and(|tags| !tags.is_empty()) {
                    regional
                        .call_aws_json(
                            "dynamodb",
                            "DynamoDB_20120810.TagResource",
                            json!({"ResourceArn":arn,"Tags":new_tags}),
                            logical,
                        )
                        .await?;
                }
            }
            let new_pitr = entry.get("PointInTimeRecoverySpecification");
            if old.and_then(|entry| entry.get("PointInTimeRecoverySpecification")) != new_pitr {
                let specification = new_pitr
                    .cloned()
                    .unwrap_or_else(|| json!({"PointInTimeRecoveryEnabled":false}));
                regional
                    .call_aws_json(
                        "dynamodb",
                        "DynamoDB_20120810.UpdateContinuousBackups",
                        json!({"TableName":name,"PointInTimeRecoverySpecification":specification}),
                        logical,
                    )
                    .await?;
            }
        }
        Ok(())
    }

    async fn dynamodb_replica_update(
        &self,
        logical_id: &str,
        table_name: &str,
        region: &str,
        create: Option<&Value>,
    ) -> Result<(), CfnError> {
        let update = if let Some(props) = create {
            let mut replica = json!({"RegionName": region});
            if let Some(key) = dynamodb_replica_key(props, region) {
                replica["KMSMasterKeyId"] = key.clone();
            }
            json!({"Create": replica})
        } else {
            json!({"Delete": {"RegionName": region}})
        };
        self.call_aws_json(
            "dynamodb",
            "DynamoDB_20120810.UpdateTable",
            json!({"TableName": table_name, "ReplicaUpdates": [update]}),
            logical_id,
        )
        .await?;
        Ok(())
    }

    fn global_table_properties(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<(Value, std::collections::BTreeSet<String>), CfnError> {
        ensure_known_properties(
            logical_id,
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
                "SSESpecification",
                "TimeToLiveSpecification",
            ],
        )?;
        if let Some(specification) = props.get("SSESpecification") {
            dynamodb_known_object_fields(
                logical_id,
                "GlobalTable.SSESpecification",
                specification,
                &["SSEEnabled", "SSEType"],
            )?;
        }
        if props.get("BillingMode").and_then(Value::as_str) != Some("PAY_PER_REQUEST") {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::GlobalTable {logical_id} requires PAY_PER_REQUEST billing"
            )));
        }
        if props
            .get("MultiRegionConsistency")
            .is_some_and(|v| v.as_str() != Some("EVENTUAL"))
        {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::GlobalTable {logical_id} supports only EVENTUAL consistency"
            )));
        }
        let replicas = self.global_table_replicas(logical_id, props)?;
        if replicas.len() > 1 && props.get("StreamSpecification").is_none() {
            return Err(CfnError::Validation(format!("AWS::DynamoDB::GlobalTable {logical_id} requires StreamSpecification for multiple replicas")));
        }
        let mut table = props.clone();
        let table_fields = table.as_object_mut().ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::DynamoDB::GlobalTable {logical_id} Properties must be an object"
            ))
        })?;
        table_fields.remove("Replicas");
        table_fields.remove("MultiRegionConsistency");
        let regional_key = dynamodb_replica_key(props, &self.region);
        if replicas
            .iter()
            .any(|region| dynamodb_replica_key(props, region).is_some() != regional_key.is_some())
        {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::GlobalTable {logical_id} requires a KMS key for every replica when using customer-managed keys"
            )));
        }
        if let Some(key) = regional_key {
            let specification = table_fields
                .get_mut("SSESpecification")
                .and_then(Value::as_object_mut)
                .filter(|spec| spec.get("SSEEnabled").and_then(Value::as_bool) == Some(true))
                .ok_or_else(|| CfnError::Validation(format!(
                    "AWS::DynamoDB::GlobalTable {logical_id} requires SSESpecification.SSEEnabled=true with a replica KMS key"
                )))?;
            specification.insert("KMSMasterKeyId".into(), key.clone());
        }
        validate_dynamodb_table_properties(logical_id, &table)?;
        Ok((table, replicas))
    }

    fn global_table_replicas(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<std::collections::BTreeSet<String>, CfnError> {
        let entries = props
            .get("Replicas")
            .and_then(Value::as_array)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                CfnError::Validation(format!(
                    "AWS::DynamoDB::GlobalTable {logical_id} requires Replicas"
                ))
            })?;
        let mut regions = std::collections::BTreeSet::new();
        for entry in entries {
            validate_dynamodb_replica_encryption(logical_id, entry, true)?;
            dynamodb_known_object_fields(
                logical_id,
                "Replica",
                entry,
                &[
                    "Region",
                    "Tags",
                    "PointInTimeRecoverySpecification",
                    REPLICA_SSE_FIELD,
                    LEGACY_REPLICA_SSE_FIELD,
                ],
            )?;
            dynamodb_tags(logical_id, entry)?;
            if let Some(specification) = entry.get("PointInTimeRecoverySpecification") {
                validate_dynamodb_recovery(logical_id, specification)?;
            }
            let region = entry
                .get("Region")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    CfnError::Validation(format!(
                        "AWS::DynamoDB::GlobalTable {logical_id} requires Replica.Region"
                    ))
                })?;
            if !regions.insert(region.to_string()) {
                return Err(CfnError::Validation(format!(
                    "AWS::DynamoDB::GlobalTable {logical_id} has duplicate replica region"
                )));
            }
        }
        if !regions.contains(&self.region) {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::GlobalTable {logical_id} must include stack region {}",
                self.region
            )));
        }
        Ok(regions)
    }

    async fn update_dynamodb_ttl(
        &self,
        logical_id: &str,
        table_name: &str,
        previous: &Value,
        next: &Value,
    ) -> Result<(), CfnError> {
        let (previous, next) = (
            previous.get("TimeToLiveSpecification"),
            next.get("TimeToLiveSpecification"),
        );
        if previous == next {
            return Ok(());
        }
        let specification = next.cloned().unwrap_or_else(|| {
            json!({
                "Enabled": false,
                "AttributeName": previous
                    .and_then(|value| value.get("AttributeName"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            })
        });
        self.call_aws_json(
            "dynamodb",
            "DynamoDB_20120810.UpdateTimeToLive",
            json!({
                "TableName": table_name,
                "TimeToLiveSpecification": specification,
            }),
            logical_id,
        )
        .await?;
        Ok(())
    }

    async fn update_dynamodb_table(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_dynamodb_table_properties(logical_id, previous)?;
        validate_dynamodb_table_properties(logical_id, props)?;
        validate_dynamodb_ttl_update(logical_id, "AWS::DynamoDB::Table", previous, props)?;
        self.dynamodb_resource_policy(logical_id, props)?;
        ensure_only_supported_changes(
            logical_id,
            "AWS::DynamoDB::Table",
            previous,
            props,
            &[
                "DeletionProtectionEnabled",
                "BillingMode",
                "ProvisionedThroughput",
                "StreamSpecification",
                "TimeToLiveSpecification",
                "PointInTimeRecoverySpecification",
                "Tags",
                "SSESpecification",
                "ResourcePolicy",
            ],
        )?;

        let table_name = &current.ref_value;
        let previous_billing = dynamodb_billing_mode(previous);
        let next_billing = dynamodb_billing_mode(props);
        let mut update = json!({ "TableName": table_name });
        if previous_billing != next_billing {
            update["BillingMode"] = json!(next_billing);
            if next_billing == "PROVISIONED" {
                update["ProvisionedThroughput"] = dynamodb_throughput(
                    logical_id,
                    props.get("ProvisionedThroughput").expect("validated above"),
                )?;
            }
        } else if previous.get("ProvisionedThroughput") != props.get("ProvisionedThroughput") {
            update["ProvisionedThroughput"] = dynamodb_throughput(
                logical_id,
                props.get("ProvisionedThroughput").expect("validated above"),
            )?;
        }
        if previous.get("StreamSpecification") != props.get("StreamSpecification") {
            update["StreamSpecification"] =
                dynamodb_stream_update_specification(logical_id, props.get("StreamSpecification"))?;
        }
        if previous.get("SSESpecification") != props.get("SSESpecification") {
            update["SSESpecification"] = match props.get("SSESpecification") {
                Some(value) => dynamodb_sse_specification(logical_id, value)?,
                None => json!({"Enabled": false}),
            };
        }
        if previous.get("DeletionProtectionEnabled") != props.get("DeletionProtectionEnabled") {
            update["DeletionProtectionEnabled"] = props
                .get("DeletionProtectionEnabled")
                .cloned()
                .unwrap_or(json!(false));
        }
        if update.as_object().is_some_and(|body| body.len() > 1) {
            self.call_aws_json(
                "dynamodb",
                "DynamoDB_20120810.UpdateTable",
                update,
                logical_id,
            )
            .await?;
        }

        self.update_dynamodb_ttl(logical_id, table_name, previous, props)
            .await?;

        if previous.get("PointInTimeRecoverySpecification")
            != props.get("PointInTimeRecoverySpecification")
        {
            let specification = props
                .get("PointInTimeRecoverySpecification")
                .cloned()
                .unwrap_or_else(|| json!({ "PointInTimeRecoveryEnabled": false }));
            self.call_aws_json(
                "dynamodb",
                "DynamoDB_20120810.UpdateContinuousBackups",
                json!({
                    "TableName": table_name,
                    "PointInTimeRecoverySpecification": specification,
                }),
                logical_id,
            )
            .await?;
        }

        let previous_tags = dynamodb_tags(logical_id, previous)?;
        let next_tags = dynamodb_tags(logical_id, props)?;
        let additions: Vec<Value> = next_tags
            .iter()
            .filter(|(key, value)| previous_tags.get(*key) != Some(*value))
            .map(|(key, value)| json!({ "Key": key, "Value": value }))
            .collect();
        let removals: Vec<Value> = previous_tags
            .keys()
            .filter(|key| !next_tags.contains_key(*key))
            .map(|key| json!(key))
            .collect();
        let resource_arn = format!(
            "arn:aws:dynamodb:{}:{}:table/{table_name}",
            self.region, self.account
        );
        if !additions.is_empty() {
            self.call_aws_json(
                "dynamodb",
                "DynamoDB_20120810.TagResource",
                json!({ "ResourceArn": resource_arn, "Tags": additions }),
                logical_id,
            )
            .await?;
        }
        if !removals.is_empty() {
            self.call_aws_json(
                "dynamodb",
                "DynamoDB_20120810.UntagResource",
                json!({ "ResourceArn": resource_arn, "TagKeys": removals }),
                logical_id,
            )
            .await?;
        }

        self.update_dynamodb_resource_policy(logical_id, &resource_arn, previous, props)
            .await?;
        self.describe_dynamodb_table(table_name, logical_id).await
    }

    async fn describe_dynamodb_table(
        &self,
        table_name: &str,
        logical_id: &str,
    ) -> Result<ResolvedResource, CfnError> {
        let response = self
            .call_aws_json(
                "dynamodb",
                "DynamoDB_20120810.DescribeTable",
                json!({ "TableName": table_name }),
                logical_id,
            )
            .await?;
        dynamodb_table_resolution(&response, table_name, logical_id)
    }

    async fn delete_dynamodb_table(&self, table_name: &str) -> Result<(), CfnError> {
        let mut headers = json_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("DynamoDB_20120810.DeleteTable"),
        );
        let (status, response) = self
            .call(
                "dynamodb",
                Method::POST,
                "/",
                headers,
                Bytes::from(json!({ "TableName": table_name }).to_string()),
            )
            .await?;
        if (200..300).contains(&status) || dynamodb_resource_not_found(status, &response) {
            return Ok(());
        }
        Err(CfnError::ResourceFailed(format!(
            "dynamodb deletion for {table_name} failed ({status}): {}",
            String::from_utf8_lossy(&response)
        )))
    }

    async fn sqs_queue_policy(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_sqs_queue_policy(logical_id, props)?;
        let queues = sqs_queue_policy_queues(logical_id, props)?;
        let policy = sqs_queue_policy_document(logical_id, props)?;
        let mut applied = Vec::new();
        for queue_url in queues {
            if let Err(primary) = self
                .set_sqs_queue_policy(queue_url, &policy, logical_id, false)
                .await
            {
                return match self.rollback_sqs_queue_policies(&applied, logical_id).await {
                    Ok(()) => Err(primary),
                    Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
                };
            }
            applied.push((queue_url.to_string(), None));
        }
        Ok(ResolvedResource {
            ref_value: generate_name(stack_name, logical_id, 80),
            attributes: Default::default(),
        })
    }

    async fn update_sqs_queue_policy(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_sqs_queue_policy(logical_id, previous)?;
        validate_sqs_queue_policy(logical_id, props)?;
        let previous_queues = sqs_queue_policy_queues(logical_id, previous)?;
        let next_queues = sqs_queue_policy_queues(logical_id, props)?;
        let previous_policy = sqs_queue_policy_document(logical_id, previous)?;
        let next_policy = sqs_queue_policy_document(logical_id, props)?;
        let previous_set: std::collections::BTreeSet<&str> =
            previous_queues.iter().copied().collect();
        let next_set: std::collections::BTreeSet<&str> = next_queues.iter().copied().collect();
        let mut changes: Vec<(&str, &str, Option<String>)> = previous_set
            .difference(&next_set)
            .map(|queue_url| (*queue_url, "", Some(previous_policy.clone())))
            .collect();
        changes.extend(next_queues.iter().map(|queue_url| {
            (
                *queue_url,
                next_policy.as_str(),
                previous_set
                    .contains(queue_url)
                    .then(|| previous_policy.clone()),
            )
        }));

        let mut applied = Vec::new();
        for (queue_url, policy, rollback) in changes {
            if let Err(primary) = self
                .set_sqs_queue_policy(queue_url, policy, logical_id, false)
                .await
            {
                return match self.rollback_sqs_queue_policies(&applied, logical_id).await {
                    Ok(()) => Err(primary),
                    Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
                };
            }
            applied.push((queue_url.to_string(), rollback));
        }
        Ok(current.clone())
    }

    async fn delete_sqs_queue_policy(&self, props: &Value) -> Result<(), CfnError> {
        let logical_id = "AWS::SQS::QueuePolicy";
        validate_sqs_queue_policy(logical_id, props)?;
        let mut failures = Vec::new();
        for queue_url in sqs_queue_policy_queues(logical_id, props)? {
            if let Err(error) = self
                .set_sqs_queue_policy(queue_url, "", logical_id, true)
                .await
            {
                failures.push(error.to_string());
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(CfnError::ResourceFailed(format!(
                "SQS QueuePolicy deletion failed: {}",
                failures.join("; ")
            )))
        }
    }

    async fn rollback_sqs_queue_policies(
        &self,
        applied: &[(String, Option<String>)],
        logical_id: &str,
    ) -> Result<(), CfnError> {
        let mut failures = Vec::new();
        for (queue_url, policy) in applied.iter().rev() {
            if let Err(error) = self
                .set_sqs_queue_policy(
                    queue_url,
                    policy.as_deref().unwrap_or_default(),
                    logical_id,
                    true,
                )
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

    async fn set_sqs_queue_policy(
        &self,
        queue_url: &str,
        policy: &str,
        logical_id: &str,
        ignore_missing: bool,
    ) -> Result<(), CfnError> {
        let mut headers = json_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonSQS.SetQueueAttributes"),
        );
        let (status, response) = self
            .call(
                "sqs",
                Method::POST,
                "/",
                headers,
                Bytes::from(
                    json!({
                        "QueueUrl": queue_url,
                        "Attributes": { "Policy": policy },
                    })
                    .to_string(),
                ),
            )
            .await?;
        if (200..300).contains(&status)
            || (ignore_missing && sqs_queue_does_not_exist(status, &response))
        {
            return Ok(());
        }
        Err(CfnError::ResourceFailed(format!(
            "SQS QueuePolicy for {logical_id} failed on {queue_url} ({status}): {}",
            String::from_utf8_lossy(&response)
        )))
    }

    async fn sqs_queue(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let fifo = props
            .get("FifoQueue")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let name = props
            .get("QueueName")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                let mut generated =
                    generate_name(stack_name, logical_id, if fifo { 75 } else { 80 });
                if fifo {
                    generated.push_str(".fifo");
                }
                generated
            });
        let mut body = json!({"QueueName": name});
        let attributes = sqs_attributes(props);
        if !attributes.is_empty() {
            body["Attributes"] = Value::Object(attributes);
        }
        let tags = cfn_tags_object(props);
        if !tags.is_empty() {
            body["Tags"] = Value::Object(tags);
        }
        let response = self
            .call_aws_json("sqs", "AmazonSQS.CreateQueue", body, logical_id)
            .await?;
        let queue_url = required_response_string(&response, "QueueUrl", logical_id)?;
        Ok(self.sqs_resolution(queue_url, &name))
    }

    async fn update_sqs_queue(
        &self,
        logical_id: &str,
        queue_url: &str,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_only_supported_changes(
            logical_id,
            "AWS::SQS::Queue",
            previous,
            props,
            &[
                "DelaySeconds",
                "MaximumMessageSize",
                "MessageRetentionPeriod",
                "ReceiveMessageWaitTimeSeconds",
                "VisibilityTimeout",
                "RedrivePolicy",
                "RedriveAllowPolicy",
                "ContentBasedDeduplication",
                "DeduplicationScope",
                "FifoThroughputLimit",
                "KmsDataKeyReusePeriodSeconds",
                "KmsMasterKeyId",
                "SqsManagedSseEnabled",
            ],
        )?;
        if previous.get("QueueName") != props.get("QueueName")
            || previous.get("FifoQueue") != props.get("FifoQueue")
        {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::SQS::Queue name and FIFO mode require replacement for {logical_id}"
            )));
        }
        let mut attributes = sqs_attributes(props);
        let removed_kms =
            previous.get("KmsMasterKeyId").is_some() && props.get("KmsMasterKeyId").is_none();
        if removed_kms {
            attributes.insert("KmsMasterKeyId".into(), json!(""));
        }
        if props.get("SqsManagedSseEnabled").is_none()
            && (previous.get("SqsManagedSseEnabled").is_some() || removed_kms)
        {
            let uses_kms = props
                .get("KmsMasterKeyId")
                .and_then(Value::as_str)
                .is_some_and(|key| !key.is_empty());
            attributes.insert(
                "SqsManagedSseEnabled".into(),
                json!((!uses_kms).to_string()),
            );
        }
        if !attributes.is_empty() {
            self.call_aws_json(
                "sqs",
                "AmazonSQS.SetQueueAttributes",
                json!({"QueueUrl": queue_url, "Attributes": attributes}),
                logical_id,
            )
            .await?;
        }
        let name = queue_url.rsplit('/').next().unwrap_or(logical_id);
        Ok(self.sqs_resolution(queue_url.to_string(), name))
    }

    fn sqs_resolution(&self, queue_url: String, name: &str) -> ResolvedResource {
        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert(
            "Arn".into(),
            format!("arn:aws:sqs:{}:{}:{name}", self.region, self.account),
        );
        attributes.insert("QueueName".into(), name.to_string());
        ResolvedResource {
            ref_value: queue_url,
            attributes,
        }
    }

    async fn sns_topic(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_known_properties(
            logical_id,
            "AWS::SNS::Topic",
            props,
            &[
                "TopicName",
                "DisplayName",
                "FifoTopic",
                "ContentBasedDeduplication",
                "KmsMasterKeyId",
                "SignatureVersion",
                "DeliveryPolicy",
                "Subscription",
                "Tags",
            ],
        )?;
        let subscriptions = sns_topic_subscriptions(props, logical_id)?;
        let fifo = props
            .get("FifoTopic")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let name = props
            .get("TopicName")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                let mut generated =
                    generate_name(stack_name, logical_id, if fifo { 251 } else { 256 });
                if fifo {
                    generated.push_str(".fifo");
                }
                generated
            });
        let mut body = json!({"Name": name});
        let attributes = sns_topic_attributes(props);
        if !attributes.is_empty() {
            body["Attributes"] = Value::Object(attributes);
        }
        if let Some(tags) = props.get("Tags") {
            body["Tags"] = tags.clone();
        }
        let response = self
            .call_aws_json(
                "sns",
                "AmazonSimpleNotificationService.CreateTopic",
                body,
                logical_id,
            )
            .await?;
        let arn = required_response_string(&response, "TopicArn", logical_id)?;
        for subscription in &subscriptions {
            if let Err(primary) = self.subscribe_topic(&arn, subscription, logical_id).await {
                return Err(match self.delete_sns_topic(&arn).await {
                    Ok(()) => primary,
                    Err(cleanup) => with_cleanup_failure(primary, cleanup),
                });
            }
        }
        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert("Arn".into(), arn.clone());
        attributes.insert("TopicName".into(), name);
        Ok(ResolvedResource {
            ref_value: arn,
            attributes,
        })
    }

    async fn update_sns_topic(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_only_supported_changes(
            logical_id,
            "AWS::SNS::Topic",
            previous,
            props,
            &[
                "TopicName",
                "DisplayName",
                "FifoTopic",
                "ContentBasedDeduplication",
                "KmsMasterKeyId",
                "SignatureVersion",
                "DeliveryPolicy",
                "Subscription",
                "Tags",
            ],
        )?;
        if previous.get("TopicName") != props.get("TopicName")
            || previous.get("FifoTopic") != props.get("FifoTopic")
        {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::SNS::Topic name and FIFO mode require replacement for {logical_id}"
            )));
        }
        let previous_subscriptions = sns_topic_subscriptions(previous, logical_id)?;
        let next_subscriptions = sns_topic_subscriptions(props, logical_id)?;
        for subscription in &next_subscriptions {
            if !previous_subscriptions.contains(subscription) {
                self.subscribe_topic(&current.ref_value, subscription, logical_id)
                    .await?;
            }
        }
        let removed: Vec<_> = previous_subscriptions
            .iter()
            .filter(|subscription| !next_subscriptions.contains(subscription))
            .collect();
        if !removed.is_empty() {
            self.unsubscribe_topic_endpoints(&current.ref_value, &removed, logical_id)
                .await?;
        }
        let previous_attributes = sns_topic_attributes(previous);
        let next_attributes = sns_topic_attributes(props);
        for name in [
            "DisplayName",
            "ContentBasedDeduplication",
            "KmsMasterKeyId",
            "SignatureVersion",
            "DeliveryPolicy",
        ] {
            if previous_attributes.get(name) != next_attributes.get(name) {
                let value = next_attributes
                    .get(name)
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                self.call_aws_json(
                    "sns",
                    "AmazonSimpleNotificationService.SetTopicAttributes",
                    json!({
                        "TopicArn": current.ref_value,
                        "AttributeName": name,
                        "AttributeValue": value
                    }),
                    logical_id,
                )
                .await?;
            }
        }
        if previous.get("Tags") != props.get("Tags") {
            let previous_tags = cfn_tags_object(previous);
            let next_tags = cfn_tags_object(props);
            let removed: Vec<Value> = previous_tags
                .keys()
                .filter(|key| !next_tags.contains_key(*key))
                .cloned()
                .map(Value::String)
                .collect();
            if !removed.is_empty() {
                self.call_aws_json(
                    "sns",
                    "AmazonSimpleNotificationService.UntagResource",
                    json!({"ResourceArn": current.ref_value, "TagKeys": removed}),
                    logical_id,
                )
                .await?;
            }
            if let Some(tags) = props.get("Tags").filter(|value| value.is_array()) {
                self.call_aws_json(
                    "sns",
                    "AmazonSimpleNotificationService.TagResource",
                    json!({"ResourceArn": current.ref_value, "Tags": tags}),
                    logical_id,
                )
                .await?;
            }
        }
        Ok(current.clone())
    }

    async fn subscribe_topic(
        &self,
        topic_arn: &str,
        subscription: &SnsTopicSubscription,
        logical_id: &str,
    ) -> Result<(), CfnError> {
        self.call_aws_json(
            "sns",
            "AmazonSimpleNotificationService.Subscribe",
            json!({
                "TopicArn": topic_arn,
                "Protocol": subscription.protocol,
                "Endpoint": subscription.endpoint,
                "ReturnSubscriptionArn": "true"
            }),
            logical_id,
        )
        .await
        .map(|_| ())
    }

    async fn unsubscribe_topic_endpoints(
        &self,
        topic_arn: &str,
        removed: &[&SnsTopicSubscription],
        logical_id: &str,
    ) -> Result<(), CfnError> {
        let mut next_token: Option<String> = None;
        let mut arns = Vec::new();
        loop {
            let mut body = json!({"TopicArn": topic_arn});
            if let Some(token) = &next_token {
                body["NextToken"] = Value::String(token.clone());
            }
            let page = self
                .call_aws_json(
                    "sns",
                    "AmazonSimpleNotificationService.ListSubscriptionsByTopic",
                    body,
                    logical_id,
                )
                .await?;
            for listed in page
                .get("Subscriptions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let matches = removed.iter().any(|subscription| {
                    listed.get("Protocol").and_then(Value::as_str)
                        == Some(subscription.protocol.as_str())
                        && listed.get("Endpoint").and_then(Value::as_str)
                            == Some(subscription.endpoint.as_str())
                });
                if let Some(arn) = listed
                    .get("SubscriptionArn")
                    .and_then(Value::as_str)
                    .filter(|arn| matches && arn.starts_with("arn:"))
                {
                    arns.push(arn.to_owned());
                }
            }
            next_token = page
                .get("NextToken")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if next_token.is_none() {
                break;
            }
        }
        for arn in arns {
            self.delete_sns_subscription(&arn).await?;
        }
        Ok(())
    }

    async fn sns_subscription(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_known_properties(
            logical_id,
            "AWS::SNS::Subscription",
            props,
            &[
                "TopicArn",
                "Protocol",
                "Endpoint",
                "RawMessageDelivery",
                "FilterPolicy",
                "FilterPolicyScope",
                "RedrivePolicy",
                "DeliveryPolicy",
                "Region",
            ],
        )?;
        if props
            .get("Region")
            .and_then(Value::as_str)
            .is_some_and(|region| region != self.region)
        {
            return Err(CfnError::ResourceFailed(format!(
                "cross-region AWS::SNS::Subscription is not supported for {logical_id}"
            )));
        }
        let topic_arn = required_property(props, "TopicArn", logical_id)?;
        let protocol = required_property(props, "Protocol", logical_id)?;
        let endpoint = required_property(props, "Endpoint", logical_id)?;
        let mut body = json!({
            "TopicArn": topic_arn,
            "Protocol": protocol,
            "Endpoint": endpoint,
            "ReturnSubscriptionArn": "true"
        });
        let attributes = sns_subscription_attributes(props);
        if !attributes.is_empty() {
            body["Attributes"] = Value::Object(attributes);
        }
        let response = self
            .call_aws_json(
                "sns",
                "AmazonSimpleNotificationService.Subscribe",
                body,
                logical_id,
            )
            .await?;
        let arn = required_response_string(&response, "SubscriptionArn", logical_id)?;
        Ok(ResolvedResource {
            ref_value: arn,
            attributes: Default::default(),
        })
    }

    async fn update_sns_subscription(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_only_supported_changes(
            logical_id,
            "AWS::SNS::Subscription",
            previous,
            props,
            &[
                "TopicArn",
                "Protocol",
                "Endpoint",
                "RawMessageDelivery",
                "FilterPolicy",
                "FilterPolicyScope",
                "RedrivePolicy",
                "DeliveryPolicy",
                "Region",
            ],
        )?;
        if ["TopicArn", "Protocol", "Endpoint", "Region"]
            .iter()
            .any(|name| previous.get(name) != props.get(name))
        {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::SNS::Subscription target changes require replacement for {logical_id}"
            )));
        }
        let previous_attributes = sns_subscription_attributes(previous);
        let next_attributes = sns_subscription_attributes(props);
        for name in [
            "RawMessageDelivery",
            "FilterPolicy",
            "FilterPolicyScope",
            "RedrivePolicy",
            "DeliveryPolicy",
        ] {
            if previous_attributes.get(name) != next_attributes.get(name) {
                let value = next_attributes
                    .get(name)
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                self.call_aws_json(
                    "sns",
                    "AmazonSimpleNotificationService.SetSubscriptionAttributes",
                    json!({
                        "SubscriptionArn": current.ref_value,
                        "AttributeName": name,
                        "AttributeValue": value
                    }),
                    logical_id,
                )
                .await?;
            }
        }
        Ok(current.clone())
    }

    async fn events_rule(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let name = props
            .get("Name")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| generate_name(stack_name, logical_id, 64));
        match self.put_events_rule(logical_id, &name, props).await {
            Ok(resource) => Ok(resource),
            Err(error) => match self.delete_events_rule(&name, props).await {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(with_cleanup_failure(error, cleanup_error)),
            },
        }
    }

    async fn update_events_rule(
        &self,
        logical_id: &str,
        name: &str,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_only_supported_changes(
            logical_id,
            "AWS::Events::Rule",
            previous,
            props,
            &[
                "Description",
                "EventPattern",
                "RoleArn",
                "ScheduleExpression",
                "State",
                "Targets",
            ],
        )?;
        if previous.get("Name") != props.get("Name")
            || event_bus_name(previous) != event_bus_name(props)
        {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::Events::Rule name and event bus require replacement for {logical_id}"
            )));
        }
        let resource = self.put_events_rule(logical_id, name, props).await?;
        let next_ids = event_target_ids(props);
        let removed: Vec<_> = event_target_ids(previous)
            .into_iter()
            .filter(|id| !next_ids.contains(id))
            .map(Value::String)
            .collect();
        if !removed.is_empty() {
            self.call_aws_json(
                "events",
                "AWSEvents.RemoveTargets",
                json!({
                    "Rule": name,
                    "EventBusName": event_bus_name(props),
                    "Ids": removed,
                }),
                logical_id,
            )
            .await?;
        }
        Ok(resource)
    }

    async fn put_events_rule(
        &self,
        logical_id: &str,
        name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let mut body = serde_json::Map::new();
        body.insert("Name".into(), Value::String(name.to_string()));
        body.insert("EventBusName".into(), Value::String(event_bus_name(props)));
        for property in [
            "Description",
            "RoleArn",
            "ScheduleExpression",
            "State",
            "Tags",
        ] {
            if let Some(value) = props.get(property) {
                body.insert(property.to_string(), value.clone());
            }
        }
        if let Some(pattern) = props.get("EventPattern") {
            body.insert("EventPattern".into(), Value::String(pattern.to_string()));
        }
        let response = self
            .call_aws_json(
                "events",
                "AWSEvents.PutRule",
                Value::Object(body),
                logical_id,
            )
            .await?;
        let arn = required_response_string(&response, "RuleArn", logical_id)?;

        if let Some(targets) = props.get("Targets").and_then(Value::as_array) {
            if !targets.is_empty() {
                let result = self
                    .call_aws_json(
                        "events",
                        "AWSEvents.PutTargets",
                        json!({
                            "Rule": name,
                            "EventBusName": event_bus_name(props),
                            "Targets": targets,
                        }),
                        logical_id,
                    )
                    .await?;
                if result
                    .get("FailedEntryCount")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    != 0
                {
                    return Err(CfnError::ResourceFailed(format!(
                        "EventBridge PutTargets for {logical_id} failed: {result}"
                    )));
                }
            }
        }

        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert("Arn".into(), arn);
        Ok(ResolvedResource {
            ref_value: name.to_string(),
            attributes,
        })
    }

    async fn pipes_pipe(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let name = props
            .get("Name")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| generate_name(stack_name, logical_id, 64));
        let (status, response) = self
            .call(
                "pipes",
                Method::POST,
                &format!("/v1/pipes/{name}"),
                json_host(),
                Bytes::from(pipe_body(props).to_string()),
            )
            .await?;
        let result = provisioning_json_response("pipes", logical_id, status, &response)
            .and_then(|response| pipe_resolution(&response, &name, logical_id));
        match result {
            // A failed create, including a name collision, does not establish ownership.
            Err(error) if (200..300).contains(&status) => match self.delete_pipes_pipe(&name).await
            {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(with_cleanup_failure(error, cleanup_error)),
            },
            result => result,
        }
    }

    async fn update_pipes_pipe(
        &self,
        logical_id: &str,
        name: &str,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        if previous.get("Name") != props.get("Name")
            || previous.get("Source") != props.get("Source")
        {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::Pipes::Pipe name and source require replacement for {logical_id}"
            )));
        }
        ensure_only_supported_changes(
            logical_id,
            "AWS::Pipes::Pipe",
            previous,
            props,
            &[
                "Description",
                "DesiredState",
                "Enrichment",
                "EnrichmentParameters",
                "RoleArn",
                "SourceParameters",
                "Target",
                "TargetParameters",
            ],
        )?;
        let response = self
            .call_json(
                "pipes",
                Method::PUT,
                &format!("/v1/pipes/{name}"),
                pipe_body(props),
                logical_id,
            )
            .await?;
        pipe_resolution(&response, name, logical_id)
    }

    async fn s3_bucket(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_s3_bucket_properties(logical_id, props)?;
        let name = self.s3_bucket_name(props, stack_name, logical_id);
        let (status, body) = self
            .call(
                "s3",
                Method::PUT,
                &format!("/{name}"),
                s3_bucket_headers(props),
                Bytes::new(),
            )
            .await?;
        // A taken name is a hard failure: CloudFormation never adopts a bucket it did not
        // create, so retried deployments of retained names surface `AlreadyExists`.
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "S3 CreateBucket for {logical_id} failed ({status}): {}",
                String::from_utf8_lossy(&body)
            )));
        }
        if let Err(primary) = self
            .reconcile_s3_bucket_configuration(logical_id, &name, None, props)
            .await
        {
            return match self.delete_bucket(&name).await {
                Ok(()) => Err(primary),
                Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
            };
        }
        Ok(Self::s3_resolution(&name, &self.region))
    }

    fn s3_bucket_name(&self, props: &Value, stack_name: &str, logical_id: &str) -> String {
        if let Some(name) = props.get("BucketName").and_then(Value::as_str) {
            return name.to_string();
        }
        let regional =
            props.get("BucketNamespace").and_then(Value::as_str) == Some("account-regional");
        let suffix = format!("-{}-{}-an", self.account, self.region);
        let prefix = props
            .get("BucketNamePrefix")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                generate_name(
                    stack_name,
                    logical_id,
                    if regional { 63 - suffix.len() } else { 63 },
                )
                .trim_end_matches('-')
                .to_string()
            });
        if regional {
            format!("{prefix}{suffix}")
        } else {
            prefix
        }
    }

    async fn update_s3_bucket(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
        replacement: Replacement,
    ) -> Result<ResolvedResource, CfnError> {
        validate_s3_bucket_properties(logical_id, previous)?;
        validate_s3_bucket_properties(logical_id, props)?;
        if previous.get("BucketName") != props.get("BucketName")
            || previous.get("BucketNamePrefix") != props.get("BucketNamePrefix")
            || previous.get("BucketNamespace") != props.get("BucketNamespace")
            || self.s3_bucket_name(props, "", logical_id) != current.ref_value
                && (props.get("BucketName").is_some() || props.get("BucketNamePrefix").is_some())
        {
            return self
                .replace_s3_bucket(logical_id, &current.ref_value, props, replacement)
                .await;
        }
        use s3_configuration::{object_lock_requested, OBJECT_LOCK_ENABLED, OBJECT_LOCK_QUERY};
        let was_enabled = object_lock_requested(previous);
        if was_enabled && props.get(OBJECT_LOCK_ENABLED).and_then(Value::as_bool) == Some(false) {
            return Err(CfnError::Validation(format!(
                "AWS::S3::Bucket {logical_id} Object Lock cannot be disabled"
            )));
        }
        if object_lock_requested(props)
            && !was_enabled
            && self
                .snapshot_s3_bucket_configuration(logical_id, &current.ref_value, OBJECT_LOCK_QUERY)
                .await?
                .is_none()
        {
            return Err(CfnError::Unsupported(format!(
                "AWS::S3::Bucket {logical_id} can only enable Object Lock when creating a bucket"
            )));
        }
        self.update_s3_bucket_configuration(logical_id, &current.ref_value, previous, props)
            .await?;
        Ok(current.clone())
    }

    async fn snapshot_s3_bucket_configuration(
        &self,
        logical_id: &str,
        bucket: &str,
        query: &str,
    ) -> Result<Option<Bytes>, CfnError> {
        let (status, body) = self
            .call(
                "s3",
                Method::GET,
                &format!("/{bucket}?{query}"),
                path_host(),
                Bytes::new(),
            )
            .await?;
        match status {
            200..=299 => Ok(Some(body)),
            404 => Ok(None),
            _ => Err(CfnError::ResourceFailed(format!(
                "S3 snapshot {query} for {logical_id} failed ({status}): {}",
                String::from_utf8_lossy(&body)
            ))),
        }
    }

    async fn update_s3_bucket_configuration(
        &self,
        logical_id: &str,
        bucket: &str,
        previous: &Value,
        props: &Value,
    ) -> Result<(), CfnError> {
        use s3_configuration::replication::{PROPERTY as REPLICATION, QUERY as REPLICATION_QUERY};
        use s3_configuration::{OBJECT_LOCK_CONFIGURATION, OBJECT_LOCK_QUERY};
        // Snapshot backend state, not template values: manual changes and defaults
        // must also survive a failed in-place multi-operation update.
        let mut changes = Vec::new();
        let remove_replication =
            previous.get(REPLICATION).is_some() && props.get(REPLICATION).is_none();
        let replication = (REPLICATION, REPLICATION_QUERY);
        for (property, query) in remove_replication
            .then_some(replication)
            .into_iter()
            .chain([
                ("DefaultStorageClass", "default-storage-class"),
                ("BucketEncryption", "encryption"),
                ("VersioningConfiguration", "versioning"),
                ("PublicAccessBlockConfiguration", "publicAccessBlock"),
                ("Tags", "tagging"),
                ("NotificationConfiguration", "notification"),
                ("LifecycleConfiguration", "lifecycle"),
                ("OwnershipControls", "ownershipControls"),
                (OBJECT_LOCK_CONFIGURATION, OBJECT_LOCK_QUERY),
                ("LoggingConfiguration", "logging"),
            ])
            .chain((!remove_replication).then_some(replication))
        {
            if previous.get(property) == props.get(property) {
                continue;
            }
            let snapshot = self
                .snapshot_s3_bucket_configuration(logical_id, bucket, query)
                .await?;
            changes.push((property, query, snapshot));
        }
        let mut completed: Vec<(&str, Option<Bytes>)> = Vec::new();
        for (property, query, snapshot) in changes {
            let mut step = previous.clone();
            let properties = step.as_object_mut().expect("validated S3 properties");
            match props.get(property) {
                Some(value) => {
                    properties.insert(property.into(), value.clone());
                }
                None => {
                    properties.remove(property);
                }
            }
            if let Err(primary) = self
                .reconcile_s3_bucket_configuration(logical_id, bucket, Some(previous), &step)
                .await
            {
                let mut failure = primary;
                for (query, snapshot) in completed.into_iter().rev() {
                    let rollback = match snapshot {
                        Some(xml) => {
                            self.put_s3_bucket_configuration(
                                logical_id,
                                bucket,
                                query,
                                "RestoreBucketConfiguration",
                                String::from_utf8_lossy(&xml).into_owned(),
                            )
                            .await
                        }
                        None => {
                            self.delete_s3_call(&format!("/{bucket}?{query}"), bucket)
                                .await
                        }
                    };
                    if let Err(error) = rollback {
                        failure = CfnError::ResourceFailed(format!("{failure}; S3 configuration rollback failed for {logical_id} ({query}): {error}"));
                    }
                }
                return Err(failure);
            }
            completed.push((query, snapshot));
        }
        Ok(())
    }

    async fn replace_s3_bucket(
        &self,
        logical_id: &str,
        old_name: &str,
        props: &Value,
        replacement: Replacement,
    ) -> Result<ResolvedResource, CfnError> {
        let new_name =
            if props.get("BucketName").is_some() || props.get("BucketNamePrefix").is_some() {
                self.s3_bucket_name(props, "", logical_id)
            } else {
                return Err(CfnError::ResourceFailed(format!(
                    "AWS::S3::Bucket BucketName requires replacement for {logical_id}"
                )));
            };
        let (status, body) = self
            .call(
                "s3",
                Method::PUT,
                &format!("/{new_name}"),
                s3_bucket_headers(props),
                Bytes::new(),
            )
            .await?;
        let target_preexisting = if status == 409 {
            match replacement {
                // Rollback re-adopts the old physical resource when the forward replacement
                // retained it; a forward replacement must never take over a taken name.
                Replacement::Rollback => true,
                Replacement::Update(_) => {
                    return Err(CfnError::ResourceFailed(format!(
                        "S3 CreateBucket for {logical_id} failed (409): {}",
                        String::from_utf8_lossy(&body)
                    )))
                }
            }
        } else if (200..300).contains(&status) {
            false
        } else {
            return Err(CfnError::ResourceFailed(format!(
                "S3 CreateBucket for {logical_id} failed ({status}): {}",
                String::from_utf8_lossy(&body)
            )));
        };
        if let Err(primary) = self
            .reconcile_s3_bucket_configuration(logical_id, &new_name, None, props)
            .await
        {
            if !target_preexisting {
                if let Err(cleanup) = self.delete_bucket(&new_name).await {
                    return Err(with_cleanup_failure(primary, cleanup));
                }
            }
            return Err(primary);
        }
        // Only a forward replacement with `Retain` keeps the old physical bucket. On rollback
        // the source is the physical resource created by the failed update and must go.
        if !matches!(replacement, Replacement::Update(ResourcePolicy::Retain)) {
            if let Err(primary) = self.delete_bucket(old_name).await {
                let primary = CfnError::ResourceFailed(format!(
                    "S3 DeleteBucket for {logical_id} failed: {primary}"
                ));
                // The replacement created the target before the source delete failed: remove
                // it so the stack keeps its pre-update physical state. A preexisting target
                // was never created by this action and must never be deleted.
                if target_preexisting {
                    return Err(primary);
                }
                return match self.delete_bucket(&new_name).await {
                    Ok(()) => Err(primary),
                    Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
                };
            }
        }
        Ok(Self::s3_resolution(&new_name, &self.region))
    }

    fn s3_resolution(name: &str, region: &str) -> ResolvedResource {
        let mut attrs = std::collections::BTreeMap::new();
        attrs.insert("Arn".into(), format!("arn:aws:s3:::{name}"));
        attrs.insert("DomainName".into(), format!("{name}.s3.amazonaws.com"));
        attrs.insert(
            "RegionalDomainName".into(),
            format!("{name}.s3.{}.amazonaws.com", region),
        );
        ResolvedResource {
            ref_value: name.to_string(),
            attributes: attrs,
        }
    }

    async fn reconcile_s3_bucket_configuration(
        &self,
        logical_id: &str,
        bucket: &str,
        previous: Option<&Value>,
        props: &Value,
    ) -> Result<(), CfnError> {
        use s3_configuration::{
            object_lock_requested, NO_DEFAULT_RETENTION, OBJECT_LOCK_CONFIGURATION,
            OBJECT_LOCK_QUERY, PUT_OBJECT_LOCK,
        };
        for (property, query, operation, serialize) in [
            (
                "DefaultStorageClass",
                "default-storage-class",
                "PutBucketDefaultStorageClass",
                s3_configuration::default_storage_class
                    as fn(&str, &Value) -> Result<String, CfnError>,
            ),
            (
                "LifecycleConfiguration",
                "lifecycle",
                "PutBucketLifecycleConfiguration",
                s3_configuration::lifecycle as fn(&str, &Value) -> Result<String, CfnError>,
            ),
            (
                "OwnershipControls",
                "ownershipControls",
                "PutBucketOwnershipControls",
                s3_configuration::ownership,
            ),
            (
                OBJECT_LOCK_CONFIGURATION,
                OBJECT_LOCK_QUERY,
                PUT_OBJECT_LOCK,
                s3_configuration::object_lock,
            ),
            (
                "LoggingConfiguration",
                "logging",
                "PutBucketLogging",
                s3_configuration::logging,
            ),
        ] {
            let value = props.get(property);
            if previous.map_or(value.is_some(), |old| old.get(property) != value) {
                match value {
                    Some(value) => {
                        self.put_s3_bucket_configuration(
                            logical_id,
                            bucket,
                            query,
                            operation,
                            serialize(logical_id, value)?,
                        )
                        .await?;
                    }
                    None if property == "DefaultStorageClass" => {
                        self.put_s3_bucket_configuration(
                            logical_id,
                            bucket,
                            query,
                            operation,
                            s3_configuration::default_storage_class(
                                logical_id,
                                &json!("STANDARD"),
                            )?,
                        )
                        .await?;
                    }
                    None if property == OBJECT_LOCK_CONFIGURATION => {
                        self.put_s3_bucket_configuration(
                            logical_id,
                            bucket,
                            query,
                            operation,
                            NO_DEFAULT_RETENTION.into(),
                        )
                        .await?;
                    }
                    None if property == "LoggingConfiguration" => {
                        self.put_s3_bucket_configuration(
                            logical_id,
                            bucket,
                            query,
                            operation,
                            "<BucketLoggingStatus/>".into(),
                        )
                        .await?;
                    }
                    None => {
                        self.delete_s3_call(&format!("/{bucket}?{query}"), bucket)
                            .await?;
                    }
                }
            }
        }
        let encryption = props.get("BucketEncryption");
        if previous.map_or(encryption.is_some(), |value| {
            value.get("BucketEncryption") != encryption
        }) {
            match encryption {
                Some(value) => {
                    let xml = s3_bucket_encryption_xml(logical_id, value)?;
                    self.put_s3_bucket_configuration(
                        logical_id,
                        bucket,
                        "encryption",
                        "PutBucketEncryption",
                        xml,
                    )
                    .await?;
                }
                None => {
                    self.delete_s3_call(&format!("/{bucket}?encryption"), bucket)
                        .await?;
                }
            }
        }

        let versioning = props.get("VersioningConfiguration");
        let keeps_lock_versioning = versioning.is_none()
            && (object_lock_requested(props) || previous.is_some_and(object_lock_requested));
        if !keeps_lock_versioning
            && previous.map_or(versioning.is_some(), |value| {
                value.get("VersioningConfiguration") != versioning
            })
        {
            let xml = match versioning {
                Some(value) => s3_bucket_versioning_xml(logical_id, value)?,
                None => {
                    "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>"
                        .to_string()
                }
            };
            self.put_s3_bucket_configuration(
                logical_id,
                bucket,
                "versioning",
                "PutBucketVersioning",
                xml,
            )
            .await?;
        }

        use s3_configuration::replication::{
            self, PROPERTY as REPLICATION, QUERY as REPLICATION_QUERY,
        };
        let replication = props.get(REPLICATION);
        if previous.map_or(replication.is_some(), |old| {
            old.get(REPLICATION) != replication
        }) {
            if let Some(value) = replication {
                self.put_s3_bucket_configuration(
                    logical_id,
                    bucket,
                    REPLICATION_QUERY,
                    "PutBucketReplication",
                    replication::configuration(logical_id, value)?,
                )
                .await?;
            } else {
                self.delete_s3_call(&format!("/{bucket}?{REPLICATION_QUERY}"), bucket)
                    .await?;
            }
        }

        for (property, query, operation) in [
            (
                "PublicAccessBlockConfiguration",
                "publicAccessBlock",
                "PutPublicAccessBlock",
            ),
            ("Tags", "tagging", "PutBucketTagging"),
        ] {
            let value = props.get(property);
            if previous.map_or(value.is_some(), |old| old.get(property) != value) {
                match value {
                    Some(value) => {
                        let xml = match property {
                            "Tags" => s3_bucket_tags_xml(logical_id, value)?,
                            _ => s3_public_access_block_xml(logical_id, value)?,
                        };
                        self.put_s3_bucket_configuration(logical_id, bucket, query, operation, xml)
                            .await?;
                    }
                    None => {
                        self.delete_s3_call(&format!("/{bucket}?{query}"), bucket)
                            .await?
                    }
                }
            }
        }

        let notification = props.get("NotificationConfiguration");
        if previous.map_or(notification.is_some(), |value| {
            value.get("NotificationConfiguration") != notification
        }) {
            let xml = match notification {
                Some(value) => s3_bucket_notification_xml(logical_id, value)?,
                None => "<NotificationConfiguration/>".to_string(),
            };
            self.put_s3_bucket_configuration(
                logical_id,
                bucket,
                "notification",
                "PutBucketNotificationConfiguration",
                xml,
            )
            .await?;
        }
        Ok(())
    }

    async fn put_s3_bucket_configuration(
        &self,
        logical_id: &str,
        bucket: &str,
        query: &str,
        operation: &str,
        xml: String,
    ) -> Result<(), CfnError> {
        let (status, response) = self
            .call(
                "s3",
                Method::PUT,
                &format!("/{bucket}?{query}"),
                path_host(),
                Bytes::from(xml),
            )
            .await?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        Err(CfnError::ResourceFailed(format!(
            "S3 {operation} for {logical_id} failed ({status}): {}",
            String::from_utf8_lossy(&response)
        )))
    }

    async fn s3_bucket_policy(&self, props: &Value) -> Result<ResolvedResource, CfnError> {
        let bucket = props
            .get("Bucket")
            .and_then(Value::as_str)
            .filter(|bucket| !bucket.is_empty())
            .ok_or_else(|| {
                CfnError::Validation("AWS::S3::BucketPolicy requires non-empty Bucket".into())
            })?
            .to_string();
        if let Some(doc) = props.get("PolicyDocument") {
            let body = Bytes::from(doc.to_string());
            let (status, response) = self
                .call(
                    "s3",
                    Method::PUT,
                    &format!("/{bucket}?policy"),
                    path_host(),
                    body,
                )
                .await?;
            if !(200..300).contains(&status) {
                return Err(CfnError::ResourceFailed(format!(
                    "S3 PutBucketPolicy for {bucket} failed ({status}): {}",
                    String::from_utf8_lossy(&response)
                )));
            }
        }
        Ok(ResolvedResource {
            ref_value: bucket,
            attributes: Default::default(),
        })
    }

    async fn stepfunctions_state_machine(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_stepfunctions_properties(logical_id, props)?;
        let name = props
            .get("StateMachineName")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| generate_name(stack_name, logical_id, 80));
        let body = stepfunctions_create_body(logical_id, &name, props)?;
        let response = self
            .call_aws_json(
                "states",
                "AWSStepFunctions.CreateStateMachine",
                body,
                logical_id,
            )
            .await?;
        stepfunctions_resolution(&response, &name, logical_id)
    }

    async fn update_stepfunctions_state_machine(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_stepfunctions_properties(logical_id, props)?;
        ensure_only_supported_changes(
            logical_id,
            "AWS::StepFunctions::StateMachine",
            previous,
            props,
            &[
                "Definition",
                "DefinitionString",
                "RoleArn",
                "LoggingConfiguration",
                "TracingConfiguration",
                "EncryptionConfiguration",
            ],
        )?;
        let mut body = stepfunctions_mutable_body(logical_id, props)?;
        body["stateMachineArn"] = json!(current.ref_value);
        if previous.get("LoggingConfiguration").is_some()
            && props.get("LoggingConfiguration").is_none()
        {
            body["loggingConfiguration"] = json!({ "level": "OFF" });
        }
        let response = self
            .call_aws_json(
                "states",
                "AWSStepFunctions.UpdateStateMachine",
                body,
                logical_id,
            )
            .await?;
        let mut resolution = current.clone();
        if let Some(revision) = response.get("revisionId").and_then(Value::as_str) {
            resolution
                .attributes
                .insert("StateMachineRevisionId".into(), revision.to_string());
        }
        Ok(resolution)
    }

    async fn delete_stepfunctions_state_machine(&self, arn: &str) -> Result<(), CfnError> {
        self.call_aws_json(
            "states",
            "AWSStepFunctions.DeleteStateMachine",
            json!({ "stateMachineArn": arn }),
            arn,
        )
        .await?;
        for _ in 0..300 {
            match self
                .call_aws_json(
                    "states",
                    "AWSStepFunctions.DescribeStateMachine",
                    json!({ "stateMachineArn": arn }),
                    arn,
                )
                .await
            {
                Ok(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                Err(CfnError::ResourceFailed(message))
                    if message.contains("StateMachineDoesNotExist") =>
                {
                    return Ok(())
                }
                Err(error) => return Err(error),
            }
        }
        Err(CfnError::ResourceFailed(format!(
            "Step Functions state machine {arn} is still deleting; active executions or final log delivery have not finished; retry deletion"
        )))
    }

    async fn logs_group(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_known_properties(
            logical_id,
            "AWS::Logs::LogGroup",
            props,
            &[
                "LogGroupName",
                "RetentionInDays",
                "Tags",
                "LogGroupClass",
                "KmsKeyId",
            ],
        )?;
        let name = props
            .get("LogGroupName")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| generate_name(stack_name, logical_id, 512));
        let mut create = json!({"logGroupName": name});
        if let Some(key) = props.get("KmsKeyId") {
            create["kmsKeyId"] = key.clone();
        }
        let tags = cfn_tags_object(props);
        if !tags.is_empty() {
            create["tags"] = Value::Object(tags);
        }
        if let Some(class) = props.get("LogGroupClass") {
            create["logGroupClass"] = class.clone();
        }
        self.call_logs("CreateLogGroup", create, logical_id).await?;

        if let Some(retention) = props.get("RetentionInDays") {
            if let Err(primary) = self
                .call_logs(
                    "PutRetentionPolicy",
                    json!({
                        "logGroupName": name,
                        "retentionInDays": coerce_number(retention),
                    }),
                    logical_id,
                )
                .await
            {
                return match self.delete_logs_group(&name).await {
                    Ok(()) => Err(primary),
                    Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
                };
            }
        }

        Ok(self.logs_group_resolution(name))
    }

    async fn update_logs_group(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_known_properties(
            logical_id,
            "AWS::Logs::LogGroup",
            props,
            &[
                "LogGroupName",
                "RetentionInDays",
                "Tags",
                "LogGroupClass",
                "KmsKeyId",
            ],
        )?;
        ensure_only_supported_changes(
            logical_id,
            "AWS::Logs::LogGroup",
            previous,
            props,
            &["RetentionInDays"],
        )?;
        if previous.get("RetentionInDays") != props.get("RetentionInDays") {
            if let Some(retention) = props.get("RetentionInDays") {
                self.call_logs(
                    "PutRetentionPolicy",
                    json!({
                        "logGroupName": current.ref_value,
                        "retentionInDays": coerce_number(retention),
                    }),
                    logical_id,
                )
                .await?;
            } else {
                self.call_logs(
                    "DeleteRetentionPolicy",
                    json!({"logGroupName": current.ref_value}),
                    logical_id,
                )
                .await?;
            }
        }
        Ok(current.clone())
    }

    fn logs_group_resolution(&self, name: String) -> ResolvedResource {
        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert(
            "Arn".into(),
            format!(
                "arn:aws:logs:{}:{}:log-group:{name}:*",
                self.region, self.account
            ),
        );
        ResolvedResource {
            ref_value: name,
            attributes,
        }
    }

    async fn logs_stream(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_logs_stream_properties(logical_id, props)?;
        let group_name = logs_stream_group(props)?;
        let stream_name = props
            .get("LogStreamName")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| generate_name(stack_name, logical_id, 512));
        self.create_logs_stream(logical_id, group_name, &stream_name)
            .await
    }

    async fn update_logs_stream(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_logs_stream_properties(logical_id, previous)?;
        validate_logs_stream_properties(logical_id, props)?;
        ensure_only_supported_changes(
            logical_id,
            "AWS::Logs::LogStream",
            previous,
            props,
            &["LogGroupName", "LogStreamName"],
        )?;
        let previous_group = logs_stream_group(previous)?;
        let next_group = logs_stream_group(props)?;
        let next_name = props
            .get("LogStreamName")
            .and_then(Value::as_str)
            .unwrap_or(&current.ref_value);
        if previous_group == next_group && current.ref_value == next_name {
            return Ok(current.clone());
        }

        let replacement = self
            .create_logs_stream(logical_id, next_group, next_name)
            .await?;
        if let Err(primary) = self
            .delete_logs_stream(previous_group, &current.ref_value)
            .await
        {
            return match self.delete_logs_stream(next_group, next_name).await {
                Ok(()) => Err(primary),
                Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
            };
        }
        Ok(replacement)
    }

    async fn create_logs_stream(
        &self,
        logical_id: &str,
        group_name: &str,
        stream_name: &str,
    ) -> Result<ResolvedResource, CfnError> {
        self.call_logs(
            "CreateLogStream",
            json!({
                "logGroupName": group_name,
                "logStreamName": stream_name,
            }),
            logical_id,
        )
        .await?;

        match self
            .read_logs_stream(logical_id, group_name, stream_name)
            .await
        {
            Ok(resolution) => Ok(resolution),
            Err(primary) => match self.delete_logs_stream(group_name, stream_name).await {
                Ok(()) => Err(primary),
                Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
            },
        }
    }

    async fn read_logs_stream(
        &self,
        logical_id: &str,
        group_name: &str,
        stream_name: &str,
    ) -> Result<ResolvedResource, CfnError> {
        let response = self
            .call_logs(
                "DescribeLogStreams",
                json!({
                    "logGroupName": group_name,
                    "logStreamNamePrefix": stream_name,
                    "limit": 50,
                }),
                logical_id,
            )
            .await?;
        let stream = response
            .get("logStreams")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|stream| {
                stream.get("logStreamName").and_then(Value::as_str) == Some(stream_name)
            })
            .ok_or_else(|| {
                CfnError::ResourceFailed(format!(
                    "CloudWatch Logs did not return created log stream {stream_name} for {logical_id}"
                ))
            })?;
        let name = stream
            .get("logStreamName")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CfnError::ResourceFailed(format!(
                    "CloudWatch Logs returned an invalid log stream for {logical_id}"
                ))
            })?;
        Ok(ResolvedResource {
            ref_value: name.to_string(),
            attributes: Default::default(),
        })
    }

    async fn iam_role(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let name = props
            .get("RoleName")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| generate_name(stack_name, logical_id, 64));
        let assume = props
            .get("AssumeRolePolicyDocument")
            .map(|v| v.to_string())
            .unwrap_or_else(|| "{}".to_string());
        let mut form = format!(
            "Action=CreateRole&Version=2010-05-08&RoleName={}&AssumeRolePolicyDocument={}",
            enc(&name),
            enc(&assume)
        );
        if let Some(path) = props.get("Path").and_then(Value::as_str) {
            form.push_str(&format!("&Path={}", enc(path)));
        }
        for (key, value) in iam_role_settings(props) {
            form.push_str(&format!("&{key}={}", enc(&value)));
        }
        form.push_str(&iam_role_security_parameters(
            logical_id,
            props,
            &self.account,
        )?);
        let (status, body) = self
            .call("iam", Method::POST, "/", form_host(), Bytes::from(form))
            .await?;
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "IAM CreateRole for {logical_id} failed ({status}): {}",
                String::from_utf8_lossy(&body)
            )));
        }

        let configuration_result = async {
            let attributes = iam_created_role_attributes(&body, logical_id, &self.account, &name)?;
            if let Some(policies) = props.get("Policies").and_then(Value::as_array) {
                for policy in policies {
                    let policy_name = policy
                        .get("PolicyName")
                        .and_then(Value::as_str)
                        .unwrap_or("inline");
                    let document = policy
                        .get("PolicyDocument")
                        .map(|document| document.to_string())
                        .unwrap_or_default();
                    let form = format!(
                        "Action=PutRolePolicy&Version=2010-05-08&RoleName={}&PolicyName={}&PolicyDocument={}",
                        enc(&name),
                        enc(policy_name),
                        enc(&document)
                    );
                    let (status, response) = self
                        .call("iam", Method::POST, "/", form_host(), Bytes::from(form))
                        .await?;
                    if !(200..300).contains(&status) {
                        return Err(CfnError::ResourceFailed(format!(
                            "IAM PutRolePolicy for {logical_id} failed ({status}): {}",
                            String::from_utf8_lossy(&response)
                        )));
                    }
                }
            }

            if let Some(arns) = props.get("ManagedPolicyArns").and_then(Value::as_array) {
                for arn in arns.iter().filter_map(Value::as_str) {
                    let form = format!(
                        "Action=AttachRolePolicy&Version=2010-05-08&RoleName={}&PolicyArn={}",
                        enc(&name),
                        enc(arn)
                    );
                    let (status, response) = self
                        .call("iam", Method::POST, "/", form_host(), Bytes::from(form))
                        .await?;
                    if !(200..300).contains(&status) {
                        return Err(CfnError::ResourceFailed(format!(
                            "IAM AttachRolePolicy for {logical_id} failed ({status}): {}",
                            String::from_utf8_lossy(&response)
                        )));
                    }
                }
            }
            Ok::<_, CfnError>(attributes)
        }
        .await;

        let attributes = match configuration_result {
            Ok(attributes) => attributes,
            Err(error) => {
                return match self.delete_role(&name, props).await {
                    Ok(()) => Err(error),
                    Err(cleanup_error) => Err(with_cleanup_failure(error, cleanup_error)),
                };
            }
        };

        Ok(ResolvedResource {
            ref_value: name,
            attributes,
        })
    }

    /// Diff the role's trust policy, inline policies, and managed policy attachments in place.
    /// A failed step reverts the steps already applied, so the role keeps its previous state.
    async fn update_iam_role(
        &self,
        logical_id: &str,
        role: &str,
        previous: &Value,
        next: &Value,
    ) -> Result<(), CfnError> {
        ensure_only_supported_changes(
            logical_id,
            "AWS::IAM::Role",
            previous,
            next,
            &[
                "RoleName",
                "Path",
                "AssumeRolePolicyDocument",
                "Policies",
                "ManagedPolicyArns",
                "PermissionsBoundary",
                "Tags",
                "Description",
                "MaxSessionDuration",
            ],
        )?;
        iam_role_security_parameters(logical_id, next, &self.account)?;
        let path = |props: &Value| effective_property(props, "Path", json!("/"));
        if previous.get("RoleName") != next.get("RoleName") || path(previous) != path(next) {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::IAM::Role RoleName and Path require replacement for {logical_id}"
            )));
        }

        // Each step is paired with the call that reverts it.
        let mut steps: Vec<(IamRoleCall, IamRoleCall)> = Vec::new();
        let trust = |props: &Value| {
            props
                .get("AssumeRolePolicyDocument")
                .map(Value::to_string)
                .unwrap_or_else(|| "{}".to_string())
        };
        let (old_trust, new_trust) = (trust(previous), trust(next));
        if old_trust != new_trust {
            steps.push((
                (
                    "UpdateAssumeRolePolicy",
                    vec![("PolicyDocument".into(), new_trust)],
                ),
                (
                    "UpdateAssumeRolePolicy",
                    vec![("PolicyDocument".into(), old_trust)],
                ),
            ));
        }

        let old_inline = iam_inline_policies(previous);
        let new_inline = iam_inline_policies(next);
        for (name, document) in &new_inline {
            let put = |document: &str| {
                (
                    "PutRolePolicy",
                    vec![
                        ("PolicyName".into(), name.clone()),
                        ("PolicyDocument".into(), document.to_string()),
                    ],
                )
            };
            match old_inline.get(name) {
                Some(old) if old == document => {}
                Some(old) => steps.push((put(document), put(old))),
                None => steps.push((
                    put(document),
                    (
                        "DeleteRolePolicy",
                        vec![("PolicyName".into(), name.clone())],
                    ),
                )),
            }
        }

        let old_managed = iam_managed_policies(previous);
        let new_managed = iam_managed_policies(next);
        let attachment =
            |action: &'static str, arn: &str| (action, vec![("PolicyArn".into(), arn.into())]);
        for arn in new_managed.iter().filter(|arn| !old_managed.contains(arn)) {
            steps.push((
                attachment("AttachRolePolicy", arn),
                attachment("DetachRolePolicy", arn),
            ));
        }
        for (name, document) in old_inline
            .iter()
            .filter(|(name, _)| !new_inline.contains_key(*name))
        {
            steps.push((
                (
                    "DeleteRolePolicy",
                    vec![("PolicyName".into(), name.clone())],
                ),
                (
                    "PutRolePolicy",
                    vec![
                        ("PolicyName".into(), name.clone()),
                        ("PolicyDocument".into(), document.clone()),
                    ],
                ),
            ));
        }
        for arn in old_managed.iter().filter(|arn| !new_managed.contains(arn)) {
            steps.push((
                attachment("DetachRolePolicy", arn),
                attachment("AttachRolePolicy", arn),
            ));
        }

        let (old_settings, new_settings) = (iam_role_settings(previous), iam_role_settings(next));
        if old_settings != new_settings {
            steps.push((("UpdateRole", new_settings), ("UpdateRole", old_settings)));
        }
        let boundary = |props: &Value| {
            props
                .get("PermissionsBoundary")
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let set_boundary = |boundary: Option<String>| match boundary {
            Some(arn) => (
                "PutRolePermissionsBoundary",
                vec![("PermissionsBoundary".into(), arn)],
            ),
            None => ("DeleteRolePermissionsBoundary", Vec::new()),
        };
        let (old_boundary, new_boundary) = (boundary(previous), boundary(next));
        if old_boundary != new_boundary {
            steps.push((set_boundary(new_boundary), set_boundary(old_boundary)));
        }
        let (old_tags, new_tags) = (iam_role_tags(previous), iam_role_tags(next));
        let pick =
            |tags: &BTreeMap<String, String>, keys: &[&String]| -> BTreeMap<String, String> {
                keys.iter()
                    .filter_map(|key| tags.get(*key).map(|value| ((*key).clone(), value.clone())))
                    .collect()
            };
        let added: Vec<&String> = new_tags
            .keys()
            .filter(|key| !old_tags.contains_key(*key))
            .collect();
        let modified: Vec<&String> = new_tags
            .iter()
            .filter(|(key, value)| old_tags.get(*key).is_some_and(|old| old != *value))
            .map(|(key, _)| key)
            .collect();
        let removed: Vec<&String> = old_tags
            .keys()
            .filter(|key| !new_tags.contains_key(*key))
            .collect();
        if !added.is_empty() {
            steps.push((tag_role(&pick(&new_tags, &added)), untag_role(&added)));
        }
        if !modified.is_empty() {
            steps.push((
                tag_role(&pick(&new_tags, &modified)),
                tag_role(&pick(&old_tags, &modified)),
            ));
        }
        if !removed.is_empty() {
            steps.push((untag_role(&removed), tag_role(&pick(&old_tags, &removed))));
        }

        let mut applied = Vec::new();
        for (forward, revert) in steps {
            if let Err(error) = self.iam_role_call(logical_id, role, &forward).await {
                for revert in applied.iter().rev() {
                    if let Err(rollback) = self.iam_role_call(logical_id, role, revert).await {
                        return Err(CfnError::ResourceFailed(format!(
                            "{error}; IAM role rollback failed: {rollback}"
                        )));
                    }
                }
                return Err(error);
            }
            applied.push(revert);
        }
        Ok(())
    }

    async fn iam_role_call(
        &self,
        logical_id: &str,
        role: &str,
        (action, params): &IamRoleCall,
    ) -> Result<(), CfnError> {
        let mut form = format!("Action={action}&Version=2010-05-08&RoleName={}", enc(role));
        for (key, value) in params {
            form.push_str(&format!("&{key}={}", enc(value)));
        }
        let (status, response) = self
            .call("iam", Method::POST, "/", form_host(), Bytes::from(form))
            .await?;
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "IAM {action} for {logical_id} failed ({status}): {}",
                String::from_utf8_lossy(&response)
            )));
        }
        Ok(())
    }

    async fn lambda_function(
        &self,
        logical_id: &str,
        stack_name: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let reserved = lambda_reserved_concurrency(logical_id, props)?;
        let tracing = lambda_tracing_mode(logical_id, props)?;
        let name = props
            .get("FunctionName")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| generate_name(stack_name, logical_id, 64));

        // The owning Lambda service resolves image references through the ECR integration.
        let code = self.resolve_code(props).await?;

        let mut body = json!({
            "FunctionName": name,
            "Code": code,
        });
        let obj = body.as_object_mut().unwrap();
        for (cfn, api) in [
            ("Handler", "Handler"),
            ("Runtime", "Runtime"),
            ("PackageType", "PackageType"),
            ("ImageConfig", "ImageConfig"),
            ("Role", "Role"),
            ("Description", "Description"),
            ("Architectures", "Architectures"),
            ("LoggingConfig", "LoggingConfig"),
        ] {
            if let Some(v) = props.get(cfn) {
                obj.insert(api.to_string(), v.clone());
            }
        }
        if let Some(m) = props.get("MemorySize") {
            obj.insert("MemorySize".into(), coerce_number(m));
        }
        if let Some(t) = props.get("Timeout") {
            obj.insert("Timeout".into(), coerce_number(t));
        }
        if let Some(env) = props.get("Environment") {
            obj.insert("Environment".into(), env.clone());
        }
        if let Some(vpc) = props.get("VpcConfig") {
            obj.insert("VpcConfig".into(), vpc.clone());
        }
        if let Some(mode) = tracing {
            obj.insert("TracingConfig".into(), json!({"Mode": mode}));
        }

        let (status, resp) = self
            .call(
                "lambda",
                Method::POST,
                "/2015-03-31/functions",
                json_host(),
                Bytes::from(body.to_string()),
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "Lambda CreateFunction for {logical_id} failed ({status}): {}",
                String::from_utf8_lossy(&resp)
            )));
        }
        if let Some(reserved) = reserved {
            if let Err(error) = self
                .set_lambda_reserved_concurrency(logical_id, &name, Some(reserved))
                .await
            {
                return match self.delete_function(&name).await {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(with_cleanup_failure(error, cleanup)),
                };
            }
        }
        let parsed: Value = serde_json::from_slice(&resp).unwrap_or(Value::Null);
        let arn = parsed
            .get("FunctionArn")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "arn:aws:lambda:{}:{}:function:{name}",
                    self.region, self.account
                )
            });

        let mut attrs = std::collections::BTreeMap::new();
        attrs.insert("Arn".into(), arn);
        Ok(ResolvedResource {
            ref_value: name,
            attributes: attrs,
        })
    }

    async fn update_lambda_function(
        &self,
        logical_id: &str,
        function: &str,
        previous_props: &Value,
        props: &Value,
    ) -> Result<(), CfnError> {
        let package = crate::function_package::FunctionPackage::parse(props)?;
        let reserved = lambda_reserved_concurrency(logical_id, props)?;
        let tracing = lambda_tracing_mode(logical_id, props)?;
        // Stacks created before TracingConfig was forwarded may hold a value Lambda never saw.
        let previous_tracing = lambda_tracing_mode(logical_id, previous_props)
            .ok()
            .flatten();
        let architectures = props
            .get("Architectures")
            .cloned()
            .unwrap_or_else(|| json!(["x86_64"]));
        let previous_architectures = previous_props
            .get("Architectures")
            .cloned()
            .unwrap_or_else(|| json!(["x86_64"]));
        let code = if previous_props.get("Code") != props.get("Code")
            || architectures != previous_architectures
            || (props
                .get("Code")
                .and_then(|code| code.get("ZipFile"))
                .is_some()
                && props.get("Runtime") != previous_props.get("Runtime"))
        {
            let mut code = self.resolve_code(props).await?;
            code["Architectures"] = architectures;
            Some(code)
        } else {
            None
        };
        let previous = self
            .call_json(
                "lambda",
                Method::GET,
                &format!("/2019-09-30/functions/{function}/concurrency"),
                json!({}),
                logical_id,
            )
            .await?;
        let previous = lambda_reserved_concurrency(logical_id, &previous)?;
        let changed = previous != reserved;
        if changed {
            self.set_lambda_reserved_concurrency(logical_id, function, reserved)
                .await?;
        }
        let result = async {
            if let Some(code) = code {
                self.call_json(
                    "lambda",
                    Method::PUT,
                    &format!("/2015-03-31/functions/{function}/code"),
                    code,
                    logical_id,
                )
                .await?;
            }

            let configuration = |properties: &Value, tracing: Option<&str>| {
                let mut configuration = mapped_properties(
                    properties,
                    &[
                        ("Handler", "Handler"),
                        ("Runtime", "Runtime"),
                        ("Role", "Role"),
                        ("Description", "Description"),
                        ("Environment", "Environment"),
                        ("VpcConfig", "VpcConfig"),
                        ("ImageConfig", "ImageConfig"),
                    ],
                );
                if package == crate::function_package::FunctionPackage::Image
                    && properties.get("ImageConfig").is_none()
                {
                    configuration["ImageConfig"] = json!({});
                }
                if let Some(memory) = properties.get("MemorySize") {
                    configuration["MemorySize"] = coerce_number(memory);
                }
                if let Some(timeout) = properties.get("Timeout") {
                    configuration["Timeout"] = coerce_number(timeout);
                }
                // Removing TracingConfig resets the function to the Lambda default, as in AWS.
                configuration["TracingConfig"] = json!({"Mode": tracing.unwrap_or("PassThrough")});
                configuration["LoggingConfig"] = lambda_logging_configuration(function, properties);
                configuration
            };
            let next = configuration(props, tracing);
            if next != configuration(previous_props, previous_tracing) {
                self.call_json(
                    "lambda",
                    Method::PUT,
                    &format!("/2015-03-31/functions/{function}/configuration"),
                    next,
                    logical_id,
                )
                .await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            if changed {
                if let Err(rollback) = self
                    .set_lambda_reserved_concurrency(logical_id, function, previous)
                    .await
                {
                    return Err(CfnError::ResourceFailed(format!(
                        "{error}; Lambda concurrency rollback failed: {rollback}"
                    )));
                }
            }
            return Err(error);
        }
        Ok(())
    }

    async fn set_lambda_reserved_concurrency(
        &self,
        logical_id: &str,
        function: &str,
        reserved: Option<u32>,
    ) -> Result<(), CfnError> {
        let (method, body) = match reserved {
            Some(value) => (Method::PUT, json!({"ReservedConcurrentExecutions":value})),
            None => (Method::DELETE, json!({})),
        };
        self.call_json(
            "lambda",
            method,
            &format!("/2017-10-31/functions/{function}/concurrency"),
            body,
            logical_id,
        )
        .await?;
        Ok(())
    }

    async fn lambda_version(&self, props: &Value) -> Result<ResolvedResource, CfnError> {
        let function = props
            .get("FunctionName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let (status, resp) = self
            .call(
                "lambda",
                Method::POST,
                &format!("/2015-03-31/functions/{function}/versions"),
                json_host(),
                Bytes::from("{}"),
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "Lambda PublishVersion for {function} failed ({status}): {}",
                String::from_utf8_lossy(&resp)
            )));
        }
        let parsed: Value = serde_json::from_slice(&resp).map_err(|error| {
            CfnError::ResourceFailed(format!(
                "Lambda PublishVersion for {function} returned invalid JSON: {error}"
            ))
        })?;
        let version = required_response_string(&parsed, "Version", &function)?;
        let arn = required_response_string(&parsed, "FunctionArn", &function)?;
        let mut attrs = std::collections::BTreeMap::new();
        attrs.insert("Version".into(), version);
        Ok(ResolvedResource {
            ref_value: arn,
            attributes: attrs,
        })
    }

    async fn lambda_permission(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let function = required_property(props, "FunctionName", logical_id)?;
        let mut body = mapped_properties(
            props,
            &[
                ("Action", "Action"),
                ("Principal", "Principal"),
                ("SourceArn", "SourceArn"),
                ("SourceAccount", "SourceAccount"),
                ("EventSourceToken", "EventSourceToken"),
                ("FunctionUrlAuthType", "FunctionUrlAuthType"),
                ("PrincipalOrgID", "PrincipalOrgID"),
            ],
        );
        body["StatementId"] = json!(logical_id);
        self.call_json(
            "lambda",
            Method::POST,
            &format!("/2015-03-31/functions/{function}/policy"),
            body,
            logical_id,
        )
        .await?;
        Ok(ResolvedResource {
            ref_value: format!("{function}|{logical_id}"),
            attributes: Default::default(),
        })
    }

    async fn lambda_event_source_mapping(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_lambda_event_source_mapping(logical_id, props)?;
        let response = self
            .call_json(
                "lambda",
                Method::POST,
                "/2015-03-31/event-source-mappings",
                lambda_event_source_mapping_create_body(props),
                logical_id,
            )
            .await?;
        let uuid = required_response_string(&response, "UUID", logical_id)?;
        let mapping_arn = required_response_string(&response, "EventSourceMappingArn", logical_id)?;
        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert("Id".into(), uuid.clone());
        attributes.insert("EventSourceMappingArn".into(), mapping_arn);
        Ok(ResolvedResource {
            ref_value: uuid,
            attributes,
        })
    }

    async fn update_lambda_event_source_mapping(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_lambda_event_source_mapping(logical_id, previous)?;
        validate_lambda_event_source_mapping(logical_id, props)?;
        if ["FunctionName", "EventSourceArn", "StartingPosition"]
            .iter()
            .any(|name| previous.get(*name) != props.get(*name))
        {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::Lambda::EventSourceMapping function, event source, and starting position require replacement for {logical_id}"
            )));
        }
        let mut body = json!({
            "BatchSize": props.get("BatchSize").cloned().unwrap_or_else(|| {
                json!(lambda_event_source_mapping_default_batch_size(props))
            }),
            "Enabled": props.get("Enabled").cloned().unwrap_or(json!(true)),
            "FunctionResponseTypes": props
                .get("FunctionResponseTypes")
                .cloned()
                .unwrap_or_else(|| json!([])),
        });
        body["MaximumBatchingWindowInSeconds"] = props
            .get("MaximumBatchingWindowInSeconds")
            .cloned()
            .unwrap_or(json!(0));
        for field in ["ScalingConfig", "ProvisionedPollerConfig"] {
            if props.get(field).is_some() || previous.get(field).is_some() {
                body[field] = props.get(field).cloned().unwrap_or(json!({}));
            }
        }
        self.call_json(
            "lambda",
            Method::PUT,
            &format!("/2015-03-31/event-source-mappings/{}", current.ref_value),
            body,
            logical_id,
        )
        .await?;
        Ok(current.clone())
    }

    async fn apigateway_rest_api(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let mut body = mapped_properties(
            props,
            &[
                ("Name", "name"),
                ("Description", "description"),
                ("EndpointConfiguration", "endpointConfiguration"),
                ("BinaryMediaTypes", "binaryMediaTypes"),
                ("MinimumCompressionSize", "minimumCompressionSize"),
                ("ApiKeySourceType", "apiKeySource"),
            ],
        );
        if body.get("name").is_none() {
            body["name"] = json!(logical_id);
        }
        if let Some(policy) = props.get("Policy") {
            body["policy"] = json!(policy.to_string());
        }
        let response = self
            .call_json("apigateway", Method::POST, "/restapis", body, logical_id)
            .await?;
        let id = required_response_string(&response, "id", logical_id)?;
        let mut attributes = std::collections::BTreeMap::new();
        if let Some(root) = response.get("rootResourceId").and_then(Value::as_str) {
            attributes.insert("RootResourceId".into(), root.to_string());
        }
        Ok(ResolvedResource {
            ref_value: id,
            attributes,
        })
    }

    async fn apigateway_resource(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let api = required_property(props, "RestApiId", logical_id)?;
        let parent = required_property(props, "ParentId", logical_id)?;
        let body = mapped_properties(props, &[("PathPart", "pathPart")]);
        let response = self
            .call_json(
                "apigateway",
                Method::POST,
                &format!("/restapis/{api}/resources/{parent}"),
                body,
                logical_id,
            )
            .await?;
        Ok(ResolvedResource {
            ref_value: required_response_string(&response, "id", logical_id)?,
            attributes: Default::default(),
        })
    }

    async fn apigateway_method(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let method_responses = apigateway_responses(
            props.get("MethodResponses"),
            logical_id,
            "MethodResponses",
            &[
                ("StatusCode", "statusCode"),
                ("ResponseParameters", "responseParameters"),
                ("ResponseModels", "responseModels"),
            ],
        )?;
        let integration_responses = apigateway_responses(
            props.pointer("/Integration/IntegrationResponses"),
            logical_id,
            "Integration.IntegrationResponses",
            &[
                ("StatusCode", "statusCode"),
                ("ResponseParameters", "responseParameters"),
                ("ResponseTemplates", "responseTemplates"),
                ("SelectionPattern", "selectionPattern"),
            ],
        )?;
        let api = required_property(props, "RestApiId", logical_id)?;
        let resource = required_property(props, "ResourceId", logical_id)?;
        let method = required_property(props, "HttpMethod", logical_id)?;
        let body = mapped_properties(
            props,
            &[
                ("AuthorizationType", "authorizationType"),
                ("AuthorizerId", "authorizerId"),
                ("ApiKeyRequired", "apiKeyRequired"),
                ("RequestParameters", "requestParameters"),
                ("RequestModels", "requestModels"),
                ("RequestValidatorId", "requestValidatorId"),
            ],
        );
        self.call_json(
            "apigateway",
            Method::PUT,
            &format!("/restapis/{api}/resources/{resource}/methods/{method}"),
            body,
            logical_id,
        )
        .await?;
        for (status, body) in method_responses {
            self.call_json(
                "apigateway",
                Method::PUT,
                &format!(
                    "/restapis/{api}/resources/{resource}/methods/{method}/responses/{status}"
                ),
                body,
                logical_id,
            )
            .await?;
        }
        if let Some(integration) = props.get("Integration") {
            let body = mapped_properties(
                integration,
                &[
                    ("Type", "type"),
                    ("IntegrationHttpMethod", "httpMethod"),
                    ("Uri", "uri"),
                    ("Credentials", "credentials"),
                    ("RequestParameters", "requestParameters"),
                    ("RequestTemplates", "requestTemplates"),
                    ("PassthroughBehavior", "passthroughBehavior"),
                    ("ContentHandling", "contentHandling"),
                    ("TimeoutInMillis", "timeoutInMillis"),
                ],
            );
            self.call_json(
                "apigateway",
                Method::PUT,
                &format!("/restapis/{api}/resources/{resource}/methods/{method}/integration"),
                body,
                logical_id,
            )
            .await?;
        }
        for (status, body) in integration_responses {
            self.call_json("apigateway", Method::PUT,
                &format!("/restapis/{api}/resources/{resource}/methods/{method}/integration/responses/{status}"),
                body, logical_id).await?;
        }
        Ok(ResolvedResource {
            ref_value: format!("{api}:{resource}:{method}"),
            attributes: Default::default(),
        })
    }

    async fn apigateway_deployment(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let api = required_property(props, "RestApiId", logical_id)?;
        let mut body = mapped_properties(
            props,
            &[("StageName", "stageName"), ("Description", "description")],
        );
        if let Some(stage_description) =
            apigateway_stage_description(props.get("StageDescription"), logical_id)?
        {
            body["stageDescription"] = stage_description;
        }
        let response = self
            .call_json(
                "apigateway",
                Method::POST,
                &format!("/restapis/{api}/deployments"),
                body,
                logical_id,
            )
            .await?;
        Ok(ResolvedResource {
            ref_value: required_response_string(&response, "id", logical_id)?,
            attributes: Default::default(),
        })
    }

    async fn apigateway_v2_api(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        if props.get("Body").is_some()
            && props
                .get("ProtocolType")
                .is_some_and(|value| value != "HTTP")
        {
            return Err(CfnError::Validation(
                "HTTP API Body requires ProtocolType HTTP".into(),
            ));
        }
        let routes = props.get("Body").map(api_routes_from_body).transpose()?;
        let mut body = mapped_properties(
            props,
            &[
                ("Name", "name"),
                ("ProtocolType", "protocolType"),
                ("Description", "description"),
                ("RouteSelectionExpression", "routeSelectionExpression"),
            ],
        );
        if let Some(cors) = props.get("CorsConfiguration") {
            body["corsConfiguration"] = apigateway_v2_cors(cors, logical_id)?;
        }
        if let Some(definition) = props.get("Body") {
            body["name"] = definition
                .pointer("/info/title")
                .cloned()
                .unwrap_or_else(|| json!(logical_id));
            body["protocolType"] = json!("HTTP");
        }
        let response = self
            .call_json("apigatewayv2", Method::POST, "/v2/apis", body, logical_id)
            .await?;
        let api_id = required_response_string(&response, "apiId", logical_id)?;
        let endpoint = match required_response_string(&response, "apiEndpoint", logical_id) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                if let Err(cleanup) = self.delete_apigateway_v2_api(&api_id).await {
                    return Err(with_cleanup_failure(error, cleanup));
                }
                return Err(error);
            }
        };
        if let Some(routes) = routes {
            if let Err(error) = self
                .create_api_body_routes(logical_id, &api_id, &routes)
                .await
            {
                let _ = self.delete_apigateway_v2_api(&api_id).await;
                return Err(error);
            }
        }
        Ok(ResolvedResource {
            ref_value: api_id.clone(),
            attributes: std::collections::BTreeMap::from([
                ("ApiId".into(), api_id.clone()),
                ("ApiEndpoint".into(), endpoint),
                (
                    "ExecuteApiArn".into(),
                    format!(
                        "arn:aws:execute-api:{}:{}:{api_id}",
                        self.region, self.account
                    ),
                ),
            ]),
        })
    }

    async fn create_api_body_routes(
        &self,
        logical_id: &str,
        api_id: &str,
        routes: &[(String, String, String)],
    ) -> Result<(), CfnError> {
        for (route_key, uri, payload_version) in routes {
            let integration = self
                .call_json(
                    "apigatewayv2",
                    Method::POST,
                    &format!("/v2/apis/{api_id}/integrations"),
                    json!({
                        "integrationType":"AWS_PROXY",
                        "integrationUri":uri,
                        "integrationMethod":"POST",
                        "payloadFormatVersion":payload_version
                    }),
                    logical_id,
                )
                .await?;
            let integration_id =
                required_response_string(&integration, "integrationId", logical_id)?;
            self.call_json(
                "apigatewayv2",
                Method::POST,
                &format!("/v2/apis/{api_id}/routes"),
                json!({"routeKey":route_key,"target":format!("integrations/{integration_id}")}),
                logical_id,
            )
            .await?;
        }
        Ok(())
    }

    async fn clear_api_body_routes(&self, logical_id: &str, api_id: &str) -> Result<(), CfnError> {
        let routes = self
            .call_json(
                "apigatewayv2",
                Method::GET,
                &format!("/v2/apis/{api_id}/routes"),
                json!({}),
                logical_id,
            )
            .await?;
        for route in routes["items"].as_array().into_iter().flatten() {
            let route_id = required_response_string(route, "routeId", logical_id)?;
            self.call_json(
                "apigatewayv2",
                Method::DELETE,
                &format!("/v2/apis/{api_id}/routes/{route_id}"),
                json!({}),
                logical_id,
            )
            .await?;
        }
        let integrations = self
            .call_json(
                "apigatewayv2",
                Method::GET,
                &format!("/v2/apis/{api_id}/integrations"),
                json!({}),
                logical_id,
            )
            .await?;
        for integration in integrations["items"].as_array().into_iter().flatten() {
            let integration_id =
                required_response_string(integration, "integrationId", logical_id)?;
            self.call_json(
                "apigatewayv2",
                Method::DELETE,
                &format!("/v2/apis/{api_id}/integrations/{integration_id}"),
                json!({}),
                logical_id,
            )
            .await?;
        }
        Ok(())
    }

    async fn apigateway_v2_integration(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let api = required_property(props, "ApiId", logical_id)?;
        let body = mapped_properties(
            props,
            &[
                ("IntegrationType", "integrationType"),
                ("IntegrationUri", "integrationUri"),
                ("IntegrationMethod", "integrationMethod"),
                ("IntegrationSubtype", "integrationSubtype"),
                ("PayloadFormatVersion", "payloadFormatVersion"),
                ("TimeoutInMillis", "timeoutInMillis"),
                ("RequestParameters", "requestParameters"),
            ],
        );
        let response = self
            .call_json(
                "apigatewayv2",
                Method::POST,
                &format!("/v2/apis/{api}/integrations"),
                body,
                logical_id,
            )
            .await?;
        Ok(ResolvedResource {
            ref_value: required_response_string(&response, "integrationId", logical_id)?,
            attributes: Default::default(),
        })
    }

    async fn apigateway_v2_route(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let api = required_property(props, "ApiId", logical_id)?;
        let body = mapped_properties(
            props,
            &[
                ("RouteKey", "routeKey"),
                ("Target", "target"),
                ("AuthorizationType", "authorizationType"),
                ("AuthorizerId", "authorizerId"),
                ("AuthorizationScopes", "authorizationScopes"),
                ("ApiKeyRequired", "apiKeyRequired"),
            ],
        );
        let response = self
            .call_json(
                "apigatewayv2",
                Method::POST,
                &format!("/v2/apis/{api}/routes"),
                body,
                logical_id,
            )
            .await?;
        Ok(ResolvedResource {
            ref_value: required_response_string(&response, "routeId", logical_id)?,
            attributes: Default::default(),
        })
    }

    async fn apigateway_v2_stage(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let api = required_property(props, "ApiId", logical_id)?;
        let mut body = mapped_properties(
            props,
            &[
                ("StageName", "stageName"),
                ("AutoDeploy", "autoDeploy"),
                ("DeploymentId", "deploymentId"),
                ("Description", "description"),
                ("StageVariables", "stageVariables"),
                ("DefaultRouteSettings", "defaultRouteSettings"),
            ],
        );
        if let Some(settings) = props.get("AccessLogSettings") {
            body["accessLogSettings"] = apigateway_v2_access_log_settings(settings, logical_id)?;
        }
        self.call_json(
            "apigatewayv2",
            Method::POST,
            &format!("/v2/apis/{api}/stages"),
            body,
            logical_id,
        )
        .await?;
        Ok(ResolvedResource {
            ref_value: required_property(props, "StageName", logical_id)?,
            attributes: Default::default(),
        })
    }

    async fn update_apigateway_rest_api(
        &self,
        logical_id: &str,
        api_id: &str,
        previous: &Value,
        props: &Value,
    ) -> Result<(), CfnError> {
        ensure_only_supported_changes(
            logical_id,
            "AWS::ApiGateway::RestApi",
            previous,
            props,
            &[
                "Name",
                "Description",
                "EndpointConfiguration",
                "BinaryMediaTypes",
                "MinimumCompressionSize",
                "ApiKeySourceType",
                "Policy",
            ],
        )?;
        let mut operations = Vec::new();
        if previous.get("Policy") != props.get("Policy") {
            operations.push(match props.get("Policy") {
                Some(policy) => {
                    json!({"op":"replace", "path":"/policy", "value":policy.to_string()})
                }
                None => json!({"op":"remove", "path":"/policy"}),
            });
        }
        for (property, path, default) in [
            ("Name", "/name", json!(logical_id)),
            ("Description", "/description", Value::Null),
            (
                "MinimumCompressionSize",
                "/minimumCompressionSize",
                Value::Null,
            ),
            ("ApiKeySourceType", "/apiKeySource", json!("HEADER")),
        ] {
            let old = effective_property(previous, property, default.clone());
            let new = effective_property(props, property, default);
            if old != new {
                operations.push(json!({ "op": "add", "path": path, "value": new }));
            }
        }

        let previous_endpoint = endpoint_types(previous);
        let next_endpoint = endpoint_types(props);
        if previous_endpoint != next_endpoint {
            operations.push(json!({
                "op": "add",
                "path": "/endpointConfiguration/types",
                "value": next_endpoint,
            }));
        }

        let previous_binary = binary_media_types(previous);
        let next_binary = binary_media_types(props);
        if previous_binary != next_binary {
            for index in (0..previous_binary.len()).rev() {
                operations.push(json!({
                    "op": "remove",
                    "path": format!("/binaryMediaTypes/{index}"),
                }));
            }
            for value in next_binary {
                operations.push(json!({
                    "op": "add",
                    "path": "/binaryMediaTypes/-",
                    "value": value,
                }));
            }
        }

        if operations.is_empty() {
            return Err(CfnError::ResourceFailed(format!(
                "no supported AWS::ApiGateway::RestApi properties changed for {logical_id}"
            )));
        }
        self.call_json(
            "apigateway",
            Method::PATCH,
            &format!("/restapis/{api_id}"),
            json!({ "patchOperations": operations }),
            logical_id,
        )
        .await?;
        Ok(())
    }

    async fn update_apigateway_v2_api(
        &self,
        logical_id: &str,
        api_id: &str,
        previous: &Value,
        props: &Value,
    ) -> Result<Value, CfnError> {
        ensure_only_supported_changes(
            logical_id,
            "AWS::ApiGatewayV2::Api",
            previous,
            props,
            &[
                "Name",
                "ProtocolType",
                "Description",
                "RouteSelectionExpression",
                "CorsConfiguration",
                "Body",
            ],
        )?;
        if previous.get("ProtocolType") != props.get("ProtocolType") {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::ApiGatewayV2::Api ProtocolType cannot be updated for {logical_id}"
            )));
        }
        if props.get("Body").is_some()
            && props
                .get("ProtocolType")
                .is_some_and(|value| value != "HTTP")
        {
            return Err(CfnError::Validation(
                "HTTP API Body requires ProtocolType HTTP".into(),
            ));
        }
        let new_routes = props.get("Body").map(api_routes_from_body).transpose()?;
        let old_routes = previous.get("Body").map(api_routes_from_body).transpose()?;
        let mut body = mapped_properties(
            props,
            &[
                ("Name", "name"),
                ("Description", "description"),
                ("RouteSelectionExpression", "routeSelectionExpression"),
            ],
        );
        if let Some(cors) = props.get("CorsConfiguration") {
            body["corsConfiguration"] = apigateway_v2_cors(cors, logical_id)?;
        }
        if let Some(title) = props
            .get("Body")
            .and_then(|value| value.pointer("/info/title"))
        {
            body["name"] = title.clone();
        }
        reset_removed_property(&mut body, previous, props, "Name", "name", Value::Null);
        reset_removed_property(
            &mut body,
            previous,
            props,
            "Description",
            "description",
            Value::Null,
        );
        let default_route_selection =
            if previous.get("ProtocolType").and_then(Value::as_str) == Some("WEBSOCKET") {
                Value::Null
            } else {
                json!("$request.method $request.path")
            };
        reset_removed_property(
            &mut body,
            previous,
            props,
            "RouteSelectionExpression",
            "routeSelectionExpression",
            default_route_selection,
        );
        reset_removed_property(
            &mut body,
            previous,
            props,
            "CorsConfiguration",
            "corsConfiguration",
            Value::Null,
        );
        let response = self
            .call_json(
                "apigatewayv2",
                Method::PATCH,
                &format!("/v2/apis/{api_id}"),
                body,
                logical_id,
            )
            .await?;
        if previous.get("Body") != props.get("Body") {
            self.clear_api_body_routes(logical_id, api_id).await?;
            if let Some(routes) = new_routes {
                if let Err(error) = self
                    .create_api_body_routes(logical_id, api_id, &routes)
                    .await
                {
                    let _ = self.clear_api_body_routes(logical_id, api_id).await;
                    if let Some(routes) = old_routes {
                        let _ = self
                            .create_api_body_routes(logical_id, api_id, &routes)
                            .await;
                    }
                    return Err(error);
                }
            }
        }
        Ok(response)
    }

    async fn update_apigateway_v2_integration(
        &self,
        logical_id: &str,
        integration_id: &str,
        previous: &Value,
        props: &Value,
    ) -> Result<(), CfnError> {
        ensure_only_supported_changes(
            logical_id,
            "AWS::ApiGatewayV2::Integration",
            previous,
            props,
            &[
                "ApiId",
                "IntegrationType",
                "IntegrationUri",
                "IntegrationMethod",
                "IntegrationSubtype",
                "PayloadFormatVersion",
                "TimeoutInMillis",
                "RequestParameters",
            ],
        )?;
        let api = required_property(props, "ApiId", logical_id)?;
        let mut body = mapped_properties(
            props,
            &[
                ("IntegrationType", "integrationType"),
                ("IntegrationUri", "integrationUri"),
                ("IntegrationMethod", "integrationMethod"),
                ("IntegrationSubtype", "integrationSubtype"),
                ("PayloadFormatVersion", "payloadFormatVersion"),
                ("TimeoutInMillis", "timeoutInMillis"),
                ("RequestParameters", "requestParameters"),
            ],
        );
        for (source, target, default) in [
            ("IntegrationType", "integrationType", Value::Null),
            ("IntegrationUri", "integrationUri", Value::Null),
            ("IntegrationMethod", "integrationMethod", Value::Null),
            ("IntegrationSubtype", "integrationSubtype", Value::Null),
            ("PayloadFormatVersion", "payloadFormatVersion", Value::Null),
            ("TimeoutInMillis", "timeoutInMillis", json!(30_000)),
            ("RequestParameters", "requestParameters", json!({})),
        ] {
            reset_removed_property(&mut body, previous, props, source, target, default);
        }
        self.call_json(
            "apigatewayv2",
            Method::PATCH,
            &format!("/v2/apis/{api}/integrations/{integration_id}"),
            body,
            logical_id,
        )
        .await?;
        Ok(())
    }

    async fn update_apigateway_v2_route(
        &self,
        logical_id: &str,
        route_id: &str,
        previous: &Value,
        props: &Value,
    ) -> Result<(), CfnError> {
        ensure_only_supported_changes(
            logical_id,
            "AWS::ApiGatewayV2::Route",
            previous,
            props,
            &[
                "ApiId",
                "RouteKey",
                "Target",
                "AuthorizationType",
                "AuthorizerId",
                "AuthorizationScopes",
                "ApiKeyRequired",
            ],
        )?;
        let api = required_property(props, "ApiId", logical_id)?;
        let mut body = mapped_properties(
            props,
            &[
                ("RouteKey", "routeKey"),
                ("Target", "target"),
                ("AuthorizationType", "authorizationType"),
                ("AuthorizerId", "authorizerId"),
                ("AuthorizationScopes", "authorizationScopes"),
                ("ApiKeyRequired", "apiKeyRequired"),
            ],
        );
        for (source, target, default) in [
            ("RouteKey", "routeKey", Value::Null),
            ("Target", "target", Value::Null),
            ("AuthorizationType", "authorizationType", json!("NONE")),
            ("AuthorizerId", "authorizerId", Value::Null),
            ("AuthorizationScopes", "authorizationScopes", json!([])),
            ("ApiKeyRequired", "apiKeyRequired", json!(false)),
        ] {
            reset_removed_property(&mut body, previous, props, source, target, default);
        }
        self.call_json(
            "apigatewayv2",
            Method::PATCH,
            &format!("/v2/apis/{api}/routes/{route_id}"),
            body,
            logical_id,
        )
        .await?;
        Ok(())
    }

    async fn update_apigateway_v2_stage(
        &self,
        logical_id: &str,
        stage_name: &str,
        previous: &Value,
        props: &Value,
    ) -> Result<(), CfnError> {
        ensure_only_supported_changes(
            logical_id,
            "AWS::ApiGatewayV2::Stage",
            previous,
            props,
            &[
                "ApiId",
                "StageName",
                "AutoDeploy",
                "DeploymentId",
                "Description",
                "StageVariables",
                "DefaultRouteSettings",
                "AccessLogSettings",
            ],
        )?;
        let api = required_property(props, "ApiId", logical_id)?;
        let mut body = mapped_properties(
            props,
            &[
                ("AutoDeploy", "autoDeploy"),
                ("DeploymentId", "deploymentId"),
                ("Description", "description"),
                ("StageVariables", "stageVariables"),
                ("DefaultRouteSettings", "defaultRouteSettings"),
            ],
        );
        if let Some(settings) = props.get("AccessLogSettings") {
            body["accessLogSettings"] = apigateway_v2_access_log_settings(settings, logical_id)?;
        }
        for (source, target, default) in [
            ("AutoDeploy", "autoDeploy", json!(false)),
            ("DeploymentId", "deploymentId", Value::Null),
            ("Description", "description", Value::Null),
            ("StageVariables", "stageVariables", json!({})),
            ("DefaultRouteSettings", "defaultRouteSettings", json!({})),
            ("AccessLogSettings", "accessLogSettings", Value::Null),
        ] {
            reset_removed_property(&mut body, previous, props, source, target, default);
        }
        self.call_json(
            "apigatewayv2",
            Method::PATCH,
            &format!("/v2/apis/{api}/stages/{stage_name}"),
            body,
            logical_id,
        )
        .await?;
        Ok(())
    }

    /// Convert CFN inline source or an S3 deployment package into Lambda API ZIP bytes.
    async fn resolve_code(&self, props: &Value) -> Result<Value, CfnError> {
        let Some(code) = props.get("Code") else {
            return Err(CfnError::Validation(
                "Lambda function is missing Code".into(),
            ));
        };
        if crate::function_package::FunctionPackage::parse(props)?
            == crate::function_package::FunctionPackage::Image
        {
            let image = code
                .get("ImageUri")
                .and_then(Value::as_str)
                .filter(|uri| !uri.is_empty())
                .ok_or_else(|| {
                    CfnError::Validation("Image function Code requires ImageUri".into())
                })?;
            if code.as_object().is_none_or(|fields| fields.len() != 1) {
                return Err(CfnError::Validation(
                    "Image function Code supports only ImageUri".into(),
                ));
            }
            return Ok(json!({"ImageUri": image}));
        }
        if code.get("ImageUri").is_some() {
            return Err(CfnError::Validation(
                "Code.ImageUri requires PackageType Image".into(),
            ));
        }
        if let Some(source) = code.get("ZipFile") {
            const MAX_INLINE_BYTES: usize = 4 * 1024 * 1024;
            let source = source.as_str().ok_or_else(|| {
                CfnError::Validation("Lambda Code.ZipFile must be a source-code string".into())
            })?;
            if source.len() > MAX_INLINE_BYTES {
                return Err(CfnError::Validation(
                    "Lambda inline code exceeds 4 MiB".into(),
                ));
            }
            let filename =
                match props.get("Runtime").and_then(Value::as_str) {
                    Some(runtime) if runtime.starts_with("nodejs") => "index.js",
                    Some(runtime) if runtime.starts_with("python") => "index.py",
                    _ => return Err(CfnError::Validation(
                        "Lambda Code.ZipFile inline source requires a Node.js or Python runtime"
                            .into(),
                    )),
                };
            if props
                .get("Handler")
                .and_then(Value::as_str)
                .is_some_and(|handler| !handler.starts_with("index."))
            {
                return Err(CfnError::Validation(
                    "Lambda Code.ZipFile requires a handler in the index module".into(),
                ));
            }
            let source = source.to_owned();
            let archive = tokio::task::spawn_blocking(move || {
                use std::io::{Cursor, Write};
                let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
                let options = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated)
                    .last_modified_time(zip::DateTime::default())
                    .unix_permissions(0o644);
                archive
                    .start_file(filename, options)
                    .map_err(|_| CfnError::Internal)?;
                archive
                    .write_all(source.as_bytes())
                    .map_err(|_| CfnError::Internal)?;
                let bytes = archive
                    .finish()
                    .map_err(|_| CfnError::Internal)?
                    .into_inner();
                if bytes.len() > MAX_INLINE_BYTES {
                    return Err(CfnError::Validation(
                        "Lambda inline ZIP exceeds 4 MiB".into(),
                    ));
                }
                Ok(bytes)
            })
            .await
            .map_err(|_| CfnError::Internal)??;
            return Ok(
                json!({"ZipFile": base64::engine::general_purpose::STANDARD.encode(archive)}),
            );
        }
        self.resolve_s3_code(code).await
    }

    /// Resolve one versioned S3 deployment artifact for functions and layers alike.
    async fn resolve_s3_code(&self, code: &Value) -> Result<Value, CfnError> {
        let bucket = code.get("S3Bucket").and_then(Value::as_str);
        let key = code.get("S3Key").and_then(Value::as_str);
        if let (Some(bucket), Some(key)) = (bucket, key) {
            let mut path = format!(
                "/{}/{}",
                enc(bucket),
                key.split('/').map(enc).collect::<Vec<_>>().join("/")
            );
            if let Some(version) = code.get("S3ObjectVersion") {
                let version = version
                    .as_str()
                    .filter(|version| !version.is_empty())
                    .ok_or_else(|| CfnError::Validation("Invalid S3ObjectVersion".into()))?;
                path.push_str("?versionId=");
                path.push_str(&enc(version));
            }
            let response = self
                .call_response("s3", Method::GET, &path, path_host(), Bytes::new())
                .await?;
            let status = response.status().as_u16();
            if !response.status().is_success() {
                return Err(CfnError::ResourceFailed(format!(
                    "fetching Lambda code s3://{bucket}/{key} failed ({status})"
                )));
            }
            let bytes = read_s3_deployment_package(response)
                .await
                .map_err(|error| CfnError::ResourceFailed(error.to_string()))?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            return Ok(json!({ "ZipFile": b64 }));
        }
        Err(CfnError::Validation(
            "Lambda Code must provide ZipFile or S3Bucket/S3Key".into(),
        ))
    }

    // --- teardown -------------------------------------------------------------------------

    async fn delete_glue_database(&self, name: &str, props: &Value) -> Result<(), CfnError> {
        let catalog_id = required_property(props, "CatalogId", name)?;
        self.delete_aws_json_11(
            "glue",
            "AWSGlue.DeleteDatabase",
            json!({ "CatalogId": catalog_id, "Name": name }),
            name,
            &["EntityNotFoundException"],
        )
        .await
    }

    async fn delete_glue_table(&self, name: &str, props: &Value) -> Result<(), CfnError> {
        let catalog_id = required_property(props, "CatalogId", name)?;
        let database_name = required_property(props, "DatabaseName", name)?;
        self.delete_aws_json_11(
            "glue",
            "AWSGlue.DeleteTable",
            json!({
                "CatalogId": catalog_id,
                "DatabaseName": database_name,
                "Name": name,
            }),
            name,
            &["EntityNotFoundException"],
        )
        .await
    }

    async fn delete_kms_key(&self, key_id: &str, props: &Value) -> Result<(), CfnError> {
        let pending_window = kms_pending_window_days(props)?;
        self.delete_aws_json_11(
            "kms",
            "TrentService.ScheduleKeyDeletion",
            json!({
                "KeyId": key_id,
                "PendingWindowInDays": pending_window,
            }),
            key_id,
            &["NotFoundException", "KMSInvalidStateException"],
        )
        .await
    }

    async fn delete_kms_alias(&self, alias_name: &str) -> Result<(), CfnError> {
        self.delete_aws_json_11(
            "kms",
            "TrentService.DeleteAlias",
            json!({ "AliasName": alias_name }),
            alias_name,
            &["NotFoundException"],
        )
        .await
    }

    async fn delete_sqs_queue(&self, queue_url: &str) -> Result<(), CfnError> {
        self.call_aws_json(
            "sqs",
            "AmazonSQS.DeleteQueue",
            json!({"QueueUrl": queue_url}),
            queue_url,
        )
        .await
        .map(|_| ())
    }

    async fn delete_sns_topic(&self, topic_arn: &str) -> Result<(), CfnError> {
        self.call_aws_json(
            "sns",
            "AmazonSimpleNotificationService.DeleteTopic",
            json!({"TopicArn": topic_arn}),
            topic_arn,
        )
        .await
        .map(|_| ())
    }

    async fn delete_sns_subscription(&self, subscription_arn: &str) -> Result<(), CfnError> {
        self.call_aws_json(
            "sns",
            "AmazonSimpleNotificationService.Unsubscribe",
            json!({"SubscriptionArn": subscription_arn}),
            subscription_arn,
        )
        .await
        .map(|_| ())
    }

    async fn delete_events_event_bus(&self, name: &str) -> Result<(), CfnError> {
        let mut headers = json_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AWSEvents.DeleteEventBus"),
        );
        let (status, response) = self
            .call(
                "events",
                Method::POST,
                "/",
                headers,
                Bytes::from(json!({ "Name": name }).to_string()),
            )
            .await?;
        if (200..300).contains(&status)
            || aws_json_error_is(status, &response, "ResourceNotFoundException")
        {
            return Ok(());
        }
        Err(CfnError::ResourceFailed(format!(
            "EventBridge deletion for {name} failed ({status}): {}",
            String::from_utf8_lossy(&response)
        )))
    }

    async fn delete_events_rule(&self, name: &str, props: &Value) -> Result<(), CfnError> {
        let bus = event_bus_name(props);
        let mut request = json!({"Rule": name, "EventBusName": bus, "Limit": 100});
        let mut ids = Vec::new();
        let mut tokens = std::collections::BTreeSet::new();
        loop {
            let Some(page) = self
                .call_events_rule("ListTargetsByRule", request.clone(), name)
                .await?
            else {
                return Ok(());
            };
            let targets = page
                .get("Targets")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    CfnError::ResourceFailed(format!(
                        "EventBridge target list for {name} is invalid"
                    ))
                })?;
            for target in targets {
                ids.push(Value::String(required_response_string(target, "Id", name)?));
            }
            if ids.len() > 1000 {
                return Err(CfnError::ResourceFailed(format!(
                    "EventBridge target list for {name} exceeds the deletion limit"
                )));
            }
            let Some(token) = page
                .get("NextToken")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                break;
            };
            if !tokens.insert(token.to_string()) || tokens.len() > 100 {
                return Err(CfnError::ResourceFailed(format!(
                    "EventBridge target pagination for {name} did not complete"
                )));
            }
            request["NextToken"] = Value::String(token.to_string());
        }
        for batch in ids.chunks(10) {
            let Some(result) = self
                .call_events_rule(
                    "RemoveTargets",
                    json!({"Rule": name, "EventBusName": bus, "Ids": batch, "Force": true}),
                    name,
                )
                .await?
            else {
                return Ok(());
            };
            if result.get("FailedEntryCount").and_then(Value::as_u64) != Some(0) {
                return Err(CfnError::ResourceFailed(format!(
                    "EventBridge target removal for {name} failed: {result}"
                )));
            }
        }
        self.call_events_rule(
            "DeleteRule",
            json!({
                "Name": name,
                "EventBusName": bus,
                "Force": true,
            }),
            name,
        )
        .await
        .map(|_| ())
    }

    async fn call_events_rule(
        &self,
        operation: &str,
        body: Value,
        name: &str,
    ) -> Result<Option<Value>, CfnError> {
        let mut headers = json_11_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("AWSEvents.{operation}"))
                .map_err(|_| CfnError::Internal)?,
        );
        let (status, response) = self
            .call(
                "events",
                Method::POST,
                "/",
                headers,
                Bytes::from(body.to_string()),
            )
            .await?;
        if aws_json_error_is(status, &response, "ResourceNotFoundException") {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "EventBridge {operation} for {name} failed ({status}): {}",
                String::from_utf8_lossy(&response)
            )));
        }
        if response.is_empty() {
            return Ok(Some(Value::Null));
        }
        serde_json::from_slice(&response).map(Some).map_err(|_| {
            CfnError::ResourceFailed(format!(
                "EventBridge {operation} for {name} returned invalid JSON"
            ))
        })
    }

    async fn delete_pipes_pipe(&self, name: &str) -> Result<(), CfnError> {
        self.delete_call("pipes", &format!("/v1/pipes/{name}"), name)
            .await
    }

    async fn delete_logs_group(&self, name: &str) -> Result<(), CfnError> {
        self.call_logs("DeleteLogGroup", json!({"logGroupName": name}), name)
            .await
            .map(|_| ())
    }

    async fn delete_logs_stream(
        &self,
        group_name: &str,
        stream_name: &str,
    ) -> Result<(), CfnError> {
        self.call_logs(
            "DeleteLogStream",
            json!({
                "logGroupName": group_name,
                "logStreamName": stream_name,
            }),
            stream_name,
        )
        .await
        .map(|_| ())
    }

    async fn delete_bucket(&self, bucket: &str) -> Result<(), CfnError> {
        self.delete_s3_call(&format!("/{bucket}"), bucket).await
    }

    async fn delete_bucket_policy(&self, bucket: &str) -> Result<(), CfnError> {
        self.delete_s3_call(&format!("/{bucket}?policy"), bucket)
            .await
    }

    async fn delete_s3_call(&self, path: &str, physical_id: &str) -> Result<(), CfnError> {
        let (status, response) = self
            .call("s3", Method::DELETE, path, path_host(), Bytes::new())
            .await?;
        ensure_delete_succeeded("s3", physical_id, status, &response)
    }

    async fn delete_role(&self, role: &str, props: &Value) -> Result<(), CfnError> {
        if let Some(policies) = props.get("Policies").and_then(Value::as_array) {
            for policy in policies {
                let policy_name = policy
                    .get("PolicyName")
                    .and_then(Value::as_str)
                    .unwrap_or("inline");
                self.iam_role_teardown_action(
                    "DeleteRolePolicy",
                    role,
                    Some(("PolicyName", policy_name)),
                )
                .await?;
            }
        }

        if let Some(arns) = props.get("ManagedPolicyArns").and_then(Value::as_array) {
            for arn in arns.iter().filter_map(Value::as_str) {
                self.iam_role_teardown_action("DetachRolePolicy", role, Some(("PolicyArn", arn)))
                    .await?;
            }
        }

        self.iam_role_teardown_action("DeleteRole", role, None)
            .await
    }

    async fn iam_role_teardown_action(
        &self,
        action: &str,
        role: &str,
        policy: Option<(&str, &str)>,
    ) -> Result<(), CfnError> {
        let mut form = format!("Action={action}&Version=2010-05-08&RoleName={}", enc(role));
        if let Some((key, value)) = policy {
            form.push_str(&format!("&{key}={}", enc(value)));
        }
        let (status, response) = self
            .call("iam", Method::POST, "/", form_host(), Bytes::from(form))
            .await?;
        let target = match policy {
            Some((_, policy)) => format!("role {role}, policy {policy}"),
            None => format!("role {role}"),
        };
        ensure_delete_succeeded(&format!("IAM {action}"), &target, status, &response)
    }

    pub(crate) async fn associated_lambda_log_group(
        &self,
        function: &str,
    ) -> Result<Option<String>, CfnError> {
        // This is an association, never proof that CloudFormation owns the log group.
        let configuration = self
            .call_json(
                "lambda",
                Method::GET,
                &format!("/2015-03-31/functions/{function}/configuration"),
                json!({}),
                function,
            )
            .await?;
        let group = configuration
            .get("LoggingConfig")
            .and_then(|config| config.get("LogGroup"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("/aws/lambda/{function}"));
        let result = self
            .call_logs(
                "DescribeLogGroups",
                json!({"logGroupNamePrefix": group}),
                function,
            )
            .await?;
        let groups = result
            .get("logGroups")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                CfnError::ResourceFailed(
                    "CloudWatch Logs DescribeLogGroups returned no logGroups list".into(),
                )
            })?;
        Ok(groups
            .iter()
            .any(|entry| entry.get("logGroupName").and_then(Value::as_str) == Some(group.as_str()))
            .then_some(group))
    }

    async fn delete_function(&self, function: &str) -> Result<(), CfnError> {
        let (status, response) = self
            .call(
                "lambda",
                Method::DELETE,
                &format!("/2015-03-31/functions/{function}"),
                json_host(),
                Bytes::new(),
            )
            .await?;
        ensure_delete_succeeded("lambda", function, status, &response)
    }

    async fn delete_lambda_permission(&self, physical_id: &str) -> Result<(), CfnError> {
        let Some((function, statement_id)) = physical_id.rsplit_once('|') else {
            return Err(CfnError::ResourceFailed(format!(
                "invalid Lambda permission physical id: {physical_id}"
            )));
        };
        self.delete_call(
            "lambda",
            &format!("/2015-03-31/functions/{function}/policy/{statement_id}"),
            physical_id,
        )
        .await
    }

    async fn delete_lambda_event_source_mapping(&self, uuid: &str) -> Result<(), CfnError> {
        self.delete_call(
            "lambda",
            &format!("/2015-03-31/event-source-mappings/{uuid}"),
            uuid,
        )
        .await
    }

    async fn delete_apigateway_resource(
        &self,
        resource_id: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let api = required_property(props, "RestApiId", resource_id)?;
        self.delete_call(
            "apigateway",
            &format!("/restapis/{api}/resources/{resource_id}"),
            resource_id,
        )
        .await
    }

    async fn delete_apigateway_method(&self, physical_id: &str) -> Result<(), CfnError> {
        let Some((api, resource, method)) = parse_apigateway_method_id(physical_id) else {
            return Err(CfnError::ResourceFailed(format!(
                "invalid API Gateway method physical id: {physical_id}"
            )));
        };
        self.delete_call(
            "apigateway",
            &format!("/restapis/{api}/resources/{resource}/methods/{method}"),
            physical_id,
        )
        .await
    }

    async fn delete_apigateway_deployment(
        &self,
        deployment_id: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let api = required_property(props, "RestApiId", deployment_id)?;
        self.delete_call(
            "apigateway",
            &format!("/restapis/{api}/deployments/{deployment_id}"),
            deployment_id,
        )
        .await
    }

    async fn delete_apigateway_v2_integration(
        &self,
        integration_id: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let api = required_property(props, "ApiId", integration_id)?;
        self.delete_call(
            "apigatewayv2",
            &format!("/v2/apis/{api}/integrations/{integration_id}"),
            integration_id,
        )
        .await
    }

    async fn delete_apigateway_v2_route(
        &self,
        route_id: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let api = required_property(props, "ApiId", route_id)?;
        self.delete_call(
            "apigatewayv2",
            &format!("/v2/apis/{api}/routes/{route_id}"),
            route_id,
        )
        .await
    }

    async fn delete_apigateway_v2_stage(
        &self,
        stage_name: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let api = required_property(props, "ApiId", stage_name)?;
        self.delete_call(
            "apigatewayv2",
            &format!("/v2/apis/{api}/stages/{stage_name}"),
            stage_name,
        )
        .await
    }

    async fn delete_apigateway_rest_api(&self, api_id: &str) -> Result<(), CfnError> {
        self.delete_call("apigateway", &format!("/restapis/{api_id}"), api_id)
            .await
    }

    async fn delete_apigateway_v2_api(&self, api_id: &str) -> Result<(), CfnError> {
        self.delete_call("apigatewayv2", &format!("/v2/apis/{api_id}"), api_id)
            .await
    }

    // --- dispatch helper ------------------------------------------------------------------

    async fn delete_call(
        &self,
        service: &str,
        path: &str,
        physical_id: &str,
    ) -> Result<(), CfnError> {
        let (status, response) = self
            .call(service, Method::DELETE, path, json_host(), Bytes::new())
            .await?;
        ensure_delete_succeeded(service, physical_id, status, &response)
    }

    async fn call_aws_json(
        &self,
        service: &str,
        target: &str,
        body: Value,
        logical_id: &str,
    ) -> Result<Value, CfnError> {
        let mut headers = json_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(target).map_err(|_| CfnError::Internal)?,
        );
        let (status, response) = self
            .call(
                service,
                Method::POST,
                "/",
                headers,
                Bytes::from(body.to_string()),
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "{service} provisioning for {logical_id} failed ({status}): {}",
                String::from_utf8_lossy(&response)
            )));
        }
        if response.is_empty() {
            Ok(Value::Null)
        } else {
            serde_json::from_slice(&response).map_err(|error| {
                CfnError::ResourceFailed(format!(
                    "{service} returned invalid JSON for {logical_id}: {error}"
                ))
            })
        }
    }

    async fn call_aws_json_11(
        &self,
        service: &str,
        target: &str,
        body: Value,
        logical_id: &str,
    ) -> Result<Value, CfnError> {
        let mut headers = json_11_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(target).map_err(|_| CfnError::Internal)?,
        );
        let (status, response) = self
            .call(
                service,
                Method::POST,
                "/",
                headers,
                Bytes::from(body.to_string()),
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "{service} provisioning for {logical_id} failed ({status}): {}",
                String::from_utf8_lossy(&response)
            )));
        }
        if response.is_empty() {
            Ok(Value::Null)
        } else {
            serde_json::from_slice(&response).map_err(|error| {
                CfnError::ResourceFailed(format!(
                    "{service} returned invalid JSON for {logical_id}: {error}"
                ))
            })
        }
    }

    async fn delete_aws_json_11(
        &self,
        service: &str,
        target: &str,
        body: Value,
        physical_id: &str,
        accepted_errors: &[&str],
    ) -> Result<(), CfnError> {
        let mut headers = json_11_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(target).map_err(|_| CfnError::Internal)?,
        );
        let (status, response) = self
            .call(
                service,
                Method::POST,
                "/",
                headers,
                Bytes::from(body.to_string()),
            )
            .await?;
        if (200..300).contains(&status)
            || accepted_errors
                .iter()
                .any(|error| aws_json_error_is(status, &response, error))
        {
            return Ok(());
        }
        Err(CfnError::ResourceFailed(format!(
            "{service} deletion for {physical_id} failed ({status}): {}",
            String::from_utf8_lossy(&response)
        )))
    }

    async fn call_logs(
        &self,
        operation: &str,
        body: Value,
        logical_id: &str,
    ) -> Result<Value, CfnError> {
        self.call_logs_with_headers(operation, body, logical_id, json_11_host())
            .await
    }

    async fn call_logs_with_headers(
        &self,
        operation: &str,
        body: Value,
        logical_id: &str,
        mut headers: HeaderMap,
    ) -> Result<Value, CfnError> {
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("Logs_20140328.{operation}"))
                .map_err(|_| CfnError::Internal)?,
        );
        let (status, response) = self
            .call(
                "logs",
                Method::POST,
                "/",
                headers,
                Bytes::from(body.to_string()),
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "CloudWatch Logs {operation} for {logical_id} failed ({status}): {}",
                String::from_utf8_lossy(&response)
            )));
        }
        if response.is_empty() {
            Ok(Value::Null)
        } else {
            serde_json::from_slice(&response).map_err(|error| {
                CfnError::ResourceFailed(format!(
                    "CloudWatch Logs returned invalid JSON for {logical_id}: {error}"
                ))
            })
        }
    }

    async fn call_json(
        &self,
        service: &str,
        method: Method,
        path: &str,
        body: Value,
        logical_id: &str,
    ) -> Result<Value, CfnError> {
        let (status, response) = self
            .call(
                service,
                method,
                path,
                json_host(),
                Bytes::from(body.to_string()),
            )
            .await?;
        provisioning_json_response(service, logical_id, status, &response)
    }

    pub(crate) async fn call(
        &self,
        service: &str,
        method: Method,
        path: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<(u16, Bytes), CfnError> {
        let response = self
            .call_response(service, method, path, headers, body)
            .await?;
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .map_err(|_| CfnError::Internal)?;
        Ok((status, bytes))
    }

    async fn call_response(
        &self,
        service: &str,
        method: Method,
        path: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<axum::response::Response, CfnError> {
        let registry = self.registry.upgrade().ok_or(CfnError::Internal)?;
        let handler = registry
            .native_handler(&ServiceName::new(service))
            .ok_or_else(|| {
                CfnError::ResourceFailed(format!("service {service} is not available"))
            })?;
        let request = ServiceRequest {
            method,
            uri: path.parse().map_err(|_| CfnError::Internal)?,
            headers,
            body,
            region: self.region.clone(),
            account_id: self.account.clone(),
            request_id: uuid::Uuid::new_v4().to_string(),
        };
        let response = if let Some(dispatcher) = registry.internal_dispatcher() {
            let mut headers = request.headers;
            let caller = if self.execution_role.is_some() || self.delegated_caller.is_some() {
                "locallycloud-cloudformation"
            } else {
                self.caller_access_key.as_deref().unwrap_or("locallycloud")
            };
            headers.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_str(&format!(
                    "AWS4-HMAC-SHA256 Credential={caller}/19700101/{}/{service}/aws4_request",
                    self.region
                ))
                .map_err(|_| CfnError::Internal)?,
            );
            if let Some(role) = &self.execution_role {
                use locallycloud_core::integration::authorization::ServiceRoleAuthorizationRequest;
                use locallycloud_core::integration::RequestIdentity;
                let evaluator = registry
                    .authorization_evaluator(&ServiceName::new("iam"))
                    .ok_or_else(|| {
                        CfnError::ResourceFailed(
                            "IAM is required to use a CloudFormation execution role".into(),
                        )
                    })?;
                let source = self.source_stack_arn.as_ref().ok_or(CfnError::Internal)?;
                evaluator
                    .authorize_service_role_trust(ServiceRoleAuthorizationRequest {
                        execution_region: Some(self.region.clone()),
                        delegated_caller: None,
                        caller_context: Default::default(),
                        source_arn: Some(source.clone()),
                        caller: RequestIdentity {
                            account_id: self.account.clone(),
                            access_key_id: None,
                            arn: None,
                        },
                        role_arn: role.clone(),
                        service_principal: "cloudformation.amazonaws.com".into(),
                        action: "sts:AssumeRole".into(),
                        resource: role.clone(),
                    })
                    .map_err(|_| {
                        CfnError::ResourceFailed(
                            "The CloudFormation execution role does not exist or cannot be assumed"
                                .into(),
                        )
                    })?;
                IdentityPropagator::attach(
                    &mut headers,
                    &CallerIdentity::AssumedRole {
                        role_arn: role.clone(),
                        session_name: "cloudformation".into(),
                    },
                );
                headers.insert(
                    "x-locallycloud-source-arn",
                    HeaderValue::from_str(source).map_err(|_| CfnError::Internal)?,
                );
                headers.insert(
                    "x-locallycloud-source-account",
                    HeaderValue::from_str(&self.account).map_err(|_| CfnError::Internal)?,
                );
            } else if let Some(caller) = &self.delegated_caller {
                IdentityPropagator::attach(&mut headers, caller);
            } else if let Some(access_key) = &self.caller_access_key {
                let identity = locallycloud_core::integration::RequestIdentity {
                    account_id: self.account.clone(),
                    access_key_id: Some(access_key.clone()),
                    arn: None,
                };
                let principal = match dispatcher.resolve_caller_arn(&identity) {
                    Ok(Some(principal)) => Some(principal),
                    Ok(None) if !dispatcher.strict_sigv4_required() => {
                        // Match STS's permissive identity for unregistered local credentials.
                        Some(format!("arn:aws:iam::{}:root", self.account))
                    }
                    _ if dispatcher.strict_sigv4_required() => {
                        return Err(CfnError::ResourceFailed(
                            "CloudFormation caller identity could not be resolved".into(),
                        ))
                    }
                    _ => None,
                };
                if let Some(principal) = principal {
                    headers.insert(
                        locallycloud_core::integration::identity::PRINCIPAL_HEADER,
                        HeaderValue::from_str(&principal).map_err(|_| CfnError::Internal)?,
                    );
                }
            } else if dispatcher.strict_sigv4_required() {
                return Err(CfnError::ResourceFailed(
                    "CloudFormation caller identity could not be resolved".into(),
                ));
            }
            dispatcher
                .dispatch_scoped(
                    &request.method,
                    &request.uri,
                    &headers,
                    request.body,
                    &request.request_id,
                    &self.account,
                    &self.region,
                )
                .await
        } else {
            if self.execution_role.is_some() || self.delegated_caller.is_some() {
                return Err(CfnError::ResourceFailed(
                    "Internal dispatch is required to use a CloudFormation execution identity"
                        .into(),
                ));
            }
            handler.handle(request).await
        };
        let status = response.status().as_u16();
        tracing::debug!(
            service,
            status,
            "CloudFormation native resource call returned"
        );
        Ok(response)
    }
}

fn validate_glue_database_properties(logical_id: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::Glue::Database",
        props,
        &["CatalogId", "DatabaseInput"],
    )?;
    required_property(props, "CatalogId", logical_id)?;
    glue_input_name(logical_id, props, "DatabaseInput", "AWS::Glue::Database")?;
    Ok(())
}

fn validate_glue_table_properties(logical_id: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::Glue::Table",
        props,
        &[
            "CatalogId",
            "DatabaseName",
            "Name",
            "TableInput",
            "OpenTableFormatInput",
        ],
    )?;
    required_property(props, "CatalogId", logical_id)?;
    required_property(props, "DatabaseName", logical_id)?;
    glue_table_name(logical_id, props)?;
    if let Some(open) = props.get("OpenTableFormatInput") {
        let iceberg = open
            .get("IcebergInput")
            .filter(|value| value.is_object())
            .ok_or_else(|| {
                CfnError::Validation(format!(
                    "AWS::Glue::Table resource {logical_id} requires OpenTableFormatInput.IcebergInput"
                ))
            })?;
        ensure_known_properties(logical_id, "OpenTableFormatInput", open, &["IcebergInput"])?;
        ensure_known_properties(
            logical_id,
            "IcebergInput",
            iceberg,
            &["MetadataOperation", "Version", "IcebergTableInput"],
        )?;
    }
    Ok(())
}

fn glue_table_name<'a>(logical_id: &str, props: &'a Value) -> Result<&'a str, CfnError> {
    let name = props.get("Name");
    let input_name = props.get("TableInput").and_then(|input| input.get("Name"));
    if name.is_some() && input_name.is_some() && name != input_name {
        return Err(CfnError::Validation(format!(
            "AWS::Glue::Table resource {logical_id} has conflicting Name and TableInput.Name"
        )));
    }
    if props
        .get("TableInput")
        .is_some_and(|input| !input.is_object())
    {
        return Err(CfnError::Validation(format!(
            "AWS::Glue::Table resource {logical_id} requires TableInput to be an object"
        )));
    }
    name.or(input_name)
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty() && name.len() <= 255)
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::Glue::Table resource {logical_id} requires non-empty Name or TableInput.Name"
            ))
        })
}

fn glue_input_name<'a>(
    logical_id: &str,
    props: &'a Value,
    input_property: &str,
    resource_type: &str,
) -> Result<&'a str, CfnError> {
    props
        .get(input_property)
        .and_then(Value::as_object)
        .and_then(|input| input.get("Name"))
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "{resource_type} resource {logical_id} requires non-empty {input_property}.Name"
            ))
        })
}

fn validate_kms_key_properties(logical_id: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::KMS::Key",
        props,
        &[
            "Description",
            "KeyPolicy",
            "KeySpec",
            "KeyUsage",
            "Origin",
            "MultiRegion",
            "PendingWindowInDays",
            "Tags",
            "EnableKeyRotation",
            "RotationPeriodInDays",
        ],
    )?;
    if props
        .get("KeyPolicy")
        .is_some_and(|value| !value.is_object())
    {
        return Err(CfnError::Validation(format!(
            "AWS::KMS::Key resource {logical_id} requires KeyPolicy to be an object"
        )));
    }
    if props.get("Description").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|description| description.len() > 8192)
    }) {
        return Err(CfnError::Validation(format!(
            "AWS::KMS::Key resource {logical_id} requires Description to be a string of at most 8192 bytes"
        )));
    }
    for (property, expected) in [
        ("KeySpec", "SYMMETRIC_DEFAULT"),
        ("KeyUsage", "ENCRYPT_DECRYPT"),
        ("Origin", "AWS_KMS"),
    ] {
        if props
            .get(property)
            .is_some_and(|value| value.as_str() != Some(expected))
        {
            return Err(CfnError::Validation(format!(
                "AWS::KMS::Key resource {logical_id} supports only {property}={expected}"
            )));
        }
    }
    if props
        .get("MultiRegion")
        .is_some_and(|value| value.as_bool() != Some(false))
    {
        return Err(CfnError::Validation(format!(
            "AWS::KMS::Key resource {logical_id} supports only MultiRegion=false"
        )));
    }
    if props
        .get("EnableKeyRotation")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(CfnError::Validation(format!(
            "AWS::KMS::Key resource {logical_id} requires boolean EnableKeyRotation"
        )));
    }
    if let Some(value) = props.get("RotationPeriodInDays") {
        if !value
            .as_u64()
            .is_some_and(|days| (90..=2560).contains(&days))
            || props.get("EnableKeyRotation").and_then(Value::as_bool) != Some(true)
        {
            return Err(CfnError::Validation(format!("AWS::KMS::Key resource {logical_id} requires RotationPeriodInDays 90..2560 with EnableKeyRotation=true")));
        }
    }
    kms_pending_window_days(props)?;
    kms_tags(logical_id, props)?;
    Ok(())
}

fn kms_tags(logical_id: &str, props: &Value) -> Result<Value, CfnError> {
    let Some(value) = props.get("Tags") else {
        return Ok(json!([]));
    };
    let invalid = || {
        CfnError::Validation(format!("AWS::KMS::Key resource {logical_id} requires up to 50 unique string Tags entries with Key and Value"))
    };
    let entries = value
        .as_array()
        .filter(|entries| entries.len() <= 50)
        .ok_or_else(invalid)?;
    let mut keys = std::collections::BTreeSet::new();
    let mut tags = Vec::new();
    for entry in entries {
        ensure_known_properties(logical_id, "AWS::KMS::Key.Tags", entry, &["Key", "Value"])?;
        let key = entry
            .get("Key")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        let value = entry
            .get("Value")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        if key.is_empty()
            || key.chars().count() > 128
            || value.chars().count() > 256
            || key.to_ascii_lowercase().starts_with("aws:")
            || key.chars().any(char::is_control)
            || value.chars().any(char::is_control)
            || !keys.insert(key)
        {
            return Err(invalid());
        }
        tags.push(json!({"TagKey":key,"TagValue":value}));
    }
    Ok(Value::Array(tags))
}

fn kms_pending_window_days(props: &Value) -> Result<u64, CfnError> {
    match props.get("PendingWindowInDays") {
        None => Ok(30),
        Some(value) => value
            .as_u64()
            .filter(|days| (7..=30).contains(days))
            .ok_or_else(|| {
                CfnError::Validation(
                    "AWS::KMS::Key requires PendingWindowInDays between 7 and 30".into(),
                )
            }),
    }
}

fn validate_kms_alias_properties(logical_id: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::KMS::Alias",
        props,
        &["AliasName", "TargetKeyId"],
    )?;
    let alias_name = required_property(props, "AliasName", logical_id)?;
    if !alias_name.starts_with("alias/") || alias_name.starts_with("alias/aws/") {
        return Err(CfnError::Validation(format!(
            "AWS::KMS::Alias resource {logical_id} requires a customer AliasName beginning with alias/"
        )));
    }
    required_property(props, "TargetKeyId", logical_id)?;
    Ok(())
}

fn validate_event_bus_properties(logical_id: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::Events::EventBus",
        props,
        &[
            "Name",
            "Description",
            "EventSourceName",
            "KmsKeyIdentifier",
            "DeadLetterConfig",
            "LogConfig",
            "Policy",
            "Tags",
        ],
    )?;
    required_property(props, "Name", logical_id)?;
    if props.get("EventSourceName").is_some()
        && props
            .get("EventSourceName")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .is_none()
    {
        return Err(CfnError::Validation(format!(
            "AWS::Events::EventBus resource {logical_id} requires EventSourceName to be a non-empty string when specified"
        )));
    }
    for property in ["Description", "KmsKeyIdentifier"] {
        if props.get(property).is_some() && !props[property].is_string() {
            return Err(CfnError::Validation(format!(
                "AWS::Events::EventBus resource {logical_id} requires {property} to be a string"
            )));
        }
    }
    for property in ["DeadLetterConfig", "LogConfig", "Policy"] {
        if props.get(property).is_some() && !props[property].is_object() {
            return Err(CfnError::Validation(format!(
                "AWS::Events::EventBus resource {logical_id} requires {property} to be an object"
            )));
        }
    }
    parse_cfn_tags(logical_id, "AWS::Events::EventBus", props)?;
    Ok(())
}

fn event_bus_resource_name(props: &Value, logical_id: &str) -> Result<String, CfnError> {
    required_property(props, "Name", logical_id)
}

fn parse_cfn_tags(
    logical_id: &str,
    resource_type: &str,
    props: &Value,
) -> Result<std::collections::BTreeMap<String, String>, CfnError> {
    let Some(tags) = props.get("Tags") else {
        return Ok(Default::default());
    };
    let tags = tags.as_array().ok_or_else(|| {
        CfnError::Validation(format!(
            "{resource_type} resource {logical_id} requires Tags to be an array"
        ))
    })?;
    let mut output = std::collections::BTreeMap::new();
    for tag in tags {
        let key = tag
            .get("Key")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                CfnError::Validation(format!(
                    "{resource_type} resource {logical_id} requires non-empty tag keys"
                ))
            })?;
        let value = tag.get("Value").and_then(Value::as_str).ok_or_else(|| {
            CfnError::Validation(format!(
                "{resource_type} resource {logical_id} requires string tag values"
            ))
        })?;
        if tag.as_object().is_none_or(|tag| {
            tag.keys()
                .any(|field| !matches!(field.as_str(), "Key" | "Value"))
        }) {
            return Err(CfnError::ResourceFailed(format!(
                "{resource_type} resource {logical_id} contains unsupported tag fields"
            )));
        }
        if output.insert(key.to_string(), value.to_string()).is_some() {
            return Err(CfnError::Validation(format!(
                "{resource_type} resource {logical_id} has duplicate tag key {key}"
            )));
        }
    }
    Ok(output)
}

fn validate_sqs_queue_policy(logical_id: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::SQS::QueuePolicy",
        props,
        &["Queues", "PolicyDocument"],
    )?;
    sqs_queue_policy_queues(logical_id, props)?;
    sqs_queue_policy_document(logical_id, props)?;
    Ok(())
}

fn sqs_queue_policy_queues<'a>(
    logical_id: &str,
    props: &'a Value,
) -> Result<Vec<&'a str>, CfnError> {
    let queues = props
        .get("Queues")
        .and_then(Value::as_array)
        .filter(|queues| !queues.is_empty())
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::SQS::QueuePolicy resource {logical_id} requires a non-empty Queues array"
            ))
        })?;
    let mut seen = std::collections::BTreeSet::new();
    let mut output = Vec::with_capacity(queues.len());
    for queue in queues {
        let queue = queue
            .as_str()
            .filter(|queue| !queue.is_empty())
            .ok_or_else(|| {
                CfnError::Validation(format!(
                    "AWS::SQS::QueuePolicy resource {logical_id} requires non-empty queue URLs"
                ))
            })?;
        if !seen.insert(queue) {
            return Err(CfnError::Validation(format!(
                "AWS::SQS::QueuePolicy resource {logical_id} contains duplicate queue URL {queue}"
            )));
        }
        output.push(queue);
    }
    Ok(output)
}

fn sqs_queue_policy_document(logical_id: &str, props: &Value) -> Result<String, CfnError> {
    props
        .get("PolicyDocument")
        .filter(|policy| policy.is_object())
        .map(Value::to_string)
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::SQS::QueuePolicy resource {logical_id} requires object PolicyDocument"
            ))
        })
}

const SQS_MIN_POLLERS: u64 = 2;
const SQS_MAX_MINIMUM_POLLERS: u64 = 200;
const SQS_MAX_POLLERS: u64 = 10_000;
const SQS_DEFAULT_MAX_POLLERS: u64 = 200;

fn validate_lambda_event_source_mapping(logical_id: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::Lambda::EventSourceMapping",
        props,
        &[
            "FunctionName",
            "EventSourceArn",
            "BatchSize",
            "Enabled",
            "FunctionResponseTypes",
            "StartingPosition",
            "ScalingConfig",
            "ProvisionedPollerConfig",
            "MaximumBatchingWindowInSeconds",
        ],
    )?;
    required_property(props, "FunctionName", logical_id)?;
    let source = required_property(props, "EventSourceArn", logical_id)?;
    let source_type = if source.starts_with("arn:aws:sqs:") {
        "sqs"
    } else if (source.starts_with("arn:aws:dynamodb:")
        && source.contains(":table/")
        && source.contains("/stream/"))
        || (source.starts_with("arn:aws:kinesis:") && source.contains(":stream/"))
    {
        "stream"
    } else {
        return Err(CfnError::Validation(format!(
            "AWS::Lambda::EventSourceMapping resource {logical_id} has unsupported EventSourceArn"
        )));
    };
    let provisioned = if let Some(config) = props.get("ProvisionedPollerConfig") {
        let invalid = || {
            CfnError::Validation(format!(
                "Invalid SQS ProvisionedPollerConfig for {logical_id}"
            ))
        };
        let object = config
            .as_object()
            .filter(|_| source_type == "sqs")
            .ok_or_else(invalid)?;
        if object
            .keys()
            .any(|key| !matches!(key.as_str(), "MinimumPollers" | "MaximumPollers"))
        {
            return Err(invalid());
        }
        if object.is_empty() {
            false
        } else {
            let parse = |field: &str, default: u64, maximum: u64| {
                object
                    .get(field)
                    .map(Value::as_u64)
                    .unwrap_or(Some(default))
                    .filter(|value| (SQS_MIN_POLLERS..=maximum).contains(value))
                    .ok_or_else(invalid)
            };
            let minimum = parse("MinimumPollers", SQS_MIN_POLLERS, SQS_MAX_MINIMUM_POLLERS)?;
            let maximum = parse("MaximumPollers", SQS_DEFAULT_MAX_POLLERS, SQS_MAX_POLLERS)?;
            if minimum > maximum {
                return Err(invalid());
            }
            true
        }
    } else {
        false
    };
    if provisioned && props.pointer("/ScalingConfig/MaximumConcurrency").is_some() {
        return Err(CfnError::Validation(format!(
            "ScalingConfig and ProvisionedPollerConfig cannot be used together for {logical_id}"
        )));
    }
    if let Some(batch_size) = props.get("BatchSize") {
        let max = if source_type == "sqs" && source.ends_with(".fifo") && !provisioned {
            10
        } else {
            10_000
        };
        if !batch_size
            .as_u64()
            .is_some_and(|batch_size| (1..=max).contains(&batch_size))
        {
            return Err(CfnError::Validation(format!(
                "AWS::Lambda::EventSourceMapping resource {logical_id} requires BatchSize between 1 and {max}"
            )));
        }
    }
    if let Some(config) = props.get("ScalingConfig") {
        let valid = source_type == "sqs"
            && config.as_object().is_some_and(|object| {
                object.keys().all(|key| key == "MaximumConcurrency")
                    && object.get("MaximumConcurrency").is_none_or(|value| {
                        value
                            .as_u64()
                            .is_some_and(|maximum| (2..=1000).contains(&maximum))
                    })
            });
        if !valid {
            return Err(CfnError::Validation(format!(
                "Invalid SQS ScalingConfig for {logical_id}"
            )));
        }
    }
    let window = props
        .get("MaximumBatchingWindowInSeconds")
        .map(|value| value.as_u64().filter(|window| *window <= 300))
        .unwrap_or(Some(0));
    if window.is_none()
        || (source_type == "sqs" && source.ends_with(".fifo") && !provisioned && window != Some(0))
        || (source_type == "sqs"
            && props
                .get("BatchSize")
                .and_then(Value::as_u64)
                .is_some_and(|size| size > 10 && window == Some(0)))
    {
        return Err(CfnError::Validation(format!(
            "Invalid MaximumBatchingWindowInSeconds for {logical_id}"
        )));
    }
    if props
        .get("Enabled")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(CfnError::Validation(format!(
            "AWS::Lambda::EventSourceMapping resource {logical_id} requires Enabled to be boolean"
        )));
    }
    if let Some(response_types) = props.get("FunctionResponseTypes") {
        let valid = response_types.as_array().is_some_and(|values| {
            values.len() <= 1
                && values
                    .iter()
                    .all(|value| value.as_str() == Some("ReportBatchItemFailures"))
        });
        if !valid {
            return Err(CfnError::Validation(format!(
                "AWS::Lambda::EventSourceMapping resource {logical_id} supports only ReportBatchItemFailures"
            )));
        }
    }
    let starting_position = props.get("StartingPosition").and_then(Value::as_str);
    if source_type == "stream" && !matches!(starting_position, Some("LATEST" | "TRIM_HORIZON")) {
        return Err(CfnError::Validation(format!(
            "AWS::Lambda::EventSourceMapping resource {logical_id} requires LATEST or TRIM_HORIZON StartingPosition for stream sources"
        )));
    }
    if source_type == "sqs" && props.get("StartingPosition").is_some() {
        return Err(CfnError::Validation(format!(
            "AWS::Lambda::EventSourceMapping resource {logical_id} cannot specify StartingPosition for SQS"
        )));
    }
    Ok(())
}

fn lambda_event_source_mapping_default_batch_size(props: &Value) -> u64 {
    if props
        .get("EventSourceArn")
        .and_then(Value::as_str)
        .is_some_and(|source| source.starts_with("arn:aws:sqs:"))
    {
        10
    } else {
        100
    }
}

fn lambda_event_source_mapping_create_body(props: &Value) -> Value {
    mapped_properties(
        props,
        &[
            ("FunctionName", "FunctionName"),
            ("EventSourceArn", "EventSourceArn"),
            ("BatchSize", "BatchSize"),
            ("Enabled", "Enabled"),
            ("FunctionResponseTypes", "FunctionResponseTypes"),
            ("StartingPosition", "StartingPosition"),
            ("ScalingConfig", "ScalingConfig"),
            ("ProvisionedPollerConfig", "ProvisionedPollerConfig"),
            (
                "MaximumBatchingWindowInSeconds",
                "MaximumBatchingWindowInSeconds",
            ),
        ],
    )
}

fn aws_json_error_is(status: u16, response: &[u8], suffix: &str) -> bool {
    status >= 400
        && serde_json::from_slice::<Value>(response)
            .ok()
            .and_then(|body| {
                body.get("__type")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .is_some_and(|error_type| error_type.ends_with(suffix))
}

fn sqs_queue_does_not_exist(status: u16, response: &[u8]) -> bool {
    aws_json_error_is(status, response, "#QueueDoesNotExist")
        || aws_json_error_is(status, response, "#AWS.SimpleQueueService.NonExistentQueue")
}

fn dynamodb_table_resolution(
    response: &Value,
    table_name: &str,
    logical_id: &str,
) -> Result<ResolvedResource, CfnError> {
    let table = response.get("Table").ok_or_else(|| {
        CfnError::ResourceFailed(format!(
            "DynamoDB DescribeTable for {logical_id} returned no Table"
        ))
    })?;
    let arn = required_response_string(table, "TableArn", logical_id)?;
    let mut attributes = std::collections::BTreeMap::new();
    attributes.insert("Arn".into(), arn);
    if let Some(stream_arn) = table.get("LatestStreamArn").and_then(Value::as_str) {
        attributes.insert("StreamArn".into(), stream_arn.to_string());
    }
    Ok(ResolvedResource {
        ref_value: table_name.to_string(),
        attributes,
    })
}

fn dynamodb_resource_not_found(status: u16, response: &[u8]) -> bool {
    status == 400
        && serde_json::from_slice::<Value>(response)
            .ok()
            .and_then(|body| {
                body.get("__type")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .is_some_and(|error_type| error_type.ends_with("#ResourceNotFoundException"))
}

fn dynamodb_billing_mode(props: &Value) -> &str {
    props
        .get("BillingMode")
        .and_then(Value::as_str)
        .unwrap_or("PROVISIONED")
}

fn validate_dynamodb_table_properties(logical_id: &str, props: &Value) -> Result<(), CfnError> {
    validate_dynamodb_table_properties_inner(logical_id, props, false)
}

fn validate_dynamodb_table_properties_inner(
    logical_id: &str,
    props: &Value,
    inherited: bool,
) -> Result<(), CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::DynamoDB::Table",
        props,
        &[
            "TableName",
            "AttributeDefinitions",
            "KeySchema",
            "DeletionProtectionEnabled",
            "BillingMode",
            "ProvisionedThroughput",
            "LocalSecondaryIndexes",
            "GlobalSecondaryIndexes",
            "StreamSpecification",
            "Tags",
            "TimeToLiveSpecification",
            "PointInTimeRecoverySpecification",
            "SSESpecification",
            "ResourcePolicy",
        ],
    )?;

    if props
        .get("DeletionProtectionEnabled")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(CfnError::Validation(format!(
            "AWS::DynamoDB::Table resource {logical_id} requires boolean DeletionProtectionEnabled"
        )));
    }

    if props.get("TableName").is_some()
        && props
            .get("TableName")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .is_none()
    {
        return Err(CfnError::Validation(format!(
            "AWS::DynamoDB::Table resource {logical_id} requires TableName to be a non-empty string when specified"
        )));
    }

    let attribute_definitions = if inherited && props.get("AttributeDefinitions").is_none() {
        &[][..]
    } else {
        dynamodb_required_array(logical_id, props, "AttributeDefinitions")?
    };
    for definition in attribute_definitions {
        dynamodb_known_object_fields(
            logical_id,
            "AttributeDefinitions entry",
            definition,
            &["AttributeName", "AttributeType"],
        )?;
        dynamodb_required_string(
            logical_id,
            definition,
            "AttributeName",
            "AttributeDefinitions entry",
        )?;
        let attribute_type = dynamodb_required_string(
            logical_id,
            definition,
            "AttributeType",
            "AttributeDefinitions entry",
        )?;
        if !matches!(attribute_type, "S" | "N" | "B") {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} has invalid AttributeType {attribute_type}"
            )));
        }
    }
    if !inherited || props.get("KeySchema").is_some() {
        validate_dynamodb_key_schema(
            logical_id,
            dynamodb_required_array(logical_id, props, "KeySchema")?,
            "KeySchema",
        )?;
    }

    let billing_mode = if inherited && props.get("BillingMode").is_none() {
        "PAY_PER_REQUEST"
    } else {
        dynamodb_billing_mode(props)
    };
    if props.get("BillingMode").is_some() && !props["BillingMode"].is_string() {
        return Err(CfnError::Validation(format!(
            "AWS::DynamoDB::Table resource {logical_id} requires BillingMode to be a string"
        )));
    }
    if !matches!(billing_mode, "PROVISIONED" | "PAY_PER_REQUEST") {
        return Err(CfnError::Validation(format!(
            "AWS::DynamoDB::Table resource {logical_id} has invalid BillingMode {billing_mode}"
        )));
    }
    match (billing_mode, props.get("ProvisionedThroughput")) {
        ("PROVISIONED", Some(throughput)) => {
            dynamodb_throughput(logical_id, throughput)?;
        }
        ("PROVISIONED", None) => {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} requires ProvisionedThroughput with PROVISIONED billing"
            )))
        }
        ("PAY_PER_REQUEST", Some(_)) => {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} cannot specify ProvisionedThroughput with PAY_PER_REQUEST billing"
            )))
        }
        _ => {}
    }

    if let Some(indexes) = props.get("GlobalSecondaryIndexes") {
        if billing_mode != "PAY_PER_REQUEST" {
            return Err(CfnError::ResourceFailed(format!(
                "AWS::DynamoDB::Table resource {logical_id} supports GlobalSecondaryIndexes only with PAY_PER_REQUEST billing"
            )));
        }
        validate_dynamodb_indexes(logical_id, indexes, "GlobalSecondaryIndexes")?;
    }
    if let Some(indexes) = props.get("LocalSecondaryIndexes") {
        validate_dynamodb_indexes(logical_id, indexes, "LocalSecondaryIndexes")?;
    }
    if let Some(specification) = props.get("StreamSpecification") {
        dynamodb_stream_specification(logical_id, specification)?;
    }
    if let Some(specification) = props.get("TimeToLiveSpecification") {
        dynamodb_known_object_fields(
            logical_id,
            "TimeToLiveSpecification",
            specification,
            &["AttributeName", "Enabled"],
        )?;
        let enabled = specification
            .get("Enabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                CfnError::Validation(format!(
                    "AWS::DynamoDB::Table resource {logical_id} requires boolean TimeToLiveSpecification.Enabled"
                ))
            })?;
        if enabled {
            let attribute = dynamodb_required_string(
                logical_id,
                specification,
                "AttributeName",
                "TimeToLiveSpecification",
            )?;
            if attribute.len() > TTL_ATTRIBUTE_NAME_MAX_BYTES {
                return Err(CfnError::Validation(format!(
                    "{logical_id} TimeToLiveSpecification.AttributeName exceeds {TTL_ATTRIBUTE_NAME_MAX_BYTES} bytes"
                )));
            }
        } else if specification.get("AttributeName").is_some()
            && specification
                .get("AttributeName")
                .and_then(Value::as_str)
                .is_none()
        {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} requires TimeToLiveSpecification.AttributeName to be a string when specified"
            )));
        }
    }
    if let Some(specification) = props.get("PointInTimeRecoverySpecification") {
        validate_dynamodb_recovery(logical_id, specification)?;
    }
    dynamodb_tags(logical_id, props)?;
    if let Some(specification) = props.get("SSESpecification") {
        dynamodb_sse_specification(logical_id, specification)?;
    }
    dynamodb_multi_account::policy_document(logical_id, props)?;
    Ok(())
}

fn dynamodb_sse_specification(logical: &str, specification: &Value) -> Result<Value, CfnError> {
    dynamodb_known_object_fields(
        logical,
        "SSESpecification",
        specification,
        &["SSEEnabled", "SSEType", "KMSMasterKeyId"],
    )?;
    let enabled = specification
        .get("SSEEnabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "{logical} SSESpecification.SSEEnabled must be boolean"
            ))
        })?;
    let mut body = json!({"Enabled":enabled});
    if specification.get("KMSMasterKeyId").is_some() {
        body["KMSMasterKeyId"] =
            json!(required_property(specification, "KMSMasterKeyId", logical)?);
    }
    if let Some(kind) = specification.get("SSEType") {
        if !matches!(kind.as_str(), Some("AES256" | "KMS")) {
            return Err(CfnError::Validation(format!(
                "{logical} SSEType must be AES256 or KMS"
            )));
        }
        body["SSEType"] = kind.clone();
    }
    Ok(body)
}

fn validate_dynamodb_recovery(logical_id: &str, specification: &Value) -> Result<(), CfnError> {
    dynamodb_known_object_fields(
        logical_id,
        "PointInTimeRecoverySpecification",
        specification,
        &["PointInTimeRecoveryEnabled", "RecoveryPeriodInDays"],
    )?;
    if !specification
        .get("PointInTimeRecoveryEnabled")
        .is_some_and(Value::is_boolean)
    {
        return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} requires boolean PointInTimeRecoverySpecification.PointInTimeRecoveryEnabled"
            )));
    }
    if specification
        .get("RecoveryPeriodInDays")
        .is_some_and(|value| !value.as_u64().is_some_and(|days| (1..=35).contains(&days)))
    {
        return Err(CfnError::Validation(format!(
            "{logical_id} RecoveryPeriodInDays must be between 1 and 35"
        )));
    }
    Ok(())
}

fn validate_dynamodb_ttl_update(
    logical_id: &str,
    resource_type: &str,
    previous: &Value,
    next: &Value,
) -> Result<(), CfnError> {
    let previous_ttl = previous.get("TimeToLiveSpecification");
    let next_ttl = next.get("TimeToLiveSpecification");
    let previous_enabled = previous_ttl
        .and_then(|value| value.get("Enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let next_enabled = next_ttl
        .and_then(|value| value.get("Enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let previous_attribute = previous_ttl
        .and_then(|value| value.get("AttributeName"))
        .and_then(Value::as_str);
    let next_attribute = next_ttl
        .and_then(|value| value.get("AttributeName"))
        .and_then(Value::as_str);
    if previous_enabled && next_enabled && previous_attribute != next_attribute {
        return Err(CfnError::ResourceFailed(format!(
            "{resource_type} resource {logical_id} cannot change the enabled TTL attribute without disabling TTL first"
        )));
    }
    Ok(())
}

fn dynamodb_required_array<'a>(
    logical_id: &str,
    props: &'a Value,
    name: &str,
) -> Result<&'a [Value], CfnError> {
    props
        .get(name)
        .and_then(Value::as_array)
        .filter(|values| !values.is_empty())
        .map(Vec::as_slice)
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} requires non-empty array property {name}"
            ))
        })
}

fn dynamodb_known_object_fields(
    logical_id: &str,
    property: &str,
    value: &Value,
    supported: &[&str],
) -> Result<(), CfnError> {
    let object = value.as_object().ok_or_else(|| {
        CfnError::Validation(format!(
            "AWS::DynamoDB::Table resource {logical_id} property {property} must be an object"
        ))
    })?;
    if object
        .keys()
        .any(|name| !supported.contains(&name.as_str()))
    {
        return Err(CfnError::ResourceFailed(format!(
            "AWS::DynamoDB::Table resource {logical_id} property {property} contains unsupported fields"
        )));
    }
    Ok(())
}

fn dynamodb_replica_key<'a>(props: &'a Value, region: &str) -> Option<&'a Value> {
    let replica = props
        .get("Replicas")?
        .as_array()?
        .iter()
        .find(|replica| replica.get("Region").and_then(Value::as_str) == Some(region))?;
    let (_, specification) = dynamodb_replica_sse_field(replica)?;
    specification.get("KMSMasterKeyId")
}

fn dynamodb_replica_sse_field(replica: &Value) -> Option<(&'static str, &Value)> {
    [REPLICA_SSE_FIELD, LEGACY_REPLICA_SSE_FIELD]
        .into_iter()
        .find_map(|field| replica.get(field).map(|value| (field, value)))
}

fn validate_dynamodb_replica_encryption(
    logical_id: &str,
    replica: &Value,
    allow_regional_key: bool,
) -> Result<(), CfnError> {
    let Some((field, specification)) = dynamodb_replica_sse_field(replica) else {
        return Ok(());
    };
    let property = format!("Replicas[].{field}");
    if !allow_regional_key {
        return Err(CfnError::Unsupported(format!(
            "AWS::DynamoDB::GlobalTable {logical_id} does not support {property} for multi-account replication"
        )));
    }
    if field == REPLICA_SSE_FIELD && replica.get(LEGACY_REPLICA_SSE_FIELD).is_some() {
        return Err(CfnError::Validation(format!(
            "AWS::DynamoDB::GlobalTable {logical_id} cannot specify {property} and Replicas[].{LEGACY_REPLICA_SSE_FIELD} on the same replica"
        )));
    }
    dynamodb_known_object_fields(logical_id, &property, specification, &["KMSMasterKeyId"])?;
    dynamodb_required_string(logical_id, specification, "KMSMasterKeyId", &property)?;
    Ok(())
}

fn dynamodb_required_string<'a>(
    logical_id: &str,
    value: &'a Value,
    name: &str,
    property: &str,
) -> Result<&'a str, CfnError> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} requires non-empty string {property}.{name}"
            ))
        })
}

fn validate_dynamodb_key_schema(
    logical_id: &str,
    key_schema: &[Value],
    property: &str,
) -> Result<(), CfnError> {
    if key_schema.is_empty() {
        return Err(CfnError::Validation(format!(
            "AWS::DynamoDB::Table resource {logical_id} requires non-empty {property}"
        )));
    }
    for key in key_schema {
        dynamodb_known_object_fields(
            logical_id,
            &format!("{property} entry"),
            key,
            &["AttributeName", "KeyType"],
        )?;
        dynamodb_required_string(
            logical_id,
            key,
            "AttributeName",
            &format!("{property} entry"),
        )?;
        let key_type =
            dynamodb_required_string(logical_id, key, "KeyType", &format!("{property} entry"))?;
        if !matches!(key_type, "HASH" | "RANGE") {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} has invalid {property} KeyType {key_type}"
            )));
        }
    }
    Ok(())
}

fn validate_dynamodb_indexes(
    logical_id: &str,
    value: &Value,
    property: &str,
) -> Result<(), CfnError> {
    let indexes = value.as_array().filter(|values| !values.is_empty()).ok_or_else(|| {
        CfnError::Validation(format!(
            "AWS::DynamoDB::Table resource {logical_id} property {property} must be a non-empty array"
        ))
    })?;
    for index in indexes {
        dynamodb_known_object_fields(
            logical_id,
            &format!("{property} entry"),
            index,
            &["IndexName", "KeySchema", "Projection"],
        )?;
        dynamodb_required_string(logical_id, index, "IndexName", &format!("{property} entry"))?;
        let key_schema = index
            .get("KeySchema")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                CfnError::Validation(format!(
                    "AWS::DynamoDB::Table resource {logical_id} requires array {property}.KeySchema"
                ))
            })?;
        validate_dynamodb_key_schema(logical_id, key_schema, &format!("{property}.KeySchema"))?;
        let projection = index.get("Projection").ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} requires {property}.Projection"
            ))
        })?;
        dynamodb_known_object_fields(
            logical_id,
            &format!("{property}.Projection"),
            projection,
            &["ProjectionType", "NonKeyAttributes"],
        )?;
        let projection_type = dynamodb_required_string(
            logical_id,
            projection,
            "ProjectionType",
            &format!("{property}.Projection"),
        )?;
        if !matches!(projection_type, "ALL" | "KEYS_ONLY" | "INCLUDE") {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} has invalid {property} ProjectionType {projection_type}"
            )));
        }
        if projection
            .get("NonKeyAttributes")
            .is_some_and(|attributes| {
                attributes
                    .as_array()
                    .is_none_or(|values| values.iter().any(|value| !value.is_string()))
            })
        {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} requires {property}.Projection.NonKeyAttributes to be a string array"
            )));
        }
    }
    Ok(())
}

fn dynamodb_throughput(logical_id: &str, value: &Value) -> Result<Value, CfnError> {
    dynamodb_known_object_fields(
        logical_id,
        "ProvisionedThroughput",
        value,
        &["ReadCapacityUnits", "WriteCapacityUnits"],
    )?;
    let read = value
        .get("ReadCapacityUnits")
        .map(coerce_number)
        .filter(|value| value.as_u64().is_some_and(|capacity| capacity > 0))
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} requires positive ProvisionedThroughput.ReadCapacityUnits"
            ))
        })?;
    let write = value
        .get("WriteCapacityUnits")
        .map(coerce_number)
        .filter(|value| value.as_u64().is_some_and(|capacity| capacity > 0))
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} requires positive ProvisionedThroughput.WriteCapacityUnits"
            ))
        })?;
    Ok(json!({
        "ReadCapacityUnits": read,
        "WriteCapacityUnits": write,
    }))
}

fn dynamodb_stream_specification(logical_id: &str, value: &Value) -> Result<Value, CfnError> {
    dynamodb_known_object_fields(
        logical_id,
        "StreamSpecification",
        value,
        &["StreamViewType"],
    )?;
    let view_type =
        dynamodb_required_string(logical_id, value, "StreamViewType", "StreamSpecification")?;
    if !matches!(
        view_type,
        "KEYS_ONLY" | "NEW_IMAGE" | "OLD_IMAGE" | "NEW_AND_OLD_IMAGES"
    ) {
        return Err(CfnError::Validation(format!(
            "AWS::DynamoDB::Table resource {logical_id} has invalid StreamViewType {view_type}"
        )));
    }
    Ok(json!({
        "StreamEnabled": true,
        "StreamViewType": view_type,
    }))
}

fn dynamodb_stream_update_specification(
    logical_id: &str,
    value: Option<&Value>,
) -> Result<Value, CfnError> {
    match value {
        Some(value) => dynamodb_stream_specification(logical_id, value),
        None => Ok(json!({"StreamEnabled": false})),
    }
}

fn dynamodb_tags(
    logical_id: &str,
    props: &Value,
) -> Result<std::collections::BTreeMap<String, String>, CfnError> {
    let Some(tags) = props.get("Tags") else {
        return Ok(std::collections::BTreeMap::new());
    };
    let tags = tags.as_array().ok_or_else(|| {
        CfnError::Validation(format!(
            "AWS::DynamoDB::Table resource {logical_id} property Tags must be an array"
        ))
    })?;
    let mut output = std::collections::BTreeMap::new();
    for tag in tags {
        dynamodb_known_object_fields(logical_id, "Tags entry", tag, &["Key", "Value"])?;
        let key = dynamodb_required_string(logical_id, tag, "Key", "Tags entry")?;
        let value = tag.get("Value").and_then(Value::as_str).ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} requires string Tags entry.Value"
            ))
        })?;
        if output.insert(key.to_string(), value.to_string()).is_some() {
            return Err(CfnError::Validation(format!(
                "AWS::DynamoDB::Table resource {logical_id} has duplicate tag key {key}"
            )));
        }
    }
    Ok(output)
}

fn provisioning_json_response(
    service: &str,
    logical_id: &str,
    status: u16,
    response: &[u8],
) -> Result<Value, CfnError> {
    if !(200..300).contains(&status) {
        return Err(CfnError::ResourceFailed(format!(
            "{service} provisioning for {logical_id} failed ({status}): {}",
            String::from_utf8_lossy(response)
        )));
    }
    if response.is_empty() {
        Ok(Value::Null)
    } else {
        serde_json::from_slice(response).map_err(|error| {
            CfnError::ResourceFailed(format!(
                "{service} returned invalid JSON for {logical_id}: {error}"
            ))
        })
    }
}

fn pipe_body(props: &Value) -> Value {
    mapped_properties(
        props,
        &[
            ("Source", "Source"),
            ("Target", "Target"),
            ("RoleArn", "RoleArn"),
            ("Description", "Description"),
            ("DesiredState", "DesiredState"),
            ("SourceParameters", "SourceParameters"),
            ("TargetParameters", "TargetParameters"),
            ("Enrichment", "Enrichment"),
            ("EnrichmentParameters", "EnrichmentParameters"),
            ("Tags", "Tags"),
        ],
    )
}

fn pipe_resolution(
    response: &Value,
    name: &str,
    logical_id: &str,
) -> Result<ResolvedResource, CfnError> {
    let arn = required_response_string(response, "Arn", logical_id)?;
    let mut attributes = std::collections::BTreeMap::new();
    attributes.insert("Arn".into(), arn);
    if let Some(state) = response.get("CurrentState").and_then(Value::as_str) {
        attributes.insert("CurrentState".into(), state.to_string());
    }
    Ok(ResolvedResource {
        ref_value: name.to_string(),
        attributes,
    })
}

#[derive(Debug, PartialEq)]
struct SnsTopicSubscription {
    protocol: String,
    endpoint: String,
}

/// `AWS::SNS::Topic.Subscription`: a list of `{Endpoint, Protocol}`, both required strings.
fn sns_topic_subscriptions(
    props: &Value,
    logical_id: &str,
) -> Result<Vec<SnsTopicSubscription>, CfnError> {
    let Some(value) = props.get("Subscription") else {
        return Ok(Vec::new());
    };
    let invalid = || {
        CfnError::ResourceFailed(format!(
            "AWS::SNS::Topic Subscription for {logical_id} must be a list of objects with string Endpoint and Protocol"
        ))
    };
    let mut subscriptions = Vec::new();
    for item in value.as_array().ok_or_else(invalid)? {
        let object = item.as_object().ok_or_else(invalid)?;
        if object
            .keys()
            .any(|key| key != "Endpoint" && key != "Protocol")
        {
            return Err(invalid());
        }
        let field = |name: &str| {
            object
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(invalid)
        };
        let subscription = SnsTopicSubscription {
            protocol: field("Protocol")?,
            endpoint: field("Endpoint")?,
        };
        if !subscriptions.contains(&subscription) {
            subscriptions.push(subscription);
        }
    }
    Ok(subscriptions)
}

fn sns_topic_attributes(props: &Value) -> serde_json::Map<String, Value> {
    let mut attributes = serde_json::Map::new();
    for (source, target) in [
        ("DisplayName", "DisplayName"),
        ("FifoTopic", "FifoTopic"),
        ("ContentBasedDeduplication", "ContentBasedDeduplication"),
        ("KmsMasterKeyId", "KmsMasterKeyId"),
        ("SignatureVersion", "SignatureVersion"),
        ("DeliveryPolicy", "DeliveryPolicy"),
    ] {
        if let Some(value) = props.get(source) {
            let value = match value {
                Value::String(value) => value.clone(),
                Value::Bool(value) => value.to_string(),
                Value::Object(_) => value.to_string(),
                _ => continue,
            };
            attributes.insert(target.into(), Value::String(value));
        }
    }
    attributes
}

fn sns_subscription_attributes(props: &Value) -> serde_json::Map<String, Value> {
    let mut attributes = serde_json::Map::new();
    for name in [
        "RawMessageDelivery",
        "FilterPolicy",
        "FilterPolicyScope",
        "RedrivePolicy",
        "DeliveryPolicy",
    ] {
        if let Some(value) = props.get(name) {
            let value = match value {
                Value::String(value) => value.clone(),
                Value::Bool(value) => value.to_string(),
                Value::Object(_) => value.to_string(),
                _ => continue,
            };
            attributes.insert(name.into(), Value::String(value));
        }
    }
    attributes
}

fn validate_route53_health_check<'a>(
    logical_id: &str,
    props: &'a Value,
) -> Result<&'a str, CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::Route53::HealthCheck",
        props,
        &["HealthCheckConfig"],
    )?;
    let config = props
        .get("HealthCheckConfig")
        .and_then(Value::as_object)
        .ok_or_else(|| CfnError::Validation(format!("{logical_id} requires HealthCheckConfig")))?;
    if config
        .keys()
        .any(|name| !["Type", "RoutingControlArn"].contains(&name.as_str()))
        || config.get("Type").and_then(Value::as_str) != Some("RECOVERY_CONTROL")
    {
        return Err(CfnError::Validation(format!(
            "{logical_id} supports only RECOVERY_CONTROL health checks"
        )));
    }
    config
        .get("RoutingControlArn")
        .and_then(Value::as_str)
        .filter(|arn| !arn.is_empty())
        .ok_or_else(|| CfnError::Validation(format!("{logical_id} requires RoutingControlArn")))
}

fn route53_xml_id(response: &[u8], logical_id: &str) -> Result<String, CfnError> {
    let xml = std::str::from_utf8(response).map_err(|_| CfnError::Internal)?;
    let id = xml
        .split_once("<Id>")
        .and_then(|(_, tail)| tail.split_once("</Id>"))
        .map(|(id, _)| id)
        .filter(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        })
        .ok_or_else(|| {
            CfnError::ResourceFailed(format!(
                "Route53 returned no health check ID for {logical_id}"
            ))
        })?;
    Ok(id.to_owned())
}

fn route53_record_xml(logical_id: &str, props: &Value) -> Result<String, CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::Route53::RecordSet",
        props,
        &[
            "HostedZoneId",
            "Name",
            "Type",
            "TTL",
            "ResourceRecords",
            "Failover",
            "SetIdentifier",
            "HealthCheckId",
            "AliasTarget",
        ],
    )?;
    let name = required_property(props, "Name", logical_id)?;
    required_property(props, "HostedZoneId", logical_id)?;
    let kind = required_property(props, "Type", logical_id)?;
    if !["A", "AAAA", "CNAME", "TXT"].contains(&kind.as_str()) {
        return Err(CfnError::Validation(format!(
            "{logical_id} has unsupported record Type"
        )));
    }
    let destination = if let Some(alias) = props.get("AliasTarget") {
        ensure_known_properties(
            logical_id,
            "AliasTarget",
            alias,
            &["DNSName", "HostedZoneId", "EvaluateTargetHealth"],
        )?;
        if !matches!(kind.as_str(), "A" | "AAAA")
            || props.get("TTL").is_some()
            || props.get("ResourceRecords").is_some()
        {
            return Err(CfnError::Validation(format!(
                "{logical_id} AliasTarget requires A/AAAA without TTL/ResourceRecords"
            )));
        }
        let dns = required_property(alias, "DNSName", logical_id)?;
        let zone = required_property(alias, "HostedZoneId", logical_id)?;
        let evaluate = alias
            .get("EvaluateTargetHealth")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                CfnError::Validation(format!(
                    "{logical_id} requires boolean EvaluateTargetHealth"
                ))
            })?;
        format!("<AliasTarget><HostedZoneId>{}</HostedZoneId><DNSName>{}</DNSName><EvaluateTargetHealth>{evaluate}</EvaluateTargetHealth></AliasTarget>", xml_escape(&zone), xml_escape(&dns))
    } else {
        let ttl = props
            .get("TTL")
            .and_then(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| value.as_u64().map(|n| n.to_string()))
            })
            .and_then(|value| value.parse::<u32>().ok().map(|_| value))
            .ok_or_else(|| CfnError::Validation(format!("{logical_id} requires numeric TTL")))?;
        let values = props
            .get("ResourceRecords")
            .and_then(Value::as_array)
            .filter(|values| !values.is_empty() && values.len() <= 1000)
            .ok_or_else(|| {
                CfnError::Validation(format!("{logical_id} requires ResourceRecords"))
            })?;
        let mut records = String::new();
        for value in values {
            let value = value
                .as_str()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    CfnError::Validation(format!("{logical_id} requires string ResourceRecords"))
                })?;
            records.push_str(&format!(
                "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                xml_escape(value)
            ));
        }
        format!("<TTL>{ttl}</TTL><ResourceRecords>{records}</ResourceRecords>")
    };
    let failover = props.get("Failover").and_then(Value::as_str);
    let identifier = props.get("SetIdentifier").and_then(Value::as_str);
    if (failover.is_some() != identifier.is_some())
        || failover.is_some_and(|role| !["PRIMARY", "SECONDARY"].contains(&role))
        || identifier.is_some_and(str::is_empty)
    {
        return Err(CfnError::Validation(format!(
            "{logical_id} requires matching Failover and SetIdentifier"
        )));
    }
    let check = props.get("HealthCheckId").and_then(Value::as_str);
    if props.get("HealthCheckId").is_some() && check.is_none_or(str::is_empty) {
        return Err(CfnError::Validation(format!(
            "{logical_id} has invalid HealthCheckId"
        )));
    }
    let identifier = identifier
        .map(|id| format!("<SetIdentifier>{}</SetIdentifier>", xml_escape(id)))
        .unwrap_or_default();
    let failover = failover
        .map(|role| format!("<Failover>{role}</Failover>"))
        .unwrap_or_default();
    let check = check
        .map(|id| format!("<HealthCheckId>{}</HealthCheckId>", xml_escape(id)))
        .unwrap_or_default();
    Ok(format!("<ResourceRecordSet><Name>{}</Name><Type>{kind}</Type>{identifier}{failover}{destination}{check}</ResourceRecordSet>", xml_escape(&name)))
}

fn ensure_known_properties(
    logical_id: &str,
    resource_type: &str,
    props: &Value,
    supported: &[&str],
) -> Result<(), CfnError> {
    if let Some(name) = props
        .as_object()
        .into_iter()
        .flat_map(serde_json::Map::keys)
        .find(|name| !supported.contains(&name.as_str()))
    {
        return Err(CfnError::ResourceFailed(format!(
            "{resource_type} resource {logical_id} contains unsupported property {}",
            name.escape_debug()
        )));
    }
    Ok(())
}

fn validate_logs_stream_properties(logical_id: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::Logs::LogStream",
        props,
        &["LogGroupName", "LogStreamName"],
    )?;
    logs_stream_group(props)?;
    if props.get("LogStreamName").is_some()
        && props
            .get("LogStreamName")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .is_none()
    {
        return Err(CfnError::Validation(format!(
            "AWS::Logs::LogStream resource {logical_id} requires LogStreamName to be a non-empty string when specified"
        )));
    }
    Ok(())
}

fn logs_stream_group(props: &Value) -> Result<&str, CfnError> {
    props
        .get("LogGroupName")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            CfnError::Validation("AWS::Logs::LogStream requires non-empty LogGroupName".into())
        })
}

fn sqs_attributes(props: &Value) -> serde_json::Map<String, Value> {
    const FIELDS: &[&str] = &[
        "DelaySeconds",
        "MaximumMessageSize",
        "MessageRetentionPeriod",
        "ReceiveMessageWaitTimeSeconds",
        "VisibilityTimeout",
        "RedrivePolicy",
        "RedriveAllowPolicy",
        "FifoQueue",
        "ContentBasedDeduplication",
        "DeduplicationScope",
        "FifoThroughputLimit",
        "KmsDataKeyReusePeriodSeconds",
        "KmsMasterKeyId",
        "SqsManagedSseEnabled",
    ];
    FIELDS
        .iter()
        .filter_map(|name| {
            let value = props.get(*name)?;
            let value = match value {
                Value::String(value) => value.clone(),
                Value::Bool(value) => value.to_string(),
                Value::Number(value) => value.to_string(),
                value => value.to_string(),
            };
            Some(((*name).to_string(), Value::String(value)))
        })
        .collect()
}

fn cfn_tags_object(props: &Value) -> serde_json::Map<String, Value> {
    props
        .get("Tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|tag| {
            Some((
                tag.get("Key")?.as_str()?.to_string(),
                Value::String(tag.get("Value")?.as_str()?.to_string()),
            ))
        })
        .collect()
}

fn event_bus_name(props: &Value) -> String {
    props
        .get("EventBusName")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .split_once(":event-bus/")
                .map(|(_, name)| name)
                .unwrap_or(value)
                .to_string()
        })
        .unwrap_or_else(|| "default".to_string())
}

fn event_target_ids(props: &Value) -> Vec<String> {
    props
        .get("Targets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|target| target.get("Id").and_then(Value::as_str).map(str::to_string))
        .collect()
}

fn iam_created_role_attributes(
    body: &[u8],
    logical_id: &str,
    account: &str,
    name: &str,
) -> Result<std::collections::BTreeMap<String, String>, CfnError> {
    use quick_xml::events::Event;
    let invalid = || {
        CfnError::ResourceFailed(format!(
            "IAM CreateRole returned invalid role attributes for {logical_id}"
        ))
    };
    // A valid Role response includes only bounded IAM metadata and its trust policy.
    if body.len() > 2 * 1024 * 1024 {
        return Err(invalid());
    }
    let xml = std::str::from_utf8(body).map_err(|_| invalid())?;
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut path: Vec<Vec<u8>> = Vec::new();
    let mut attributes: std::collections::BTreeMap<String, String> = Default::default();
    let mut roots = 0;
    let mut roles = 0;
    fn field(path: &[Vec<u8>]) -> Option<&'static str> {
        match path {
            [root, result, role, field]
                if root == b"CreateRoleResponse"
                    && result == b"CreateRoleResult"
                    && role == b"Role" =>
            {
                match field.as_slice() {
                    b"Arn" => Some("Arn"),
                    b"RoleId" => Some("RoleId"),
                    _ => None,
                }
            }
            _ => None,
        }
    }
    loop {
        let event = reader.read_event().map_err(|_| invalid())?;
        match event {
            Event::Start(start) => {
                if path.len() >= 16 || field(&path).is_some() {
                    return Err(invalid());
                }
                if path.is_empty() {
                    roots += 1;
                    if roots > 1 {
                        return Err(invalid());
                    }
                }
                for attribute in start.attributes() {
                    attribute.map_err(|_| invalid())?;
                }
                path.push(start.local_name().as_ref().as_bytes().to_vec());
                if path.len() == 3
                    && path.iter().map(Vec::as_slice).eq([
                        b"CreateRoleResponse".as_slice(),
                        b"CreateRoleResult".as_slice(),
                        b"Role".as_slice(),
                    ])
                {
                    roles += 1;
                    if roles > 1 {
                        return Err(invalid());
                    }
                }
                if let Some(field) = field(&path) {
                    if attributes.insert(field.into(), String::new()).is_some() {
                        return Err(invalid());
                    }
                }
            }
            Event::End(_) => {
                path.pop().ok_or_else(invalid)?;
            }
            Event::Text(text) => {
                let content = text.xml10_content();
                if path.is_empty() && !content.trim().is_empty() {
                    return Err(invalid());
                }
                if let Some(field) = field(&path) {
                    let value = attributes.get_mut(field).ok_or_else(invalid)?;
                    if value.len() + content.len() > 8192 {
                        return Err(invalid());
                    }
                    value.push_str(&content);
                }
            }
            Event::GeneralRef(reference) => {
                if path.is_empty() {
                    return Err(invalid());
                }
                let value = match reference.resolve_char_ref().map_err(|_| invalid())? {
                    Some(character) => character.to_string(),
                    None => quick_xml::escape::resolve_predefined_entity(reference.as_ref())
                        .ok_or_else(invalid)?
                        .to_owned(),
                };
                if let Some(field) = field(&path) {
                    let target = attributes.get_mut(field).ok_or_else(invalid)?;
                    if target.len() + value.len() > 8192 {
                        return Err(invalid());
                    }
                    target.push_str(&value);
                }
            }
            Event::CData(text) => {
                if path.is_empty() {
                    return Err(invalid());
                }
                if let Some(field) = field(&path) {
                    let target = attributes.get_mut(field).ok_or_else(invalid)?;
                    let content = text.xml10_content();
                    if target.len() + content.len() > 8192 {
                        return Err(invalid());
                    }
                    target.push_str(&content);
                }
            }
            Event::DocType(_) => return Err(invalid()),
            Event::Eof => break,
            Event::Empty(start) => {
                if path.is_empty() || field(&path).is_some() {
                    return Err(invalid());
                }
                if path.iter().map(Vec::as_slice).eq([
                    b"CreateRoleResponse".as_slice(),
                    b"CreateRoleResult".as_slice(),
                    b"Role".as_slice(),
                ]) && matches!(start.local_name().as_ref(), "Arn" | "RoleId")
                {
                    return Err(invalid());
                }
                for attribute in start.attributes() {
                    attribute.map_err(|_| invalid())?;
                }
            }
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
        }
    }
    if !path.is_empty() || roles != 1 || attributes.len() != 2 {
        return Err(invalid());
    }
    let arn = attributes.get("Arn").ok_or_else(invalid)?;
    let parsed = locallycloud_core::integration::arn::Arn::parse(arn).map_err(|_| invalid())?;
    if arn.len() > 2048
        || parsed.partition != "aws"
        || parsed.service != "iam"
        || !parsed.region.is_empty()
        || parsed.account_id != account
        || !parsed.resource.starts_with("role/")
        || parsed.resource.rsplit('/').next() != Some(name)
    {
        return Err(invalid());
    }
    let role_id = attributes.get("RoleId").ok_or_else(invalid)?;
    if role_id.len() <= 4
        || role_id.len() > 128
        || !role_id.starts_with("AROA")
        || !role_id.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(invalid());
    }
    Ok(attributes)
}

/// `UpdateRole` settings; an absent property restores the IAM default.
fn iam_role_settings(props: &Value) -> Vec<(String, String)> {
    let max_session = props
        .get("MaxSessionDuration")
        .map(|value| match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| {
            locallycloud_core::integration::iam::DEFAULT_ROLE_MAX_SESSION_SECONDS.to_string()
        });
    vec![
        (
            "Description".into(),
            props
                .get("Description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        ),
        ("MaxSessionDuration".into(), max_session),
    ]
}

fn iam_role_tags(props: &Value) -> BTreeMap<String, String> {
    props
        .get("Tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|tag| {
            Some((
                tag.get("Key")?.as_str()?.to_string(),
                tag.get("Value")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

fn tag_role(tags: &BTreeMap<String, String>) -> IamRoleCall {
    let params = tags
        .iter()
        .enumerate()
        .flat_map(|(index, (key, value))| {
            [
                (format!("Tags.member.{}.Key", index + 1), key.clone()),
                (format!("Tags.member.{}.Value", index + 1), value.clone()),
            ]
        })
        .collect();
    ("TagRole", params)
}

fn untag_role(keys: &[&String]) -> IamRoleCall {
    let params = keys
        .iter()
        .enumerate()
        .map(|(index, key)| (format!("TagKeys.member.{}", index + 1), (*key).clone()))
        .collect();
    ("UntagRole", params)
}

/// Validate create-time security properties before IAM can publish the role.
fn iam_role_security_parameters(
    logical_id: &str,
    props: &Value,
    account: &str,
) -> Result<String, CfnError> {
    let mut parameters = String::new();
    if props.get("PermissionsBoundary").is_some() {
        let boundary = required_property(props, "PermissionsBoundary", logical_id)?;
        let valid = locallycloud_core::integration::arn::Arn::parse(&boundary).is_ok_and(|arn| {
            boundary.len() <= 2048
                && arn.partition == "aws"
                && arn.service == "iam"
                && arn.region.is_empty()
                && (arn.account_id == account || arn.account_id == "aws")
                && arn
                    .resource
                    .strip_prefix("policy/")
                    .is_some_and(|name| !name.is_empty())
                && !boundary.chars().any(char::is_control)
        });
        if !valid {
            return Err(CfnError::Validation(format!(
                "AWS::IAM::Role resource {logical_id} requires PermissionsBoundary to identify an IAM managed policy"
            )));
        }
        parameters.push_str(&format!("&PermissionsBoundary={}", enc(&boundary)));
    }
    let Some(tags) = props.get("Tags") else {
        return Ok(parameters);
    };
    let invalid = || {
        CfnError::Validation(format!(
        "AWS::IAM::Role resource {logical_id} requires up to 50 unique Tags with string Key and Value"
    ))
    };
    let tags = tags
        .as_array()
        .filter(|tags| tags.len() <= 50)
        .ok_or_else(invalid)?;
    let mut keys = std::collections::BTreeSet::new();
    static TAG_CHARACTERS: std::sync::OnceLock<Result<regex::Regex, regex::Error>> =
        std::sync::OnceLock::new();
    let characters = TAG_CHARACTERS
        .get_or_init(|| regex::Regex::new(r"^[\p{L}\p{Z}\p{N}_.:/=+\-@]*$"))
        .as_ref()
        .map_err(|_| CfnError::Internal)?;
    for (index, tag) in tags.iter().enumerate() {
        ensure_known_properties(logical_id, "AWS::IAM::Role.Tags", tag, &["Key", "Value"])?;
        let key = tag.get("Key").and_then(Value::as_str).ok_or_else(invalid)?;
        let value = tag
            .get("Value")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        if key.is_empty()
            || key.chars().count() > 128
            || value.chars().count() > 256
            || key.to_ascii_lowercase().starts_with("aws:")
            || value.to_ascii_lowercase().starts_with("aws:")
            || !characters.is_match(key)
            || !characters.is_match(value)
            || !keys.insert(key.to_ascii_lowercase())
        {
            return Err(invalid());
        }
        parameters.push_str(&format!(
            "&Tags.member.{}.Key={}&Tags.member.{}.Value={}",
            index + 1,
            enc(key),
            index + 1,
            enc(value)
        ));
    }
    Ok(parameters)
}

/// An IAM role-scoped Query action and its parameters besides `RoleName`.
type IamRoleCall = (&'static str, Vec<(String, String)>);

/// Inline role policies as `PolicyName` → serialized document, read like `iam_role` does.
fn iam_inline_policies(props: &Value) -> std::collections::BTreeMap<String, String> {
    props
        .get("Policies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|policy| {
            (
                policy
                    .get("PolicyName")
                    .and_then(Value::as_str)
                    .unwrap_or("inline")
                    .to_string(),
                policy
                    .get("PolicyDocument")
                    .map(Value::to_string)
                    .unwrap_or_default(),
            )
        })
        .collect()
}

fn iam_managed_policies(props: &Value) -> Vec<&str> {
    props
        .get("ManagedPolicyArns")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

fn ensure_only_supported_changes(
    logical_id: &str,
    resource_type: &str,
    previous: &Value,
    next: &Value,
    supported: &[&str],
) -> Result<(), CfnError> {
    let changed_unsupported = previous
        .as_object()
        .into_iter()
        .flatten()
        .chain(next.as_object().into_iter().flatten())
        .any(|(name, _)| {
            !supported.contains(&name.as_str()) && previous.get(name) != next.get(name)
        });
    if changed_unsupported {
        return Err(CfnError::ResourceFailed(format!(
            "{resource_type} resource {logical_id} contains changed properties that are not supported"
        )));
    }
    Ok(())
}

fn effective_property(props: &Value, name: &str, default: Value) -> Value {
    props.get(name).cloned().unwrap_or(default)
}

fn reset_removed_property(
    body: &mut Value,
    previous: &Value,
    next: &Value,
    source: &str,
    target: &str,
    default: Value,
) {
    if previous.get(source).is_some() && next.get(source).is_none() {
        body[target] = default;
    }
}

fn endpoint_types(props: &Value) -> Value {
    props
        .get("EndpointConfiguration")
        .and_then(|configuration| configuration.get("Types"))
        .cloned()
        .unwrap_or_else(|| json!(["EDGE"]))
}

fn binary_media_types(props: &Value) -> Vec<Value> {
    props
        .get("BinaryMediaTypes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn api_id<'a>(props: &'a Value, name: &str) -> Option<&'a str> {
    props.get(name).and_then(Value::as_str)
}

fn apigateway_method_id(props: &Value) -> Option<String> {
    Some(format!(
        "{}:{}:{}",
        api_id(props, "RestApiId")?,
        api_id(props, "ResourceId")?,
        api_id(props, "HttpMethod")?
    ))
}

fn parse_apigateway_method_id(physical_id: &str) -> Option<(&str, &str, &str)> {
    let mut parts = physical_id.splitn(3, ':');
    Some((parts.next()?, parts.next()?, parts.next()?))
}

fn apigateway_responses(
    value: Option<&Value>,
    logical_id: &str,
    property: &str,
    fields: &[(&str, &str)],
) -> Result<Vec<(String, Value)>, CfnError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let responses = value.as_array().ok_or_else(|| {
        CfnError::Validation(format!("{logical_id} property {property} must be a list"))
    })?;
    let mut statuses = std::collections::HashSet::new();
    responses
        .iter()
        .map(|response| {
            let mut body = mapped_object_property(response, logical_id, property, fields)?;
            let status = match response.get("StatusCode") {
                Some(Value::String(status)) => status.clone(),
                Some(Value::Number(status)) => status.to_string(),
                _ => {
                    return Err(CfnError::Validation(format!(
                        "{logical_id} property {property} requires StatusCode"
                    )))
                }
            };
            if !status.bytes().all(|b| b.is_ascii_digit())
                || status.len() != 3
                || !status
                    .parse::<u16>()
                    .is_ok_and(|value| (100..=599).contains(&value))
            {
                return Err(CfnError::Validation(format!(
                    "{logical_id} property {property} requires a StatusCode between 100 and 599"
                )));
            }
            if !statuses.insert(status.clone()) {
                return Err(CfnError::Validation(format!(
                    "{logical_id} property {property} has duplicate StatusCode {status}"
                )));
            }
            body["statusCode"] = json!(status);
            Ok((status, body))
        })
        .collect()
}

fn mapped_object_property(
    value: &Value,
    logical_id: &str,
    property: &str,
    fields: &[(&str, &str)],
) -> Result<Value, CfnError> {
    let object = value.as_object().ok_or_else(|| {
        CfnError::Validation(format!(
            "{logical_id} property {property} must be an object"
        ))
    })?;
    if let Some(name) = object
        .keys()
        .find(|name| !fields.iter().any(|(source, _)| source == &name.as_str()))
    {
        return Err(CfnError::Validation(format!(
            "{logical_id} property {property} contains unsupported field {name}"
        )));
    }
    Ok(mapped_properties(value, fields))
}

fn apigateway_v2_access_log_settings(value: &Value, logical_id: &str) -> Result<Value, CfnError> {
    mapped_object_property(
        value,
        logical_id,
        "AccessLogSettings",
        &[("DestinationArn", "destinationArn"), ("Format", "format")],
    )
}

fn api_routes_from_body(body: &Value) -> Result<Vec<(String, String, String)>, CfnError> {
    let root = body
        .as_object()
        .ok_or_else(|| CfnError::Validation("HTTP API Body must be an object".into()))?;
    if root
        .keys()
        .any(|key| !matches!(key.as_str(), "openapi" | "info" | "paths" | "tags"))
    {
        return Err(CfnError::Validation(
            "unsupported HTTP API Body field".into(),
        ));
    }
    if body.get("openapi").and_then(Value::as_str) != Some("3.0.1") {
        return Err(CfnError::Validation(
            "HTTP API Body requires OpenAPI 3.0.1".into(),
        ));
    }
    let paths = body
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| CfnError::Validation("HTTP API Body.paths must be an object".into()))?;
    let mut routes = Vec::new();
    for (path, methods) in paths {
        if !path.starts_with('/') && path != "$default" {
            return Err(CfnError::Validation(
                "HTTP API path must start with /".into(),
            ));
        }
        let methods = methods
            .as_object()
            .ok_or_else(|| CfnError::Validation("HTTP API methods must be an object".into()))?;
        for (method, operation) in methods {
            if !matches!(
                method.as_str(),
                "get"
                    | "post"
                    | "put"
                    | "patch"
                    | "delete"
                    | "head"
                    | "options"
                    | "x-amazon-apigateway-any-method"
            ) {
                return Err(CfnError::Validation(format!(
                    "unsupported HTTP API method {method}"
                )));
            }
            let fields = operation.as_object().ok_or_else(|| {
                CfnError::Validation("HTTP API operation must be an object".into())
            })?;
            if fields.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "responses" | "x-amazon-apigateway-integration" | "isDefaultRoute"
                )
            }) || operation.get("responses") != Some(&json!({}))
            {
                return Err(CfnError::Validation(
                    "unsupported HTTP API operation field".into(),
                ));
            }
            if operation.get("isDefaultRoute").is_some()
                && (path != "$default" || operation.get("isDefaultRoute") != Some(&json!(true)))
            {
                return Err(CfnError::Validation(
                    "invalid HTTP API default route".into(),
                ));
            }
            let integration = operation
                .get("x-amazon-apigateway-integration")
                .ok_or_else(|| {
                    CfnError::Validation("HTTP API route requires Lambda integration".into())
                })?;
            let integration_fields = integration.as_object().ok_or_else(|| {
                CfnError::Validation("HTTP API integration must be an object".into())
            })?;
            if integration_fields.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "type" | "httpMethod" | "uri" | "payloadFormatVersion"
                )
            }) {
                return Err(CfnError::Validation(
                    "unsupported HTTP API integration field".into(),
                ));
            }
            if integration.get("type").and_then(Value::as_str) != Some("aws_proxy")
                || integration.get("httpMethod").and_then(Value::as_str) != Some("POST")
            {
                return Err(CfnError::Validation(
                    "unsupported HTTP API integration".into(),
                ));
            }
            let uri = integration
                .get("uri")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CfnError::Validation("HTTP API integration uri is required".into())
                })?;
            if !uri.contains(":apigateway:")
                || !uri.contains(":lambda:path/2015-03-31/functions/")
                || !uri.ends_with("/invocations")
            {
                return Err(CfnError::Validation(
                    "unsupported HTTP API Lambda integration uri".into(),
                ));
            }
            let payload = integration
                .get("payloadFormatVersion")
                .and_then(Value::as_str)
                .filter(|value| matches!(*value, "1.0" | "2.0"))
                .ok_or_else(|| {
                    CfnError::Validation("unsupported HTTP API payload format".into())
                })?;
            let route_key = if path == "$default" {
                "$default".to_string()
            } else if method == "x-amazon-apigateway-any-method" {
                format!("ANY {path}")
            } else {
                format!("{} {path}", method.to_ascii_uppercase())
            };
            routes.push((route_key, uri.into(), payload.into()));
        }
    }
    Ok(routes)
}

fn apigateway_v2_cors(value: &Value, logical_id: &str) -> Result<Value, CfnError> {
    mapped_object_property(
        value,
        logical_id,
        "CorsConfiguration",
        &[
            ("AllowCredentials", "allowCredentials"),
            ("AllowHeaders", "allowHeaders"),
            ("AllowMethods", "allowMethods"),
            ("AllowOrigins", "allowOrigins"),
            ("ExposeHeaders", "exposeHeaders"),
            ("MaxAge", "maxAge"),
        ],
    )
}

fn apigateway_stage_description(
    value: Option<&Value>,
    logical_id: &str,
) -> Result<Option<Value>, CfnError> {
    let Some(value) = value else { return Ok(None) };
    let description = value.as_object().ok_or_else(|| {
        CfnError::Validation(format!(
            "{logical_id} property StageDescription must be an object"
        ))
    })?;
    let allowed = [
        "AccessLogSetting",
        "Description",
        "MethodSettings",
        "Variables",
    ];
    if let Some(name) = description
        .keys()
        .find(|name| !allowed.contains(&name.as_str()))
    {
        return Err(CfnError::Validation(format!(
            "{logical_id} property StageDescription contains unsupported field {name}"
        )));
    }
    let mut mapped = serde_json::Map::new();
    for (source, target) in [("Description", "description"), ("Variables", "variables")] {
        if let Some(value) = description.get(source) {
            mapped.insert(target.to_string(), value.clone());
        }
    }
    if description
        .get("Variables")
        .is_some_and(|variables| !variables.is_object())
    {
        return Err(CfnError::Validation(format!(
            "{logical_id} property StageDescription.Variables must be an object"
        )));
    }
    if let Some(access) = description.get("AccessLogSetting") {
        mapped.insert(
            "accessLogSettings".into(),
            mapped_object_property(
                access,
                logical_id,
                "StageDescription.AccessLogSetting",
                &[("DestinationArn", "destinationArn"), ("Format", "format")],
            )?,
        );
    }
    if let Some(methods) = description.get("MethodSettings") {
        let methods = methods.as_array().ok_or_else(|| {
            CfnError::Validation(format!(
                "{logical_id} property StageDescription.MethodSettings must be a list"
            ))
        })?;
        let method_fields = [
            ("ResourcePath", "resourcePath"),
            ("HttpMethod", "httpMethod"),
            ("LoggingLevel", "loggingLevel"),
            ("DataTraceEnabled", "dataTraceEnabled"),
            ("MetricsEnabled", "metricsEnabled"),
            ("CachingEnabled", "cachingEnabled"),
            ("CacheTtlInSeconds", "cacheTtlInSeconds"),
            ("CacheDataEncrypted", "cacheDataEncrypted"),
            (
                "RequireAuthorizationForCacheControl",
                "requireAuthorizationForCacheControl",
            ),
            (
                "UnauthorizedCacheControlHeaderStrategy",
                "unauthorizedCacheControlHeaderStrategy",
            ),
            ("ThrottlingBurstLimit", "throttlingBurstLimit"),
            ("ThrottlingRateLimit", "throttlingRateLimit"),
        ];
        let mut settings = serde_json::Map::new();
        for method in methods {
            let method = mapped_object_property(
                method,
                logical_id,
                "StageDescription.MethodSettings[]",
                &method_fields,
            )?;
            let resource = method
                .get("resourcePath")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    CfnError::Validation(format!(
                        "{logical_id} MethodSettings entry requires ResourcePath"
                    ))
                })?;
            let http_method = method
                .get("httpMethod")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    CfnError::Validation(format!(
                        "{logical_id} MethodSettings entry requires HttpMethod"
                    ))
                })?;
            let key = if resource == "/*" && http_method == "*" {
                "*/*".to_string()
            } else {
                format!("{http_method}/{resource}")
            };
            let mut setting = method
                .as_object()
                .cloned()
                .expect("mapped object is an object");
            setting.remove("resourcePath");
            setting.remove("httpMethod");
            settings.insert(key, Value::Object(setting));
        }
        mapped.insert("methodSettings".into(), Value::Object(settings));
    }
    Ok(Some(Value::Object(mapped)))
}

fn mapped_properties(props: &Value, fields: &[(&str, &str)]) -> Value {
    let mut body = serde_json::Map::new();
    for (source, target) in fields {
        if let Some(value) = props.get(*source) {
            body.insert((*target).to_string(), value.clone());
        }
    }
    Value::Object(body)
}

fn validate_s3_bucket_properties(logical_id: &str, props: &Value) -> Result<(), CfnError> {
    use s3_configuration::replication::{self, PROPERTY as REPLICATION};
    use s3_configuration::{object_lock_requested, OBJECT_LOCK_CONFIGURATION, OBJECT_LOCK_ENABLED};
    if !props.is_object() {
        return Err(CfnError::Validation(format!(
            "AWS::S3::Bucket resource {logical_id} requires Properties to be an object"
        )));
    }
    ensure_known_properties(
        logical_id,
        "AWS::S3::Bucket",
        props,
        &[
            "BucketName",
            "BucketNamePrefix",
            "BucketNamespace",
            "DefaultStorageClass",
            "PublicAccessBlockConfiguration",
            "Tags",
            "BucketEncryption",
            "VersioningConfiguration",
            "NotificationConfiguration",
            "LifecycleConfiguration",
            REPLICATION,
            "OwnershipControls",
            "LoggingConfiguration",
            OBJECT_LOCK_CONFIGURATION,
            OBJECT_LOCK_ENABLED,
        ],
    )?;
    if props.get("BucketName").is_some()
        && props
            .get("BucketName")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .is_none()
    {
        return Err(CfnError::Validation(format!(
            "AWS::S3::Bucket resource {logical_id} requires BucketName to be a non-empty string when specified"
        )));
    }
    let namespace = props.get("BucketNamespace").and_then(Value::as_str);
    if props.get("BucketNamespace").is_some()
        && !matches!(namespace, Some("global" | "account-regional"))
    {
        return Err(CfnError::Validation(format!(
            "AWS::S3::Bucket resource {logical_id} requires BucketNamespace global or account-regional"
        )));
    }
    if props.get("BucketNamePrefix").is_some() {
        let valid_prefix = props
            .get("BucketNamePrefix")
            .and_then(Value::as_str)
            .is_some_and(|prefix| !prefix.is_empty());
        if !valid_prefix
            || namespace != Some("account-regional")
            || props.get("BucketName").is_some()
        {
            return Err(CfnError::Validation(format!(
                "AWS::S3::Bucket resource {logical_id} requires BucketNamePrefix with account-regional namespace and without BucketName"
            )));
        }
    }
    if let Some(value) = props.get("PublicAccessBlockConfiguration") {
        s3_public_access_block_xml(logical_id, value)?;
    }
    if let Some(value) = props.get("Tags") {
        s3_bucket_tags_xml(logical_id, value)?;
    }
    if let Some(value) = props.get("BucketEncryption") {
        s3_bucket_encryption_xml(logical_id, value)?;
    }
    if let Some(value) = props.get("VersioningConfiguration") {
        s3_bucket_versioning_xml(logical_id, value)?;
    }
    if let Some(value) = props.get(REPLICATION) {
        if props
            .pointer("/VersioningConfiguration/Status")
            .and_then(Value::as_str)
            != Some("Enabled")
        {
            return Err(CfnError::Validation(format!(
                "AWS::S3::Bucket {logical_id} requires enabled versioning for ReplicationConfiguration"
            )));
        }
        replication::configuration(logical_id, value)?;
    }
    if props
        .get(OBJECT_LOCK_ENABLED)
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(CfnError::Validation(format!(
            "AWS::S3::Bucket {logical_id} ObjectLockEnabled must be a boolean"
        )));
    }
    let object_lock_requested = object_lock_requested(props);
    if object_lock_requested
        && props
            .pointer("/VersioningConfiguration/Status")
            .and_then(Value::as_str)
            == Some("Suspended")
    {
        return Err(CfnError::Validation(format!(
            "AWS::S3::Bucket {logical_id} cannot suspend versioning while Object Lock is enabled"
        )));
    }
    if let Some(value) = props.get(OBJECT_LOCK_CONFIGURATION) {
        if !object_lock_requested {
            return Err(CfnError::Validation(format!(
                "AWS::S3::Bucket {logical_id} requires ObjectLockEnabled for ObjectLockConfiguration"
            )));
        }
        s3_configuration::object_lock(logical_id, value)?;
    }
    if let Some(value) = props.get("NotificationConfiguration") {
        s3_bucket_notification_xml(logical_id, value)?;
    }
    for (property, serialize) in [
        (
            "DefaultStorageClass",
            s3_configuration::default_storage_class as fn(&str, &Value) -> Result<String, CfnError>,
        ),
        (
            "LifecycleConfiguration",
            s3_configuration::lifecycle as fn(&str, &Value) -> Result<String, CfnError>,
        ),
        ("OwnershipControls", s3_configuration::ownership),
        ("LoggingConfiguration", s3_configuration::logging),
    ] {
        if let Some(value) = props.get(property) {
            serialize(logical_id, value)?;
        }
    }
    Ok(())
}

fn s3_public_access_block_xml(logical_id: &str, value: &Value) -> Result<String, CfnError> {
    public_access_block_xml(
        logical_id,
        "AWS::S3::Bucket",
        "PublicAccessBlockConfiguration",
        value,
    )
}
fn public_access_block_xml(
    logical_id: &str,
    resource_type: &str,
    root: &str,
    value: &Value,
) -> Result<String, CfnError> {
    let fields = [
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    ];
    if !value.is_object() {
        return Err(CfnError::Validation(format!(
            "{resource_type} {logical_id} PublicAccessBlockConfiguration must be an object"
        )));
    }
    ensure_known_properties(
        logical_id,
        &format!("{resource_type}.PublicAccessBlockConfiguration"),
        value,
        &fields,
    )?;
    let mut xml = format!("<{root}>");
    for field in fields {
        if let Some(value) = value.get(field) {
            let boolean=match value { Value::Bool(v)=>*v, Value::String(v) if v=="true"=>true, Value::String(v) if v=="false"=>false, _=>return Err(CfnError::Validation(format!("{resource_type} {logical_id} PublicAccessBlockConfiguration.{field} requires a boolean"))) };
            xml.push_str(&format!("<{field}>{boolean}</{field}>"));
        }
    }
    xml.push_str(&format!("</{root}>"));
    Ok(xml)
}

fn s3_bucket_tags_xml(logical_id: &str, value: &Value) -> Result<String, CfnError> {
    let invalid = || {
        CfnError::Validation(format!(
            "AWS::S3::Bucket {logical_id} Tags requires up to 50 unique string Key/Value entries"
        ))
    };
    let tags = value
        .as_array()
        .filter(|tags| tags.len() <= 50)
        .ok_or_else(invalid)?;
    let mut keys = std::collections::BTreeSet::new();
    let mut xml = String::from("<Tagging><TagSet>");
    for tag in tags {
        if !tag.is_object() {
            return Err(invalid());
        }
        ensure_known_properties(logical_id, "AWS::S3::Bucket.Tags", tag, &["Key", "Value"])?;
        let key = tag.get("Key").and_then(Value::as_str).ok_or_else(invalid)?;
        let value = tag
            .get("Value")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        if key.is_empty()
            || key.chars().count() > 128
            || value.chars().count() > 256
            || !keys.insert(key)
        {
            return Err(invalid());
        }
        xml.push_str(&format!(
            "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
            xml_escape(key),
            xml_escape(value)
        ));
    }
    xml.push_str("</TagSet></Tagging>");
    Ok(xml)
}

fn s3_bucket_encryption_xml(logical_id: &str, value: &Value) -> Result<String, CfnError> {
    let configuration = value.as_object().ok_or_else(|| {
        CfnError::Validation(format!(
            "AWS::S3::Bucket resource {logical_id} requires BucketEncryption to be an object"
        ))
    })?;
    ensure_known_properties(
        logical_id,
        "AWS::S3::Bucket.BucketEncryption",
        value,
        &["ServerSideEncryptionConfiguration"],
    )?;
    let rules = configuration
        .get("ServerSideEncryptionConfiguration")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::S3::Bucket resource {logical_id} requires ServerSideEncryptionConfiguration to be an array"
            ))
        })?;
    if rules.len() != 1 {
        return Err(CfnError::Validation(format!(
            "AWS::S3::Bucket resource {logical_id} supports exactly one server-side encryption rule"
        )));
    }
    let rule = &rules[0];
    ensure_known_properties(
        logical_id,
        "AWS::S3::Bucket.ServerSideEncryptionRule",
        rule,
        &["ServerSideEncryptionByDefault", "BucketKeyEnabled"],
    )?;
    let rule = rule.as_object().ok_or_else(|| {
        CfnError::Validation(format!(
            "AWS::S3::Bucket resource {logical_id} requires the encryption rule to be an object"
        ))
    })?;
    let default = rule.get("ServerSideEncryptionByDefault").ok_or_else(|| {
        CfnError::Validation(format!(
            "AWS::S3::Bucket resource {logical_id} requires ServerSideEncryptionByDefault"
        ))
    })?;
    ensure_known_properties(
        logical_id,
        "AWS::S3::Bucket.ServerSideEncryptionByDefault",
        default,
        &["SSEAlgorithm", "KMSMasterKeyID"],
    )?;
    let default = default.as_object().ok_or_else(|| {
        CfnError::Validation(format!(
            "AWS::S3::Bucket resource {logical_id} requires ServerSideEncryptionByDefault to be an object"
        ))
    })?;
    let algorithm = default
        .get("SSEAlgorithm")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::S3::Bucket resource {logical_id} requires SSEAlgorithm"
            ))
        })?;
    let kms_key = match default.get("KMSMasterKeyID") {
        Some(value) => Some(
            value
                .as_str()
                .filter(|key| !key.is_empty())
                .ok_or_else(|| {
                    CfnError::Validation(format!(
                        "AWS::S3::Bucket resource {logical_id} requires KMSMasterKeyID to be a non-empty string"
                    ))
                })?,
        ),
        None => None,
    };
    match algorithm {
        "AES256" if kms_key.is_none() => {}
        "AES256" => {
            return Err(CfnError::Validation(format!(
                "AWS::S3::Bucket resource {logical_id} cannot use KMSMasterKeyID with AES256"
            )))
        }
        "aws:kms" => {}
        _ => {
            return Err(CfnError::Validation(format!(
                "AWS::S3::Bucket resource {logical_id} supports only AES256 or aws:kms encryption"
            )))
        }
    }
    let bucket_key_enabled = match rule.get("BucketKeyEnabled") {
        Some(value) => Some(value.as_bool().ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::S3::Bucket resource {logical_id} requires BucketKeyEnabled to be a boolean"
            ))
        })?),
        None => None,
    };

    let mut xml = format!(
        "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>{algorithm}</SSEAlgorithm>"
    );
    if let Some(key) = kms_key {
        xml.push_str(&format!(
            "<KMSMasterKeyID>{}</KMSMasterKeyID>",
            xml_escape(key)
        ));
    }
    xml.push_str("</ApplyServerSideEncryptionByDefault>");
    if let Some(enabled) = bucket_key_enabled {
        xml.push_str(&format!("<BucketKeyEnabled>{enabled}</BucketKeyEnabled>"));
    }
    xml.push_str("</Rule></ServerSideEncryptionConfiguration>");
    Ok(xml)
}

fn s3_bucket_versioning_xml(logical_id: &str, value: &Value) -> Result<String, CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::S3::Bucket.VersioningConfiguration",
        value,
        &["Status"],
    )?;
    let status = value
        .as_object()
        .and_then(|value| value.get("Status"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::S3::Bucket resource {logical_id} requires VersioningConfiguration.Status"
            ))
        })?;
    if status != "Enabled" && status != "Suspended" {
        return Err(CfnError::Validation(format!(
            "AWS::S3::Bucket resource {logical_id} requires versioning Status Enabled or Suspended"
        )));
    }
    Ok(format!(
        "<VersioningConfiguration><Status>{status}</Status></VersioningConfiguration>"
    ))
}

fn s3_bucket_notification_xml(logical_id: &str, value: &Value) -> Result<String, CfnError> {
    s3_configuration::notification(logical_id, value)
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn stepfunctions_create_body(
    logical_id: &str,
    name: &str,
    props: &Value,
) -> Result<Value, CfnError> {
    let definition = stepfunctions_definition(logical_id, props)?;
    let role_arn = required_property(props, "RoleArn", logical_id)?;
    let mut body = stepfunctions_mutable_body(logical_id, props)?;
    body["name"] = json!(name);
    body["definition"] = json!(definition);
    body["roleArn"] = json!(role_arn);
    body["type"] = props
        .get("StateMachineType")
        .cloned()
        .unwrap_or_else(|| json!("STANDARD"));
    if let Some(tags) = stepfunctions_tags(logical_id, props)? {
        body["tags"] = tags;
    }
    Ok(body)
}

fn stepfunctions_definition(logical_id: &str, props: &Value) -> Result<String, CfnError> {
    match (props.get("Definition"), props.get("DefinitionString")) {
        (Some(_), Some(_)) => Err(CfnError::Validation(format!(
            "AWS::StepFunctions::StateMachine resource {logical_id} cannot specify both Definition and DefinitionString"
        ))),
        (Some(Value::Object(definition)), None) => {
            Ok(Value::Object(definition.clone()).to_string())
        }
        (Some(_), None) => Err(CfnError::Validation(format!(
            "AWS::StepFunctions::StateMachine resource {logical_id} requires Definition to be an object"
        ))),
        (None, Some(Value::String(definition))) if !definition.is_empty() => {
            Ok(definition.clone())
        }
        (None, Some(_)) => Err(CfnError::Validation(format!(
            "AWS::StepFunctions::StateMachine resource {logical_id} requires DefinitionString to be a non-empty string"
        ))),
        (None, None) => Err(CfnError::Validation(format!(
            "AWS::StepFunctions::StateMachine resource {logical_id} requires Definition or DefinitionString"
        ))),
    }
}

fn stepfunctions_mutable_body(logical_id: &str, props: &Value) -> Result<Value, CfnError> {
    let mut body = serde_json::Map::new();
    if props.get("Definition").is_some() || props.get("DefinitionString").is_some() {
        body.insert(
            "definition".into(),
            Value::String(stepfunctions_definition(logical_id, props)?),
        );
    }
    if let Some(value) = props.get("RoleArn") {
        let role_arn = value.as_str().filter(|value| !value.is_empty()).ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::StepFunctions::StateMachine resource {logical_id} requires RoleArn to be a non-empty string"
            ))
        })?;
        body.insert("roleArn".into(), json!(role_arn));
    }
    if let Some(value) = props.get("LoggingConfiguration") {
        body.insert(
            "loggingConfiguration".into(),
            stepfunctions_logging_configuration(logical_id, value)?,
        );
    }
    if let Some(value) = props.get("TracingConfiguration") {
        body.insert(
            "tracingConfiguration".into(),
            stepfunctions_tracing_configuration(logical_id, value)?,
        );
    }
    if let Some(value) = props.get("EncryptionConfiguration") {
        body.insert(
            "encryptionConfiguration".into(),
            stepfunctions_encryption_configuration(logical_id, value)?,
        );
    }
    Ok(Value::Object(body))
}

fn stepfunctions_logging_configuration(logical_id: &str, value: &Value) -> Result<Value, CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::StepFunctions::StateMachine.LoggingConfiguration",
        value,
        &["Level", "IncludeExecutionData", "Destinations"],
    )?;
    let object = value.as_object().ok_or_else(|| {
        CfnError::Validation(format!(
            "AWS::StepFunctions::StateMachine resource {logical_id} requires LoggingConfiguration to be an object"
        ))
    })?;
    let mut mapped = serde_json::Map::new();
    if let Some(level) = object.get("Level") {
        mapped.insert("level".into(), level.clone());
    }
    if let Some(include_data) = object.get("IncludeExecutionData") {
        mapped.insert("includeExecutionData".into(), include_data.clone());
    }
    if let Some(destinations) = object.get("Destinations") {
        let destinations = destinations.as_array().ok_or_else(|| {
            CfnError::Validation(format!(
                "AWS::StepFunctions::StateMachine resource {logical_id} requires Destinations to be an array"
            ))
        })?;
        let mapped_destinations = destinations
            .iter()
            .map(|destination| {
                ensure_known_properties(
                    logical_id,
                    "AWS::StepFunctions::StateMachine.Destination",
                    destination,
                    &["CloudWatchLogsLogGroup"],
                )?;
                let group = destination
                    .get("CloudWatchLogsLogGroup")
                    .ok_or_else(|| {
                        CfnError::Validation(format!(
                            "AWS::StepFunctions::StateMachine resource {logical_id} requires CloudWatchLogsLogGroup"
                        ))
                    })?;
                ensure_known_properties(
                    logical_id,
                    "AWS::StepFunctions::StateMachine.CloudWatchLogsLogGroup",
                    group,
                    &["LogGroupArn"],
                )?;
                let arn = group
                    .get("LogGroupArn")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        CfnError::Validation(format!(
                            "AWS::StepFunctions::StateMachine resource {logical_id} requires LogGroupArn"
                        ))
                    })?;
                Ok(json!({
                    "cloudWatchLogsLogGroup": { "logGroupArn": arn }
                }))
            })
            .collect::<Result<Vec<_>, CfnError>>()?;
        mapped.insert("destinations".into(), Value::Array(mapped_destinations));
    }
    Ok(Value::Object(mapped))
}

fn stepfunctions_tracing_configuration(logical_id: &str, value: &Value) -> Result<Value, CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::StepFunctions::StateMachine.TracingConfiguration",
        value,
        &["Enabled"],
    )?;
    Ok(json!({
        "enabled": value.get("Enabled").cloned().unwrap_or(Value::Bool(false))
    }))
}

fn stepfunctions_encryption_configuration(
    logical_id: &str,
    value: &Value,
) -> Result<Value, CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::StepFunctions::StateMachine.EncryptionConfiguration",
        value,
        &["Type", "KmsKeyId", "KmsDataKeyReusePeriodSeconds"],
    )?;
    let mut mapped = serde_json::Map::new();
    for (source, target) in [
        ("Type", "type"),
        ("KmsKeyId", "kmsKeyId"),
        (
            "KmsDataKeyReusePeriodSeconds",
            "kmsDataKeyReusePeriodSeconds",
        ),
    ] {
        if let Some(value) = value.get(source) {
            mapped.insert(target.into(), value.clone());
        }
    }
    Ok(Value::Object(mapped))
}

fn stepfunctions_tags(logical_id: &str, props: &Value) -> Result<Option<Value>, CfnError> {
    let Some(tags) = props.get("Tags") else {
        return Ok(None);
    };
    let tags = tags.as_array().ok_or_else(|| {
        CfnError::Validation(format!(
            "AWS::StepFunctions::StateMachine resource {logical_id} requires Tags to be an array"
        ))
    })?;
    let mapped = tags
        .iter()
        .map(|tag| {
            ensure_known_properties(
                logical_id,
                "AWS::StepFunctions::StateMachine.Tag",
                tag,
                &["Key", "Value"],
            )?;
            Ok(json!({
                "key": required_property(tag, "Key", logical_id)?,
                "value": required_property(tag, "Value", logical_id)?,
            }))
        })
        .collect::<Result<Vec<_>, CfnError>>()?;
    Ok(Some(Value::Array(mapped)))
}

fn validate_stepfunctions_properties(logical_id: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(
        logical_id,
        "AWS::StepFunctions::StateMachine",
        props,
        &[
            "Definition",
            "DefinitionString",
            "RoleArn",
            "StateMachineName",
            "StateMachineType",
            "LoggingConfiguration",
            "TracingConfiguration",
            "EncryptionConfiguration",
            "Tags",
        ],
    )?;
    stepfunctions_definition(logical_id, props)?;
    if let Some(name) = props.get("StateMachineName") {
        if name.as_str().filter(|name| !name.is_empty()).is_none() {
            return Err(CfnError::Validation(format!(
                "AWS::StepFunctions::StateMachine resource {logical_id} requires StateMachineName to be a non-empty string"
            )));
        }
    }
    Ok(())
}

fn stepfunctions_resolution(
    response: &Value,
    name: &str,
    logical_id: &str,
) -> Result<ResolvedResource, CfnError> {
    let arn = required_response_string(response, "stateMachineArn", logical_id)?;
    let mut attributes = std::collections::BTreeMap::from([
        ("Arn".into(), arn.clone()),
        ("Name".into(), name.to_string()),
    ]);
    if let Some(revision) = response.get("revisionId").and_then(Value::as_str) {
        attributes.insert("StateMachineRevisionId".into(), revision.to_string());
    }
    Ok(ResolvedResource {
        ref_value: arn,
        attributes,
    })
}

fn required_property(props: &Value, name: &str, logical_id: &str) -> Result<String, CfnError> {
    props
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            CfnError::Validation(format!("{logical_id} requires string property {name}"))
        })
}

fn required_response_string(
    response: &Value,
    name: &str,
    logical_id: &str,
) -> Result<String, CfnError> {
    response
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            CfnError::ResourceFailed(format!("provisioning {logical_id} returned no {name}"))
        })
}

fn s3_bucket_headers(props: &Value) -> HeaderMap {
    let mut headers = path_host();
    if s3_configuration::object_lock_requested(props) {
        headers.insert(
            "x-amz-bucket-object-lock-enabled",
            HeaderValue::from_static("true"),
        );
    }
    if props.get("BucketNamespace").and_then(Value::as_str) == Some("account-regional") {
        headers.insert(
            "x-amz-bucket-namespace",
            HeaderValue::from_static("account-regional"),
        );
    }
    headers
}

const S3_PATH_STYLE_HOST: &str = "localhost";

pub(crate) fn path_host() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("host", HeaderValue::from_static(S3_PATH_STYLE_HOST));
    h
}

fn form_host() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        "content-type",
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    h
}

fn json_host() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("content-type", HeaderValue::from_static("application/json"));
    h
}

fn json_11_host() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        "content-type",
        HeaderValue::from_static("application/x-amz-json-1.1"),
    );
    h
}

fn with_cleanup_failure(primary: CfnError, cleanup: CfnError) -> CfnError {
    CfnError::ResourceFailed(format!(
        "{primary}; cleanup after provisioning failure also failed: {cleanup}"
    ))
}

fn ensure_delete_succeeded(
    service: &str,
    physical_id: &str,
    status: u16,
    response: &[u8],
) -> Result<(), CfnError> {
    if (200..300).contains(&status) || status == 404 {
        return Ok(());
    }
    Err(CfnError::ResourceFailed(format!(
        "{service} deletion for {physical_id} failed ({status}): {}",
        String::from_utf8_lossy(response)
    )))
}

// Lambda configuration updates merge fields; CFN property removal must restore defaults.
fn lambda_logging_configuration(function: &str, properties: &Value) -> Value {
    let mut configuration = properties
        .get("LoggingConfig")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if let Some(object) = configuration.as_object_mut() {
        object.entry("LogFormat").or_insert_with(|| json!("Text"));
        object
            .entry("LogGroup")
            .or_insert_with(|| json!(format!("/aws/lambda/{function}")));
        if object.get("LogFormat").and_then(Value::as_str) == Some("JSON") {
            object
                .entry("ApplicationLogLevel")
                .or_insert_with(|| json!("INFO"));
            object
                .entry("SystemLogLevel")
                .or_insert_with(|| json!("INFO"));
        }
    }
    configuration
}

/// `TracingConfig.Mode` when declared; `Mode` is optional and AWS allows `Active|PassThrough`.
fn lambda_tracing_mode<'a>(
    logical_id: &str,
    props: &'a Value,
) -> Result<Option<&'a str>, CfnError> {
    let Some(config) = props.get("TracingConfig") else {
        return Ok(None);
    };
    if !config.is_object() {
        return Err(CfnError::Validation(format!(
            "{logical_id} TracingConfig must be an object"
        )));
    }
    ensure_known_properties(
        logical_id,
        "AWS::Lambda::Function.TracingConfig",
        config,
        &["Mode"],
    )?;
    match config.get("Mode") {
        None => Ok(None),
        Some(Value::String(mode)) if mode == "Active" || mode == "PassThrough" => {
            Ok(Some(mode.as_str()))
        }
        Some(mode) => Err(CfnError::Validation(format!(
            "{logical_id} TracingConfig.Mode {mode} must be one of Active, PassThrough"
        ))),
    }
}

fn lambda_reserved_concurrency(logical_id: &str, props: &Value) -> Result<Option<u32>, CfnError> {
    props
        .get("ReservedConcurrentExecutions")
        .map(|value| {
            coerce_number(value)
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .ok_or_else(|| {
                    CfnError::Validation(format!(
                        "{logical_id} ReservedConcurrentExecutions must be a nonnegative integer"
                    ))
                })
        })
        .transpose()
}

/// Coerce a possibly-stringified number (CFN often stringifies) to a JSON number.
fn coerce_number(v: &Value) -> Value {
    match v {
        Value::Number(_) => v.clone(),
        Value::String(s) => s
            .parse::<i64>()
            .map(|n| json!(n))
            .unwrap_or_else(|_| v.clone()),
        _ => v.clone(),
    }
}

/// Generate an AWS-like physical name `{stack}-{logical}-{rand}` within `max` chars, lowercased.
fn generate_name(stack: &str, logical: &str, max: usize) -> String {
    let suffix = short_id();
    if max <= suffix.len() {
        return suffix.chars().take(max).collect();
    }
    let base = format!(
        "{}-{}",
        stack.to_ascii_lowercase(),
        logical.to_ascii_lowercase()
    );
    let mut cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    cleaned.truncate(cleaned.len().min(max - suffix.len() - 1));
    let prefix = cleaned.trim_end_matches('-');
    if prefix.is_empty() {
        return suffix;
    }
    format!("{prefix}-{suffix}")
}

fn short_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_string()
}

/// Percent-encode a value for a form-urlencoded body.
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {

    #[tokio::test]
    async fn pipe_creation_only_cleans_up_confirmed_creates() {
        struct PipesFixture {
            create_status: u16,
            create_body: &'static str,
            calls: Mutex<Vec<Method>>,
        }
        #[async_trait]
        impl NativeHandler for PipesFixture {
            async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
                assert_eq!(request.uri.path(), "/v1/pipes/fixture");
                self.calls.lock().unwrap().push(request.method.clone());
                let (status, body) = match request.method {
                    Method::POST => (self.create_status, self.create_body),
                    Method::DELETE => (204, ""),
                    method => panic!("unexpected method {method}"),
                };
                axum::response::Response::builder()
                    .status(status)
                    .body(axum::body::Body::from(body))
                    .unwrap()
            }
        }

        // https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_CreatePipe.html
        for (status, body, success, cleanup) in [
            (409, r#"{"message":"already exists"}"#, false, false),
            (400, r#"{"message":"invalid source"}"#, false, false),
            (200, "not JSON", false, true),
            (200, "{}", false, true),
            (
                200,
                r#"{"Arn":"arn:aws:pipes:us-east-1:123456789012:pipe/fixture"}"#,
                true,
                false,
            ),
        ] {
            let registry = ServiceRegistry::with_known_services();
            let fixture = Arc::new(PipesFixture {
                create_status: status,
                create_body: body,
                calls: Mutex::new(Vec::new()),
            });
            registry.register_native(
                ServiceName::new("pipes"),
                ServiceMetadata::new(AwsProtocol::RestJson, None),
                fixture.clone(),
            );
            let provisioner = Provisioner::new(
                Arc::downgrade(&registry),
                "us-east-1".into(),
                "123456789012".into(),
            );
            let result = provisioner
                .pipes_pipe("Pipe", "stack", &json!({"Name":"fixture"}))
                .await;
            assert_eq!(result.is_ok(), success, "{status} {body}: {result:?}");
            let expected = if cleanup {
                vec![Method::POST, Method::DELETE]
            } else {
                vec![Method::POST]
            };
            assert_eq!(*fixture.calls.lock().unwrap(), expected, "{status} {body}");
        }
    }

    #[tokio::test]
    async fn image_code_adapter_preserves_uri_and_rejects_mixed_packages_before_dispatch() {
        let p = super::Provisioner::new(
            std::sync::Weak::new(),
            "us-east-1".into(),
            "123456789012".into(),
        );
        let props = serde_json::json!({"PackageType":"Image","Code":{"ImageUri":"123456789012.dkr.ecr.us-east-1.amazonaws.com/app:v1"}});
        assert_eq!(p.resolve_code(&props).await.unwrap(), props["Code"]);
        for invalid in [
            serde_json::json!({"PackageType":"Image","Code":{"ZipFile":"ignored"}}),
            serde_json::json!({"PackageType":"Image","Code":{"ImageUri":"image","ZipFile":"ignored"}}),
            serde_json::json!({"PackageType":"Zip","Runtime":"nodejs22.x","Code":{"ImageUri":"image","ZipFile":"exports.handler=()=>{}"}}),
            serde_json::json!({"PackageType":"other","Code":{"ImageUri":"image"}}),
        ] {
            assert!(p.resolve_code(&invalid).await.is_err());
        }
        let current = crate::template::ResolvedResource {
            ref_value: "named-function".into(),
            attributes: Default::default(),
        };
        let previous = serde_json::json!({"FunctionName":"named-function"});
        let next = serde_json::json!({"FunctionName":"named-function","PackageType":"Image"});
        let result = p
            .replace_if_required(
                "Function",
                "AWS::Lambda::Function",
                &current,
                &previous,
                &next,
                super::Replacement::Update(crate::template::ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("custom-named resource"));
    }

    #[test]
    fn api_gateway_response_statuses_are_validated_before_provisioning() {
        let fields = [
            ("StatusCode", "statusCode"),
            ("ResponseTemplates", "responseTemplates"),
        ];
        let result = super::apigateway_responses(
            Some(&serde_json::json!([
                {"StatusCode":200,"ResponseTemplates":{"application/json":"$input.body"}},
                {"StatusCode":"400"}
            ])),
            "Method",
            "Integration.IntegrationResponses",
            &fields,
        )
        .unwrap();
        assert_eq!(result[0].0, "200");
        assert_eq!(result[0].1["statusCode"], "200");
        for invalid in [
            serde_json::json!({"StatusCode":"200"}),
            serde_json::json!([{}]),
            serde_json::json!([{"StatusCode":"200/extra"}]),
            serde_json::json!([{"StatusCode":600}]),
            serde_json::json!([{"StatusCode":"200"},{"StatusCode":200}]),
            serde_json::json!([{"StatusCode":200,"Unknown":true}]),
        ] {
            assert!(super::apigateway_responses(
                Some(&invalid),
                "Method",
                "Integration.IntegrationResponses",
                &fields
            )
            .is_err());
        }
    }

    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use axum::body::Body;
    use locallycloud_core::handler::NativeHandler;
    use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};

    use super::*;

    #[tokio::test]
    async fn sqs_encryption_updates_remove_previous_mode_without_replacing_queues() {
        // CFN encryption updates require no interruption and default to SSE-SQS:
        // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sqs-queue.html
        // SetQueueAttributes is a patch: removing a KMS selector requires an empty string.
        // https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-java-configure-sse.html
        let registry = ServiceRegistry::with_known_services();
        locallycloud_sqs::register(&registry);
        locallycloud_core::integration::InternalDispatcher::ensure_standalone(&registry);
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        for name in ["source", "dlq"] {
            let mut previous = json!({"QueueName":name,"KmsMasterKeyId":"alias/original"});
            let queue = p.sqs_queue(name, "encryption", &previous).await.unwrap();
            for (encryption, expected_key, expected_sse) in [
                (json!({"SqsManagedSseEnabled":true}), None, "true"),
                (
                    json!({"KmsMasterKeyId":"alias/restored"}),
                    Some("alias/restored"),
                    "false",
                ),
                (json!({}), None, "true"),
                (json!({"SqsManagedSseEnabled":false}), None, "false"),
                (json!({}), None, "true"),
            ] {
                let mut desired = encryption;
                desired["QueueName"] = json!(name);
                let updated = p
                    .update_sqs_queue(name, &queue.ref_value, &previous, &desired)
                    .await
                    .unwrap();
                assert_eq!(updated.ref_value, queue.ref_value);
                let response = p
                    .call_aws_json(
                        "sqs",
                        "AmazonSQS.GetQueueAttributes",
                        json!({"QueueUrl":queue.ref_value,"AttributeNames":["All"]}),
                        name,
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response["Attributes"]["KmsMasterKeyId"].as_str(),
                    expected_key
                );
                assert_eq!(response["Attributes"]["SqsManagedSseEnabled"], expected_sse);
                previous = desired;
            }
        }
    }

    #[test]
    fn dynamodb_deletion_protection_requires_boolean() {
        let mut props = json!({"BillingMode":"PAY_PER_REQUEST",
            "AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],
            "KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}]});
        for value in [json!(true), json!(false)] {
            props["DeletionProtectionEnabled"] = value;
            assert!(validate_dynamodb_table_properties("Table", &props).is_ok());
        }
        for value in [Value::Null, json!("true"), json!(1), json!([])] {
            props["DeletionProtectionEnabled"] = value;
            assert!(validate_dynamodb_table_properties("Table", &props).is_err());
        }
    }

    #[test]
    fn dynamodb_sse_maps_customer_key_selectors_and_rejects_invalid_fields() {
        // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-ssespecification.html
        for key in [
            "12345678-1234-1234-1234-123456789012",
            "arn:aws:kms:us-east-1:000000000000:key/example",
            "alias/table-key",
            "arn:aws:kms:us-east-1:000000000000:alias/table-key",
        ] {
            assert_eq!(
                dynamodb_sse_specification(
                    "Table",
                    &json!({"SSEEnabled":true,"SSEType":"KMS","KMSMasterKeyId":key})
                )
                .unwrap(),
                json!({"Enabled":true,"SSEType":"KMS","KMSMasterKeyId":key})
            );
        }
        for invalid in [json!(null), json!(""), json!(123), json!([])] {
            assert!(dynamodb_sse_specification(
                "Table",
                &json!({"SSEEnabled":true,"KMSMasterKeyId":invalid})
            )
            .is_err());
        }
        assert!(
            dynamodb_sse_specification("Table", &json!({"SSEEnabled":true,"Unknown":true}))
                .is_err()
        );
    }

    #[tokio::test]
    async fn dynamodb_sse_create_and_update_use_native_requests_without_replacing_table() {
        struct Recorder(Mutex<Vec<(String, Value)>>);
        #[async_trait]
        impl NativeHandler for Recorder {
            async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
                let operation = request.headers["x-amz-target"].to_str().unwrap().to_owned();
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                self.0.lock().unwrap().push((operation.clone(), body));
                let response = match operation.as_str() {
                    "DynamoDB_20120810.CreateTable" | "DynamoDB_20120810.UpdateTable" => json!({}),
                    "DynamoDB_20120810.DescribeTable" => {
                        json!({"Table":{"TableName":"encrypted","TableArn":"arn:aws:dynamodb:us-east-1:000000000000:table/encrypted"}})
                    }
                    _ => panic!("unexpected operation {operation}"),
                };
                http::Response::builder()
                    .status(200)
                    .body(Body::from(response.to_string()))
                    .unwrap()
            }
        }
        let registry = Arc::new(ServiceRegistry::new());
        let recorder = Arc::new(Recorder(Mutex::new(Vec::new())));
        registry.register_native(
            ServiceName::new("dynamodb"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("DynamoDB_20120810")),
            recorder.clone(),
        );
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let mut props = json!({"TableName":"encrypted","BillingMode":"PAY_PER_REQUEST","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],"SSESpecification":{"SSEEnabled":true,"SSEType":"KMS","KMSMasterKeyId":"alias/table-key"}});
        let current = p.dynamodb_table("Table", "stack", &props).await.unwrap();
        assert_eq!(current.ref_value, "encrypted");
        assert_eq!(
            recorder.0.lock().unwrap()[0].1["SSESpecification"],
            json!({"Enabled":true,"SSEType":"KMS","KMSMasterKeyId":"alias/table-key"})
        );
        let previous = props.clone();
        props["SSESpecification"]["KMSMasterKeyId"] =
            json!("arn:aws:kms:us-east-1:000000000000:key/example");
        let updated = p
            .update_dynamodb_table("Table", &current, &previous, &props)
            .await
            .unwrap();
        assert_eq!(updated.ref_value, current.ref_value);
        let calls = recorder.0.lock().unwrap().clone();
        let updates: Vec<_> = calls
            .iter()
            .filter(|(op, _)| op == "DynamoDB_20120810.UpdateTable")
            .collect();
        assert_eq!(updates.len(), 1);
        assert_eq!(
            updates[0].1["SSESpecification"]["KMSMasterKeyId"],
            props["SSESpecification"]["KMSMasterKeyId"]
        );
        let before = calls.len();
        let mut invalid = props.clone();
        invalid["SSESpecification"]["KMSMasterKeyId"] = json!(false);
        assert!(p
            .update_dynamodb_table("Table", &current, &props, &invalid)
            .await
            .is_err());
        assert_eq!(recorder.0.lock().unwrap().len(), before);
        let previous = props.clone();
        props.as_object_mut().unwrap().remove("SSESpecification");
        p.update_dynamodb_table("Table", &current, &previous, &props)
            .await
            .unwrap();
        let calls = recorder.0.lock().unwrap().clone();
        let reset = calls
            .iter()
            .rev()
            .find(|(op, _)| op == "DynamoDB_20120810.UpdateTable")
            .unwrap();
        assert_eq!(reset.1["SSESpecification"], json!({"Enabled":false}));
        let mut global = previous;
        global["Replicas"] = json!([{"Region":"us-east-1"}]);
        assert!(p.global_table_properties("Global", &global).is_err());

        // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-globaltable-replicaspecification.html
        global["SSESpecification"] = json!({"SSEEnabled":true,"SSEType":"KMS"});
        global["StreamSpecification"] = json!({"StreamViewType":"NEW_AND_OLD_IMAGES"});
        global["Replicas"][0][REPLICA_SSE_FIELD] = json!({"KMSMasterKeyId":"alias/primary"});
        let current = p
            .dynamodb_global_table("Global", "stack", &global)
            .await
            .unwrap();
        let mut replicated = global.clone();
        replicated["Replicas"].as_array_mut().unwrap().push(json!({
            "Region":"us-west-2",
            "SSESpecification":{"KMSMasterKeyId":"alias/secondary"}
        }));
        p.update_dynamodb_global_table(
            "Global",
            &current,
            &global,
            &replicated,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .unwrap();
        let calls = recorder.0.lock().unwrap();
        let metadata = &calls
            .iter()
            .rev()
            .find(|(op, _)| op == "DynamoDB_20120810.CreateTable")
            .unwrap()
            .1;
        assert_eq!(
            metadata["SSESpecification"]["KMSMasterKeyId"],
            "alias/primary"
        );
        let update = &calls
            .iter()
            .rev()
            .find(|(op, _)| op == "DynamoDB_20120810.UpdateTable")
            .unwrap()
            .1;
        assert_eq!(
            update["ReplicaUpdates"],
            json!([{"Create":{"RegionName":"us-west-2","KMSMasterKeyId":"alias/secondary"}}])
        );
    }

    #[tokio::test]
    async fn permissive_operator_can_remove_eventbridge_queue_policy_but_not_explicit_deny() {
        use locallycloud_core::integration::InternalDispatcher;
        use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_iam_sts::register(&registry);
        locallycloud_sqs::register(&registry);
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: std::time::Duration::from_secs(1),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        )));
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        )
        .with_caller_access_key(Some("test".into()));
        let queue = provisioner
            .provision("Queue", "policy-delete", "AWS::SQS::Queue", &json!({}))
            .await
            .unwrap();
        let mut props = json!({
            "Queues": [queue.ref_value],
            "PolicyDocument": {"Version":"2012-10-17", "Statement": [{
                "Effect":"Allow", "Principal":{"Service":"events.amazonaws.com"},
                "Action":"sqs:SendMessage", "Resource":queue.attributes["Arn"],
                "Condition":{"ArnEquals":{"aws:SourceArn":"arn:aws:events:us-east-1:000000000000:rule/accounting"}}
            }]}
        });
        provisioner
            .provision("Policy", "policy-delete", "AWS::SQS::QueuePolicy", &props)
            .await
            .unwrap();
        provisioner.delete_sqs_queue_policy(&props).await.unwrap();
        props["PolicyDocument"]["Statement"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "Effect":"Deny", "Principal":"*", "Action":"sqs:SetQueueAttributes", "Resource":"*"
            }));
        provisioner
            .provision("Policy", "policy-delete", "AWS::SQS::QueuePolicy", &props)
            .await
            .unwrap();
        let error = provisioner
            .delete_sqs_queue_policy(&props)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("403"), "{error}");
    }

    #[tokio::test]
    async fn sns_topic_subscription_property_subscribes_updates_and_compensates() {
        use locallycloud_core::integration::InternalDispatcher;
        use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_iam_sts::register(&registry);
        locallycloud_sqs::register(&registry);
        locallycloud_sns::register(&registry).unwrap();
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: std::time::Duration::from_secs(1),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        )));
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        )
        .with_caller_access_key(Some("test".into()));
        let mut queues = Vec::new();
        for name in ["first", "second"] {
            let queue = provisioner
                .provision(name, "topic-subs", "AWS::SQS::Queue", &json!({}))
                .await
                .unwrap();
            queues.push(queue.attributes["Arn"].clone());
        }
        let endpoints = |topic: &str| {
            let provisioner = &provisioner;
            let topic = topic.to_owned();
            async move {
                let listed = provisioner
                    .call_aws_json(
                        "sns",
                        "AmazonSimpleNotificationService.ListSubscriptionsByTopic",
                        json!({"TopicArn": topic}),
                        "Topic",
                    )
                    .await
                    .unwrap();
                let mut endpoints: Vec<String> = listed["Subscriptions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s["Endpoint"].as_str().unwrap().to_owned())
                    .collect();
                endpoints.sort();
                endpoints
            }
        };
        let first = json!({"TopicName": "subs", "Subscription": [
            {"Protocol": "sqs", "Endpoint": queues[0]}
        ]});
        let topic = provisioner
            .provision("Topic", "topic-subs", "AWS::SNS::Topic", &first)
            .await
            .unwrap();
        assert_eq!(endpoints(&topic.ref_value).await, [queues[0].clone()]);

        let second = json!({"TopicName": "subs", "Subscription": [
            {"Protocol": "sqs", "Endpoint": queues[1]}
        ]});
        provisioner
            .update(
                "Topic",
                "AWS::SNS::Topic",
                &topic,
                &first,
                &second,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        assert_eq!(endpoints(&topic.ref_value).await, [queues[1].clone()]);

        for invalid in [
            json!({"TopicName": "bad", "Subscription": {"Protocol": "sqs"}}),
            json!({"TopicName": "bad", "Subscription": [{"Protocol": "sqs"}]}),
            json!({"TopicName": "bad", "Subscription": [{"Protocol": "sqs", "Endpoint": queues[0], "Extra": 1}]}),
        ] {
            assert!(provisioner
                .provision("Bad", "topic-subs", "AWS::SNS::Topic", &invalid)
                .await
                .is_err());
        }
        let rejected = json!({"TopicName": "email", "Subscription": [
            {"Protocol": "sqs", "Endpoint": queues[0]},
            {"Protocol": "email", "Endpoint": "ops@example.invalid"}
        ]});
        assert!(provisioner
            .provision("Email", "topic-subs", "AWS::SNS::Topic", &rejected)
            .await
            .is_err());
        let topics = provisioner
            .call_aws_json(
                "sns",
                "AmazonSimpleNotificationService.ListTopics",
                json!({}),
                "Topic",
            )
            .await
            .unwrap();
        let names: Vec<_> = topics["Topics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|topic| {
                topic["TopicArn"]
                    .as_str()
                    .unwrap()
                    .rsplit(':')
                    .next()
                    .unwrap()
            })
            .collect();
        assert_eq!(names, ["subs"]);
    }

    #[tokio::test]
    async fn kms_tags_create_update_remove_and_compensate_failed_updates() {
        struct TagsFixture {
            tags: Mutex<Vec<Value>>,
            failures: Mutex<usize>,
        }
        #[async_trait]
        impl NativeHandler for TagsFixture {
            async fn handle(&self, req: ServiceRequest) -> axum::response::Response {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let mut tags = self.tags.lock().unwrap();
                let operation = req.headers["x-amz-target"].to_str().unwrap();
                let output = match operation {
                    "TrentService.CreateKey" => {
                        *tags = body["Tags"].as_array().unwrap().clone();
                        json!({"KeyMetadata":{"KeyId":"fixture","Arn":"arn:aws:kms:us-east-1:000000000000:key/fixture"}})
                    }
                    "TrentService.ListResourceTags" => json!({"Tags":*tags,"Truncated":false}),
                    "TrentService.UntagResource" => {
                        tags.retain(|tag| {
                            !body["TagKeys"].as_array().unwrap().contains(&tag["TagKey"])
                        });
                        json!({})
                    }
                    "TrentService.TagResource" => {
                        let mut failures = self.failures.lock().unwrap();
                        if *failures > 0 {
                            *failures -= 1;
                            return http::Response::builder()
                                .status(400)
                                .body(Body::from("injected tag failure"))
                                .unwrap();
                        }
                        for addition in body["Tags"].as_array().unwrap() {
                            tags.retain(|tag| tag["TagKey"] != addition["TagKey"]);
                            tags.push(addition.clone());
                        }
                        json!({})
                    }
                    _ => panic!("unexpected {operation}"),
                };
                http::Response::builder()
                    .status(200)
                    .body(Body::from(output.to_string()))
                    .unwrap()
            }
        }
        let fixture = Arc::new(TagsFixture {
            tags: Mutex::new(Vec::new()),
            failures: Mutex::new(0),
        });
        let registry = Arc::new(ServiceRegistry::new());
        registry.register_native(
            ServiceName::new("kms"),
            ServiceMetadata::new(AwsProtocol::Json11, Some("TrentService")),
            fixture.clone(),
        );
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let old = json!({"Tags":[{"Key":"old","Value":"before"}]});
        let next = json!({"Tags":[{"Key":"new","Value":"after"}]});
        let resource = p.kms_key("Key", &old).await.unwrap();
        assert_eq!(
            *fixture.tags.lock().unwrap(),
            json!([{"TagKey":"old","TagValue":"before"}])
                .as_array()
                .unwrap()
                .clone()
        );
        *fixture.failures.lock().unwrap() = 1;
        assert!(p
            .update_kms_key("Key", &resource, &old, &next)
            .await
            .is_err());
        assert_eq!(
            *fixture.tags.lock().unwrap(),
            json!([{"TagKey":"old","TagValue":"before"}])
                .as_array()
                .unwrap()
                .clone()
        );
        p.update_kms_key("Key", &resource, &old, &next)
            .await
            .unwrap();
        assert_eq!(
            *fixture.tags.lock().unwrap(),
            json!([{"TagKey":"new","TagValue":"after"}])
                .as_array()
                .unwrap()
                .clone()
        );
        p.update_kms_key("Key", &resource, &next, &json!({}))
            .await
            .unwrap();
        assert!(fixture.tags.lock().unwrap().is_empty());
        fixture
            .tags
            .lock()
            .unwrap()
            .push(json!({"TagKey":"unmanaged","TagValue":"keep"}));
        p.update_kms_key("Key", &resource, &json!({}), &next)
            .await
            .unwrap();
        assert_eq!(fixture.tags.lock().unwrap().len(), 2);
        *fixture.failures.lock().unwrap() = 2;
        let error = p
            .update_kms_key("Key", &resource, &next, &old)
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("cleanup after provisioning failure also failed"));
        assert!(fixture
            .tags
            .lock()
            .unwrap()
            .iter()
            .any(|tag| tag["TagKey"] == "unmanaged"));
        for invalid in [
            json!({"Tags":[{"Key":"duplicate","Value":"x"},{"Key":"duplicate","Value":"y"}]}),
            json!({"Tags":[{"Key":"aws:reserved","Value":"x"}]}),
            json!({"EnableKeyRotation":"true"}),
        ] {
            assert!(p.kms_key("Key", &invalid).await.is_err());
        }
    }

    #[tokio::test]
    async fn lambda_reserved_concurrency_native_lifecycle_and_failure_cleanup() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Faults {
            inner: Arc<dyn NativeHandler>,
            requests: Mutex<Vec<String>>,
            fail_concurrency: AtomicBool,
            fail_configuration: AtomicBool,
            fail_restore: AtomicBool,
        }
        #[async_trait]
        impl NativeHandler for Faults {
            async fn handle(&self, req: ServiceRequest) -> axum::response::Response {
                self.requests
                    .lock()
                    .unwrap()
                    .push(format!("{} {}", req.method, req.uri.path()));
                let configuration_failure = req.uri.path().ends_with("/configuration")
                    && req.method == Method::PUT
                    && self.fail_configuration.swap(false, Ordering::Relaxed);
                let concurrency_failure = req.uri.path().ends_with("/concurrency")
                    && (req.method == Method::PUT || req.method == Method::DELETE)
                    && self.fail_concurrency.swap(false, Ordering::Relaxed);
                if configuration_failure && self.fail_restore.swap(false, Ordering::Relaxed) {
                    self.fail_concurrency.store(true, Ordering::Relaxed);
                }
                if configuration_failure || concurrency_failure {
                    return http::Response::builder()
                        .status(403)
                        .body(Body::from("denied by fixture"))
                        .unwrap();
                }
                self.inner.handle(req).await
            }
        }
        let registry = Arc::new(ServiceRegistry::new());
        let native = locallycloud_lambda::register(&registry);
        let faults = Arc::new(Faults {
            inner: native,
            requests: Mutex::new(Vec::new()),
            fail_concurrency: AtomicBool::new(false),
            fail_configuration: AtomicBool::new(false),
            fail_restore: AtomicBool::new(false),
        });
        registry.register_native(
            ServiceName::new("lambda"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            faults.clone(),
        );
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-west-2".into(),
            "123456789012".into(),
        );
        let mut props = json!({"FunctionName":"reserved-native","Runtime":"python3.12","Handler":"index.post",
            "Role":"arn:aws:iam::123456789012:role/workflow","Code":{"ZipFile":"def post(event, context):\n    return event\n"},"ReservedConcurrentExecutions":"4"});
        let resource = p.lambda_function("Worker", "stack", &props).await.unwrap();
        // The same deployed template must not republish versions or write other services.
        faults.requests.lock().unwrap().clear();
        for kind in [
            "AWS::Lambda::Function",
            "AWS::Lambda::Version",
            "AWS::S3::Bucket",
        ] {
            let no_op = p
                .update(
                    "Worker",
                    kind,
                    &resource,
                    &props,
                    &props,
                    Replacement::Update(ResourcePolicy::Delete),
                )
                .await
                .unwrap();
            assert_eq!(no_op.ref_value, resource.ref_value);
        }
        assert!(faults.requests.lock().unwrap().is_empty());
        // A configuration-only change must not need its previous S3 artifact again.
        let mut previous = props.clone();
        previous["Code"] = json!({"S3Bucket":"deleted-source-artifacts","S3Key":"ledger.zip"});
        let mut memory_only = previous.clone();
        memory_only["MemorySize"] = json!(256);
        p.update(
            "Worker",
            "AWS::Lambda::Function",
            &resource,
            &previous,
            &memory_only,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .unwrap();
        {
            let requests = faults.requests.lock().unwrap();
            assert!(requests.iter().any(|r| r.ends_with("/configuration")));
            assert!(!requests.iter().any(|r| r.ends_with("/code")));
        }
        faults.requests.lock().unwrap().clear();
        let mut code_only = memory_only.clone();
        code_only["Code"] = props["Code"].clone();
        p.update(
            "Worker",
            "AWS::Lambda::Function",
            &resource,
            &memory_only,
            &code_only,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .unwrap();
        assert!(faults
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.ends_with("/code")));
        assert!(!faults
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.ends_with("/configuration")));
        let concurrency_path = format!("/2019-09-30/functions/{}/concurrency", resource.ref_value);
        let current = p
            .call_json(
                "lambda",
                Method::GET,
                &concurrency_path,
                json!({}),
                "Worker",
            )
            .await
            .unwrap();
        assert_eq!(current["ReservedConcurrentExecutions"], 4);
        faults.requests.lock().unwrap().clear();
        props["ReservedConcurrentExecutions"] = json!(2);
        p.update_lambda_function("Worker", &resource.ref_value, &props, &props)
            .await
            .unwrap();
        {
            let requests = faults.requests.lock().unwrap();
            assert!(!requests
                .iter()
                .any(|r| r.ends_with("/code") || r.ends_with("/configuration")));
        }
        assert_eq!(
            p.call_json(
                "lambda",
                Method::GET,
                &concurrency_path,
                json!({}),
                "Worker"
            )
            .await
            .unwrap()["ReservedConcurrentExecutions"],
            2
        );
        props
            .as_object_mut()
            .unwrap()
            .remove("ReservedConcurrentExecutions");
        p.update_lambda_function("Worker", &resource.ref_value, &props, &props)
            .await
            .unwrap();
        assert!(p
            .call_json(
                "lambda",
                Method::GET,
                &concurrency_path,
                json!({}),
                "Worker"
            )
            .await
            .unwrap()
            .get("ReservedConcurrentExecutions")
            .is_none());
        props["ReservedConcurrentExecutions"] = json!(0);
        p.update_lambda_function("Worker", &resource.ref_value, &props, &props)
            .await
            .unwrap();
        assert_eq!(
            p.call_json(
                "lambda",
                Method::GET,
                &concurrency_path,
                json!({}),
                "Worker"
            )
            .await
            .unwrap()["ReservedConcurrentExecutions"],
            0
        );
        for invalid in [
            json!(-1),
            json!(1.5),
            json!(true),
            json!("no"),
            json!(4294967296u64),
        ] {
            props["ReservedConcurrentExecutions"] = invalid;
            assert!(p
                .update_lambda_function("Worker", &resource.ref_value, &props, &props)
                .await
                .is_err());
            let mut create = props.clone();
            create["FunctionName"] = json!("invalid-reservation");
            assert!(p
                .lambda_function("Invalid", "stack", &create)
                .await
                .is_err());
        }
        assert_eq!(
            p.call(
                "lambda",
                Method::GET,
                "/2015-03-31/functions/invalid-reservation",
                json_host(),
                Bytes::new()
            )
            .await
            .unwrap()
            .0,
            404
        );
        props["ReservedConcurrentExecutions"] = json!(2);
        let previous_configuration = props.clone();
        props["MemorySize"] = json!(512);
        faults.fail_configuration.store(true, Ordering::Relaxed);
        assert!(p
            .update_lambda_function(
                "Worker",
                &resource.ref_value,
                &previous_configuration,
                &props
            )
            .await
            .is_err());
        assert_eq!(
            p.call_json(
                "lambda",
                Method::GET,
                &concurrency_path,
                json!({}),
                "Worker"
            )
            .await
            .unwrap()["ReservedConcurrentExecutions"],
            0
        );
        faults.fail_configuration.store(true, Ordering::Relaxed);
        faults.fail_restore.store(true, Ordering::Relaxed);
        let error = p
            .update_lambda_function(
                "Worker",
                &resource.ref_value,
                &previous_configuration,
                &props,
            )
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("Lambda concurrency rollback failed"));
        assert_eq!(
            p.call_json(
                "lambda",
                Method::GET,
                &concurrency_path,
                json!({}),
                "Worker"
            )
            .await
            .unwrap()["ReservedConcurrentExecutions"],
            2
        );
        let mut create = props.clone();
        create["FunctionName"] = json!("failed-reservation");
        faults.fail_concurrency.store(true, Ordering::Relaxed);
        assert!(p.lambda_function("Failed", "stack", &create).await.is_err());
        assert_eq!(
            p.call(
                "lambda",
                Method::GET,
                "/2015-03-31/functions/failed-reservation",
                json_host(),
                Bytes::new()
            )
            .await
            .unwrap()
            .0,
            404
        );
        p.delete_function(&resource.ref_value).await.unwrap();
        assert_eq!(
            p.call(
                "lambda",
                Method::GET,
                &concurrency_path,
                json_host(),
                Bytes::new()
            )
            .await
            .unwrap()
            .0,
            404
        );
    }

    #[tokio::test]
    async fn inline_lambda_source_is_packaged_for_native_create_and_update() {
        use std::io::{Cursor, Read};

        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_lambda::register(&registry);
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-west-2".into(),
            "123456789012".into(),
        );
        for (suffix, runtime, filename, source, changed) in [
            (
                "node",
                "nodejs22.x",
                "index.js",
                "exports.handler=async()=> 'héllo';\n",
                "exports.handler=async()=> 'updated';\n",
            ),
            (
                "python",
                "python3.13",
                "index.py",
                "def handler(event, context):\n    return 'héllo'\n",
                "def handler(event, context):\n    return 'updated'\n",
            ),
        ] {
            let name = format!("inline-native-{suffix}");
            let mut props = json!({"FunctionName":name,"Runtime":runtime,"Handler":"index.handler",
                "Role":"arn:aws:iam::123456789012:role/workflow", "Code":{"ZipFile":source}});
            let package = p.resolve_code(&props).await.unwrap();
            assert_eq!(
                p.resolve_code(&props).await.unwrap(),
                package,
                "inline ZIP must be deterministic"
            );
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(package["ZipFile"].as_str().unwrap())
                .unwrap();
            let mut archive = zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
            assert_eq!(archive.len(), 1);
            let mut entry = archive.by_index(0).unwrap();
            assert_eq!(entry.name().unwrap(), filename);
            let mut extracted = String::new();
            entry.read_to_string(&mut extracted).unwrap();
            assert_eq!(extracted, source);
            let resource = p.lambda_function("Inline", "stack", &props).await.unwrap();
            let path = format!("/2015-03-31/functions/{name}/configuration");
            let original = p
                .call_json("lambda", Method::GET, &path, json!({}), "Inline")
                .await
                .unwrap();
            assert_eq!(original["CodeSize"], bytes.len());
            let previous = props.clone();
            props["Code"]["ZipFile"] = json!(changed);
            p.update_lambda_function("Inline", &resource.ref_value, &previous, &props)
                .await
                .unwrap();
            let updated = p
                .call_json("lambda", Method::GET, &path, json!({}), "Inline")
                .await
                .unwrap();
            assert_ne!(original["CodeSha256"], updated["CodeSha256"]);
            assert_eq!(original["FunctionArn"], updated["FunctionArn"]);
            p.delete_function(&resource.ref_value).await.unwrap();
        }

        let mut props = json!({"Runtime":"nodejs22.x","Handler":"index.handler","Code":{"ZipFile":"UEsDBAoAAAA="}});
        let package = p.resolve_code(&props).await.unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(package["ZipFile"].as_str().unwrap())
            .unwrap();
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        let mut literal = String::new();
        archive
            .by_name("index.js")
            .unwrap()
            .read_to_string(&mut literal)
            .unwrap();
        assert_eq!(
            literal, "UEsDBAoAAAA=",
            "base64-looking source must not be decoded"
        );
        props["Runtime"] = json!("python3.13");
        let package = p.resolve_code(&props).await.unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(package["ZipFile"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            zip::ZipArchive::new(Cursor::new(bytes))
                .unwrap()
                .by_index(0)
                .unwrap()
                .name()
                .unwrap(),
            "index.py"
        );
        for runtime in ["provided.al2023", "ruby3.4", "dotnet8"] {
            props["Runtime"] = json!(runtime);
            assert!(p.resolve_code(&props).await.is_err());
        }
        props["Runtime"] = json!("nodejs22.x");
        props["Handler"] = json!("other.handler");
        assert!(p.resolve_code(&props).await.is_err());
        props["Handler"] = json!("index.handler");
        props["Code"]["ZipFile"] = json!(42);
        assert!(p.resolve_code(&props).await.is_err());
        props["Code"]["ZipFile"] = json!("x".repeat(4 * 1024 * 1024 + 1));
        assert!(p.resolve_code(&props).await.is_err());
    }

    #[tokio::test]
    async fn lambda_architectures_reach_native_create_and_code_updates() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_lambda::register(&registry);
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-west-2".into(),
            "123456789012".into(),
        );
        let mut props = json!({"FunctionName":"architecture-native","Runtime":"python3.12","Handler":"index.post",
            "Role":"arn:aws:iam::123456789012:role/workflow","Code":{"ZipFile":"def post(event, context):\n    return event\n"},
            "Architectures":["arm64"]});
        let resource = p.lambda_function("Worker", "stack", &props).await.unwrap();
        let configuration = || async {
            p.call_json(
                "lambda",
                Method::GET,
                "/2015-03-31/functions/architecture-native/configuration",
                json!({}),
                "Worker",
            )
            .await
            .unwrap()
        };
        let original = configuration().await;
        assert_eq!(original["Architectures"], json!(["arm64"]));
        for next in [json!(["x86_64"]), json!(["arm64"])] {
            let previous = props.clone();
            props["Architectures"] = next.clone();
            p.update_lambda_function("Worker", &resource.ref_value, &previous, &props)
                .await
                .unwrap();
            let current = configuration().await;
            assert_eq!(current["Architectures"], next);
            assert_eq!(current["CodeSha256"], original["CodeSha256"]);
            assert_eq!(current["FunctionArn"], original["FunctionArn"]);
        }
        let previous = props.clone();
        props.as_object_mut().unwrap().remove("Architectures");
        p.update_lambda_function("Worker", &resource.ref_value, &previous, &props)
            .await
            .unwrap();
        let default = configuration().await;
        assert_eq!(default["Architectures"], json!(["x86_64"]));
        for invalid in [
            json!(null),
            json!("arm64"),
            json!([]),
            json!(["arm64", "x86_64"]),
            json!(["riscv64"]),
            json!([42]),
        ] {
            let mut next = props.clone();
            next["Architectures"] = invalid;
            assert!(p
                .update_lambda_function("Worker", &resource.ref_value, &props, &next)
                .await
                .is_err());
            assert_eq!(configuration().await, default);
            next["FunctionName"] = json!("architecture-invalid");
            assert!(p
                .lambda_function("InvalidWorker", "stack", &next)
                .await
                .is_err());
        }
        p.delete_function(&resource.ref_value).await.unwrap();
    }

    #[tokio::test]
    async fn lambda_logging_config_reaches_native_lambda_and_resets_removed_properties() {
        struct ExistingLogs;
        #[async_trait]
        impl NativeHandler for ExistingLogs {
            async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(body["logGroupNamePrefix"], "accounting/custom-logs");
                http::Response::builder()
                    .status(200)
                    .body(Body::from(
                        json!({"logGroups":[{"logGroupName":"accounting/custom-logs"}]})
                            .to_string(),
                    ))
                    .unwrap()
            }
        }
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_lambda::register(&registry);
        registry.register_native(
            ServiceName::new("logs"),
            ServiceMetadata::new(AwsProtocol::Json11, None),
            Arc::new(ExistingLogs),
        );
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-west-2".into(),
            "123456789012".into(),
        );
        let mut props = json!({"FunctionName":"logging-native","Runtime":"python3.12","Handler":"index.post",
            "Role":"arn:aws:iam::123456789012:role/workflow","Code":{"ZipFile":"def post(event, context):\n    return event\n"},
            "LoggingConfig":{"LogGroup":"accounting/custom-logs","LogFormat":"Text"}});
        let resource = p.lambda_function("Worker", "stack", &props).await.unwrap();
        let configuration = || async {
            p.call_json(
                "lambda",
                Method::GET,
                "/2015-03-31/functions/logging-native/configuration",
                json!({}),
                "Worker",
            )
            .await
            .unwrap()["LoggingConfig"]
                .clone()
        };
        assert_eq!(configuration().await["LogGroup"], "accounting/custom-logs");
        assert_eq!(
            p.associated_lambda_log_group(&resource.ref_value)
                .await
                .unwrap()
                .as_deref(),
            Some("accounting/custom-logs")
        );
        let previous = props.clone();
        props["LoggingConfig"] = json!({"LogFormat":"JSON","LogGroup":"accounting/updated-logs","ApplicationLogLevel":"ERROR","SystemLogLevel":"WARN"});
        p.update_lambda_function("Worker", &resource.ref_value, &previous, &props)
            .await
            .unwrap();
        let updated = configuration().await;
        assert_eq!(updated["LogGroup"], "accounting/updated-logs");
        assert_eq!(updated["ApplicationLogLevel"], "ERROR");
        assert_eq!(updated["SystemLogLevel"], "WARN");
        let previous = props.clone();
        props["LoggingConfig"] = json!({"LogFormat":"JSON"});
        p.update_lambda_function("Worker", &resource.ref_value, &previous, &props)
            .await
            .unwrap();
        let updated = configuration().await;
        assert_eq!(updated["LogGroup"], "/aws/lambda/logging-native");
        assert_eq!(updated["ApplicationLogLevel"], "INFO");
        assert_eq!(updated["SystemLogLevel"], "INFO");
        let previous = props.clone();
        props.as_object_mut().unwrap().remove("LoggingConfig");
        p.update_lambda_function("Worker", &resource.ref_value, &previous, &props)
            .await
            .unwrap();
        let updated = configuration().await;
        assert_eq!(updated["LogGroup"], "/aws/lambda/logging-native");
        assert_eq!(updated["LogFormat"], "Text");
        for invalid in [
            json!(null),
            json!({"LogGroup":""}),
            json!({"LogFormat":"xml"}),
        ] {
            let mut next = props.clone();
            next["LoggingConfig"] = invalid;
            assert!(p
                .update_lambda_function("Worker", &resource.ref_value, &props, &next)
                .await
                .is_err());
        }
        assert_eq!(configuration().await, updated);
    }

    #[tokio::test]
    async fn lambda_tracing_config_reaches_native_lambda_on_create_update_and_removal() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_lambda::register(&registry);
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-west-2".into(),
            "123456789012".into(),
        );
        let mut props = json!({"FunctionName":"traced-native","Runtime":"python3.12","Handler":"index.post",
            "Role":"arn:aws:iam::123456789012:role/workflow","Code":{"ZipFile":"def post(event, context):\n    return event\n"},
            "TracingConfig":{"Mode":"Active"}});
        let resource = p.lambda_function("Worker", "stack", &props).await.unwrap();
        let mode = || async {
            p.call_json(
                "lambda",
                Method::GET,
                "/2015-03-31/functions/traced-native/configuration",
                json!({}),
                "Worker",
            )
            .await
            .unwrap()["TracingConfig"]["Mode"]
                .clone()
        };
        assert_eq!(mode().await, "Active");

        let previous = props.clone();
        props["TracingConfig"] = json!({"Mode":"PassThrough"});
        p.update_lambda_function("Worker", &resource.ref_value, &previous, &props)
            .await
            .unwrap();
        assert_eq!(mode().await, "PassThrough");

        let previous = props.clone();
        props["TracingConfig"] = json!({"Mode":"Active"});
        p.update_lambda_function("Worker", &resource.ref_value, &previous, &props)
            .await
            .unwrap();
        assert_eq!(mode().await, "Active");

        // Removing the property resets the function to Lambda's default mode.
        let previous = props.clone();
        props.as_object_mut().unwrap().remove("TracingConfig");
        p.update_lambda_function("Worker", &resource.ref_value, &previous, &props)
            .await
            .unwrap();
        assert_eq!(mode().await, "PassThrough");

        for invalid in [
            json!({"Mode":"Disabled"}),
            json!({"Mode":"active"}),
            json!({"Mode":true}),
            json!({"Mode":"Active","Sampling":1}),
            json!("Active"),
        ] {
            let mut next = props.clone();
            next["TracingConfig"] = invalid.clone();
            assert!(
                p.update_lambda_function("Worker", &resource.ref_value, &props, &next)
                    .await
                    .is_err(),
                "accepted {invalid}"
            );
            let mut create = next.clone();
            create["FunctionName"] = json!("invalid-tracing");
            assert!(p
                .lambda_function("Invalid", "stack", &create)
                .await
                .is_err());
        }
        assert_eq!(mode().await, "PassThrough");
        assert_eq!(
            p.call(
                "lambda",
                Method::GET,
                "/2015-03-31/functions/invalid-tracing",
                json_host(),
                Bytes::new()
            )
            .await
            .unwrap()
            .0,
            404
        );
        p.delete_function(&resource.ref_value).await.unwrap();
    }

    #[tokio::test]
    async fn sam_bootstrap_bucket_configurations_reach_native_s3_and_validate_before_creation() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_s3::register(&registry);
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-west-2".into(),
            "123456789012".into(),
        );
        let props = json!({"PublicAccessBlockConfiguration":{"BlockPublicPolicy":"true","BlockPublicAcls":"true","IgnorePublicAcls":true,"RestrictPublicBuckets":true},"BucketEncryption":{"ServerSideEncryptionConfiguration":[{"ServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]},"VersioningConfiguration":{"Status":"Enabled"},"Tags":[{"Key":"ManagedStackSource","Value":"AwsSamCli & test"}]});
        let default_kms = json!({"ServerSideEncryptionConfiguration":[{"ServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms"}}]});
        let xml = s3_bucket_encryption_xml("Bucket", &default_kms).unwrap();
        assert!(xml.contains("<SSEAlgorithm>aws:kms</SSEAlgorithm>"));
        assert!(!xml.contains("KMSMasterKeyID"));
        assert!(s3_bucket_encryption_xml("Bucket",&json!({"ServerSideEncryptionConfiguration":[{"ServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256","KMSMasterKeyID":"key"}}]})).is_err());
        let bucket = p
            .provision(
                "SamCliSourceBucket",
                "aws-sam-cli-managed-default",
                "AWS::S3::Bucket",
                &props,
            )
            .await
            .unwrap();
        for (query, expected) in [
            (
                "publicAccessBlock",
                "<BlockPublicPolicy>true</BlockPublicPolicy>",
            ),
            ("tagging", "AwsSamCli &amp; test"),
            ("versioning", "<Status>Enabled</Status>"),
            ("encryption", "<SSEAlgorithm>AES256</SSEAlgorithm>"),
        ] {
            let (status, body) = p
                .call(
                    "s3",
                    Method::GET,
                    &format!("/{}?{query}", bucket.ref_value),
                    json_host(),
                    Bytes::new(),
                )
                .await
                .unwrap();
            assert_eq!(status, 200, "{query}: {}", String::from_utf8_lossy(&body));
            assert!(
                String::from_utf8_lossy(&body).contains(expected),
                "{query}: expected {expected}, received {}",
                String::from_utf8_lossy(&body)
            );
        }
        let mut updated = props.clone();
        updated.as_object_mut().unwrap().remove("Tags");
        updated
            .as_object_mut()
            .unwrap()
            .remove("PublicAccessBlockConfiguration");
        p.update(
            "SamCliSourceBucket",
            "AWS::S3::Bucket",
            &bucket,
            &props,
            &updated,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .unwrap();
        for query in ["publicAccessBlock", "tagging"] {
            let (status, _) = p
                .call(
                    "s3",
                    Method::GET,
                    &format!("/{}?{query}", bucket.ref_value),
                    json_host(),
                    Bytes::new(),
                )
                .await
                .unwrap();
            assert_eq!(status, 404);
        }
        for invalid in [
            json!({"BucketName":"invalid-bootstrap","UnsupportedProperty":true}),
            json!({"BucketName":"invalid-bootstrap","PublicAccessBlockConfiguration":{"BlockPublicACLs":true}}),
            json!({"BucketName":"invalid-bootstrap","PublicAccessBlockConfiguration":{"BlockPublicAcls":"yes"}}),
            json!({"BucketName":"invalid-bootstrap","Tags":[{"Key":"x","Value":1}]}),
        ] {
            assert!(p
                .provision("Invalid", "stack", "AWS::S3::Bucket", &invalid)
                .await
                .is_err());
        }
        let (status, _) = p
            .call(
                "s3",
                Method::HEAD,
                "/invalid-bootstrap",
                json_host(),
                Bytes::new(),
            )
            .await
            .unwrap();
        assert_eq!(status, 404);
        p.delete_bucket(&bucket.ref_value).await.unwrap();
    }

    #[tokio::test]
    async fn api_v2_attributes_match_native_api_and_survive_update() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_apigateway::register(&registry);
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-west-2".into(),
            "123456789012".into(),
        );
        for (protocol, scheme) in [("HTTP", "http"), ("WEBSOCKET", "ws")] {
            let props = json!({"Name": "attributes", "ProtocolType": protocol,
                "RouteSelectionExpression": if protocol == "HTTP" {
                    "$request.method $request.path"
                } else { "$request.body.action" }});
            let api = provisioner.apigateway_v2_api("Api", &props).await.unwrap();
            let actual = provisioner
                .call_json(
                    "apigatewayv2",
                    Method::GET,
                    &format!("/v2/apis/{}", api.ref_value),
                    Value::Null,
                    "Api",
                )
                .await
                .unwrap();
            assert_eq!(api.attributes["ApiEndpoint"], actual["apiEndpoint"]);
            assert_eq!(
                api.attributes["ApiEndpoint"],
                format!(
                    "{scheme}://{}.execute-api.us-west-2.amazonaws.localhost:4566",
                    api.ref_value
                )
            );
            assert_eq!(api.attributes["ApiId"], api.ref_value);
            assert_eq!(
                api.attributes["ExecuteApiArn"],
                format!(
                    "arn:aws:execute-api:us-west-2:123456789012:{}",
                    api.ref_value
                )
            );
            let mut next = props.clone();
            next["Name"] = json!("renamed");
            let updated = provisioner
                .update(
                    "Api",
                    "AWS::ApiGatewayV2::Api",
                    &api,
                    &props,
                    &next,
                    Replacement::Update(ResourcePolicy::Delete),
                )
                .await
                .unwrap();
            assert_eq!(updated.attributes, api.attributes);
            provisioner
                .delete_apigateway_v2_api(&api.ref_value)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn scoped_provisioning_preserves_each_callers_access_key() {
        use locallycloud_core::integration::{InternalDispatcher, RequestIdentity};
        use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
        use std::time::Duration;
        struct KeyRecorder(Mutex<Vec<String>>);
        #[async_trait]
        impl NativeHandler for KeyRecorder {
            async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
                assert_eq!(request.account_id, "000000000000");
                assert_eq!(request.region, "us-east-1");
                assert_eq!(
                    request
                        .headers
                        .get("x-locallycloud-verified-internal-scope")
                        .unwrap(),
                    "1"
                );
                let identity = RequestIdentity::access_key_from_authorization(
                    request
                        .headers
                        .get(http::header::AUTHORIZATION)
                        .unwrap()
                        .to_str()
                        .unwrap(),
                )
                .unwrap();
                self.0.lock().unwrap().push(identity);
                http::Response::builder()
                    .status(200)
                    .body(Body::from("{}"))
                    .unwrap()
            }
        }
        let registry = Arc::new(ServiceRegistry::new());
        let recorder = Arc::new(KeyRecorder(Mutex::new(Vec::new())));
        registry.register_native(
            ServiceName::new("kms"),
            ServiceMetadata::new(AwsProtocol::Json11, Some("TrentService")),
            recorder.clone(),
        );
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        )));
        let first = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        )
        .with_caller_access_key(Some("AKIAFIRSTCALLER000001".into()));
        let second = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        )
        .with_caller_access_key(Some("AKIASECONDCALLER0001".into()));
        let (a, b) = tokio::join!(
            first.call_aws_json(
                "kms",
                "TrentService.ScheduleKeyDeletion",
                json!({"KeyId":"first"}),
                "first"
            ),
            second.call_aws_json(
                "kms",
                "TrentService.ScheduleKeyDeletion",
                json!({"KeyId":"second"}),
                "second"
            )
        );
        a.unwrap();
        b.unwrap();
        let mut callers = recorder.0.lock().unwrap().clone();
        callers.sort();
        assert_eq!(callers, ["AKIAFIRSTCALLER000001", "AKIASECONDCALLER0001"]);
    }

    struct IamRecorder {
        requests: Mutex<Vec<String>>,
        response_status: Option<(&'static str, u16)>,
    }

    #[async_trait]
    impl NativeHandler for IamRecorder {
        async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
            let body = String::from_utf8(request.body.to_vec()).unwrap();
            let action = query_action(&body).to_string();
            self.requests.lock().unwrap().push(body);
            let status = self
                .response_status
                .filter(|(failed_action, _)| *failed_action == action)
                .map(|(_, status)| status)
                .unwrap_or(200);
            http::Response::builder()
                .status(status)
                .body(Body::from(if status >= 400 { "failed" } else { "" }))
                .unwrap()
        }
    }

    fn query_action(body: &str) -> &str {
        body.split('&')
            .find_map(|field| field.strip_prefix("Action="))
            .unwrap()
    }

    fn recorder_provisioner(
        response_status: Option<(&'static str, u16)>,
    ) -> (Provisioner, Arc<IamRecorder>, Arc<ServiceRegistry>) {
        let registry = Arc::new(ServiceRegistry::new());
        let recorder = Arc::new(IamRecorder {
            requests: Mutex::new(Vec::new()),
            response_status,
        });
        registry.register_native(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            recorder.clone(),
        );
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "123456789012".into(),
        );
        (provisioner, recorder, registry)
    }

    #[test]
    fn global_table_requires_stack_region_and_rejects_unsupported_properties() {
        let (provisioner, _, _registry) = recorder_provisioner(None);
        let base = json!({
            "TableName": "orders",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST",
            "StreamSpecification": {"StreamViewType": "NEW_IMAGE"},
            "Replicas": [{"Region": "us-east-1"}, {"Region": "us-west-2"}]
        });
        assert!(provisioner.global_table_properties("Orders", &base).is_ok());
        let mut with_recovery = base.clone();
        with_recovery["Replicas"][1]["PointInTimeRecoverySpecification"] =
            json!({"PointInTimeRecoveryEnabled":true});
        assert!(provisioner
            .global_table_properties("Orders", &with_recovery)
            .is_ok());
        let mut with_replica_key = with_recovery.clone();
        with_replica_key["Replicas"][1]["SSESpecification"] =
            json!({"KMSMasterKeyId":"alias/replica-key"});
        assert!(matches!(
            provisioner.global_table_properties("Orders", &with_replica_key),
            Err(CfnError::Validation(message)) if message.contains("requires a KMS key for every replica")
        ));
        with_replica_key["Replicas"][0]["ReplicaSSESpecification"] =
            json!({"KMSMasterKeyId":"alias/stack-key"});
        with_replica_key["SSESpecification"] = json!({"SSEEnabled":true,"SSEType":"KMS"});
        let (encrypted, _) = provisioner
            .global_table_properties("Orders", &with_replica_key)
            .unwrap();
        assert_eq!(
            encrypted["SSESpecification"]["KMSMasterKeyId"],
            "alias/stack-key"
        );
        let mut canonical = with_replica_key.clone();
        let primary = canonical["Replicas"][0].as_object_mut().unwrap();
        let legacy = primary.remove(LEGACY_REPLICA_SSE_FIELD).unwrap();
        primary.insert(REPLICA_SSE_FIELD.into(), legacy);
        assert!(matches!(
            provisioner.global_table_change("Orders", &with_replica_key, &canonical),
            Ok(GlobalTableChange::ReplicaSettings)
        ));
        canonical["Replicas"][0][LEGACY_REPLICA_SSE_FIELD] =
            json!({"KMSMasterKeyId":"alias/conflicting-key"});
        assert!(matches!(
            provisioner.global_table_properties("Orders", &canonical),
            Err(CfnError::Validation(message)) if message.contains("on the same replica")
        ));
        let mut regional = with_replica_key;
        regional["Replicas"] = json!([{
            "Region": "us-east-1",
            "ReplicaSSESpecification": {"KMSMasterKeyId": "alias/regional-table"},
            "PointInTimeRecoverySpecification": {"PointInTimeRecoveryEnabled": true}
        }]);
        regional["SSESpecification"] = json!({"SSEEnabled": false});
        assert!(provisioner
            .global_table_properties("Orders", &regional)
            .is_err());
        regional["SSESpecification"] = json!({"SSEEnabled": true, "SSEType": "KMS"});
        let (table, _) = provisioner
            .global_table_properties("Orders", &regional)
            .unwrap();
        assert_eq!(
            dynamodb_sse_specification("Orders", &table["SSESpecification"]).unwrap(),
            json!({"Enabled":true,"SSEType":"KMS","KMSMasterKeyId":"alias/regional-table"})
        );
        let mut wrong_region = base.clone();
        wrong_region["Replicas"] = json!([{"Region": "us-west-2"}]);
        assert!(provisioner
            .global_table_properties("Orders", &wrong_region)
            .is_err());
        let mut unsupported = base;
        unsupported["GlobalTableWitnesses"] = json!([{"Region": "us-east-2"}]);
        assert!(provisioner
            .global_table_properties("Orders", &unsupported)
            .is_err());
    }

    #[test]
    fn global_table_stream_updates_are_independent_of_replica_changes() {
        // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-globaltable.html
        let (provisioner, _, _registry) = recorder_provisioner(None);
        let regional = json!({
            "TableName": "orders",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST",
            "Replicas": [{"Region": "us-east-1"}]
        });
        let mut stream = regional.clone();
        stream["StreamSpecification"] = json!({"StreamViewType":"NEW_AND_OLD_IMAGES"});
        let mut replicated = stream.clone();
        replicated["Replicas"] = json!([{"Region":"us-east-1"},{"Region":"us-west-2"}]);

        assert!(matches!(
            provisioner.global_table_change("Orders", &regional, &stream),
            Ok(GlobalTableChange::Stream(request))
                if request == json!({"StreamEnabled":true,"StreamViewType":"NEW_AND_OLD_IMAGES"})
        ));
        assert!(matches!(
            provisioner.global_table_change("Orders", &stream, &regional),
            Ok(GlobalTableChange::Stream(request)) if request == json!({"StreamEnabled":false})
        ));
        assert!(matches!(
            provisioner.global_table_change("Orders", &stream, &replicated),
            Ok(GlobalTableChange::AddReplica(region)) if region == "us-west-2"
        ));
        assert!(matches!(
            provisioner.global_table_change("Orders", &replicated, &stream),
            Ok(GlobalTableChange::RemoveReplica(region)) if region == "us-west-2"
        ));
        let mut changed_view = replicated.clone();
        changed_view["StreamSpecification"]["StreamViewType"] = json!("NEW_IMAGE");
        for (previous, next) in [
            (&regional, &replicated),
            (&replicated, &regional),
            (&replicated, &changed_view),
            (&changed_view, &replicated),
        ] {
            assert!(matches!(
                provisioner.global_table_change("Orders", previous, next),
                Err(CfnError::Validation(_))
            ));
        }
    }

    #[tokio::test]
    async fn global_table_ttl_create_and_updates_configure_every_native_replica() {
        // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-globaltable-timetolivespecification.html
        let registry = ServiceRegistry::with_known_services();
        locallycloud_dynamodb::register(&registry);
        locallycloud_core::integration::InternalDispatcher::ensure_standalone(&registry);
        let primary = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "123456789012".into(),
        );
        let secondary = Provisioner {
            region: "us-west-2".into(),
            ..primary.clone()
        };
        let enabled = json!({
            "TableName": "orders",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
            "BillingMode": "PAY_PER_REQUEST",
            "StreamSpecification": {"StreamViewType": "NEW_AND_OLD_IMAGES"},
            "Replicas": [{"Region": "us-east-1"}, {"Region": "us-west-2"}],
            "TimeToLiveSpecification": {"Enabled": true, "AttributeName": "expires_at"},
        });
        let current = primary
            .dynamodb_global_table("Orders", "stack", &enabled)
            .await
            .unwrap();
        let mut renamed = enabled.clone();
        renamed["TimeToLiveSpecification"]["AttributeName"] = json!("expires_next");
        let replacement = Replacement::Update(ResourcePolicy::Delete);
        assert!(primary
            .update_dynamodb_global_table("Orders", &current, &enabled, &renamed, replacement)
            .await
            .is_err());
        let mut disabled = enabled.clone();
        disabled
            .as_object_mut()
            .unwrap()
            .remove("TimeToLiveSpecification");
        for (previous, next, expected) in [
            (
                &enabled,
                &enabled,
                json!({"TimeToLiveStatus":"ENABLED","AttributeName":"expires_at"}),
            ),
            (&enabled, &disabled, json!({"TimeToLiveStatus":"DISABLED"})),
            (
                &disabled,
                &renamed,
                json!({"TimeToLiveStatus":"ENABLED","AttributeName":"expires_next"}),
            ),
        ] {
            let updated = primary
                .update_dynamodb_global_table("Orders", &current, previous, next, replacement)
                .await
                .unwrap();
            assert_eq!(updated.ref_value, current.ref_value);
            for provisioner in [&primary, &secondary] {
                let description = provisioner
                    .call_aws_json(
                        "dynamodb",
                        "DynamoDB_20120810.DescribeTimeToLive",
                        json!({"TableName": current.ref_value}),
                        "Orders",
                    )
                    .await
                    .unwrap();
                assert_eq!(description["TimeToLiveDescription"], expected);
            }
        }
        let mut invalid = enabled;
        invalid["TimeToLiveSpecification"]["AttributeName"] =
            json!("x".repeat(TTL_ATTRIBUTE_NAME_MAX_BYTES + 1));
        assert!(primary.global_table_properties("Orders", &invalid).is_err());
    }

    #[test]
    fn enc_escapes_reserved() {
        assert_eq!(enc("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(enc("plain-Value_1.0~"), "plain-Value_1.0~");
    }

    #[test]
    fn generated_name_is_bounded_and_clean() {
        let n = generate_name("lc-compat-dev", "ServerlessDeploymentBucket", 63);
        assert!(n.len() <= 63);
        assert!(n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        assert!(n.starts_with("lc-compat-dev-serverlessdeploymentbucket-"));
    }

    #[test]
    fn generated_names_keep_the_full_unique_suffix_after_truncation() {
        let stack = "accounting-stubs";
        let logical_ids = [
            "LedgerMaintenanceStepFunctionsEventsRuleSchedule1",
            "LedgerMaintenanceStepFunctionsEventsRuleSchedule2",
            "InputAthenaStepFunctionsEventsRuleSchedule1",
            "InputAthenaStepFunctionsEventsRuleSchedule2",
        ];
        let mut names = std::collections::BTreeSet::new();
        for logical_id in logical_ids {
            let name = generate_name(stack, logical_id, 64);
            assert_eq!(name.len(), 64);
            let (_, suffix) = name.rsplit_once('-').unwrap();
            assert_eq!(suffix.len(), 12, "{name}");
            assert!(suffix.bytes().all(|c| c.is_ascii_hexdigit()));
            assert!(names.insert(name));
        }
        for max in [0, 1, 12, 13, 32, 63, 64, 75, 80, 255, 256, 512] {
            let name = generate_name(&"s".repeat(128), &"l".repeat(255), max);
            assert!(name.len() <= max);
            if max >= 32 {
                assert_eq!(name.rsplit_once('-').unwrap().1.len(), 12);
            }
        }
        let name = generate_name("../日本語", "a/b_é", 64);
        assert!(name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
    }

    #[tokio::test]
    async fn event_rule_deletion_checks_pages_batches_and_modeled_errors() {
        #[derive(Clone, Copy)]
        enum Case {
            Paged,
            Missing(u16),
            Denied,
            Unknown404,
            Partial,
            Cycle,
        }
        struct Events {
            case: Case,
            calls: Mutex<Vec<(String, Value)>>,
        }
        #[async_trait]
        impl NativeHandler for Events {
            async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
                let operation = request.headers["x-amz-target"]
                    .to_str()
                    .unwrap()
                    .strip_prefix("AWSEvents.")
                    .unwrap();
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(
                    request.headers["content-type"],
                    "application/x-amz-json-1.1"
                );
                assert_eq!(body["EventBusName"], "review-bus");
                self.calls
                    .lock()
                    .unwrap()
                    .push((operation.into(), body.clone()));
                let (status, response) = match (operation, self.case) {
                    ("ListTargetsByRule", Case::Missing(status)) => {
                        (status, json!({"__type":"ResourceNotFoundException"}))
                    }
                    ("ListTargetsByRule", Case::Denied) => {
                        (403, json!({"__type":"AccessDeniedException"}))
                    }
                    ("ListTargetsByRule", Case::Unknown404) => (404, json!({"__type":"NotFound"})),
                    ("ListTargetsByRule", Case::Cycle) => {
                        (200, json!({"Targets":[], "NextToken":"again"}))
                    }
                    ("ListTargetsByRule", _) => match body.get("NextToken") {
                        None => (
                            200,
                            json!({"Targets":(0..10).map(|i| json!({"Id":format!("t{i}")})).collect::<Vec<_>>(),"NextToken":"second"}),
                        ),
                        Some(token) => {
                            assert_eq!(token, "second");
                            (200, json!({"Targets":[{"Id":"t10"}]}))
                        }
                    },
                    ("RemoveTargets", Case::Partial) => (
                        200,
                        json!({"FailedEntryCount":1,"FailedEntries":[{"TargetId":"t0","ErrorCode":"InternalException"}]}),
                    ),
                    ("RemoveTargets", _) => (200, json!({"FailedEntryCount":0,"FailedEntries":[]})),
                    ("DeleteRule", _) => (200, json!({})),
                    _ => panic!("unexpected operation {operation}"),
                };
                http::Response::builder()
                    .status(status)
                    .body(Body::from(response.to_string()))
                    .unwrap()
            }
        }
        for (case, succeeds) in [
            (Case::Paged, true),
            (Case::Missing(400), true),
            (Case::Missing(404), true),
            (Case::Denied, false),
            (Case::Unknown404, false),
            (Case::Partial, false),
            (Case::Cycle, false),
        ] {
            let registry = Arc::new(ServiceRegistry::new());
            let events = Arc::new(Events {
                case,
                calls: Mutex::new(Vec::new()),
            });
            registry.register_native(
                ServiceName::new("events"),
                ServiceMetadata::new(AwsProtocol::Json11, None),
                events.clone(),
            );
            let provisioner = Provisioner::new(
                Arc::downgrade(&registry),
                "us-east-1".into(),
                "000000000000".into(),
            );
            let result = provisioner
                .delete_events_rule("rule", &json!({"EventBusName":"review-bus"}))
                .await;
            assert_eq!(result.is_ok(), succeeds, "{result:?}");
            let calls = events.calls.lock().unwrap();
            if matches!(case, Case::Paged) {
                assert_eq!(
                    calls.iter().map(|(op, _)| op.as_str()).collect::<Vec<_>>(),
                    [
                        "ListTargetsByRule",
                        "ListTargetsByRule",
                        "RemoveTargets",
                        "RemoveTargets",
                        "DeleteRule"
                    ]
                );
                let sizes = calls
                    .iter()
                    .filter(|(op, _)| op == "RemoveTargets")
                    .map(|(_, body)| body["Ids"].as_array().unwrap().len())
                    .collect::<Vec<_>>();
                assert_eq!(sizes, [10, 1]);
            } else {
                assert!(calls.iter().all(|(op, _)| op != "DeleteRule"));
            }
        }
    }

    #[test]
    fn supported_resource_types_are_explicit() {
        assert!(is_supported_resource_type("AWS::S3::Bucket"));
        assert!(is_supported_resource_type("AWS::Logs::LogGroup"));
        assert!(!is_supported_resource_type("AWS::MadeUp::Resource"));
    }

    #[test]
    fn coerce_stringified_number() {
        assert_eq!(coerce_number(&json!("128")), json!(128));
        assert_eq!(coerce_number(&json!(256)), json!(256));
    }

    #[tokio::test]
    async fn bucket_policy_requires_non_empty_bucket() {
        let provisioner = Provisioner::new(Weak::new(), "us-east-1".into(), "123456789012".into());

        let error = provisioner
            .s3_bucket_policy(&json!({"Bucket": ""}))
            .await
            .unwrap_err();

        assert_eq!(
            error,
            CfnError::Validation("AWS::S3::BucketPolicy requires non-empty Bucket".into())
        );
    }

    #[tokio::test]
    async fn iam_role_teardown_removes_policies_before_role_and_accepts_not_found() {
        let (provisioner, recorder, _registry) =
            recorder_provisioner(Some(("DeleteRolePolicy", 404)));
        let properties = json!({
            "Policies": [
                {"PolicyName": "inline one"},
                {"PolicyName": "inline/two"}
            ],
            "ManagedPolicyArns": [
                "arn:aws:iam::aws:policy/ReadOnlyAccess",
                "arn:aws:iam::123456789012:policy/custom"
            ]
        });

        provisioner
            .deprovision("AWS::IAM::Role", "role/name", &properties)
            .await
            .unwrap();

        assert_eq!(
            *recorder.requests.lock().unwrap(),
            [
                "Action=DeleteRolePolicy&Version=2010-05-08&RoleName=role%2Fname&PolicyName=inline%20one",
                "Action=DeleteRolePolicy&Version=2010-05-08&RoleName=role%2Fname&PolicyName=inline%2Ftwo",
                "Action=DetachRolePolicy&Version=2010-05-08&RoleName=role%2Fname&PolicyArn=arn%3Aaws%3Aiam%3A%3Aaws%3Apolicy%2FReadOnlyAccess",
                "Action=DetachRolePolicy&Version=2010-05-08&RoleName=role%2Fname&PolicyArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Apolicy%2Fcustom",
                "Action=DeleteRole&Version=2010-05-08&RoleName=role%2Fname",
            ]
        );
    }

    #[tokio::test]
    async fn iam_role_teardown_propagates_each_phase_failure() {
        let properties = json!({
            "Policies": [{"PolicyName": "inline one"}],
            "ManagedPolicyArns": ["arn:aws:iam::aws:policy/ReadOnlyAccess"]
        });
        let cases = [
            ("DeleteRolePolicy", 1, Some("inline one")),
            (
                "DetachRolePolicy",
                2,
                Some("arn:aws:iam::aws:policy/ReadOnlyAccess"),
            ),
            ("DeleteRole", 3, None),
        ];

        for (failed_action, expected_requests, policy) in cases {
            let (provisioner, recorder, _registry) =
                recorder_provisioner(Some((failed_action, 500)));

            let error = provisioner
                .deprovision("AWS::IAM::Role", "role/name", &properties)
                .await
                .unwrap_err()
                .to_string();

            let requests = recorder.requests.lock().unwrap();
            assert_eq!(requests.len(), expected_requests, "{failed_action}");
            assert_eq!(query_action(requests.last().unwrap()), failed_action);
            assert!(error.contains(failed_action), "{error}");
            assert!(error.contains("role role/name"), "{error}");
            if let Some(policy) = policy {
                assert!(error.contains(&format!("policy {policy}")), "{error}");
            }
        }
    }

    #[test]
    fn iam_role_security_attributes_parse_escaped_values_and_fail_closed() {
        let xml = "<CreateRoleResponse><CreateRoleResult><Role><Arn>arn:aws:iam::000000000000:role/team&amp;ops/created</Arn><RoleId>AROA12345678901234567</RoleId></Role></CreateRoleResult></CreateRoleResponse>";
        let attributes =
            iam_created_role_attributes(xml.as_bytes(), "Role", "000000000000", "created").unwrap();
        assert_eq!(
            attributes["Arn"],
            "arn:aws:iam::000000000000:role/team&ops/created"
        );
        assert_eq!(attributes["RoleId"], "AROA12345678901234567");
        for invalid in [
            xml.replace("<RoleId>AROA12345678901234567</RoleId>", ""),
            xml.replace("<RoleId>AROA12345678901234567</RoleId>", "<RoleId/>"),
            xml.replace("</Role>", "<RoleId>AROAOTHER</RoleId></Role>"),
            xml.replace("</Role>", "<Arn>arn:aws:iam::000000000000:role/created</Arn></Role>"),
            xml.replace("</Role>", "</Other>"),
            xml.replace("000000000000", "111111111111"),
            xml.replace("AROA12345678901234567", "invalid"),
            xml.replace("team&amp;ops/created", "team&amp;ops/another"),
            xml.replace("<Arn>", "<Arn/><Arn>"),
            xml.replace("</CreateRoleResponse>", &format!("{}{}{}", "<Extra>".repeat(17), "</Extra>".repeat(17), "</CreateRoleResponse>")),
            format!("{xml}{}", " ".repeat(2 * 1024 * 1024)),
            xml.replace("&amp;", "&undefined;"),
            format!("<!DOCTYPE CreateRoleResponse>{xml}"),
            "<Role><Arn>arn:aws:iam::000000000000:role/created</Arn><RoleId>AROA123</RoleId></Role>".into(),
        ] {
            assert!(iam_created_role_attributes(invalid.as_bytes(), "Role", "000000000000", "created").is_err());
        }
    }

    #[tokio::test]
    async fn iam_role_security_invalid_create_response_cleans_up_the_role() {
        struct InvalidRoleReply {
            calls: std::sync::Mutex<Vec<String>>,
        }
        #[async_trait::async_trait]
        impl NativeHandler for InvalidRoleReply {
            async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
                let query = locallycloud_iam_sts::query::QueryRequest::parse(&request.body);
                let action = query.action().unwrap().to_owned();
                self.calls.lock().unwrap().push(action.clone());
                let reply = if action == "CreateRole" {
                    "<CreateRoleResponse><CreateRoleResult><Role><Arn>arn:aws:iam::000000000000:role/created</Arn></Role></CreateRoleResult></CreateRoleResponse>"
                } else {
                    "<DeleteRoleResponse/>"
                };
                http::Response::builder()
                    .status(200)
                    .body(axum::body::Body::from(reply))
                    .unwrap()
            }
        }
        let registry = Arc::new(ServiceRegistry::new());
        let handler = Arc::new(InvalidRoleReply {
            calls: Default::default(),
        });
        registry.register_native(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            handler.clone(),
        );
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let error = provisioner
            .iam_role(
                "Role",
                "stack",
                &json!({"RoleName":"created","AssumeRolePolicyDocument":{}}),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("invalid role attributes"));
        assert_eq!(*handler.calls.lock().unwrap(), ["CreateRole", "DeleteRole"]);
    }

    #[tokio::test]
    async fn iam_role_boundary_tags_and_settings_update_in_native_iam() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_iam_sts::register(&registry);
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let trust = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow",
            "Principal":{"Service":["lambda.amazonaws.com"]},"Action":["sts:AssumeRole"]}]});
        let initial = json!({
            "RoleName": "bounded", "AssumeRolePolicyDocument": trust,
            "PermissionsBoundary": "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
            "Description": "before",
            "Tags": [{"Key":"kept","Value":"1"},{"Key":"changed","Value":"old"},{"Key":"removed","Value":"x"}]
        });
        p.iam_role("Role", "stack", &initial).await.unwrap();
        let next = json!({
            "RoleName": "bounded", "AssumeRolePolicyDocument": trust,
            "PermissionsBoundary": "arn:aws:iam::aws:policy/AWSXrayWriteOnlyAccess",
            "MaxSessionDuration": 7200,
            "Tags": [{"Key":"kept","Value":"1"},{"Key":"changed","Value":"new"},{"Key":"added","Value":"y"}]
        });
        p.update_iam_role("Role", "bounded", &initial, &next)
            .await
            .unwrap();
        let read = |action: &'static str| {
            let p = &p;
            async move {
                let form = format!("Action={action}&Version=2010-05-08&RoleName=bounded");
                let (status, body) = p
                    .call("iam", Method::POST, "/", form_host(), Bytes::from(form))
                    .await
                    .unwrap();
                assert_eq!(status, 200, "{action}");
                String::from_utf8(body.to_vec()).unwrap()
            }
        };
        let role = read("GetRole").await;
        assert!(role.contains("policy/AWSXrayWriteOnlyAccess"), "{role}");
        assert!(
            role.contains("<MaxSessionDuration>7200</MaxSessionDuration>"),
            "{role}"
        );
        assert!(
            !role.contains("<Description>before</Description>"),
            "{role}"
        );
        let tags = read("ListRoleTags").await;
        for expected in ["<Key>kept</Key>", "<Value>new</Value>", "<Key>added</Key>"] {
            assert!(tags.contains(expected), "{tags}");
        }
        assert!(!tags.contains("<Key>removed</Key>") && !tags.contains("<Value>old</Value>"));
        let without_boundary = json!({"RoleName": "bounded", "AssumeRolePolicyDocument": trust});
        p.update_iam_role("Role", "bounded", &next, &without_boundary)
            .await
            .unwrap();
        assert!(!read("GetRole").await.contains("PermissionsBoundary"));
        assert!(!read("ListRoleTags").await.contains("<Key>"));
        let foreign = json!({"RoleName": "bounded", "AssumeRolePolicyDocument": trust,
            "PermissionsBoundary": "arn:aws:iam::111111111111:policy/foreign"});
        assert!(p
            .update_iam_role("Role", "bounded", &without_boundary, &foreign)
            .await
            .is_err());
    }

    #[test]
    fn iam_role_security_parameters_validate_before_create_and_encode_tags() {
        let valid = json!({"PermissionsBoundary":"arn:aws:iam::000000000000:policy/team/read-only","Tags":[{"Key":"team/name","Value":"platform dev"}]});
        let form = iam_role_security_parameters("Role", &valid, "000000000000").unwrap();
        assert!(form.contains(
            "PermissionsBoundary=arn%3Aaws%3Aiam%3A%3A000000000000%3Apolicy%2Fteam%2Fread-only"
        ));
        assert!(form.contains("Tags.member.1.Key=team%2Fname&Tags.member.1.Value=platform%20dev"));
        assert_eq!(
            iam_role_security_parameters("Role", &json!({}), "000000000000").unwrap(),
            ""
        );
        assert!(iam_role_security_parameters(
            "Role",
            &json!({"Tags":[{"Key":"团队/name","Value":"平台"}]}),
            "000000000000"
        )
        .is_ok());
        for props in [
            json!({"PermissionsBoundary":false}),
            json!({"PermissionsBoundary":null}),
            json!({"PermissionsBoundary":""}),
            json!({"PermissionsBoundary":"arn:aws:iam::111111111111:policy/foreign"}),
            json!({"Tags":null}),
            json!({"Tags":{}}),
            json!({"Tags":[{"Key":"k","Value":false}]}),
            json!({"Tags":[{"Key":"k"}]}),
            json!({"Tags":[{"Key":"","Value":"v"}]}),
            json!({"Tags":[{"Key":"Env","Value":"prod"},{"Key":"env","Value":"dev"}]}),
            json!({"Tags":[{"Key":"aws:reserved","Value":"v"}]}),
            json!({"Tags":[{"Key":"k","Value":"AWS:reserved"}]}),
            json!({"Tags":[{"Key":"\u{0345}","Value":"v"}]}),
            json!({"Tags":[{"Key":"k","Value":"\u{0345}"}]}),
            json!({"Tags":[{"Key":"k","Value":"v","Unknown":"x"}]}),
            json!({"Tags":[{"Key":"k".repeat(129),"Value":"v"}]}),
            json!({"Tags":[{"Key":"k","Value":"v".repeat(257)}]}),
            json!({"Tags":vec![json!({"Key":"k","Value":"v"});51]}),
        ] {
            assert!(
                iam_role_security_parameters("Role", &props, "000000000000").is_err(),
                "{props}"
            );
        }
    }

    #[tokio::test]
    async fn iam_role_update_diffs_policies_in_native_iam_and_reverts_failed_steps() {
        const BASIC: &str = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole";
        const XRAY: &str = "arn:aws:iam::aws:policy/AWSXrayWriteOnlyAccess";
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_iam_sts::register(&registry);
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let trust = |service: &str| {
            json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                "Principal":{"Service":[service]},"Action":["sts:AssumeRole"]}]})
        };
        let document = |action: &str| json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":action,"Resource":"*"}]});
        let initial = json!({
            "RoleName": "cfn-updated-role",
            "AssumeRolePolicyDocument": trust("lambda.amazonaws.com"),
            "ManagedPolicyArns": [BASIC, XRAY],
            "Policies": [
                {"PolicyName": "kept", "PolicyDocument": document("s3:GetObject")},
                {"PolicyName": "changed", "PolicyDocument": document("sqs:SendMessage")},
                {"PolicyName": "removed", "PolicyDocument": document("sns:Publish")}
            ]
        });
        let role = p.iam_role("Role", "stack", &initial).await.unwrap();
        let query = |action: &'static str, extra: &'static str| {
            let p = &p;
            async move {
                let form =
                    format!("Action={action}&Version=2010-05-08&RoleName=cfn-updated-role{extra}");
                let (status, body) = p
                    .call("iam", Method::POST, "/", form_host(), Bytes::from(form))
                    .await
                    .unwrap();
                assert_eq!(status, 200, "{action}");
                String::from_utf8(body.to_vec()).unwrap()
            }
        };

        let next = json!({
            "RoleName": "cfn-updated-role",
            "AssumeRolePolicyDocument": trust("states.amazonaws.com"),
            "ManagedPolicyArns": [BASIC],
            "Policies": [
                {"PolicyName": "kept", "PolicyDocument": document("s3:GetObject")},
                {"PolicyName": "changed", "PolicyDocument": document("sqs:DeleteMessage")},
                {"PolicyName": "added", "PolicyDocument": document("logs:PutLogEvents")}
            ]
        });
        let updated = p
            .update(
                "Role",
                "AWS::IAM::Role",
                &role,
                &initial,
                &next,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        assert_eq!(updated.ref_value, role.ref_value);
        assert_eq!(updated.attributes, role.attributes);
        let attached = query("ListAttachedRolePolicies", "").await;
        assert!(attached.contains(BASIC), "{attached}");
        assert!(!attached.contains(XRAY), "{attached}");
        let inline = query("ListRolePolicies", "").await;
        for (name, present) in [
            ("kept", true),
            ("changed", true),
            ("added", true),
            ("removed", false),
        ] {
            assert_eq!(
                inline.contains(&format!("<member>{name}</member>")),
                present,
                "{name}: {inline}"
            );
        }
        let changed = query("GetRolePolicy", "&PolicyName=changed").await;
        assert!(changed.contains("DeleteMessage"), "{changed}");
        assert!(query("GetRole", "").await.contains("states.amazonaws.com"));

        // A failed attachment reverts the trust policy and inline policy already applied.
        let mut failing = next.clone();
        failing["AssumeRolePolicyDocument"] = trust("events.amazonaws.com");
        failing["Policies"][1]["PolicyDocument"] = document("sqs:PurgeQueue");
        failing["ManagedPolicyArns"] = json!([BASIC, "arn:aws:iam::000000000000:policy/missing"]);
        let error = p
            .update(
                "Role",
                "AWS::IAM::Role",
                &role,
                &next,
                &failing,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("AttachRolePolicy"), "{error}");
        assert!(query("GetRole", "").await.contains("states.amazonaws.com"));
        assert!(query("GetRolePolicy", "&PolicyName=changed")
            .await
            .contains("DeleteMessage"));

        // RoleName and Path are create-only: a rename creates the replacement role; a new
        // Path under the same custom name cannot be replaced, as in CloudFormation.
        let mut renamed = next.clone();
        renamed["RoleName"] = json!("renamed-role");
        let replaced = p
            .update(
                "Role",
                "AWS::IAM::Role",
                &role,
                &next,
                &renamed,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        assert_eq!(replaced.ref_value, "renamed-role");
        assert!(query("GetRole", "").await.contains("cfn-updated-role"));
        let mut moved = next.clone();
        moved["Path"] = json!("/service/");
        let error = p
            .update(
                "Role",
                "AWS::IAM::Role",
                &role,
                &next,
                &moved,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("custom-named resource requires replacing"),
            "{error}"
        );
        let mut explicit_default_path = next.clone();
        explicit_default_path["Path"] = json!("/");
        p.update(
            "Role",
            "AWS::IAM::Role",
            &role,
            &next,
            &explicit_default_path,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .unwrap();

        p.deprovision("AWS::IAM::Role", &role.ref_value, &next)
            .await
            .unwrap();
    }

    #[test]
    fn cleanup_failure_preserves_both_diagnostics() {
        let error = with_cleanup_failure(
            CfnError::ResourceFailed("provisioning failed".into()),
            CfnError::ResourceFailed("deletion failed".into()),
        );

        assert_eq!(
            error,
            CfnError::ResourceFailed(
                "provisioning failed; cleanup after provisioning failure also failed: deletion failed"
                    .into()
            )
        );
    }

    struct S3UpdateFault {
        native: Arc<dyn NativeHandler>,
        fault: Mutex<Option<bool>>,
    }
    #[async_trait]
    impl NativeHandler for S3UpdateFault {
        async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
            let fault = *self.fault.lock().unwrap();
            let denied = request.method == Method::PUT
                && match request.uri.query() {
                    Some("tagging") => fault.is_some(),
                    Some("encryption") if fault == Some(true) => {
                        String::from_utf8_lossy(&request.body)
                            .contains("<BucketKeyEnabled>false</BucketKeyEnabled>")
                    }
                    _ => false,
                };
            if denied {
                return http::Response::builder()
                    .status(403)
                    .body(Body::from("AccessDenied: injected configuration operation"))
                    .unwrap();
            }
            self.native.handle(request).await
        }
    }

    #[tokio::test]
    async fn s3_in_place_update_restores_native_configuration_and_reports_rollback_denial() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_s3::register(&registry);
        let fault = Arc::new(S3UpdateFault {
            native: registry.native_handler(&ServiceName::new("s3")).unwrap(),
            fault: Mutex::new(None),
        });
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            fault.clone(),
        );
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "123456789012".into(),
        );
        let old = json!({"BucketName":"rollback-config", "BucketEncryption":{"ServerSideEncryptionConfiguration":[{"ServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"},"BucketKeyEnabled":false}]}, "VersioningConfiguration":{"Status":"Enabled"}, "PublicAccessBlockConfiguration":{"BlockPublicAcls":true}, "Tags":[{"Key":"stage","Value":"old"}]});
        let bucket = p
            .provision("Bucket", "stack", "AWS::S3::Bucket", &old)
            .await
            .unwrap();
        let mut updated = old.clone();
        updated.as_object_mut().unwrap().remove("BucketEncryption");
        updated["VersioningConfiguration"]["Status"] = json!("Suspended");
        updated["PublicAccessBlockConfiguration"]["BlockPublicAcls"] = json!(false);
        updated["Tags"][0]["Value"] = json!("new");
        // Preserve a real out-of-template setting as well as template-owned values.
        p.put_s3_bucket_configuration("Bucket", "rollback-config", "publicAccessBlock", "PutPublicAccessBlock", "<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><BlockPublicPolicy>true</BlockPublicPolicy></PublicAccessBlockConfiguration>".into()).await.unwrap();
        let mut before = Vec::new();
        for query in ["encryption", "versioning", "publicAccessBlock", "tagging"] {
            before.push((
                query,
                p.call(
                    "s3",
                    Method::GET,
                    &format!("/rollback-config?{query}"),
                    path_host(),
                    Bytes::new(),
                )
                .await
                .unwrap(),
            ));
        }
        *fault.fault.lock().unwrap() = Some(false);
        let error = p
            .update(
                "Bucket",
                "AWS::S3::Bucket",
                &bucket,
                &old,
                &updated,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("PutBucketTagging"), "{error}");
        assert!(!error.contains("rollback failed"), "{error}");
        for (query, original) in &before {
            let actual = p
                .call(
                    "s3",
                    Method::GET,
                    &format!("/rollback-config?{query}"),
                    path_host(),
                    Bytes::new(),
                )
                .await
                .unwrap();
            assert_eq!(
                &actual, original,
                "{query} must restore actual backend state"
            );
        }
        *fault.fault.lock().unwrap() = Some(true);
        let error = p
            .update(
                "Bucket",
                "AWS::S3::Bucket",
                &bucket,
                &old,
                &updated,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("PutBucketTagging")
                && error.contains("rollback failed")
                && error.contains("encryption"),
            "{error}"
        );
        for query in ["versioning", "publicAccessBlock"] {
            let actual = p
                .call(
                    "s3",
                    Method::GET,
                    &format!("/rollback-config?{query}"),
                    path_host(),
                    Bytes::new(),
                )
                .await
                .unwrap();
            assert_eq!(
                &actual,
                &before.iter().find(|(name, _)| *name == query).unwrap().1,
                "other completed steps still compensate"
            );
        }
        *fault.fault.lock().unwrap() = None;
        p.delete_bucket("rollback-config").await.unwrap();
    }

    struct S3Recorder {
        existing: Vec<&'static str>,
        /// DELETE to these bucket paths answers 500.
        fail_delete: Vec<&'static str>,
        requests: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl NativeHandler for S3Recorder {
        async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
            let path = request.uri.path().to_string();
            let method = request.method.to_string();
            self.requests
                .lock()
                .unwrap()
                .push(format!("{method} {path}"));
            let bucket = path.trim_start_matches('/');
            let preexisting =
                method == "PUT" && !path.contains('?') && self.existing.contains(&bucket);
            let failed = method == "DELETE" && self.fail_delete.contains(&bucket);
            let status = if preexisting {
                409
            } else if failed {
                500
            } else {
                200
            };
            http::Response::builder()
                .status(status)
                .body(Body::empty())
                .unwrap()
        }
    }

    fn s3_provisioner(
        existing: Vec<&'static str>,
        fail_delete: Vec<&'static str>,
    ) -> (Provisioner, Arc<S3Recorder>, Arc<ServiceRegistry>) {
        let registry = Arc::new(ServiceRegistry::new());
        let recorder = Arc::new(S3Recorder {
            existing,
            fail_delete,
            requests: Mutex::new(Vec::new()),
        });
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            recorder.clone(),
        );
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "123456789012".into(),
        );
        (provisioner, recorder, registry)
    }

    fn bucket_resolution(name: &str) -> ResolvedResource {
        ResolvedResource {
            ref_value: name.to_string(),
            attributes: std::collections::BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn s3_bucket_prefix_creates_account_regional_bucket() {
        let (provisioner, s3, _registry) = s3_provisioner(Vec::new(), Vec::new());
        let props = json!({"BucketNamePrefix": "etl-data", "BucketNamespace": "account-regional"});
        let result = provisioner
            .s3_bucket("Data", "stack", &props)
            .await
            .unwrap();
        assert_eq!(result.ref_value, "etl-data-123456789012-us-east-1-an");
        assert_eq!(
            s3.requests.lock().unwrap()[0],
            "PUT /etl-data-123456789012-us-east-1-an"
        );
        assert_eq!(
            s3_bucket_headers(&props)
                .get("x-amz-bucket-namespace")
                .unwrap(),
            "account-regional"
        );
        let invalid = json!({"BucketNamePrefix": "etl-data", "BucketNamespace": "global"});
        assert!(validate_s3_bucket_properties("Data", &invalid).is_err());
        let unnamed = json!({"BucketNamespace": "account-regional"});
        let name = provisioner.s3_bucket_name(&unnamed, "stack", "LongLogicalResourceName");
        assert!(name.len() <= 63);
        assert!(name.ends_with("-123456789012-us-east-1-an"));
    }

    #[tokio::test]
    async fn s3_bucket_replacement_follows_update_replace_policy() {
        let (provisioner, s3, _registry) = s3_provisioner(Vec::new(), Vec::new());
        let current = bucket_resolution("old");
        let updated = provisioner
            .update(
                "B",
                "AWS::S3::Bucket",
                &current,
                &json!({"BucketName": "old"}),
                &json!({"BucketName": "new"}),
                Replacement::Update(ResourcePolicy::Retain),
            )
            .await
            .expect("replacement with Retain succeeds");
        assert_eq!(updated.ref_value, "new");
        assert_eq!(*s3.requests.lock().unwrap(), ["PUT /new"]);

        let (provisioner, s3, _registry) = s3_provisioner(Vec::new(), Vec::new());
        let updated = provisioner
            .update(
                "B",
                "AWS::S3::Bucket",
                &current,
                &json!({"BucketName": "old"}),
                &json!({"BucketName": "new"}),
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .expect("replacement with Delete succeeds");
        assert_eq!(updated.ref_value, "new");
        assert_eq!(*s3.requests.lock().unwrap(), ["PUT /new", "DELETE /old"]);
    }

    #[tokio::test]
    async fn s3_bucket_replacement_conflict_and_rollback() {
        // A forward replacement to a taken name fails without deleting the source.
        let (provisioner, s3, _registry) = s3_provisioner(vec!["new"], Vec::new());
        let current = bucket_resolution("old");
        let error = provisioner
            .update(
                "B",
                "AWS::S3::Bucket",
                &current,
                &json!({"BucketName": "old"}),
                &json!({"BucketName": "new"}),
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("409"), "{error}");
        assert_eq!(*s3.requests.lock().unwrap(), ["PUT /new"]);

        // Rollback re-adopts the retained old bucket and deletes the one the update created.
        let (provisioner, s3, _registry) = s3_provisioner(vec!["old"], Vec::new());
        let updated = bucket_resolution("new");
        let restored = provisioner
            .update(
                "B",
                "AWS::S3::Bucket",
                &updated,
                &json!({"BucketName": "new"}),
                &json!({"BucketName": "old"}),
                Replacement::Rollback,
            )
            .await
            .expect("rollback replacement succeeds");
        assert_eq!(restored.ref_value, "old");
        assert_eq!(*s3.requests.lock().unwrap(), ["PUT /old", "DELETE /new"]);
    }

    #[tokio::test]
    async fn s3_bucket_replacement_source_delete_failure_deletes_new_bucket() {
        let (provisioner, s3, _registry) = s3_provisioner(Vec::new(), vec!["old"]);
        let current = bucket_resolution("old");
        let error = provisioner
            .update(
                "B",
                "AWS::S3::Bucket",
                &current,
                &json!({"BucketName": "old"}),
                &json!({"BucketName": "new"}),
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("S3 DeleteBucket for B failed"),
            "{error}"
        );
        assert!(
            !error
                .to_string()
                .contains("cleanup after provisioning failure"),
            "cleanup succeeded, only the primary failure is reported: {error}"
        );
        assert_eq!(
            *s3.requests.lock().unwrap(),
            ["PUT /new", "DELETE /old", "DELETE /new"]
        );
    }

    #[tokio::test]
    async fn s3_bucket_replacement_source_delete_failure_keeps_both_diagnostics() {
        let (provisioner, s3, _registry) = s3_provisioner(Vec::new(), vec!["old", "new"]);
        let current = bucket_resolution("old");
        let error = provisioner
            .update(
                "B",
                "AWS::S3::Bucket",
                &current,
                &json!({"BucketName": "old"}),
                &json!({"BucketName": "new"}),
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap_err();
        let error = error.to_string();
        assert!(error.contains("S3 DeleteBucket for B failed"), "{error}");
        assert!(
            error.contains("cleanup after provisioning failure also failed"),
            "cleanup failure must be preserved: {error}"
        );
        assert_eq!(
            *s3.requests.lock().unwrap(),
            ["PUT /new", "DELETE /old", "DELETE /new"]
        );
    }

    #[tokio::test]
    async fn s3_bucket_rollback_delete_failure_never_deletes_adopted_target() {
        let (provisioner, s3, _registry) = s3_provisioner(vec!["old"], vec!["new"]);
        let updated = bucket_resolution("new");
        let error = provisioner
            .update(
                "B",
                "AWS::S3::Bucket",
                &updated,
                &json!({"BucketName": "new"}),
                &json!({"BucketName": "old"}),
                Replacement::Rollback,
            )
            .await
            .unwrap_err();
        let error = error.to_string();
        assert!(error.contains("S3 DeleteBucket for B failed"), "{error}");
        assert_eq!(
            *s3.requests.lock().unwrap(),
            ["PUT /old", "DELETE /new"],
            "the preexisting adopted target must not be deleted"
        );
    }
    #[test]
    fn sqs_mapping_scaling_and_batch_window_forwarded_and_validated() {
        let props = json!({"FunctionName":"worker", "EventSourceArn":"arn:aws:sqs:us-east-1:000000000000:queue", "BatchSize":40, "MaximumBatchingWindowInSeconds":1, "ScalingConfig":{"MaximumConcurrency":2}});
        validate_lambda_event_source_mapping("Mapping", &props).unwrap();
        let body = lambda_event_source_mapping_create_body(&props);
        assert_eq!(body["ScalingConfig"], props["ScalingConfig"]);
        assert_eq!(body["MaximumBatchingWindowInSeconds"], 1);
        let mut invalid = props.clone();
        invalid["ScalingConfig"]["MaximumConcurrency"] = json!(1);
        assert!(validate_lambda_event_source_mapping("Mapping", &invalid).is_err());
        invalid = props.clone();
        invalid["MaximumBatchingWindowInSeconds"] = json!(0);
        assert!(validate_lambda_event_source_mapping("Mapping", &invalid).is_err());
        invalid = props.clone();
        invalid["EventSourceArn"] = json!("arn:aws:sqs:us-east-1:000000000000:queue.fifo");
        assert!(validate_lambda_event_source_mapping("Mapping", &invalid).is_err());
        let mut cleared = props;
        cleared["ScalingConfig"] = json!({});
        validate_lambda_event_source_mapping("Mapping", &cleared).unwrap();
    }

    #[tokio::test]
    async fn rest_api_policy_is_serialized_on_create_replaced_and_removed_on_update() {
        #[derive(Default)]
        struct ApiRequests(Mutex<Vec<(Method, String, Value)>>);

        #[async_trait]
        impl NativeHandler for ApiRequests {
            async fn handle(&self, req: ServiceRequest) -> axum::response::Response {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                self.0
                    .lock()
                    .unwrap()
                    .push((req.method, req.uri.path().to_string(), body));
                http::Response::builder()
                    .status(200)
                    .body(Body::from(
                        json!({"id":"policy-api", "rootResourceId":"root"}).to_string(),
                    ))
                    .unwrap()
            }
        }

        let registry = Arc::new(ServiceRegistry::new());
        let requests = Arc::new(ApiRequests::default());
        registry.register_native(
            ServiceName::new("apigateway"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            requests.clone(),
        );
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let old = json!({"Name":"policy", "Policy":{"Version":"2012-10-17", "Statement":[{
            "Effect":"Deny", "Principal":"*", "Action":"execute-api:Invoke", "Resource":"execute-api:/*"
        }]}});
        let mut next = old.clone();
        next["Policy"]["Statement"][0]["Effect"] = json!("Allow");
        let resource = provisioner.apigateway_rest_api("Api", &old).await.unwrap();
        provisioner
            .update_apigateway_rest_api("Api", &resource.ref_value, &old, &next)
            .await
            .unwrap();
        provisioner
            .update_apigateway_rest_api(
                "Api",
                &resource.ref_value,
                &next,
                &json!({"Name":"policy"}),
            )
            .await
            .unwrap();

        let requests = requests.0.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(
            (requests[0].0.clone(), requests[0].1.as_str()),
            (Method::POST, "/restapis")
        );
        assert_eq!(requests[0].2["policy"], old["Policy"].to_string());
        for request in &requests[1..] {
            assert_eq!(request.0, Method::PATCH);
            assert_eq!(request.1, "/restapis/policy-api");
        }
        assert_eq!(
            requests[1].2["patchOperations"],
            json!([{
                "op":"replace", "path":"/policy", "value":next["Policy"].to_string()
            }])
        );
        assert_eq!(
            requests[2].2["patchOperations"],
            json!([{
                "op":"remove", "path":"/policy"
            }])
        );
    }
}
