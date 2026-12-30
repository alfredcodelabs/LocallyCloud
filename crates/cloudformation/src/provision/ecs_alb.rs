//! Bounded ECS and IPv4 HTTP ALB lifecycle through the owning AWS handlers.
use super::*;
use locallycloud_core::integration::ecs::{
    DEFAULT_HEALTH_CHECK_GRACE_PERIOD_SECONDS, DEFAULT_MAXIMUM_DEPLOYMENT_PERCENT,
    DEFAULT_MINIMUM_HEALTHY_PERCENT, MAX_EC2_SERVICE_REPLICAS, MAX_LOCAL_FARGATE_SERVICE_REPLICAS,
};

const CLUSTER: &str = "AWS::ECS::Cluster";
pub(crate) const ASSOCIATION: &str = "AWS::ECS::ClusterCapacityProviderAssociations";

#[derive(Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(default, rename_all = "camelCase")]
struct ClusterCapacity {
    capacity_providers: Vec<String>,
    default_capacity_provider_strategy: Vec<CapacityProviderItem>,
}

#[derive(Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct CapacityProviderItem {
    capacity_provider: String,
    #[serde(default)]
    base: i64,
    #[serde(default)]
    weight: i64,
}
pub(super) const DEFINITION: &str = "AWS::ECS::TaskDefinition";
const SERVICE: &str = "AWS::ECS::Service";
const ALB: &str = "AWS::ElasticLoadBalancingV2::LoadBalancer";
const GROUP: &str = "AWS::ElasticLoadBalancingV2::TargetGroup";
const AWSVPC: &str = "awsvpc";
const BRIDGE: &str = "bridge";
const LISTENER: &str = "AWS::ElasticLoadBalancingV2::Listener";
const EC2: &str = "EC2";
const FARGATE: &str = "FARGATE";
const REPLICA: &str = "REPLICA";
const DEPLOYMENT_CONFIGURATION_FIELDS: &[(&str, &str)] = &[
    ("MinimumHealthyPercent", "minimumHealthyPercent"),
    ("MaximumPercent", "maximumPercent"),
    ("Strategy", "strategy"),
];
const RUNTIME_PLATFORM_FIELDS: &[(&str, &str)] = &[
    ("CpuArchitecture", "cpuArchitecture"),
    ("OperatingSystemFamily", "operatingSystemFamily"),
];

/// Maximum wait without an improvement in the ECS service running count.
const SERVICE_STABILIZE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);
/// Local ceiling even while an ECS service continues to make progress.
const SERVICE_STABILIZE_MAX_DURATION: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// Deleting a service waits out the longest target deregistration delay (3600 s) plus a margin.
const SERVICE_CLEANUP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(3630);
/// Pause between ECS service status polls.
const SERVICE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);
// ListTasks and DescribeTasks each support up to 100 tasks per call.
const ECS_TASK_PAGE_SIZE: usize = 100;

pub(crate) fn validate_ecs_alb_property_names(
    id: &str,
    kind: &str,
    props: &Value,
) -> Result<(), CfnError> {
    super::ecs_sg::validate_sg_rule_names(id, kind, props)?;
    let allowed: &[&str] = match kind {
        CLUSTER => &[
            "ClusterName",
            "CapacityProviders",
            "DefaultCapacityProviderStrategy",
        ],
        ASSOCIATION => &[
            "Cluster",
            "CapacityProviders",
            "DefaultCapacityProviderStrategy",
        ],
        DEFINITION => &[
            "Family",
            "ContainerDefinitions",
            "Cpu",
            "Memory",
            "NetworkMode",
            "RequiresCompatibilities",
            "RuntimePlatform",
            "TaskRoleArn",
            "ExecutionRoleArn",
        ],
        SERVICE => &[
            "ServiceName",
            "Cluster",
            "TaskDefinition",
            "LaunchType",
            "CapacityProviderStrategy",
            "DeploymentConfiguration",
            "DesiredCount",
            "NetworkConfiguration",
            "LoadBalancers",
            "HealthCheckGracePeriodSeconds",
            "SchedulingStrategy",
        ],
        ALB => &[
            "Name",
            "Type",
            "Scheme",
            "Subnets",
            "SecurityGroups",
            "IpAddressType",
        ],
        GROUP => &[
            "Name",
            "VpcId",
            "Port",
            "Protocol",
            "TargetType",
            "HealthCheckProtocol",
            "HealthCheckPort",
            "HealthCheckPath",
            "HealthCheckEnabled",
            "HealthCheckIntervalSeconds",
            "HealthCheckTimeoutSeconds",
            "HealthyThresholdCount",
            "UnhealthyThresholdCount",
            "Matcher",
            "TargetGroupAttributes",
        ],
        LISTENER => &[
            "LoadBalancerArn",
            "Port",
            "Protocol",
            "DefaultActions",
            "Certificates",
            "SslPolicy",
        ],
        _ => return Ok(()),
    };
    if props.is_null() {
        return Ok(());
    }
    ensure_known_properties(id, kind, props, allowed)?;
    let list = |value: &Value, keys: &[&str]| -> Result<(), CfnError> {
        for value in value.as_array().into_iter().flatten() {
            ensure_known_properties(id, kind, value, keys)?;
        }
        Ok(())
    };
    match kind {
        DEFINITION => {
            list(
                &props["ContainerDefinitions"],
                &[
                    "Name",
                    "Image",
                    "Essential",
                    "Command",
                    "EntryPoint",
                    "User",
                    "DockerLabels",
                    "ReadonlyRootFilesystem",
                    "Environment",
                    "Secrets",
                    "PortMappings",
                    "LogConfiguration",
                    "Cpu",
                    "Memory",
                    "MemoryReservation",
                ],
            )?;
            for container in props["ContainerDefinitions"]
                .as_array()
                .into_iter()
                .flatten()
            {
                list(&container["Environment"], &["Name", "Value"])?;
                list(&container["Secrets"], &["Name", "ValueFrom"])?;
                list(
                    &container["PortMappings"],
                    &["ContainerPort", "HostPort", "Protocol"],
                )?;
                if let Some(log) = container.get("LogConfiguration") {
                    ensure_known_properties(id, kind, log, &["LogDriver", "Options"])?;
                    ensure_known_properties(
                        id,
                        kind,
                        &log["Options"],
                        &["awslogs-group", "awslogs-region", "awslogs-stream-prefix"],
                    )?;
                }
            }
        }
        CLUSTER | ASSOCIATION => list(
            &props["DefaultCapacityProviderStrategy"],
            &["CapacityProvider", "Base", "Weight"],
        )?,
        SERVICE => {
            if let Some(configuration) = props.get("DeploymentConfiguration") {
                let supported: Vec<_> = DEPLOYMENT_CONFIGURATION_FIELDS
                    .iter()
                    .map(|(name, _)| *name)
                    .collect();
                // A conditional object is checked again after intrinsic resolution.
                let unresolved = configuration.as_object().is_some_and(|object| {
                    object.len() == 1
                        && (object.contains_key("Fn::If")
                            || object.get("Ref").and_then(Value::as_str) == Some("AWS::NoValue"))
                });
                if !unresolved {
                    ensure_known_properties(id, kind, configuration, &supported)?;
                }
            }
            list(
                &props["CapacityProviderStrategy"],
                &["CapacityProvider", "Base", "Weight"],
            )?;
            if let Some(network) = props.get("NetworkConfiguration") {
                ensure_known_properties(id, kind, network, &["AwsvpcConfiguration"])?;
                ensure_known_properties(
                    id,
                    kind,
                    &network["AwsvpcConfiguration"],
                    &["Subnets", "SecurityGroups", "AssignPublicIp"],
                )?;
            }
            list(
                &props["LoadBalancers"],
                &["TargetGroupArn", "ContainerName", "ContainerPort"],
            )?;
        }
        GROUP => {
            ensure_known_properties(id, kind, &props["Matcher"], &["HttpCode"])?;
            list(&props["TargetGroupAttributes"], &["Key", "Value"])?;
        }
        LISTENER => {
            list(&props["DefaultActions"], &["Type", "TargetGroupArn"])?;
            list(&props["Certificates"], &["CertificateArn"])?;
        }
        _ => {}
    }
    Ok(())
}
fn resource_name(stack: &str, id: &str, maximum: usize) -> String {
    // Preserve the unique suffix even when long stack and logical names are truncated.
    format!(
        "{}-{}",
        generate_name(stack, id, maximum - 13).trim_matches('-'),
        short_id()
    )
}
fn object(id: &str, value: &Value, mapping: &[(&str, &str)]) -> Result<Value, CfnError> {
    let allowed: Vec<_> = mapping.iter().map(|(key, _)| *key).collect();
    ensure_known_properties(id, "ECS properties", value, &allowed)?;
    let source = value
        .as_object()
        .ok_or_else(|| CfnError::Validation(format!("{id} requires an object")))?;
    let mut target = serde_json::Map::new();
    for (from, to) in mapping {
        if let Some(value) = source.get(*from) {
            target.insert((*to).into(), value.clone());
        }
    }
    Ok(Value::Object(target))
}
fn array_map(
    id: &str,
    value: &Value,
    mapping: &[(&str, &str)],
    maximum: usize,
) -> Result<Value, CfnError> {
    let values = value
        .as_array()
        .filter(|values| !values.is_empty() && values.len() <= maximum)
        .ok_or_else(|| CfnError::Validation(format!("{id} requires 1..{maximum} entries")))?;
    values
        .iter()
        .map(|value| object(id, value, mapping))
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}
fn ecs_service_replica_limit(launch_type: &Value) -> usize {
    if launch_type == EC2 {
        MAX_EC2_SERVICE_REPLICAS
    } else {
        MAX_LOCAL_FARGATE_SERVICE_REPLICAS
    }
}

fn ecs_body(id: &str, kind: &str, props: &Value) -> Result<Value, CfnError> {
    validate_ecs_alb_property_names(id, kind, props)?;
    let mut body = match kind {
        CLUSTER => object(
            id,
            props,
            &[
                ("ClusterName", "clusterName"),
                ("CapacityProviders", "capacityProviders"),
                (
                    "DefaultCapacityProviderStrategy",
                    "defaultCapacityProviderStrategy",
                ),
            ],
        )?,
        ASSOCIATION => object(
            id,
            props,
            &[
                ("Cluster", "cluster"),
                ("CapacityProviders", "capacityProviders"),
                (
                    "DefaultCapacityProviderStrategy",
                    "defaultCapacityProviderStrategy",
                ),
            ],
        )?,
        DEFINITION => object(
            id,
            props,
            &[
                ("Family", "family"),
                ("ContainerDefinitions", "containerDefinitions"),
                ("Cpu", "cpu"),
                ("Memory", "memory"),
                ("NetworkMode", "networkMode"),
                ("RequiresCompatibilities", "requiresCompatibilities"),
                ("RuntimePlatform", "runtimePlatform"),
                ("TaskRoleArn", "taskRoleArn"),
                ("ExecutionRoleArn", "executionRoleArn"),
            ],
        )?,
        SERVICE => object(
            id,
            props,
            &[
                ("ServiceName", "serviceName"),
                ("Cluster", "cluster"),
                ("TaskDefinition", "taskDefinition"),
                ("LaunchType", "launchType"),
                ("SchedulingStrategy", "schedulingStrategy"),
                ("CapacityProviderStrategy", "capacityProviderStrategy"),
                ("DeploymentConfiguration", "deploymentConfiguration"),
                ("DesiredCount", "desiredCount"),
                ("NetworkConfiguration", "networkConfiguration"),
                ("LoadBalancers", "loadBalancers"),
                (
                    "HealthCheckGracePeriodSeconds",
                    "healthCheckGracePeriodSeconds",
                ),
            ],
        )?,
        _ => return Err(CfnError::Internal),
    };
    let strategy_property = match kind {
        CLUSTER | ASSOCIATION => Some((
            "DefaultCapacityProviderStrategy",
            "defaultCapacityProviderStrategy",
        )),
        SERVICE => Some(("CapacityProviderStrategy", "capacityProviderStrategy")),
        _ => None,
    };
    if let Some((property, field)) = strategy_property {
        if let Some(strategy) = props.get(property) {
            let mapping = &[
                ("CapacityProvider", "capacityProvider"),
                ("Base", "base"),
                ("Weight", "weight"),
            ];
            body[field] = if strategy.as_array().is_some_and(Vec::is_empty) {
                json!([])
            } else {
                array_map(id, strategy, mapping, 1)?
            };
        }
    }
    if kind == DEFINITION {
        if let Some(platform) = props.get("RuntimePlatform") {
            body["runtimePlatform"] = object(id, platform, RUNTIME_PLATFORM_FIELDS)?;
        }
        let compatibility = match props["RequiresCompatibilities"]
            .as_array()
            .map(Vec::as_slice)
        {
            Some([value]) if value == EC2 => EC2,
            Some([value]) if value == FARGATE => FARGATE,
            _ => {
                return Err(CfnError::Validation(format!(
                    "{id} requires one ECS compatibility, EC2 or FARGATE"
                )))
            }
        };
        let bridge = compatibility == EC2 && props["NetworkMode"] == BRIDGE;
        if props["NetworkMode"] != AWSVPC && !bridge {
            return Err(CfnError::Validation(format!(
                "{id} requires awsvpc networking or bridge networking on EC2"
            )));
        }
        for (property, member) in [("Cpu", "cpu"), ("Memory", "memory")] {
            match props.get(property) {
                None if compatibility == EC2 => {}
                Some(Value::Number(number)) if number.as_u64().is_some_and(|size| size > 0) => {
                    body[member] = number.to_string().into();
                }
                _ => {
                    required_property(props, property, id)?;
                }
            }
        }
        let mut containers = array_map(
            id,
            &props["ContainerDefinitions"],
            &[
                ("Name", "name"),
                ("Image", "image"),
                ("Essential", "essential"),
                ("Command", "command"),
                ("EntryPoint", "entryPoint"),
                ("User", "user"),
                ("DockerLabels", "dockerLabels"),
                ("ReadonlyRootFilesystem", "readonlyRootFilesystem"),
                ("Environment", "environment"),
                ("Secrets", "secrets"),
                ("PortMappings", "portMappings"),
                ("LogConfiguration", "logConfiguration"),
                ("Cpu", "cpu"),
                ("Memory", "memory"),
                ("MemoryReservation", "memoryReservation"),
            ],
            1,
        )?;
        for (index, container) in containers
            .as_array_mut()
            .ok_or(CfnError::Internal)?
            .iter_mut()
            .enumerate()
        {
            let original = &props["ContainerDefinitions"][index];
            required_property(original, "Name", id)?;
            required_property(original, "Image", id)?;
            if let Some(environment) = original.get("Environment") {
                container["environment"] = array_map(
                    id,
                    environment,
                    &[("Name", "name"), ("Value", "value")],
                    100,
                )?;
            }
            if let Some(secrets) = original.get("Secrets") {
                container["secrets"] = array_map(
                    id,
                    secrets,
                    &[("Name", "name"), ("ValueFrom", "valueFrom")],
                    100,
                )?;
            }
            if !bridge || original.get("PortMappings").is_some() {
                container["portMappings"] = array_map(
                    id,
                    &original["PortMappings"],
                    &[
                        ("ContainerPort", "containerPort"),
                        ("HostPort", "hostPort"),
                        ("Protocol", "protocol"),
                    ],
                    1,
                )?;
            }
            if let Some(log) = original.get("LogConfiguration") {
                container["logConfiguration"] = object(
                    id,
                    log,
                    &[("LogDriver", "logDriver"), ("Options", "options")],
                )?;
            }
        }
        body["containerDefinitions"] = containers;
    } else if kind == SERVICE {
        required_property(props, "Cluster", id)?;
        required_property(props, "TaskDefinition", id)?;
        if let Some(configuration) = props.get("DeploymentConfiguration") {
            let configuration = object(id, configuration, DEPLOYMENT_CONFIGURATION_FIELDS)?;
            for (property, field) in DEPLOYMENT_CONFIGURATION_FIELDS
                .iter()
                .filter(|(_, field)| *field != "strategy")
            {
                if configuration
                    .get(*field)
                    .is_some_and(|value| !value.is_u64())
                {
                    return Err(CfnError::Validation(format!(
                        "{id} requires an integer for DeploymentConfiguration.{property}"
                    )));
                }
            }
            if configuration
                .get("strategy")
                .is_some_and(|value| !value.is_string())
            {
                return Err(CfnError::Validation(format!(
                    "{id} requires a string for DeploymentConfiguration.Strategy"
                )));
            }
            body["deploymentConfiguration"] = configuration;
        }
        if body
            .get("healthCheckGracePeriodSeconds")
            .is_some_and(|value| !value.is_u64())
        {
            return Err(CfnError::Validation(format!(
                "{id} requires an integer for HealthCheckGracePeriodSeconds"
            )));
        }
        if props
            .get("LaunchType")
            .is_some_and(|launch| launch != EC2 && launch != FARGATE)
        {
            return Err(CfnError::Validation(format!(
                "{id} supports EC2 or FARGATE LaunchType"
            )));
        }
        let maximum = ecs_service_replica_limit(&props["LaunchType"]);
        let desired = match props.get("DesiredCount") {
            None => 1,
            Some(value) => value
                .as_u64()
                .filter(|count| *count <= maximum as u64)
                .ok_or_else(|| {
                    CfnError::Validation(format!("{id} requires desired count 0..{maximum}"))
                })?,
        };
        if props
            .get("SchedulingStrategy")
            .is_some_and(|strategy| strategy != REPLICA)
        {
            return Err(CfnError::Validation(format!(
                "{id} supports REPLICA scheduling"
            )));
        }
        if props["LaunchType"] == EC2 && body.get("capacityProviderStrategy").is_some() {
            return Err(CfnError::Validation(format!(
                "{id} cannot specify an EC2 LaunchType and CapacityProviderStrategy together"
            )));
        }
        body["desiredCount"] = desired.into();
        if props.get("NetworkConfiguration").is_some() || props["LaunchType"] != EC2 {
            let network = object(
                id,
                &props["NetworkConfiguration"],
                &[("AwsvpcConfiguration", "awsvpcConfiguration")],
            )?;
            let awsvpc = object(
                id,
                &network["awsvpcConfiguration"],
                &[
                    ("Subnets", "subnets"),
                    ("SecurityGroups", "securityGroups"),
                    ("AssignPublicIp", "assignPublicIp"),
                ],
            )?;
            if awsvpc["subnets"]
                .as_array()
                .is_none_or(|values| values.len() != 1)
                || awsvpc
                    .get("assignPublicIp")
                    .is_some_and(|value| value != "DISABLED")
            {
                return Err(CfnError::Validation(format!(
                    "{id} requires one private subnet"
                )));
            }
            if props["LaunchType"] == EC2
                && awsvpc.get("securityGroups").is_some_and(|groups| {
                    groups.as_array().is_none_or(|groups| {
                        groups
                            .iter()
                            .any(|group| group.as_str().is_none_or(str::is_empty))
                    })
                })
            {
                return Err(CfnError::Validation(format!(
                    "{id} requires valid SecurityGroups"
                )));
            }
            body["networkConfiguration"] = json!({"awsvpcConfiguration":awsvpc});
        }
        if let Some(groups) = props.get("LoadBalancers") {
            body["loadBalancers"] = array_map(
                id,
                groups,
                &[
                    ("TargetGroupArn", "targetGroupArn"),
                    ("ContainerName", "containerName"),
                    ("ContainerPort", "containerPort"),
                ],
                1,
            )?;
        }
    }
    Ok(body)
}
fn text<'a>(xml: &'a str, key: &str) -> Option<&'a str> {
    xml.split_once(&format!("<{key}>"))?
        .1
        .split_once(&format!("</{key}>"))
        .map(|(value, _)| value)
}

fn bridge_host_port(task: &Value, container_name: &str, container_port: u16) -> Option<u16> {
    task["containers"]
        .as_array()?
        .iter()
        .find(|container| container["name"] == container_name)?["networkBindings"]
        .as_array()?
        .iter()
        .find(|binding| {
            binding["containerPort"] == container_port && binding["protocol"] == "tcp"
        })?["hostPort"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
}

fn task_private_ip(task: &Value) -> Option<&str> {
    task["attachments"]
        .as_array()?
        .iter()
        .flat_map(|attachment| attachment["details"].as_array().into_iter().flatten())
        .find(|detail| detail["name"] == "privateIPv4Address")?["value"]
        .as_str()
}
fn actual(xml: &str, key: &str, id: &str) -> Result<String, CfnError> {
    text(xml, key)
        .map(str::to_owned)
        .ok_or_else(|| CfnError::ResourceFailed(format!("{id} response lacks {key}")))
}
fn query_value(id: &str, props: &Value, key: &str) -> Result<String, CfnError> {
    match props.get(key) {
        Some(Value::String(value)) if !value.is_empty() => Ok(value.clone()),
        Some(Value::Number(value)) => Ok(value.to_string()),
        Some(Value::Bool(value)) => Ok(value.to_string()),
        _ => Err(CfnError::Validation(format!("{id} requires {key}"))),
    }
}
fn elb_fields(
    id: &str,
    kind: &str,
    props: &Value,
    name: &str,
) -> Result<Vec<(String, String)>, CfnError> {
    validate_ecs_alb_property_names(id, kind, props)?;
    let mut fields = Vec::new();
    match kind {
        ALB => {
            if props
                .get("Type")
                .is_some_and(|value| value != "application")
                || props
                    .get("IpAddressType")
                    .is_some_and(|value| value != "ipv4")
            {
                return Err(CfnError::Validation(format!(
                    "{id} supports IPv4 application load balancers"
                )));
            }
            fields.extend([
                ("Name".into(), name.into()),
                ("Type".into(), "application".into()),
            ]);
            // Leave the CreateLoadBalancer default with the owning service.
            // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-elasticloadbalancingv2-loadbalancer.html
            if let Some(value) = props.get("Scheme") {
                let scheme = value
                    .as_str()
                    .filter(|value| matches!(*value, "internal" | "internet-facing"))
                    .ok_or_else(|| {
                        CfnError::Validation(format!("{id} has an invalid ALB scheme"))
                    })?;
                fields.push(("Scheme".into(), scheme.into()));
            }
            for (key, max) in [("Subnets", 2), ("SecurityGroups", 5)] {
                let values = props[key]
                    .as_array()
                    .filter(|values| !values.is_empty() && values.len() <= max)
                    .ok_or_else(|| CfnError::Validation(format!("{id} requires bounded {key}")))?;
                if key == "Subnets" && values.len() != 2 {
                    return Err(CfnError::Validation(format!(
                        "{id} requires two ALB subnets"
                    )));
                }
                for (index, value) in values.iter().enumerate() {
                    let value = value.as_str().ok_or_else(|| {
                        CfnError::Validation(format!("{id} requires string {key}"))
                    })?;
                    fields.push((format!("{key}.member.{}", index + 1), value.into()));
                }
            }
        }
        GROUP => {
            if props["Protocol"] != "HTTP"
                || props
                    .get("TargetType")
                    .is_some_and(|target| !matches!(target.as_str(), Some("ip" | "instance")))
            {
                return Err(CfnError::Validation(format!(
                    "{id} supports HTTP IP or instance target groups"
                )));
            }
            fields.push(("Name".into(), name.into()));
            for key in ["VpcId", "Port", "Protocol"] {
                fields.push((key.into(), query_value(id, props, key)?));
            }
            for key in [
                "TargetType",
                "HealthCheckProtocol",
                "HealthCheckPort",
                "HealthCheckPath",
                "HealthCheckEnabled",
                "HealthCheckIntervalSeconds",
                "HealthCheckTimeoutSeconds",
                "HealthyThresholdCount",
                "UnhealthyThresholdCount",
            ] {
                if props.get(key).is_some() {
                    fields.push((key.into(), query_value(id, props, key)?));
                }
            }
            if let Some(matcher) = props.get("Matcher") {
                ensure_known_properties(id, "Matcher", matcher, &["HttpCode"])?;
                fields.push((
                    "Matcher.HttpCode".into(),
                    required_property(matcher, "HttpCode", id)?,
                ));
            }
            if let Some(attributes) = props.get("TargetGroupAttributes") {
                let values = attributes
                    .as_array()
                    .filter(|values| values.len() == 1)
                    .ok_or_else(|| {
                        CfnError::Validation(format!(
                            "{id} supports one deregistration delay attribute"
                        ))
                    })?;
                ensure_known_properties(
                    id,
                    "TargetGroupAttributes",
                    &values[0],
                    &["Key", "Value"],
                )?;
                if values[0]["Key"] != "deregistration_delay.timeout_seconds"
                    || values[0]["Value"]
                        .as_str()
                        .and_then(|value| value.parse::<u32>().ok())
                        .is_none_or(|delay| delay > 3600)
                {
                    return Err(CfnError::Validation(format!(
                        "{id} requires deregistration delay 0..3600"
                    )));
                }
            }
        }
        LISTENER => {
            use locallycloud_core::integration::alb::ALB_TLS_POLICY;
            match props["Protocol"].as_str() {
                Some("HTTP")
                    if props.get("Certificates").is_none() && props.get("SslPolicy").is_none() => {}
                Some("HTTPS") => {
                    let Some([certificate]) = props["Certificates"].as_array().map(Vec::as_slice)
                    else {
                        return Err(CfnError::Validation(format!(
                            "{id} requires one listener certificate"
                        )));
                    };
                    if props["SslPolicy"] != ALB_TLS_POLICY {
                        return Err(CfnError::Validation(format!(
                            "{id} requires SslPolicy {ALB_TLS_POLICY}"
                        )));
                    }
                    fields.push((
                        "Certificates.member.1.CertificateArn".into(),
                        required_property(certificate, "CertificateArn", id)?,
                    ));
                    fields.push(("SslPolicy".into(), ALB_TLS_POLICY.into()));
                }
                _ => {
                    return Err(CfnError::Validation(format!(
                        "{id} has unsupported listener protocol or settings"
                    )))
                }
            }
            for key in ["LoadBalancerArn", "Protocol", "Port"] {
                fields.push((key.into(), query_value(id, props, key)?));
            }
            let actions = props["DefaultActions"]
                .as_array()
                .filter(|values| values.len() == 1)
                .ok_or_else(|| {
                    CfnError::Validation(format!("{id} requires one forwarding action"))
                })?;
            ensure_known_properties(
                id,
                "DefaultActions",
                &actions[0],
                &["Type", "TargetGroupArn"],
            )?;
            if actions[0]["Type"] != "forward" {
                return Err(CfnError::Validation(format!(
                    "{id} supports forwarding actions"
                )));
            }
            fields.push(("DefaultActions.member.1.Type".into(), "forward".into()));
            fields.push((
                "DefaultActions.member.1.TargetGroupArn".into(),
                required_property(&actions[0], "TargetGroupArn", id)?,
            ));
        }
        _ => return Err(CfnError::Internal),
    }
    Ok(fields)
}
fn capacity_properties(id: &str, kind: &str, props: &Value) -> Result<ClusterCapacity, CfnError> {
    let body = ecs_body(id, kind, props)?;
    if kind == ASSOCIATION && body.get("defaultCapacityProviderStrategy").is_none() {
        return Err(CfnError::Validation(format!(
            "{id} requires DefaultCapacityProviderStrategy"
        )));
    }
    serde_json::from_value(body)
        .map_err(|_| CfnError::Validation(format!("{id} has invalid capacity provider properties")))
}

fn capacity_conflict(id: &str) -> CfnError {
    CfnError::ResourceFailed(format!(
        "ECS capacity configuration for {id} differs from stack state"
    ))
}

impl Provisioner {
    async fn ecs_call(&self, operation: &str, body: Value, id: &str) -> Result<Value, CfnError> {
        self.call_aws_json_11(
            "ecs",
            &format!("AmazonEC2ContainerServiceV20141113.{operation}"),
            body,
            id,
        )
        .await
    }
    async fn describe_ecs_cluster(
        &self,
        cluster: &str,
        id: &str,
    ) -> Result<Option<Value>, CfnError> {
        let mut result = self
            .ecs_call("DescribeClusters", json!({"clusters":[cluster]}), id)
            .await?;
        let clusters = result["clusters"]
            .as_array_mut()
            .ok_or(CfnError::Internal)?;
        Ok(clusters
            .pop()
            .filter(|cluster| cluster["status"] == "ACTIVE"))
    }

    async fn put_ecs_capacity(
        &self,
        cluster: &str,
        capacity: ClusterCapacity,
        id: &str,
    ) -> Result<(), CfnError> {
        let mut body = serde_json::to_value(capacity).map_err(|_| CfnError::Internal)?;
        body["cluster"] = json!(cluster);
        self.ecs_call("PutClusterCapacityProviders", body, id)
            .await?;
        Ok(())
    }

    async fn elb_response(
        &self,
        operation: &str,
        fields: &[(String, String)],
    ) -> Result<(u16, String), CfnError> {
        let mut form = format!("Action={operation}&Version=2015-12-01");
        for (key, value) in fields {
            form.push_str(&format!("&{key}={}", enc(value)));
        }
        let (status, body) = self
            .call(
                "elasticloadbalancing",
                Method::POST,
                "/",
                form_host(),
                Bytes::from(form),
            )
            .await?;
        Ok((
            status,
            String::from_utf8(body.to_vec()).map_err(|_| CfnError::Internal)?,
        ))
    }
    async fn elb_call(
        &self,
        operation: &str,
        fields: &[(String, String)],
        id: &str,
    ) -> Result<String, CfnError> {
        let (status, body) = self.elb_response(operation, fields).await?;
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "ELB {operation} for {id} failed ({status}): {body}"
            )));
        }
        Ok(body)
    }
    async fn wait_ecs_service(
        &self,
        id: &str,
        physical: &str,
        props: &Value,
        desired: u64,
    ) -> Result<(), CfnError> {
        let start = tokio::time::Instant::now();
        let hard_deadline = start + SERVICE_STABILIZE_MAX_DURATION;
        let timeout_error = || {
            let reason = if tokio::time::Instant::now() >= hard_deadline {
                format!(
                    "exceeded the local {}-second stabilization limit",
                    SERVICE_STABILIZE_MAX_DURATION.as_secs()
                )
            } else {
                format!(
                    "did not stabilize after {} seconds without progress",
                    SERVICE_STABILIZE_DEADLINE.as_secs()
                )
            };
            CfnError::ResourceFailed(format!("ECS service {physical} {reason}"))
        };
        let mut deadline = start + SERVICE_STABILIZE_DEADLINE;
        let mut best_distance = u64::MAX;
        loop {
            let value = tokio::time::timeout_at(
                deadline.min(hard_deadline),
                self.ecs_call(
                    "DescribeServices",
                    json!({"cluster":props["Cluster"],"services":[physical]}),
                    id,
                ),
            )
            .await
            .map_err(|_| timeout_error())??;
            let service = value["services"]
                .as_array()
                .and_then(|values| values.first());
            if let Some(running) = service.and_then(|service| service["runningCount"].as_u64()) {
                let distance = running.abs_diff(desired);
                if distance < best_distance {
                    best_distance = distance;
                    deadline = tokio::time::Instant::now() + SERVICE_STABILIZE_DEADLINE;
                }
            }
            let mut ready =
                service.is_some_and(|service| {
                    service["status"] == "ACTIVE"
                        && service["runningCount"] == desired
                        && service["pendingCount"] == 0
                        && !service["deployments"].as_array().into_iter().flatten().any(
                            |deployment| {
                                deployment["status"] == "PRIMARY"
                                    && deployment["rolloutState"] == "IN_PROGRESS"
                            },
                        )
                });
            if ready
                && desired != 0
                && props["LoadBalancers"]
                    .as_array()
                    .is_some_and(|groups| !groups.is_empty())
            {
                ready = tokio::time::timeout_at(
                    deadline.min(hard_deadline),
                    self.ecs_service_targets_healthy(id, physical, props, desired as usize),
                )
                .await
                .map_err(|_| timeout_error())??;
            }
            if tokio::time::Instant::now() >= deadline.min(hard_deadline) {
                return Err(timeout_error());
            }
            if ready {
                return Ok(());
            }
            tokio::time::sleep(SERVICE_POLL_INTERVAL).await;
        }
    }

    async fn ecs_service_targets_healthy(
        &self,
        id: &str,
        physical: &str,
        props: &Value,
        desired: usize,
    ) -> Result<bool, CfnError> {
        let bridge = props["LaunchType"] == EC2 && props.get("NetworkConfiguration").is_none();
        let mut list_request = json!({
            "cluster": props["Cluster"], "serviceName": physical, "maxResults": ECS_TASK_PAGE_SIZE
        });
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let list = self.ecs_call("ListTasks", list_request.clone(), id).await?;
            let arns = list["taskArns"].as_array().ok_or(CfnError::Internal)?;
            if arns.is_empty()
                || arns.len() > ECS_TASK_PAGE_SIZE
                || seen.len() + arns.len() > desired
            {
                return Ok(false);
            }
            for arn in arns {
                if !seen.insert(arn.as_str().ok_or(CfnError::Internal)?.to_owned()) {
                    return Ok(false);
                }
            }
            let tasks = self
                .ecs_call(
                    "DescribeTasks",
                    json!({"cluster":props["Cluster"],"tasks":arns}),
                    id,
                )
                .await?;
            let task_values = tasks["tasks"].as_array().ok_or(CfnError::Internal)?;
            if task_values.len() != arns.len() {
                return Ok(false);
            }
            for task in task_values {
                if task["lastStatus"] != "RUNNING" {
                    return Ok(false);
                }
                for group in props["LoadBalancers"].as_array().into_iter().flatten() {
                    let Some((target, port)) = self
                        .ecs_health_target(id, props, task, group, bridge)
                        .await?
                    else {
                        return Ok(false);
                    };
                    let health = self
                        .elb_call(
                            "DescribeTargetHealth",
                            &[
                                (
                                    "TargetGroupArn".into(),
                                    required_property(group, "TargetGroupArn", id)?,
                                ),
                                ("Targets.member.1.Id".into(), target),
                                ("Targets.member.1.Port".into(), port),
                            ],
                            id,
                        )
                        .await?;
                    if text(&health, "State") != Some("healthy") {
                        return Ok(false);
                    }
                }
            }
            let Some(token) = list["nextToken"].as_str() else {
                return Ok(seen.len() == desired);
            };
            list_request["nextToken"] = json!(token);
        }
    }

    async fn ecs_health_target(
        &self,
        id: &str,
        props: &Value,
        task: &Value,
        group: &Value,
        bridge: bool,
    ) -> Result<Option<(String, String)>, CfnError> {
        let port = query_value(id, group, "ContainerPort")?;
        if !bridge {
            return Ok(task_private_ip(task).map(|ip| (ip.to_owned(), port)));
        }
        let name = required_property(group, "ContainerName", id)?;
        let container_port = port.parse().map_err(|_| CfnError::Internal)?;
        let Some(host_port) = bridge_host_port(task, &name, container_port) else {
            return Ok(None);
        };
        let Some(instance_arn) = task["containerInstanceArn"].as_str() else {
            return Ok(None);
        };
        let instances = self
            .ecs_call(
                "DescribeContainerInstances",
                json!({"cluster":props["Cluster"],"containerInstances":[instance_arn]}),
                id,
            )
            .await?;
        let instance_id = instances["containerInstances"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|instance| instance["containerInstanceArn"] == instance_arn)
            .and_then(|instance| instance["ec2InstanceId"].as_str());
        Ok(instance_id.map(|value| (value.to_owned(), host_port.to_string())))
    }
    pub(super) async fn ecs_alb_resource(
        &self,
        id: &str,
        stack: &str,
        kind: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_ecs_alb_property_names(id, kind, props)?;
        match kind {
            CLUSTER => {
                let name = props
                    .get("ClusterName")
                    .map(|_| required_property(props, "ClusterName", id))
                    .transpose()?
                    .unwrap_or_else(|| resource_name(stack, id, 128));
                if self.describe_ecs_cluster(&name, id).await?.is_some() {
                    return Err(CfnError::ResourceFailed(format!(
                        "ECS cluster {name} already exists"
                    )));
                }
                let mut body = ecs_body(id, kind, props)?;
                body["clusterName"] = json!(name);
                let value = self.ecs_call("CreateCluster", body, id).await?;
                let arn = required_response_string(&value["cluster"], "clusterArn", id)?;
                Ok(ResolvedResource {
                    ref_value: name,
                    attributes: [("Arn".into(), arn)].into(),
                })
            }
            ASSOCIATION => {
                let cluster = required_property(props, "Cluster", id)?;
                let desired = capacity_properties(id, kind, props)?;
                let current = self
                    .describe_ecs_cluster(&cluster, id)
                    .await?
                    .ok_or_else(|| {
                        CfnError::ResourceFailed(format!("ECS cluster {cluster} was not found"))
                    })?;
                let name = required_response_string(&current, "clusterName", id)?;
                let existing: ClusterCapacity =
                    serde_json::from_value(current).map_err(|_| CfnError::Internal)?;
                if existing != ClusterCapacity::default() {
                    return Err(capacity_conflict(id));
                }
                self.put_ecs_capacity(&name, desired, id).await?;
                Ok(ResolvedResource {
                    ref_value: name,
                    attributes: Default::default(),
                })
            }
            DEFINITION => {
                let mut body = ecs_body(id, kind, props)?;
                if body.get("family").is_none() {
                    body["family"] = resource_name(stack, id, 128).into();
                }
                let value = self.ecs_call("RegisterTaskDefinition", body, id).await?;
                let arn =
                    required_response_string(&value["taskDefinition"], "taskDefinitionArn", id)?;
                Ok(ResolvedResource {
                    ref_value: arn.clone(),
                    attributes: [("TaskDefinitionArn".into(), arn)].into(),
                })
            }
            SERVICE => {
                let mut body = ecs_body(id, kind, props)?;
                if body.get("serviceName").is_none() {
                    body["serviceName"] = resource_name(stack, id, 128).into();
                }
                let value = self.ecs_call("CreateService", body, id).await?;
                let arn = required_response_string(&value["service"], "serviceArn", id)?;
                let name = required_response_string(&value["service"], "serviceName", id)?;
                let desired = props
                    .get("DesiredCount")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                if let Err(error) = self.wait_ecs_service(id, &arn, props, desired).await {
                    return Err(match self.delete_ecs_alb(SERVICE, &arn, props).await {
                        Ok(()) => error,
                        Err(cleanup) => CfnError::ResourceFailed(format!(
                            "{error}; ECS service cleanup failed: {cleanup}"
                        )),
                    });
                }
                Ok(ResolvedResource {
                    ref_value: arn,
                    attributes: [("Name".into(), name)].into(),
                })
            }
            ALB | GROUP | LISTENER => {
                let name = props
                    .get("Name")
                    .map(|_| required_property(props, "Name", id))
                    .transpose()?
                    .unwrap_or_else(|| resource_name(stack, id, 32));
                let fields = elb_fields(id, kind, props, &name)?;
                if kind != LISTENER {
                    let (operation, code) = if kind == ALB {
                        ("DescribeLoadBalancers", "LoadBalancerNotFound")
                    } else {
                        ("DescribeTargetGroups", "TargetGroupNotFound")
                    };
                    let (status, body) = self
                        .elb_response(operation, &[("Names.member.1".into(), name.clone())])
                        .await?;
                    if (200..300).contains(&status) {
                        return Err(CfnError::ResourceFailed(format!(
                            "{kind} {name} already exists"
                        )));
                    }
                    if text(&body, "Code") != Some(code) {
                        return Err(CfnError::ResourceFailed(format!(
                            "{operation} ownership check failed ({status}): {body}"
                        )));
                    }
                }
                let (operation, key) = match kind {
                    ALB => ("CreateLoadBalancer", "LoadBalancerArn"),
                    GROUP => ("CreateTargetGroup", "TargetGroupArn"),
                    _ => ("CreateListener", "ListenerArn"),
                };
                let xml = self.elb_call(operation, &fields, id).await?;
                let arn = actual(&xml, key, id)?;
                let result = async {
                    let mut attributes = std::collections::BTreeMap::new();
                    if kind == ALB {
                        attributes.insert("DNSName".into(), actual(&xml, "DNSName", id)?);
                        attributes.insert(
                            "LoadBalancerName".into(),
                            actual(&xml, "LoadBalancerName", id)?,
                        );
                        attributes.insert(
                            "LoadBalancerFullName".into(),
                            arn.split_once("loadbalancer/")
                                .ok_or(CfnError::Internal)?
                                .1
                                .into(),
                        );
                    }
                    if kind == GROUP {
                        if let Some(values) =
                            props.get("TargetGroupAttributes").and_then(Value::as_array)
                        {
                            self.elb_call(
                                "ModifyTargetGroupAttributes",
                                &[
                                    ("TargetGroupArn".into(), arn.clone()),
                                    (
                                        "Attributes.member.1.Key".into(),
                                        required_property(&values[0], "Key", id)?,
                                    ),
                                    (
                                        "Attributes.member.1.Value".into(),
                                        required_property(&values[0], "Value", id)?,
                                    ),
                                ],
                                id,
                            )
                            .await?;
                        }
                        attributes.insert(
                            "TargetGroupFullName".into(),
                            arn.split_once("targetgroup/")
                                .ok_or(CfnError::Internal)?
                                .1
                                .into(),
                        );
                        attributes.insert(
                            "TargetGroupName".into(),
                            actual(&xml, "TargetGroupName", id)?,
                        );
                    }
                    Ok(ResolvedResource {
                        ref_value: arn.clone(),
                        attributes,
                    })
                }
                .await;
                if let Err(error) = result {
                    return Err(match self.delete_ecs_alb(kind, &arn, props).await {
                        Ok(()) => error,
                        Err(cleanup) => {
                            CfnError::ResourceFailed(format!("{error}; cleanup failed: {cleanup}"))
                        }
                    });
                }
                result
            }
            _ => Err(CfnError::Internal),
        }
    }
    pub(super) async fn update_ecs_alb(
        &self,
        id: &str,
        kind: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate_ecs_alb_property_names(id, kind, props)?;
        if matches!(kind, CLUSTER | ASSOCIATION) {
            if kind == CLUSTER && previous.get("ClusterName") != props.get("ClusterName") {
                return Err(CfnError::ResourceFailed(format!(
                    "{kind} {id} replacement is not supported"
                )));
            }
            let scope = if kind == ASSOCIATION {
                required_property(props, "Cluster", id)?
            } else {
                current.ref_value.clone()
            };
            let next_capacity = capacity_properties(id, kind, props)?;
            let previous_capacity = capacity_properties(id, kind, previous)?;
            let actual = self
                .describe_ecs_cluster(&scope, id)
                .await?
                .ok_or_else(|| {
                    CfnError::ResourceFailed(format!("ECS cluster {scope} was not found"))
                })?;
            if actual["clusterName"] != current.ref_value {
                return Err(capacity_conflict(id));
            }
            let actual: ClusterCapacity =
                serde_json::from_value(actual).map_err(|_| CfnError::Internal)?;
            if actual == next_capacity {
                return Ok(current.clone());
            }
            if actual != previous_capacity {
                return Err(capacity_conflict(id));
            }
            self.put_ecs_capacity(&scope, next_capacity, id).await?;
            return Ok(current.clone());
        }
        if kind != SERVICE {
            return Err(CfnError::ResourceFailed(format!(
                "{kind} {id} replacement is not supported"
            )));
        }
        // The native UpdateService path cannot change between EC2 and Fargate.
        if (previous["LaunchType"] == EC2) != (props["LaunchType"] == EC2) {
            return Err(CfnError::Validation(format!(
                "{id} cannot change a service's EC2 launch type in place"
            )));
        }
        let mut before = previous.clone();
        let mut after = props.clone();
        for field in [
            "TaskDefinition",
            "DesiredCount",
            "CapacityProviderStrategy",
            "DeploymentConfiguration",
            "HealthCheckGracePeriodSeconds",
            "LaunchType",
            "SchedulingStrategy",
        ] {
            before
                .as_object_mut()
                .ok_or(CfnError::Internal)?
                .remove(field);
            after
                .as_object_mut()
                .ok_or(CfnError::Internal)?
                .remove(field);
        }
        if before != after {
            return Err(CfnError::ResourceFailed(format!(
                "{id} supports in-place updates for TaskDefinition, DesiredCount, CapacityProviderStrategy, DeploymentConfiguration and HealthCheckGracePeriodSeconds"
            )));
        }
        let body = ecs_body(id, kind, props)?;
        if previous.get("CapacityProviderStrategy").is_none()
            && previous.get("LaunchType").is_none()
            && props
                .get("CapacityProviderStrategy")
                .is_some_and(|strategy| strategy.as_array().is_some_and(|items| !items.is_empty()))
        {
            return Err(CfnError::ResourceFailed(format!(
                "{id} cannot change a strategy inherited at service creation"
            )));
        }
        if previous.get("LaunchType").is_some()
            && props.get("LaunchType").is_none()
            && body.get("capacityProviderStrategy").is_none()
        {
            return Err(CfnError::Validation(format!(
                "{id} requires an explicit CapacityProviderStrategy to remove LaunchType"
            )));
        }
        let mut requested_strategy = body.get("capacityProviderStrategy").cloned().or_else(|| {
            (props.get("LaunchType") != previous.get("LaunchType")
                && props.get("LaunchType").is_some())
            .then(|| json!([]))
        });
        if props.get("LaunchType").is_some()
            && requested_strategy
                .as_ref()
                .and_then(Value::as_array)
                .is_some_and(|items| !items.is_empty())
        {
            return Err(CfnError::Validation(format!(
                "{id} cannot specify LaunchType with a capacity provider strategy"
            )));
        }
        let actual = self
            .ecs_call(
                "DescribeServices",
                json!({"cluster":body["cluster"],"services":[current.ref_value]}),
                id,
            )
            .await?;
        let service = actual["services"]
            .as_array()
            .and_then(|services| services.first())
            .ok_or(CfnError::Internal)?;
        if (props["LaunchType"] == EC2) != (service["launchType"] == EC2) {
            return Err(CfnError::ResourceFailed(format!(
                "{id} service launch type differs from the template"
            )));
        }
        let maximum = ecs_service_replica_limit(&props["LaunchType"]);
        let previous_count = service["desiredCount"]
            .as_u64()
            .filter(|count| *count <= maximum as u64)
            .ok_or(CfnError::Internal)?;
        let actual_strategy = service
            .get("capacityProviderStrategy")
            .cloned()
            .unwrap_or_else(|| json!([]));
        if requested_strategy
            .as_ref()
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
            && actual_strategy
                .as_array()
                .is_some_and(|items| !items.is_empty())
            && props.get("LaunchType").is_none()
        {
            let cluster_name = required_property(props, "Cluster", id)?;
            let cluster = self
                .describe_ecs_cluster(&cluster_name, id)
                .await?
                .ok_or_else(|| {
                    CfnError::ResourceFailed(format!("ECS cluster {cluster_name} was not found"))
                })?;
            let default = &cluster["defaultCapacityProviderStrategy"];
            if default.as_array().is_none_or(Vec::is_empty) {
                return Err(CfnError::Validation(format!(
                    "{id} requires a cluster default capacity provider strategy or FARGATE LaunchType"
                )));
            }
            requested_strategy = Some(default.clone());
        }
        let desired = props
            .get("DesiredCount")
            .and_then(Value::as_u64)
            .unwrap_or(previous_count);
        let mut update =
            json!({"cluster":body["cluster"],"service":current.ref_value,"desiredCount":desired});
        let mut rollback = json!({"cluster":body["cluster"],"service":current.ref_value,"desiredCount":previous_count});
        let definition_changed = previous.get("TaskDefinition") != props.get("TaskDefinition");
        if definition_changed {
            update["taskDefinition"] = required_property(props, "TaskDefinition", id)?.into();
            rollback["taskDefinition"] =
                required_response_string(service, "taskDefinition", id)?.into();
        }
        if previous.get("DeploymentConfiguration") != props.get("DeploymentConfiguration") {
            let mut configuration = match body.get("deploymentConfiguration") {
                Some(configuration) => configuration.as_object().ok_or(CfnError::Internal)?.clone(),
                None => serde_json::Map::new(),
            };
            configuration
                .entry("minimumHealthyPercent")
                .or_insert_with(|| DEFAULT_MINIMUM_HEALTHY_PERCENT.into());
            configuration
                .entry("maximumPercent")
                .or_insert_with(|| DEFAULT_MAXIMUM_DEPLOYMENT_PERCENT.into());
            update["deploymentConfiguration"] = Value::Object(configuration);
            rollback["deploymentConfiguration"] = service
                .get("deploymentConfiguration")
                .filter(|value| value.is_object())
                .ok_or(CfnError::Internal)?
                .clone();
        }
        if previous.get("HealthCheckGracePeriodSeconds")
            != props.get("HealthCheckGracePeriodSeconds")
        {
            update["healthCheckGracePeriodSeconds"] = body
                .get("healthCheckGracePeriodSeconds")
                .cloned()
                .unwrap_or_else(|| DEFAULT_HEALTH_CHECK_GRACE_PERIOD_SECONDS.into());
            rollback["healthCheckGracePeriodSeconds"] = service
                .get("healthCheckGracePeriodSeconds")
                .filter(|value| value.is_u64())
                .ok_or(CfnError::Internal)?
                .clone();
        }
        if let Some(strategy) = requested_strategy {
            update["capacityProviderStrategy"] = strategy;
            if actual_strategy.as_array().is_some_and(Vec::is_empty)
                && update["capacityProviderStrategy"]
                    .as_array()
                    .is_some_and(|items| !items.is_empty())
            {
                update["forceNewDeployment"] = json!(true);
            }
            rollback["capacityProviderStrategy"] = actual_strategy;
            if update["forceNewDeployment"] == true
                || (update["capacityProviderStrategy"]
                    .as_array()
                    .is_some_and(Vec::is_empty)
                    && rollback["capacityProviderStrategy"]
                        .as_array()
                        .is_some_and(|items| !items.is_empty()))
            {
                rollback["forceNewDeployment"] = json!(true);
            }
        }
        let result = async {
            self.ecs_call("UpdateService", update, id).await?;
            self.wait_ecs_service(id, &current.ref_value, props, desired)
                .await
        }
        .await;
        if let Err(error) = result {
            let wait_for_rollback = definition_changed
                || rollback["forceNewDeployment"] == true
                || previous["LaunchType"] == EC2;
            let restored = async {
                self.ecs_call("UpdateService", rollback, id).await?;
                if wait_for_rollback {
                    self.wait_ecs_service(id, &current.ref_value, previous, previous_count)
                        .await?;
                }
                Ok::<(), CfnError>(())
            }
            .await;
            return Err(match restored {
                Ok(()) => error,
                Err(cleanup) => CfnError::ResourceFailed(format!(
                    "{error}; ECS update rollback failed: {cleanup}"
                )),
            });
        }
        Ok(current.clone())
    }
    pub(super) async fn delete_ecs_alb(
        &self,
        kind: &str,
        physical: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        match kind {
            CLUSTER => {
                if self
                    .describe_ecs_cluster(physical, physical)
                    .await?
                    .is_none()
                {
                    return Ok(());
                }
                self.ecs_call("DeleteCluster", json!({"cluster":physical}), physical)
                    .await?;
            }
            ASSOCIATION => {
                let Some(actual) = self.describe_ecs_cluster(physical, physical).await? else {
                    return Ok(());
                };
                let actual: ClusterCapacity =
                    serde_json::from_value(actual).map_err(|_| CfnError::Internal)?;
                if actual == ClusterCapacity::default() {
                    return Ok(());
                }
                if actual != capacity_properties(physical, kind, props)? {
                    return Err(capacity_conflict(physical));
                }
                self.put_ecs_capacity(physical, ClusterCapacity::default(), physical)
                    .await?;
            }
            DEFINITION => {
                self.ecs_call(
                    "DeregisterTaskDefinition",
                    json!({"taskDefinition":physical}),
                    physical,
                )
                .await?;
            }
            SERVICE => {
                let cluster = required_property(props, "Cluster", physical)?;
                let before = self
                    .ecs_call(
                        "DescribeServices",
                        json!({"cluster":cluster,"services":[physical]}),
                        physical,
                    )
                    .await?;
                if before["services"]
                    .as_array()
                    .is_none_or(|services| services.is_empty())
                {
                    return Ok(());
                }
                self.ecs_call(
                    "DeleteService",
                    json!({"cluster":cluster,"service":physical,"force":true}),
                    physical,
                )
                .await?;
                let deadline = tokio::time::Instant::now() + SERVICE_CLEANUP_DEADLINE;
                loop {
                    let value = self
                        .ecs_call(
                            "DescribeServices",
                            json!({"cluster":cluster,"services":[physical]}),
                            physical,
                        )
                        .await?;
                    if value["services"].as_array().is_some_and(|services| {
                        services.is_empty()
                            || services
                                .iter()
                                .all(|service| service["status"] == "INACTIVE")
                    }) {
                        break;
                    }
                    if tokio::time::Instant::now() >= deadline {
                        return Err(CfnError::ResourceFailed(format!(
                            "ECS service {physical} cleanup timed out"
                        )));
                    }
                    tokio::time::sleep(SERVICE_POLL_INTERVAL).await;
                }
            }
            ALB | GROUP | LISTENER => {
                let (action, key, missing) = match kind {
                    ALB => (
                        "DeleteLoadBalancer",
                        "LoadBalancerArn",
                        "LoadBalancerNotFound",
                    ),
                    GROUP => ("DeleteTargetGroup", "TargetGroupArn", "TargetGroupNotFound"),
                    _ => ("DeleteListener", "ListenerArn", "ListenerNotFound"),
                };
                let (status, body) = self
                    .elb_response(action, &[(key.into(), physical.into())])
                    .await?;
                if !(200..300).contains(&status) && text(&body, "Code") != Some(missing) {
                    return Err(CfnError::ResourceFailed(format!(
                        "{action} failed ({status}): {body}"
                    )));
                }
            }
            _ => return Err(CfnError::Internal),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use locallycloud_ecs::TaskStartError;
    use std::sync::Arc;
    struct Runtime;
    #[async_trait]
    impl locallycloud_ecs::TaskRuntime for Runtime {
        async fn preflight(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &[String],
            _: &[String],
        ) -> Result<(), String> {
            Ok(())
        }
        async fn start(
            &self,
            _: &locallycloud_ecs::TaskLaunch,
        ) -> Result<locallycloud_ecs::TaskNetworkInfo, TaskStartError> {
            Err(TaskStartError::ImagePull)
        }
        async fn stop(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
        async fn running(&self, _: &str) -> bool {
            false
        }
    }
    fn definition() -> Value {
        json!({"Family":"web","Cpu":"256","Memory":"512","NetworkMode":"awsvpc","RequiresCompatibilities":["FARGATE"],"ContainerDefinitions":[{"Name":"app","Image":"example.com/web:1","PortMappings":[{"ContainerPort":8080,"Protocol":"tcp"}]}]})
    }

    #[test]
    fn task_definition_translates_readonly_root_filesystem() {
        let mut props = definition();
        for readonly in [true, false] {
            props["ContainerDefinitions"][0]["ReadonlyRootFilesystem"] = readonly.into();
            props["ContainerDefinitions"][0]["User"] = "postgres".into();
            let body = ecs_body("Task", DEFINITION, &props).unwrap();
            assert_eq!(
                body["containerDefinitions"][0]["readonlyRootFilesystem"],
                readonly
            );
            assert_eq!(body["containerDefinitions"][0]["user"], "postgres");
        }
    }

    #[tokio::test]
    async fn native_task_definition_preserves_runtime_platform() {
        // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-ecs-taskdefinition-runtimeplatform.html
        let registry = ServiceRegistry::with_known_services();
        locallycloud_ecs::register_with_runtime(&registry, None);
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "111111111111".into(),
        );
        let mut props = definition();
        props["RuntimePlatform"] =
            json!({"CpuArchitecture":"ARM64","OperatingSystemFamily":"LINUX"});
        let definition = provisioner
            .ecs_alb_resource("Task", "stack", DEFINITION, &props)
            .await
            .unwrap();
        let response = provisioner
            .ecs_call(
                "DescribeTaskDefinition",
                json!({"taskDefinition":definition.ref_value}),
                "Task",
            )
            .await
            .unwrap();
        assert_eq!(
            response["taskDefinition"]["runtimePlatform"],
            json!({"cpuArchitecture":"ARM64","operatingSystemFamily":"LINUX"})
        );

        props["RuntimePlatform"]["CpuArch"] = "X86_64".into();
        assert!(ecs_body("Task", DEFINITION, &props).is_err());
    }

    #[test]
    fn task_definition_translates_secret_references() {
        let mut props = definition();
        props["ContainerDefinitions"][0]["Secrets"] = json!([{"Name":"PASSWORD","ValueFrom":"arn:aws:ssm:us-east-1:111111111111:parameter/app/password"}]);
        let body = ecs_body("Task", DEFINITION, &props).unwrap();
        assert_eq!(
            body["containerDefinitions"][0]["secrets"],
            json!([{"name":"PASSWORD","valueFrom":"arn:aws:ssm:us-east-1:111111111111:parameter/app/password"}])
        );
    }

    #[test]
    fn ec2_replica_mapping_preserves_fixed_and_dynamic_port_requests() {
        let definition = json!({
            "NetworkMode": "awsvpc", "RequiresCompatibilities": ["EC2"],
            "ContainerDefinitions": [{
                "Name": "app", "Image": "example.com/web:1", "Cpu": 256,
                "DockerLabels": {"traefik.enable": "true"},
                "MemoryReservation": 128, "Memory": 512,
                "PortMappings": [{"ContainerPort": 8080, "HostPort": 8080}]
            }]
        });
        let body = ecs_body("Task", DEFINITION, &definition).unwrap();
        assert!(body.get("cpu").is_none() && body.get("memory").is_none());
        assert_eq!(body["containerDefinitions"][0]["memoryReservation"], 128);
        assert_eq!(
            body["containerDefinitions"][0]["dockerLabels"],
            json!({"traefik.enable": "true"})
        );
        assert_eq!(
            body["containerDefinitions"][0]["portMappings"][0]["hostPort"],
            8080
        );
        let mut bridge = definition.clone();
        bridge["NetworkMode"] = "bridge".into();
        bridge["ContainerDefinitions"][0]["PortMappings"][0]["HostPort"] = 0.into();
        let body = ecs_body("Task", DEFINITION, &bridge).unwrap();
        assert_eq!(body["networkMode"], "bridge");
        assert_eq!(
            body["containerDefinitions"][0]["portMappings"][0]["hostPort"],
            0
        );
        bridge["RequiresCompatibilities"] = json!(["FARGATE"]);
        assert!(ecs_body("Task", DEFINITION, &bridge).is_err());

        let mut props = json!({
            "Cluster": "web", "TaskDefinition": "web:1", "LaunchType": "EC2",
            "SchedulingStrategy": "REPLICA", "DesiredCount": 4,
            "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-test"], "SecurityGroups": ["sg-test"]}}
        });
        let body = ecs_body("Service", SERVICE, &props).unwrap();
        assert_eq!(body["launchType"], "EC2");
        assert_eq!(body["schedulingStrategy"], "REPLICA");
        assert_eq!(body["desiredCount"], 4);
        let mut scaled = props.clone();
        scaled["DesiredCount"] = MAX_EC2_SERVICE_REPLICAS.into();
        assert!(ecs_body("Service", SERVICE, &scaled).is_ok());
        scaled["DesiredCount"] = (MAX_EC2_SERVICE_REPLICAS + 1).into();
        assert!(ecs_body("Service", SERVICE, &scaled).is_err());
        scaled["LaunchType"] = "FARGATE".into();
        scaled["DesiredCount"] = MAX_LOCAL_FARGATE_SERVICE_REPLICAS.into();
        assert!(ecs_body("Service", SERVICE, &scaled).is_ok());
        scaled["DesiredCount"] = (MAX_LOCAL_FARGATE_SERVICE_REPLICAS + 1).into();
        assert!(ecs_body("Service", SERVICE, &scaled).is_err());
        let mut default_groups = props.clone();
        let awsvpc = &mut default_groups["NetworkConfiguration"]["AwsvpcConfiguration"];
        awsvpc["SecurityGroups"] = json!([]);
        let body = ecs_body("Service", SERVICE, &default_groups).unwrap();
        assert_eq!(
            body["networkConfiguration"]["awsvpcConfiguration"]["securityGroups"],
            json!([])
        );
        default_groups["NetworkConfiguration"]["AwsvpcConfiguration"]
            .as_object_mut()
            .unwrap()
            .remove("SecurityGroups");
        let body = ecs_body("Service", SERVICE, &default_groups).unwrap();
        assert!(body["networkConfiguration"]["awsvpcConfiguration"]
            .get("securityGroups")
            .is_none());
        let mut bridge_service = props.clone();
        bridge_service
            .as_object_mut()
            .unwrap()
            .remove("NetworkConfiguration");
        let bridge_body = ecs_body("Service", SERVICE, &bridge_service).unwrap();
        assert!(bridge_body.get("networkConfiguration").is_none());
        bridge_service["LaunchType"] = "FARGATE".into();
        assert!(ecs_body("Service", SERVICE, &bridge_service).is_err());
        props["CapacityProviderStrategy"] = json!([{ "CapacityProvider": "FARGATE", "Weight": 1 }]);
        assert!(ecs_body("Service", SERVICE, &props).is_err());
        props
            .as_object_mut()
            .unwrap()
            .remove("CapacityProviderStrategy");
        props["SchedulingStrategy"] = "DAEMON".into();
        assert!(ecs_body("Service", SERVICE, &props).is_err());
    }

    #[test]
    fn bridge_target_uses_the_named_containers_assigned_tcp_host_port() {
        // https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_PortMapping.html
        let task = json!({"containers":[
            {"name":"sidecar","networkBindings":[{"containerPort":8080,"hostPort":32768,"protocol":"tcp"}]},
            {"name":"app","networkBindings":[
                {"containerPort":8080,"hostPort":32769,"protocol":"udp"},
                {"containerPort":8080,"hostPort":32770,"protocol":"tcp"},
                {"containerPort":9090,"hostPort":0,"protocol":"tcp"}
            ]}
        ]});
        assert_eq!(bridge_host_port(&task, "app", 8080), Some(32770));
        assert_eq!(bridge_host_port(&task, "app", 9090), None);
        assert_eq!(bridge_host_port(&task, "missing", 8080), None);
        let fields = elb_fields(
            "Target",
            GROUP,
            &json!({"VpcId":"vpc-test","Port":8080,"Protocol":"HTTP","TargetType":"instance"}),
            "web",
        )
        .unwrap();
        assert!(fields
            .iter()
            .any(|(key, value)| key == "TargetType" && value == "instance"));
        let default_target = json!({"VpcId":"vpc-test","Port":8080,"Protocol":"HTTP"});
        assert!(elb_fields("Target", GROUP, &default_target, "web")
            .unwrap()
            .iter()
            .all(|(key, _)| key != "TargetType"));
    }

    #[tokio::test]
    async fn bridge_service_checks_instance_target_health_across_task_pages() {
        use locallycloud_core::handler::NativeHandler;
        use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Default)]
        struct HealthProbe(AtomicUsize);

        #[async_trait]
        impl NativeHandler for HealthProbe {
            async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
                use axum::response::IntoResponse;

                let Some(target) = request.headers.get("x-amz-target") else {
                    let form = String::from_utf8_lossy(&request.body);
                    assert!(form.contains("Action=DescribeTargetHealth"));
                    assert!(form.contains("Targets.member.1.Id=i-test"));
                    assert!(form.contains("Targets.member.1.Port=32770"));
                    self.0.fetch_add(1, Ordering::Relaxed);
                    return "<State>healthy</State>".into_response();
                };
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let (_, operation) = target.to_str().unwrap().split_once('.').unwrap();
                let payload = match operation {
                    "DescribeServices" => {
                        json!({"services":[{
                            "status":"ACTIVE","runningCount":ECS_TASK_PAGE_SIZE + 1,"pendingCount":0
                        }]})
                    }
                    "ListTasks" => {
                        assert_eq!(body["maxResults"], ECS_TASK_PAGE_SIZE);
                        match body["nextToken"].as_str() {
                            None => json!({
                                "taskArns":(0..ECS_TASK_PAGE_SIZE)
                                    .map(|index| format!("task-{index}")).collect::<Vec<_>>(),
                                "nextToken":"second-page"
                            }),
                            Some("second-page") => json!({"taskArns":["task-overflow"]}),
                            other => panic!("unexpected page token {other:?}"),
                        }
                    }
                    "DescribeTasks" => {
                        let arns = body["tasks"].as_array().unwrap();
                        if arns[0] == "task-overflow" {
                            assert_eq!(arns.len(), 1);
                        } else {
                            assert_eq!(arns.len(), ECS_TASK_PAGE_SIZE);
                        }
                        json!({"tasks": arns.iter().map(|_| json!({
                            "lastStatus":"RUNNING",
                            "containerInstanceArn":"container-instance-test",
                            "containers":[{"name":"web","networkBindings":[{
                                "containerPort":8080,"hostPort":32770,"protocol":"tcp"
                            }]}]
                        })).collect::<Vec<_>>()})
                    }
                    "DescribeContainerInstances" => {
                        assert_eq!(body["cluster"], "test");
                        assert_eq!(
                            body["containerInstances"],
                            json!(["container-instance-test"])
                        );
                        json!({"containerInstances":[{
                            "containerInstanceArn":"container-instance-test","ec2InstanceId":"i-test"
                        }]})
                    }
                    other => panic!("unexpected ECS operation {other}"),
                };
                axum::Json(payload).into_response()
            }
        }

        let registry = ServiceRegistry::with_known_services();
        let probe = Arc::new(HealthProbe::default());
        for (service, protocol) in [
            ("ecs", AwsProtocol::Json11),
            ("elasticloadbalancing", AwsProtocol::Query),
        ] {
            registry.register_native(
                ServiceName::new(service),
                ServiceMetadata::new(protocol, None),
                probe.clone(),
            );
        }
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "111111111111".into(),
        );
        let props = json!({
            "Cluster":"test", "LaunchType":"EC2",
            "LoadBalancers":[{"TargetGroupArn":"target-test","ContainerName":"web","ContainerPort":8080}]
        });
        provisioner
            .wait_ecs_service(
                "Service",
                "service-test",
                &props,
                (ECS_TASK_PAGE_SIZE + 1) as u64,
            )
            .await
            .unwrap();
        assert_eq!(probe.0.load(Ordering::Relaxed), ECS_TASK_PAGE_SIZE + 1);
    }

    #[tokio::test]
    async fn ec2_service_update_rolls_back_to_more_than_two_replicas() {
        use locallycloud_core::handler::NativeHandler;
        use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
        use std::sync::Mutex;

        struct ScalingProbe {
            updates: Mutex<Vec<u64>>,
        }

        #[async_trait]
        impl NativeHandler for ScalingProbe {
            async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
                use axum::response::IntoResponse;

                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let target = request.headers["x-amz-target"].to_str().unwrap();
                let (_, operation) = target.split_once('.').unwrap();
                let mut updates = self.updates.lock().unwrap();
                match operation {
                    "DescribeServices" => {
                        let desired = updates.last().copied().unwrap_or(4);
                        if desired == 0 {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                axum::Json(json!({"message":"injected stabilization failure"})),
                            )
                                .into_response();
                        }
                        axum::Json(json!({"services":[{
                            "status":"ACTIVE","launchType":"EC2","desiredCount":desired,
                            "runningCount":desired,"pendingCount":0
                        }]}))
                        .into_response()
                    }
                    "UpdateService" => {
                        updates.push(body["desiredCount"].as_u64().unwrap());
                        axum::Json(json!({})).into_response()
                    }
                    other => panic!("unexpected ECS operation {other}"),
                }
            }
        }

        let registry = ServiceRegistry::with_known_services();
        let probe = Arc::new(ScalingProbe {
            updates: Mutex::new(Vec::new()),
        });
        registry.register_native(
            ServiceName::new("ecs"),
            ServiceMetadata::new(AwsProtocol::Json11, None),
            probe.clone(),
        );
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "111111111111".into(),
        );
        let current = ResolvedResource {
            ref_value: "replica".into(),
            attributes: Default::default(),
        };
        let props = json!({
            "Cluster":"test","LaunchType":"EC2","TaskDefinition":"web:1","DesiredCount":4,
            "NetworkConfiguration":{"AwsvpcConfiguration":{
                "Subnets":["subnet-test"],"SecurityGroups":["sg-test"]
            }}
        });
        let mut scaled = props.clone();
        scaled["DesiredCount"] = 0.into();
        let error = provisioner
            .update_ecs_alb("Service", SERVICE, &current, &props, &scaled)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("injected stabilization failure"));
        assert_eq!(*probe.updates.lock().unwrap(), [0, 4]);

        scaled["DesiredCount"] = 3.into();
        provisioner
            .update_ecs_alb("Service", SERVICE, &current, &props, &scaled)
            .await
            .unwrap();
        assert_eq!(*probe.updates.lock().unwrap(), [0, 4, 3]);
    }

    #[tokio::test]
    async fn ec2_launch_type_change_fails_before_updating_a_service() {
        // LaunchType is a CloudFormation service property, but the native ECS
        // UpdateService path cannot convert between EC2 and Fargate.
        let provisioner = Provisioner::new(
            std::sync::Weak::new(),
            "us-east-1".into(),
            "111111111111".into(),
        );
        let current = ResolvedResource {
            ref_value: "web".into(),
            attributes: Default::default(),
        };
        let ec2 = json!({"LaunchType": "EC2"});
        let fargate = json!({"LaunchType": "FARGATE"});
        for (previous, next) in [(&ec2, &fargate), (&fargate, &ec2)] {
            let result = provisioner
                .update_ecs_alb("Service", SERVICE, &current, previous, next)
                .await;
            assert!(
                matches!(result, Err(CfnError::Validation(message)) if message.contains("EC2 launch type"))
            );
        }
    }

    #[tokio::test]
    async fn native_ecs_control_lifecycle_and_failed_scale_compensates_desired_state() {
        let registry = ServiceRegistry::with_known_services();
        locallycloud_ecs::register_with_runtime(&registry, Some(Arc::new(Runtime)));
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "111111111111".into(),
        );
        let cluster = provisioner
            .ecs_alb_resource("Cluster", "stack", CLUSTER, &json!({"ClusterName":"web"}))
            .await
            .unwrap();
        assert_eq!(cluster.ref_value, "web");
        assert_eq!(
            cluster.attributes["Arn"],
            "arn:aws:ecs:us-east-1:111111111111:cluster/web"
        );
        assert!(provisioner
            .ecs_alb_resource("Other", "other", CLUSTER, &json!({"ClusterName":"web"}))
            .await
            .is_err());
        let definition_properties = definition();
        let definition = provisioner
            .ecs_alb_resource("Task", "stack", DEFINITION, &definition_properties)
            .await
            .unwrap();
        let props = json!({
            "ServiceName":"web","Cluster":cluster.ref_value,"TaskDefinition":definition.ref_value,
            "LaunchType":"FARGATE","DesiredCount":0,
            "NetworkConfiguration":{"AwsvpcConfiguration":{"Subnets":["subnet-test"]}},
            "DeploymentConfiguration":{"MinimumHealthyPercent":50,"MaximumPercent":150,"Strategy":"ROLLING"},
            "HealthCheckGracePeriodSeconds":90
        });
        let service = provisioner
            .ecs_alb_resource("Service", "stack", SERVICE, &props)
            .await
            .unwrap();
        assert!(service.ref_value.ends_with("service/web/web"));
        let describe = || {
            provisioner.ecs_call(
                "DescribeServices",
                json!({"cluster":"web","services":[service.ref_value]}),
                "service",
            )
        };
        let actual = describe().await.unwrap();
        assert_eq!(
            actual["services"][0]["deploymentConfiguration"],
            json!({"minimumHealthyPercent":50,"maximumPercent":150})
        );
        assert_eq!(actual["services"][0]["healthCheckGracePeriodSeconds"], 90);

        let mut reset = props.clone();
        reset
            .as_object_mut()
            .unwrap()
            .remove("HealthCheckGracePeriodSeconds");
        reset["DeploymentConfiguration"] = json!({"MaximumPercent": 180});
        provisioner
            .update_ecs_alb("Service", SERVICE, &service, &props, &reset)
            .await
            .unwrap();
        let actual = describe().await.unwrap();
        assert_eq!(
            actual["services"][0]["deploymentConfiguration"],
            json!({"minimumHealthyPercent":100,"maximumPercent":180})
        );
        assert_eq!(actual["services"][0]["healthCheckGracePeriodSeconds"], 0);

        let mut unsupported = reset.clone();
        unsupported["DeploymentConfiguration"]["Alarms"] = json!({
            "AlarmNames": ["Alarm"],
            "Enable": true,
            "Rollback": true
        });
        let error = provisioner
            .update_ecs_alb("Service", SERVICE, &service, &reset, &unsupported)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("unsupported property Alarms"));
        assert_eq!(describe().await.unwrap(), actual);

        let actual = provisioner
            .ecs_call(
                "UpdateService",
                json!({
                    "cluster":"web","service":service.ref_value,
                    "deploymentConfiguration":{"minimumHealthyPercent":40,"maximumPercent":160},
                    "healthCheckGracePeriodSeconds":120
                }),
                "service",
            )
            .await
            .unwrap();
        let mut scaled = reset.clone();
        scaled["DesiredCount"] = 1.into();
        scaled["DeploymentConfiguration"] = json!({"MinimumHealthyPercent":20});
        scaled["HealthCheckGracePeriodSeconds"] = 60.into();
        let error = provisioner
            .update_ecs_alb("Service", SERVICE, &service, &reset, &scaled)
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains(&TaskStartError::ImagePull.to_string()));
        let restored = describe().await.unwrap();
        assert_eq!(restored["services"][0]["desiredCount"], 0);
        assert_eq!(
            restored["services"][0]["deploymentConfiguration"],
            actual["service"]["deploymentConfiguration"]
        );
        assert_eq!(
            restored["services"][0]["healthCheckGracePeriodSeconds"],
            120
        );

        let mut next_definition = definition_properties.clone();
        next_definition["ContainerDefinitions"][0]["Image"] = "example.com/web:2".into();
        let revision = provisioner
            .update(
                "Task",
                DEFINITION,
                &definition,
                &definition_properties,
                &next_definition,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        assert!(revision.ref_value.ends_with("task-definition/web:2"));
        assert_eq!(
            provisioner
                .ecs_call(
                    "DescribeTaskDefinition",
                    json!({"taskDefinition":definition.ref_value}),
                    "task",
                )
                .await
                .unwrap()["taskDefinition"]["status"],
            "ACTIVE"
        );
        let mut revised = reset.clone();
        revised["TaskDefinition"] = revision.ref_value.clone().into();
        let updated = provisioner
            .update_ecs_alb("Service", SERVICE, &service, &reset, &revised)
            .await
            .unwrap();
        assert_eq!(updated.ref_value, service.ref_value);
        let actual = describe().await.unwrap();
        assert_eq!(actual["services"][0]["taskDefinition"], revision.ref_value);
        assert_eq!(
            actual["services"][0]["deployments"][0]["rolloutState"],
            "COMPLETED"
        );
        provisioner
            .delete_ecs_alb(SERVICE, &service.ref_value, &revised)
            .await
            .unwrap();
        provisioner
            .delete_ecs_alb(DEFINITION, &revision.ref_value, &Value::Null)
            .await
            .unwrap();
        provisioner
            .delete_ecs_alb(DEFINITION, &definition.ref_value, &Value::Null)
            .await
            .unwrap();
        let inactive = provisioner
            .ecs_call(
                "DescribeTaskDefinition",
                json!({"taskDefinition":definition.ref_value}),
                "task",
            )
            .await
            .unwrap();
        assert_eq!(inactive["taskDefinition"]["status"], "INACTIVE");
        provisioner
            .delete_ecs_alb(CLUSTER, &cluster.ref_value, &Value::Null)
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn fargate_strategy_updates_preserve_live_desired_count_and_use_cluster_fallback() {
        let registry = ServiceRegistry::with_known_services();
        locallycloud_ecs::register_with_runtime(&registry, Some(Arc::new(Runtime)));
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "111111111111".into(),
        );
        provisioner
            .provision(
                "Cluster",
                "stack",
                CLUSTER,
                &json!({
                    "ClusterName":"web","CapacityProviders":["FARGATE"],
                    "DefaultCapacityProviderStrategy":[{"CapacityProvider":"FARGATE","Weight":3}]
                }),
            )
            .await
            .unwrap();
        let task = provisioner
            .provision("Task", "stack", DEFINITION, &definition())
            .await
            .unwrap();
        let explicit = json!({
            "ServiceName":"web","Cluster":"web","TaskDefinition":task.ref_value,"LaunchType":"FARGATE",
            "DesiredCount":0,"NetworkConfiguration":{"AwsvpcConfiguration":{"Subnets":["subnet-test"]}}
        });
        let service = provisioner
            .provision("Service", "stack", SERVICE, &explicit)
            .await
            .unwrap();
        let mut with_strategy = explicit.clone();
        let props = with_strategy.as_object_mut().unwrap();
        props.remove("LaunchType");
        props.remove("DesiredCount");
        props.insert(
            "CapacityProviderStrategy".into(),
            json!([{"CapacityProvider":"FARGATE","Weight":1}]),
        );
        provisioner
            .update_ecs_alb("Service", SERVICE, &service, &explicit, &with_strategy)
            .await
            .unwrap();
        let mut inherited = with_strategy.clone();
        inherited["CapacityProviderStrategy"] = json!([]);
        provisioner
            .update_ecs_alb("Service", SERVICE, &service, &with_strategy, &inherited)
            .await
            .unwrap();
        let actual = provisioner
            .ecs_call(
                "DescribeServices",
                json!({"cluster":"web","services":[service.ref_value]}),
                "Service",
            )
            .await
            .unwrap();
        assert_eq!(
            actual["services"][0]["capacityProviderStrategy"][0]["weight"],
            3
        );
        assert_eq!(actual["services"][0]["desiredCount"], 0);
    }

    #[tokio::test]
    async fn association_delete_preserves_capacity_configured_outside_the_stack() {
        let registry = ServiceRegistry::with_known_services();
        locallycloud_ecs::register(&registry);
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "111111111111".into(),
        );
        let cluster = provisioner
            .provision("Cluster", "stack", CLUSTER, &json!({"ClusterName":"web"}))
            .await
            .unwrap();
        let properties = json!({
            "Cluster": cluster.attributes["Arn"],
            "CapacityProviders": ["FARGATE"],
            "DefaultCapacityProviderStrategy": [{"CapacityProvider": "FARGATE", "Weight": 1}]
        });
        let association = provisioner
            .provision("Association", "stack", ASSOCIATION, &properties)
            .await
            .unwrap();
        assert_eq!(association.ref_value, cluster.ref_value);
        assert!(provisioner
            .provision("Unrelated", "other", ASSOCIATION, &properties)
            .await
            .is_err());
        let mut drifted = properties.clone();
        drifted["DefaultCapacityProviderStrategy"][0]["Weight"] = json!(2);
        let actual = capacity_properties("Association", ASSOCIATION, &drifted).unwrap();
        provisioner
            .put_ecs_capacity("web", actual, "Association")
            .await
            .unwrap();
        assert!(provisioner
            .deprovision(ASSOCIATION, "web", &properties)
            .await
            .is_err());
        let cluster = provisioner
            .describe_ecs_cluster("web", "Cluster")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cluster["defaultCapacityProviderStrategy"][0]["weight"], 2);
    }

    #[test]
    fn alb_scheme_is_forwarded_only_when_specified() {
        let mut props = json!({"Subnets": ["a", "b"], "SecurityGroups": ["sg"]});
        let scheme = |props: &Value| {
            elb_fields("ALB", ALB, props, "web")
                .unwrap()
                .into_iter()
                .find_map(|(key, value)| (key == "Scheme").then_some(value))
        };
        assert_eq!(scheme(&props), None);
        for name in ["internal", "internet-facing"] {
            props["Scheme"] = name.into();
            assert_eq!(scheme(&props).as_deref(), Some(name));
        }
        props["Scheme"] = false.into();
        assert!(elb_fields("ALB", ALB, &props, "web").is_err());
    }

    #[test]
    fn https_listener_maps_its_single_certificate_and_policy() {
        use locallycloud_core::integration::alb::ALB_TLS_POLICY;
        let mut properties = json!({
            "LoadBalancerArn": "alb", "Port": 443, "Protocol": "HTTPS",
            "DefaultActions": [{"Type": "forward", "TargetGroupArn": "group"}],
            "Certificates": [{"CertificateArn": "certificate"}], "SslPolicy": ALB_TLS_POLICY,
        });
        let fields = elb_fields("Listener", LISTENER, &properties, "").unwrap();
        assert!(fields.contains(&(
            "Certificates.member.1.CertificateArn".into(),
            "certificate".into()
        )));
        assert!(fields.contains(&("SslPolicy".into(), ALB_TLS_POLICY.into())));
        properties["Certificates"] =
            json!([{"CertificateArn": "first"}, {"CertificateArn": "second"}]);
        assert!(elb_fields("Listener", LISTENER, &properties, "").is_err());
    }

    #[test]
    fn strict_translations_reject_unimplemented_contracts_and_keep_task_metadata() {
        let mut props = definition();
        props["ContainerDefinitions"][0]["Privileged"] = true.into();
        assert!(ecs_body("Task", DEFINITION, &props).is_err());
        let mut props = definition();
        props["ContainerDefinitions"][0]["LogConfiguration"] = json!({"LogDriver":"awslogs","Options":{"awslogs-group":"/ecs/web","awslogs-region":"us-east-1","awslogs-stream-prefix":"web"}});
        props["TaskRoleArn"] = "arn:aws:iam::111111111111:role/task".into();
        let translated = ecs_body("Task", DEFINITION, &props).unwrap();
        assert_eq!(
            translated["containerDefinitions"][0]["logConfiguration"]["logDriver"],
            "awslogs"
        );
        assert_eq!(translated["taskRoleArn"], props["TaskRoleArn"]);
        assert!(elb_fields("ALB",ALB,&json!({"Type":"network","Scheme":"internal","Subnets":["a","b"],"SecurityGroups":["sg"]}),"web").is_err());
        assert!(elb_fields("Listener",LISTENER,&json!({"LoadBalancerArn":"arn","Port":443,"Protocol":"HTTPS","DefaultActions":[{"Type":"forward","TargetGroupArn":"group"}]}),"").is_err());
        assert!(elb_fields("Target",GROUP,&json!({"Name":"web","VpcId":"vpc","Port":8080,"Protocol":"HTTP","TargetType":"ip","TargetGroupAttributes":[{"Key":"unknown","Value":"1"}]}),"web").is_err());
    }
    struct Vpc(Arc<locallycloud_ec2::Ec2Handler>);
    impl locallycloud_elbv2::VpcPreflight for Vpc {
        fn vpc_lease(&self, account: &str, region: &str, id: &str) -> Option<Arc<dyn Send + Sync>> {
            self.0
                .vpc_lease(account, region, id)
                .map(|lease| Arc::new(lease) as Arc<dyn Send + Sync>)
        }
    }
    #[tokio::test]
    async fn native_target_group_contract_preserves_existing_resources_and_releases_vpc_lease() {
        let registry = ServiceRegistry::with_known_services();
        let ec2 = locallycloud_ec2::register(&registry);
        locallycloud_elbv2::register_with_vpc_preflight(&registry, Arc::new(Vpc(ec2)));
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "111111111111".into(),
        );
        let vpc = provisioner
            .ec2_vpc("Vpc", &json!({"CidrBlock":"10.72.0.0/16"}))
            .await
            .unwrap();
        let props = json!({"Name":"owned-target","VpcId":vpc.ref_value,"Port":8080,"Protocol":"HTTP","TargetType":"ip","HealthCheckPath":"/health","HealthCheckIntervalSeconds":5,"HealthCheckTimeoutSeconds":2,"HealthyThresholdCount":2,"UnhealthyThresholdCount":2,"TargetGroupAttributes":[{"Key":"deregistration_delay.timeout_seconds","Value":"1"}]});
        let group = provisioner
            .ecs_alb_resource("Group", "stack", GROUP, &props)
            .await
            .unwrap();
        assert!(group.ref_value.starts_with(
            "arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/owned-target/"
        ));
        assert_eq!(group.attributes["TargetGroupName"], "owned-target");
        assert!(provisioner
            .ecs_alb_resource("Other", "other", GROUP, &props)
            .await
            .is_err());
        let actual = provisioner
            .elb_call(
                "DescribeTargetGroupAttributes",
                &[("TargetGroupArn".into(), group.ref_value.clone())],
                "group",
            )
            .await
            .unwrap();
        assert!(actual.contains("<Value>1</Value>"));
        assert!(provisioner
            .delete_ec2("DeleteVpc", "VpcId", &vpc.ref_value)
            .await
            .is_err());
        provisioner
            .delete_ecs_alb(GROUP, &group.ref_value, &props)
            .await
            .unwrap();
        provisioner
            .delete_ecs_alb(GROUP, &group.ref_value, &props)
            .await
            .unwrap();
        provisioner
            .delete_ec2("DeleteVpc", "VpcId", &vpc.ref_value)
            .await
            .unwrap();
    }
    #[test]
    fn template_preflight_rejects_nested_unsupported_properties_before_resource_work() {
        let mut task = definition();
        task["ContainerDefinitions"][0]["Privileged"] = true.into();
        let template = json!({"Resources":{"Vpc":{"Type":"AWS::EC2::VPC","Properties":{"CidrBlock":"10.0.0.0/16"}},"Task":{"Type":DEFINITION,"Properties":task}}});
        assert!(crate::template::Template::parse(&template.to_string()).is_err());
        let a = resource_name(
            "a-very-long-stack-name-that-exceeds-load-balancer-limits",
            "Resource",
            32,
        );
        let b = resource_name(
            "a-very-long-stack-name-that-exceeds-load-balancer-limits",
            "Resource",
            32,
        );
        assert!(a.len() <= 32 && b.len() <= 32);
        assert_ne!(a, b);
        assert!(!a.ends_with('-'));
    }
}
