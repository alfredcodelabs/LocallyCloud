//! Container instance inventory bound to a verified native EC2 boot.
use super::*;
use locallycloud_core::integration::ecs::{
    reserved_host_tcp_ports, ContainerInstanceVerificationError, VerifiedContainerInstance,
};
use serde::Serialize;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) const ENTITY_KIND: &str = "4container-instance";
// ListContainerInstances and DescribeContainerInstances AWS request limits.
pub(super) const MAX_CONTAINER_INSTANCES: usize = 100;
pub(super) const MAX_UPDATED_CONTAINER_INSTANCES: usize = 10;
// https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-agent-versions.html
const TERMINATED_INSTANCE_RETENTION: Duration = Duration::from_secs(3600);

pub(super) fn validate_update_batch_size(count: usize) -> Result<(), EcsError> {
    if !(1..=MAX_UPDATED_CONTAINER_INSTANCES).contains(&count) {
        return Err(EcsError::InvalidParameter(format!(
            "containerInstances must contain 1 to {MAX_UPDATED_CONTAINER_INSTANCES} entries"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum ContainerInstanceStatus {
    #[default]
    Active,
    Draining,
    Inactive,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum ListStatus {
    Active,
    Draining,
    Registering,
    Deregistering,
    #[serde(rename = "REGISTRATION_FAILED")]
    RegistrationFailed,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Attribute {
    name: String,
    value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_type: Option<String>,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VersionInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    docker_version: Option<String>,
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
enum ResourceName {
    #[serde(rename = "CPU")]
    Cpu,
    #[serde(rename = "MEMORY")]
    Memory,
    #[serde(rename = "PORTS")]
    Ports,
    #[serde(rename = "PORTS_UDP")]
    PortsUdp,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum ResourceType {
    Integer,
    #[serde(rename = "STRINGSET")]
    StringSet,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Resource {
    name: ResourceName,
    #[serde(rename = "type")]
    kind: ResourceType,
    #[serde(skip_serializing_if = "Option::is_none")]
    integer_value: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    string_set_value: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    double_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    long_value: Option<i64>,
}

impl Resource {
    fn tcp_ports() -> Self {
        Self {
            name: ResourceName::Ports,
            kind: ResourceType::StringSet,
            integer_value: None,
            string_set_value: Some(Vec::new()),
            double_value: None,
            long_value: None,
        }
    }

    fn add_tcp_ports(&mut self, ports: impl IntoIterator<Item = u16>) {
        let declared = self.string_set_value.get_or_insert_with(Vec::new);
        for port in ports {
            if !declared
                .iter()
                .any(|value| value.parse::<u16>() == Ok(port))
            {
                declared.push(port.to_string());
            }
        }
    }
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
pub(super) struct ContainerInstanceRecord {
    pub(super) id: Uuid,
    cluster: String,
    instance_id: String,
    boot_id: String,
    registered_at: u64,
    version: u64,
    #[serde(default)]
    status: ContainerInstanceStatus,
    attributes: Vec<Attribute>,
    resources: Vec<Resource>,
    version_info: Option<VersionInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RegisterContainerInstance {
    cluster: Option<String>,
    container_instance_arn: Option<String>,
    instance_identity_document: Option<String>,
    instance_identity_document_signature: Option<String>,
    #[serde(default)]
    attributes: Vec<Attribute>,
    #[serde(default)]
    total_resources: Vec<Resource>,
    version_info: Option<VersionInfo>,
    #[serde(default)]
    platform_devices: Vec<Value>,
    #[serde(default)]
    tags: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ListContainerInstances {
    cluster: Option<String>,
    filter: Option<String>,
    max_results: Option<usize>,
    next_token: Option<String>,
    status: Option<ListStatus>,
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Include {
    Tags,
    ContainerInstanceHealth,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DescribeContainerInstances {
    cluster: Option<String>,
    container_instances: Vec<String>,
    #[serde(default)]
    include: Vec<Include>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct UpdateContainerInstancesState {
    cluster: Option<String>,
    container_instances: Vec<String>,
    status: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DeregisterContainerInstance {
    cluster: Option<String>,
    container_instance: String,
    #[serde(default)]
    force: bool,
}

impl Scope {
    fn container_instance_prefix(&self, cluster: &str) -> String {
        format!(
            "arn:aws:ecs:{}:{}:container-instance/{cluster}/",
            self.region, self.account
        )
    }

    pub(super) fn container_instance_arn(&self, cluster: &str, id: Uuid) -> String {
        format!("{}{}", self.container_instance_prefix(cluster), id.simple())
    }

    pub(super) fn container_instance_id(&self, cluster: &str, identifier: &str) -> Option<Uuid> {
        let id = identifier
            .strip_prefix(&self.container_instance_prefix(cluster))
            .unwrap_or(identifier);
        Uuid::parse_str(id).ok()
    }
}

#[derive(Default)]
pub(super) struct ContainerInstanceUsage {
    size: Ec2TaskSize,
    running: usize,
    pending: usize,
    static_tcp_ports: std::collections::BTreeSet<u16>,
}

impl State {
    pub(super) fn task_on_draining_instance(&self, scope: &Scope, task: &TaskRecord) -> bool {
        task.ec2.as_ref().is_some_and(|reservation| {
            scope
                .container_instance_id(&task.cluster, &reservation.placement.container_instance_arn)
                .and_then(|id| {
                    self.container_instances
                        .get(&(scope.clone(), task.cluster.clone(), id))
                })
                .is_some_and(|record| record.status == ContainerInstanceStatus::Draining)
        })
    }

    pub(super) fn container_instance_usage(
        &self,
        scope: &Scope,
        arn: &str,
    ) -> ContainerInstanceUsage {
        let mut usage = ContainerInstanceUsage::default();
        for ((owner, _), task) in &self.tasks {
            let Some(reservation) = task.ec2.as_ref().filter(|reservation| {
                owner == scope
                    && reservation.placement.container_instance_arn == arn
                    && task.holds_ec2_capacity()
            }) else {
                continue;
            };
            usage.size.cpu_units = usage
                .size
                .cpu_units
                .saturating_add(reservation.size.cpu_units);
            usage.size.memory_mib = usage
                .size
                .memory_mib
                .saturating_add(reservation.size.memory_mib);
            if let Some(port) = reservation.static_host_port {
                usage.static_tcp_ports.insert(port);
            }
            match task.status.as_str() {
                "RUNNING" | "STOPPING" => usage.running += 1,
                "PENDING" => usage.pending += 1,
                _ => {}
            }
        }
        usage
    }

    pub(super) fn cluster_container_instances<'a>(
        &'a self,
        scope: &Scope,
        cluster: &str,
    ) -> impl Iterator<Item = &'a ContainerInstanceRecord> {
        let first = (scope.clone(), cluster.to_owned(), Uuid::nil());
        let last = (scope.clone(), cluster.to_owned(), Uuid::max());
        self.container_instances
            .range(first..=last)
            .map(|(_, record)| record)
    }

    fn container_instance_for_ec2(
        &self,
        scope: &Scope,
        instance_id: &str,
    ) -> Option<&ContainerInstanceRecord> {
        let (cluster, id) = self
            .container_instances_by_ec2
            .get(&(scope.clone(), instance_id.to_owned()))?;
        self.container_instances
            .get(&(scope.clone(), cluster.clone(), *id))
    }

    fn insert_container_instance(&mut self, scope: Scope, record: ContainerInstanceRecord) {
        let location = (record.cluster.clone(), record.id);
        self.container_instances_by_ec2.insert(
            (scope.clone(), record.instance_id.clone()),
            location.clone(),
        );
        self.container_instances
            .insert((scope, location.0, location.1), record);
    }

    pub(super) fn remove_container_instance(
        &mut self,
        key: &(Scope, String, Uuid),
    ) -> Option<ContainerInstanceRecord> {
        let record = self.container_instances.remove(key)?;
        self.container_instances_by_ec2
            .remove(&(key.0.clone(), record.instance_id.clone()));
        Some(record)
    }

    pub(super) fn restore_container_instance(
        &mut self,
        scope: Scope,
        name: &str,
        record: ContainerInstanceRecord,
    ) -> std::io::Result<()> {
        if name != record.row_name()
            || record.instance_id.is_empty()
            || record.boot_id.is_empty()
            || record.status == ContainerInstanceStatus::Inactive
            || active_cluster(self, &scope, &record.cluster).is_err()
            || self
                .container_instance_for_ec2(&scope, &record.instance_id)
                .is_some()
        {
            return Err(std::io::Error::other(
                "invalid ECS container instance state",
            ));
        }
        self.insert_container_instance(scope, record);
        Ok(())
    }
}

impl ContainerInstanceRecord {
    pub(super) fn eligible_for_placement(&self) -> bool {
        self.status == ContainerInstanceStatus::Active
    }

    pub(super) fn placement(&self, scope: &Scope) -> Ec2TaskPlacement {
        Ec2TaskPlacement {
            container_instance_arn: scope.container_instance_arn(&self.cluster, self.id),
            instance_id: self.instance_id.clone(),
            boot_id: self.boot_id.clone(),
        }
    }

    pub(super) fn reserves_tcp_port(&self, port: u16, usage: &ContainerInstanceUsage) -> bool {
        usage.static_tcp_ports.contains(&port)
            || self
                .resources
                .iter()
                .filter(|resource| resource.name == ResourceName::Ports)
                .flat_map(|resource| resource.string_set_value.iter().flatten())
                .any(|value| value.parse::<u16>() == Ok(port))
    }

    pub(super) fn remaining_size(&self, usage: &ContainerInstanceUsage) -> Ec2TaskSize {
        let mut size = Ec2TaskSize::default();
        for resource in &self.resources {
            match resource.name {
                ResourceName::Cpu => {
                    size.cpu_units = resource
                        .integer_value
                        .unwrap_or_default()
                        .saturating_sub(usage.size.cpu_units)
                }
                ResourceName::Memory => {
                    size.memory_mib = resource
                        .integer_value
                        .unwrap_or_default()
                        .saturating_sub(usage.size.memory_mib)
                }
                ResourceName::Ports | ResourceName::PortsUdp => {}
            }
        }
        size
    }

    pub(super) fn row_name(&self) -> String {
        format!("{}/{}", self.cluster, self.id.simple())
    }

    fn response(
        &self,
        scope: &Scope,
        status: ContainerInstanceStatus,
        connected: bool,
        tags_requested: bool,
        usage: ContainerInstanceUsage,
    ) -> Value {
        let size = self.remaining_size(&usage);
        let mut remaining_resources = self
            .resources
            .iter()
            .map(|resource| {
                let mut remaining = resource.clone();
                match resource.name {
                    ResourceName::Cpu => remaining.integer_value = Some(size.cpu_units),
                    ResourceName::Memory => remaining.integer_value = Some(size.memory_mib),
                    ResourceName::Ports | ResourceName::PortsUdp => {}
                }
                remaining
            })
            .collect::<Vec<_>>();
        if !usage.static_tcp_ports.is_empty() {
            let ports = match remaining_resources
                .iter_mut()
                .find(|r| r.name == ResourceName::Ports)
            {
                Some(resource) => resource,
                None => {
                    remaining_resources.push(Resource::tcp_ports());
                    remaining_resources
                        .last_mut()
                        .expect("a port resource was added")
                }
            };
            ports.add_tcp_ports(usage.static_tcp_ports);
        }
        let mut instance = json!({
            "containerInstanceArn": scope.container_instance_arn(&self.cluster, self.id),
            "ec2InstanceId": self.instance_id,
            "registeredAt": self.registered_at,
            "registeredResources": self.resources,
            "remainingResources": remaining_resources,
            "agentConnected": connected,
            "status": status,
            "runningTasksCount": usage.running,
            "pendingTasksCount": usage.pending,
            "attributes": self.attributes,
            "version": self.version,
        });
        if let Some(version) = &self.version_info {
            instance["versionInfo"] = json!(version);
        }
        if tags_requested {
            instance["tags"] = json!([]);
        }
        instance
    }
}

fn registered_resources(
    requested: Vec<Resource>,
    verified: &VerifiedContainerInstance,
) -> Result<Vec<Resource>, EcsError> {
    let mut resources = BTreeMap::new();
    for resource in requested {
        let supported = match (resource.name, resource.kind) {
            (ResourceName::Cpu, ResourceType::Integer) => resource
                .integer_value
                .is_some_and(|n| n <= verified.cpu_units),
            (ResourceName::Memory, ResourceType::Integer) => resource
                .integer_value
                .is_some_and(|n| n <= verified.memory_mib),
            (ResourceName::Ports | ResourceName::PortsUdp, ResourceType::StringSet) => {
                resource.string_set_value.as_ref().is_none_or(|ports| {
                    ports
                        .iter()
                        .all(|port| port.parse::<u16>().is_ok_and(|port| port != 0))
                })
            }
            (ResourceName::Cpu | ResourceName::Memory, ResourceType::StringSet)
            | (ResourceName::Ports | ResourceName::PortsUdp, ResourceType::Integer) => false,
        };
        if !supported || resources.insert(resource.name, resource).is_some() {
            return Err(EcsError::InvalidParameter(
                "Invalid or excessive container instance resources".into(),
            ));
        }
    }
    for (name, amount) in [
        (ResourceName::Cpu, verified.cpu_units),
        (ResourceName::Memory, verified.memory_mib),
    ] {
        resources.entry(name).or_insert(Resource {
            name,
            kind: ResourceType::Integer,
            integer_value: Some(amount),
            string_set_value: None,
            double_value: None,
            long_value: None,
        });
    }
    resources
        .entry(ResourceName::Ports)
        .or_insert_with(Resource::tcp_ports)
        .add_tcp_ports(reserved_host_tcp_ports(verified.boot_listener_port));
    Ok(resources.into_values().collect())
}

impl EcsHandler {
    pub(super) fn container_terminated_at(
        &self,
        scope: &Scope,
        record: &ContainerInstanceRecord,
    ) -> Option<SystemTime> {
        self.container_runtime.as_ref()?.terminated_at(
            &scope.account,
            &scope.region,
            &record.instance_id,
            &record.boot_id,
        )
    }

    pub(super) async fn register_container_instance(
        &self,
        mut input: RegisterContainerInstance,
        request: &ServiceRequest,
    ) -> Result<Value, EcsError> {
        if !input.platform_devices.is_empty() {
            return Err(EcsError::UnsupportedMember("platformDevices"));
        }
        if !input.tags.is_empty() {
            return Err(EcsError::UnsupportedMember("tags"));
        }
        if input
            .attributes
            .iter()
            .any(|a| a.target_id.is_some() || a.target_type.is_some())
        {
            return Err(EcsError::UnsupportedMember("attributes target"));
        }
        let scope = Scope::new(request);
        let cluster = cluster_name(&scope, input.cluster.as_deref().unwrap_or("default"))?;
        let document = input
            .instance_identity_document
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                EcsError::InvalidParameter("instanceIdentityDocument is required".into())
            })?;
        let signature = input
            .instance_identity_document_signature
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                EcsError::InvalidParameter("instanceIdentityDocumentSignature is required".into())
            })?;
        let runtime = self
            .container_runtime
            .as_ref()
            .ok_or(EcsError::UnsupportedMember(
                "native EC2 container instances",
            ))?;
        let guard = self.reconcile_lock.clone().lock_owned().await;
        let verified = runtime
            .verify_registration(request, document, signature)
            .await
            .map_err(|error| match error {
                ContainerInstanceVerificationError::InvalidIdentity => {
                    EcsError::InvalidParameter("Invalid EC2 instance identity".into())
                }
                ContainerInstanceVerificationError::AccessDenied => EcsError::AccessDenied,
                ContainerInstanceVerificationError::Unavailable => EcsError::Internal,
            })?;
        let resources =
            registered_resources(std::mem::take(&mut input.total_resources), &verified)?;
        // Retain only inventory fields before the durable write.
        let requested_arn = input.container_instance_arn.take();
        let version_info = input.version_info.take();
        let attributes = std::mem::take(&mut input.attributes);
        let handler = self.fork();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let mut state = handler.state.lock().map_err(|_| EcsError::Internal)?;
            active_cluster(&state, &scope, &cluster)?;
            let existing = state.container_instance_for_ec2(&scope, &verified.instance_id);
            if existing.is_some_and(|record| record.cluster != cluster) {
                return Err(EcsError::InvalidParameter(
                    "EC2 instance is registered in a different cluster".into(),
                ));
            }
            if requested_arn.is_some_and(|arn| {
                existing
                    .is_none_or(|record| scope.container_instance_arn(&cluster, record.id) != arn)
            }) {
                return Err(EcsError::InvalidParameter(
                    "containerInstanceArn does not identify this EC2 instance".into(),
                ));
            }
            let mut record = ContainerInstanceRecord {
                id: existing.map_or_else(Uuid::new_v4, |record| record.id),
                registered_at: match existing {
                    Some(record) => record.registered_at,
                    None => SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_err(|_| EcsError::Internal)?
                        .as_secs(),
                },
                version: existing.map_or(0, |record| record.version),
                status: existing.map_or(ContainerInstanceStatus::Active, |record| record.status),
                cluster: cluster.clone(),
                instance_id: verified.instance_id,
                boot_id: verified.boot_id,
                attributes,
                resources,
                version_info,
            };
            let changed = existing != Some(&record);
            if changed {
                record.version += 1;
                handler.persist_sync(&scope, ENTITY_KIND, &record.row_name(), &json!(record))?;
            }
            let usage = state.container_instance_usage(
                &scope,
                &scope.container_instance_arn(&cluster, record.id),
            );
            let response = record.response(&scope, record.status, true, false, usage);
            if changed {
                state.insert_container_instance(scope, record);
            }
            Ok(json!({"containerInstance": response}))
        })
        .await
        .map_err(|_| EcsError::Internal)?
    }

    pub(super) fn list_container_instances(
        &self,
        input: ListContainerInstances,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        if input
            .filter
            .as_deref()
            .is_some_and(|filter| !filter.is_empty())
        {
            return Err(EcsError::UnsupportedMember("filter"));
        }
        let maximum = input.max_results.unwrap_or(MAX_CONTAINER_INSTANCES);
        if !(1..=MAX_CONTAINER_INSTANCES).contains(&maximum) {
            return Err(EcsError::InvalidParameter(format!(
                "maxResults must be 1 to {MAX_CONTAINER_INSTANCES}"
            )));
        }
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let after = input
            .next_token
            .as_deref()
            .map(|token| {
                token
                    .strip_prefix(&scope.container_instance_prefix(&cluster))
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .ok_or_else(|| EcsError::InvalidParameter("Invalid nextToken".into()))
            })
            .transpose()?;
        let state = self.state.lock().map_err(|_| EcsError::Internal)?;
        active_cluster(&state, scope, &cluster)?;
        let mut matches = state
            .cluster_container_instances(scope, &cluster)
            .filter(|record| {
                if self.container_terminated_at(scope, record).is_some() {
                    return false;
                }
                let status_matches = match input.status {
                    None => record.status != ContainerInstanceStatus::Inactive,
                    Some(ListStatus::Active) => record.eligible_for_placement(),
                    Some(ListStatus::Draining) => {
                        record.status == ContainerInstanceStatus::Draining
                    }
                    Some(
                        ListStatus::Registering
                        | ListStatus::Deregistering
                        | ListStatus::RegistrationFailed,
                    ) => false,
                };
                status_matches && after.is_none_or(|id| record.id > id)
            });
        let page: Vec<_> = matches
            .by_ref()
            .take(maximum)
            .map(|record| scope.container_instance_arn(&cluster, record.id))
            .collect();
        let token = if matches.next().is_some() {
            page.last()
        } else {
            None
        };
        Ok(json!({"containerInstanceArns": page, "nextToken": token}))
    }

    pub(super) async fn describe_container_instances(
        &self,
        input: DescribeContainerInstances,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        if input.container_instances.is_empty()
            || input.container_instances.len() > MAX_CONTAINER_INSTANCES
        {
            return Err(EcsError::InvalidParameter(format!(
                "containerInstances must contain 1 to {MAX_CONTAINER_INSTANCES} entries"
            )));
        }
        if input
            .include
            .iter()
            .any(|include| matches!(include, Include::ContainerInstanceHealth))
        {
            return Err(EcsError::UnsupportedMember(
                "include CONTAINER_INSTANCE_HEALTH",
            ));
        }
        let tags_requested = input
            .include
            .iter()
            .any(|include| matches!(include, Include::Tags));
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let (records, failures) = {
            let scope = scope.clone();
            let handler = self.fork();
            let now = SystemTime::now();
            tokio::task::spawn_blocking(move || {
                let state = handler.state.lock().map_err(|_| EcsError::Internal)?;
                active_cluster(&state, &scope, &cluster)?;
                let mut records = Vec::new();
                let mut failures = Vec::new();
                for identifier in input.container_instances {
                    let record =
                        scope
                            .container_instance_id(&cluster, &identifier)
                            .and_then(|id| {
                                state
                                    .container_instances
                                    .get(&(scope.clone(), cluster.clone(), id))
                            });
                    match record.filter(|record| {
                        handler
                            .container_terminated_at(&scope, record)
                            .and_then(|at| now.duration_since(at).ok())
                            .is_none_or(|age| age < TERMINATED_INSTANCE_RETENTION)
                    }) {
                        Some(record) => records.push((
                            record.clone(),
                            state.container_instance_usage(
                                &scope,
                                &scope.container_instance_arn(&cluster, record.id),
                            ),
                        )),
                        None => failures.push(json!({"arn": identifier, "reason": "MISSING"})),
                    }
                }
                Ok::<_, EcsError>((records, failures))
            })
            .await
            .map_err(|_| EcsError::Internal)??
        };
        Ok(self
            .container_instances_response(scope, records, failures, tags_requested)
            .await)
    }

    pub(super) async fn update_container_instances_state(
        &self,
        input: UpdateContainerInstancesState,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        validate_update_batch_size(input.container_instances.len())?;
        let status = match input.status.as_str() {
            "ACTIVE" => ContainerInstanceStatus::Active,
            "DRAINING" => ContainerInstanceStatus::Draining,
            _ => {
                return Err(EcsError::InvalidParameter(
                    "status must be ACTIVE or DRAINING".into(),
                ));
            }
        };
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let guard = self.reconcile_lock.clone().lock_owned().await;
        let handler = self.fork();
        let update_scope = scope.clone();
        let (records, failures) = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let scope = update_scope;
            let mut state = handler.state.lock().map_err(|_| EcsError::Internal)?;
            active_cluster(&state, &scope, &cluster)?;
            let mut records = Vec::new();
            let mut failures = Vec::new();
            let mut changes = BTreeMap::new();
            for identifier in input.container_instances {
                let Some(record) = scope
                    .container_instance_id(&cluster, &identifier)
                    .and_then(|id| {
                        state
                            .container_instances
                            .get(&(scope.clone(), cluster.clone(), id))
                    })
                    .filter(|record| handler.container_terminated_at(&scope, record).is_none())
                else {
                    failures.push(json!({"arn": identifier, "reason": "MISSING"}));
                    continue;
                };
                let mut record = record.clone();
                if record.status != status {
                    record.status = status;
                    record.version = record.version.checked_add(1).ok_or(EcsError::Internal)?;
                    changes.insert(record.id, record.clone());
                }
                let usage = state.container_instance_usage(
                    &scope,
                    &scope.container_instance_arn(&cluster, record.id),
                );
                records.push((record, usage));
            }
            if let Some(store) = &handler.persistence {
                store
                    .save_many(
                        &scope,
                        ENTITY_KIND,
                        changes
                            .values()
                            .map(|record| (record.row_name(), json!(record))),
                    )
                    .map_err(|_| EcsError::Internal)?;
            }
            for record in changes.into_values() {
                state.insert_container_instance(scope.clone(), record);
            }
            Ok::<_, EcsError>((records, failures))
        })
        .await
        .map_err(|_| EcsError::Internal)??;
        Ok(self
            .container_instances_response(scope, records, failures, false)
            .await)
    }

    async fn container_instances_response(
        &self,
        scope: &Scope,
        records: Vec<(ContainerInstanceRecord, ContainerInstanceUsage)>,
        failures: Vec<Value>,
        tags_requested: bool,
    ) -> Value {
        let mut instances = Vec::with_capacity(records.len());
        for (record, usage) in records {
            if self.container_terminated_at(scope, &record).is_some() {
                instances.push(record.response(
                    scope,
                    ContainerInstanceStatus::Inactive,
                    false,
                    tags_requested,
                    Default::default(),
                ));
                continue;
            }
            let connected = match &self.container_runtime {
                Some(runtime) => {
                    runtime
                        .is_connected(
                            &scope.account,
                            &scope.region,
                            &record.instance_id,
                            &record.boot_id,
                        )
                        .await
                }
                None => false,
            };
            instances.push(record.response(scope, record.status, connected, tags_requested, usage));
        }
        json!({"containerInstances": instances, "failures": failures})
    }

    pub(super) fn deregister_container_instance(
        &self,
        input: DeregisterContainerInstance,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
        active_cluster(&state, scope, &cluster)?;
        let missing = || EcsError::InvalidParameter("Container instance was not found".into());
        let id = scope
            .container_instance_id(&cluster, &input.container_instance)
            .ok_or_else(missing)?;
        let key = (scope.clone(), cluster, id);
        let record = state.container_instances.get(&key).ok_or_else(missing)?;
        let usage = state.container_instance_usage(
            scope,
            &scope.container_instance_arn(&record.cluster, record.id),
        );
        if usage.pending > 0 || usage.running > 0 {
            return Err(if input.force {
                EcsError::UnsupportedMember("force on a container instance with active tasks")
            } else {
                EcsError::ContainerInstanceInUse
            });
        }
        if let Some(store) = &self.persistence {
            store
                .delete(scope, ENTITY_KIND, &record.row_name())
                .map_err(|_| EcsError::Internal)?;
        }
        let mut record = state
            .remove_container_instance(&key)
            .ok_or(EcsError::Internal)?;
        record.version += 1;
        Ok(
            json!({"containerInstance": record.response(scope, ContainerInstanceStatus::Inactive, false, false, usage)}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "111111111111";
    const REGION: &str = "us-east-1";

    struct Runtime {
        boot: Mutex<Option<String>>,
        termination: Mutex<Option<SystemTime>>,
        verified: tokio::sync::Notify,
    }

    impl Runtime {
        fn new(boot: &str) -> Self {
            Self {
                boot: Mutex::new(Some(boot.into())),
                termination: Mutex::new(None),
                verified: tokio::sync::Notify::new(),
            }
        }
    }

    #[async_trait]
    impl ContainerInstanceRuntime for Runtime {
        async fn verify_registration(
            &self,
            request: &ServiceRequest,
            document: &str,
            signature: &str,
        ) -> Result<VerifiedContainerInstance, ContainerInstanceVerificationError> {
            let boot = self.boot.lock().unwrap();
            if request.account_id != ACCOUNT
                || request.region != REGION
                || boot.as_deref() != Some(signature)
            {
                return Err(ContainerInstanceVerificationError::AccessDenied);
            }
            self.verified.notify_one();
            Ok(VerifiedContainerInstance {
                instance_id: document.to_owned(),
                boot_id: signature.into(),
                cpu_units: 2048,
                memory_mib: 1024,
                boot_listener_port:
                    locallycloud_core::integration::ecs::ECS_AGENT_INTROSPECTION_PORT,
            })
        }

        async fn is_connected(&self, account: &str, region: &str, _: &str, boot: &str) -> bool {
            account == ACCOUNT
                && region == REGION
                && self.boot.lock().unwrap().as_deref() == Some(boot)
        }

        fn terminated_at(
            &self,
            account: &str,
            region: &str,
            id: &str,
            boot: &str,
        ) -> Option<SystemTime> {
            if (account, region, id, boot) != (ACCOUNT, REGION, "i-terminated", "boot-a") {
                return None;
            }
            *self.termination.lock().unwrap()
        }
    }

    async fn call(handler: &EcsHandler, operation: &str, input: Value) -> (u16, Value) {
        let response = handler
            .handle(super::super::tests::request(
                operation, input, ACCOUNT, REGION,
            ))
            .await;
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), MAX_BODY)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    fn registration(cluster: &str, id: &str, proof: &str) -> Value {
        json!({
            "cluster": cluster,
            "instanceIdentityDocument": id,
            "instanceIdentityDocumentSignature": proof,
        })
    }

    #[tokio::test]
    async fn terminated_host_no_longer_blocks_cluster_deletion_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let database =
            Arc::new(locallycloud_state::StateDb::open(dir.path().join("state.sqlite3")).unwrap());
        let persistence = Arc::new(
            Persistence::new(
                database.clone(),
                locallycloud_state::StateCipher::ephemeral().unwrap(),
            )
            .unwrap(),
        );
        let runtime = Arc::new(Runtime::new("boot-a"));
        let mut handler = EcsHandler::new();
        handler.container_runtime = Some(runtime.clone());
        handler.persistence = Some(persistence.clone());
        assert_eq!(
            call(&handler, "CreateCluster", json!({"clusterName":"hosts"}))
                .await
                .0,
            200
        );
        let (_, connected) = call(
            &handler,
            "RegisterContainerInstance",
            registration("hosts", "i-terminated", "boot-a"),
        )
        .await;
        let arn = connected["containerInstance"]["containerInstanceArn"]
            .as_str()
            .unwrap();
        let (_, stopped) = call(
            &handler,
            "RegisterContainerInstance",
            registration("hosts", "i-stopped", "boot-a"),
        )
        .await;
        let stopped_arn = stopped["containerInstance"]["containerInstanceArn"]
            .as_str()
            .unwrap();

        *runtime.boot.lock().unwrap() = None;
        *runtime.termination.lock().unwrap() = Some(SystemTime::now());
        handler.state = Arc::new(Mutex::new(persistence.restore().unwrap()));
        let cluster = json!({"cluster":"hosts"});
        let describe = json!({"cluster":"hosts","containerInstances":[arn, stopped_arn]});
        let (_, list) = call(&handler, "ListContainerInstances", cluster.clone()).await;
        assert_eq!(list["containerInstanceArns"], json!([stopped_arn]));
        let (_, described) = call(&handler, "DescribeContainerInstances", describe.clone()).await;
        assert_eq!(described["containerInstances"][0]["status"], "INACTIVE");
        assert_eq!(described["containerInstances"][0]["agentConnected"], false);
        assert_eq!(described["containerInstances"][1]["status"], "ACTIVE");
        assert_eq!(described["containerInstances"][1]["agentConnected"], false);
        let (_, clusters) = call(&handler, "DescribeClusters", json!({"clusters":["hosts"]})).await;
        assert_eq!(
            clusters["clusters"][0]["registeredContainerInstancesCount"],
            1
        );
        let (_, rejected) = call(&handler, "DeleteCluster", cluster.clone()).await;
        assert_eq!(
            rejected["__type"],
            "ClusterContainsContainerInstancesException"
        );
        assert_eq!(
            call(
                &handler,
                "DeregisterContainerInstance",
                json!({"cluster":"hosts","containerInstance":stopped_arn})
            )
            .await
            .0,
            200
        );

        *runtime.termination.lock().unwrap() =
            Some(SystemTime::now() - TERMINATED_INSTANCE_RETENTION);
        let (_, expired) = call(&handler, "DescribeContainerInstances", describe).await;
        assert_eq!(
            expired["failures"][0],
            json!({"arn":arn,"reason":"MISSING"})
        );
        database
            .connection()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_retirement BEFORE DELETE ON ecs_control
             WHEN OLD.kind = '4container-instance' BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
            )
            .unwrap();
        assert_eq!(
            call(&handler, "DeleteCluster", cluster.clone()).await.0,
            500
        );
        let restored = persistence.restore().unwrap();
        assert_eq!(restored.container_instances.len(), 1);
        let scope = Scope {
            account: ACCOUNT.into(),
            region: REGION.into(),
        };
        assert!(active_cluster(&restored, &scope, "hosts").is_ok());
        database
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_retirement")
            .unwrap();
        let (status, deleted) = call(&handler, "DeleteCluster", cluster).await;
        assert_eq!(status, 200, "{deleted}");
        assert_eq!(deleted["cluster"]["status"], "INACTIVE");
        assert_eq!(deleted["cluster"]["registeredContainerInstancesCount"], 0);
        assert!(persistence
            .restore()
            .unwrap()
            .container_instances
            .is_empty());
    }

    #[tokio::test]
    async fn registration_is_durable_scoped_and_bound_to_current_boot() {
        // https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RegisterContainerInstance.html
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let database =
            Arc::new(locallycloud_state::StateDb::open(dir.path().join("state.sqlite3")).unwrap());
        let persistence = Arc::new(
            Persistence::new(
                database,
                locallycloud_state::StateCipher::ephemeral().unwrap(),
            )
            .unwrap(),
        );
        let runtime = Arc::new(Runtime::new("boot-a"));
        let mut handler = EcsHandler::new();
        handler.container_runtime = Some(runtime.clone());
        handler.persistence = Some(persistence.clone());
        for cluster in ["hosts", "other"] {
            assert_eq!(
                call(&handler, "CreateCluster", json!({"clusterName": cluster}))
                    .await
                    .0,
                200
            );
        }
        let mut request = registration("hosts", "i-local", "boot-a");
        request["totalResources"] = json!([{"name":"CPU", "type":"INTEGER", "integerValue":2049}]);
        assert_eq!(
            call(&handler, "RegisterContainerInstance", request.clone())
                .await
                .0,
            400
        );
        let list = call(
            &handler,
            "ListContainerInstances",
            json!({"cluster":"hosts"}),
        )
        .await;
        assert_eq!(
            list,
            (200, json!({"containerInstanceArns":[], "nextToken":null}))
        );
        request["totalResources"][0]["integerValue"] = json!(1024);
        let (status, first) = call(&handler, "RegisterContainerInstance", request.clone()).await;
        assert_eq!(status, 200, "{first}");
        let arn = first["containerInstance"]["containerInstanceArn"].clone();
        assert_eq!(
            first["containerInstance"]["registeredResources"][0]["integerValue"],
            1024
        );
        assert_eq!(
            call(&handler, "RegisterContainerInstance", request.clone()).await,
            (200, first)
        );
        assert_eq!(
            call(
                &handler,
                "RegisterContainerInstance",
                registration("other", "i-local", "boot-a")
            )
            .await
            .0,
            400
        );
        assert_eq!(
            call(&handler, "DeleteCluster", json!({"cluster":"hosts"}))
                .await
                .1["__type"],
            "ClusterContainsContainerInstancesException"
        );
        let cluster = call(&handler, "DescribeClusters", json!({"clusters":["hosts"]}))
            .await
            .1;
        assert_eq!(
            cluster["clusters"][0]["registeredContainerInstancesCount"],
            1
        );
        let (status, _) = call(
            &handler,
            "RegisterContainerInstance",
            registration("hosts", "i-second", "boot-a"),
        )
        .await;
        assert_eq!(status, 200);
        let page = call(
            &handler,
            "ListContainerInstances",
            json!({"cluster":"hosts","maxResults":1}),
        )
        .await
        .1;
        let second = call(
            &handler,
            "ListContainerInstances",
            json!({"cluster":"hosts","maxResults":1,"nextToken": page["nextToken"]}),
        )
        .await
        .1;
        assert_eq!(second["containerInstanceArns"].as_array().unwrap().len(), 1);
        assert_ne!(
            page["containerInstanceArns"],
            second["containerInstanceArns"]
        );
        assert!(second["nextToken"].is_null());

        let mut update = json!({"cluster":"hosts", "containerInstances":[arn, Uuid::nil()], "status":"DRAINING"});
        let (status, draining) =
            call(&handler, "UpdateContainerInstancesState", update.clone()).await;
        assert_eq!(status, 200, "{draining}");
        assert_eq!(draining["containerInstances"][0]["status"], "DRAINING");
        assert_eq!(draining["containerInstances"][0]["version"], 2);
        assert_eq!(draining["failures"][0]["reason"], "MISSING");
        assert_eq!(
            call(&handler, "UpdateContainerInstancesState", update.clone()).await,
            (200, draining)
        );
        update["status"] = json!("INACTIVE");
        assert_eq!(
            call(&handler, "UpdateContainerInstancesState", update.clone())
                .await
                .0,
            400
        );
        update["status"] = json!("ACTIVE");

        let mut restored = EcsHandler::new();
        restored.state = Arc::new(Mutex::new(persistence.restore().unwrap()));
        restored.persistence = Some(persistence.clone());
        restored.container_runtime = Some(runtime.clone());
        assert_eq!(
            call(
                &restored,
                "ListContainerInstances",
                json!({"cluster":"hosts", "status":"DRAINING"})
            )
            .await
            .1["containerInstanceArns"],
            json!([arn])
        );
        let unfiltered = call(
            &restored,
            "ListContainerInstances",
            json!({"cluster":"hosts"}),
        )
        .await
        .1;
        assert_eq!(
            unfiltered["containerInstanceArns"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let active = call(
            &restored,
            "ListContainerInstances",
            json!({"cluster":"hosts", "status":"ACTIVE"}),
        )
        .await
        .1;
        assert_eq!(active["containerInstanceArns"].as_array().unwrap().len(), 1);
        assert_ne!(active["containerInstanceArns"][0], arn);
        *runtime.boot.lock().unwrap() = Some("boot-b".into());
        let describe = json!({"cluster":"hosts", "containerInstances":[arn.clone()]});
        assert_eq!(
            call(&restored, "DescribeContainerInstances", describe.clone())
                .await
                .1["containerInstances"][0]["agentConnected"],
            false
        );
        assert_eq!(
            call(&restored, "RegisterContainerInstance", request.clone())
                .await
                .0,
            400
        );
        request["instanceIdentityDocumentSignature"] = json!("boot-b");
        request["containerInstanceArn"] = arn.clone();
        let reregistered = call(&restored, "RegisterContainerInstance", request)
            .await
            .1;
        assert_eq!(
            reregistered["containerInstance"]["containerInstanceArn"],
            arn
        );
        assert_eq!(reregistered["containerInstance"]["status"], "DRAINING");
        assert_eq!(
            call(&restored, "DescribeContainerInstances", describe.clone())
                .await
                .1["containerInstances"][0]["agentConnected"],
            true
        );
        assert_eq!(
            call(&restored, "UpdateContainerInstancesState", update)
                .await
                .1["containerInstances"][0]["status"],
            "ACTIVE"
        );
        assert_eq!(
            call(
                &restored,
                "DeregisterContainerInstance",
                json!({"cluster":"hosts", "containerInstance": arn})
            )
            .await
            .1["containerInstance"]["status"],
            "INACTIVE"
        );
        restored.state = Arc::new(Mutex::new(persistence.restore().unwrap()));
        assert_eq!(
            call(&restored, "DescribeContainerInstances", describe)
                .await
                .1["failures"][0]["reason"],
            "MISSING"
        );
    }

    #[test]
    fn cancelled_registration_holds_mutation_order_until_its_write_finishes() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(async {
                let runtime = Arc::new(Runtime::new("boot-a"));
                let mut handler = EcsHandler::new();
                handler.container_runtime = Some(runtime.clone());
                let handler = Arc::new(handler);
                assert_eq!(
                    call(&handler, "CreateCluster", json!({"clusterName":"hosts"}))
                        .await
                        .0,
                    200
                );

                let (unblock, blocked) = tokio::sync::oneshot::channel();
                let occupied = tokio::task::spawn_blocking(|| blocked.blocking_recv());
                let old_handler = handler.clone();
                let old = tokio::spawn(async move {
                    call(
                        &old_handler,
                        "RegisterContainerInstance",
                        registration("hosts", "i-local", "boot-a"),
                    )
                    .await
                });
                // This current-thread receiver runs after verification queued its blocking write.
                runtime.verified.notified().await;
                old.abort();
                assert!(old.await.unwrap_err().is_cancelled());
                let still_ordered = handler.reconcile_lock.try_lock().is_err();
                *runtime.boot.lock().unwrap() = Some("boot-b".into());
                unblock.send(()).unwrap();
                occupied.await.unwrap().unwrap();

                assert!(still_ordered);
                let fresh = call(
                    &handler,
                    "RegisterContainerInstance",
                    registration("hosts", "i-local", "boot-b"),
                )
                .await;
                assert_eq!(fresh.0, 200);
                let arn = &fresh.1["containerInstance"]["containerInstanceArn"];
                assert_eq!(
                    call(
                        &handler,
                        "DescribeContainerInstances",
                        json!({"cluster":"hosts","containerInstances":[arn]})
                    )
                    .await
                    .1["containerInstances"][0]["agentConnected"],
                    true
                );
            });
    }
}
