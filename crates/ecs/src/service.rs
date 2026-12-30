use locallycloud_core::integration::authorization::Refusal;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::Mutex;
use uuid::Uuid;

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use http::{HeaderMap, Method};
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::ServiceRoleAuthorizationRequest;
use locallycloud_core::integration::ecs::{
    ContainerInstanceRuntime, Ec2TaskPlacement, ImageSource,
    DEFAULT_HEALTH_CHECK_GRACE_PERIOD_SECONDS, DEFAULT_MAXIMUM_DEPLOYMENT_PERCENT,
    DEFAULT_MINIMUM_HEALTHY_PERCENT, MAX_EC2_SERVICE_REPLICAS, MAX_LOCAL_FARGATE_SERVICE_REPLICAS,
};
use locallycloud_core::integration::identity::{CallerIdentity, IdentityPropagator};
#[cfg(test)]
use locallycloud_core::integration::InternalDispatcher;
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::{AwsProtocol, ServiceRegistry};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::TARGET_PREFIX;

const CONTENT_TYPE: &str = "application/x-amz-json-1.1";
const MAX_BODY: usize = 1024 * 1024;
const MAX_CREATE_SERVICE_TOKEN_BYTES: usize = 36;
const MIN_DEPLOYMENT_MAXIMUM_PERCENT: u32 = 100;
const MAX_DEPLOYMENT_PERCENT: u32 = 200;
const MAX_HEALTH_CHECK_GRACE_SECONDS: u32 = i32::MAX as u32;
#[path = "authorization.rs"]
mod authorization;
#[path = "container_instances.rs"]
mod container_instances;
use container_instances::ContainerInstanceRecord;
#[path = "discovery.rs"]
mod discovery;
#[path = "ec2_tasks.rs"]
mod ec2_tasks;
use ec2_tasks::{
    Ec2PlacementNetwork, Ec2Reservation, Ec2TaskSize, PlacementOutcome, TaskResources,
};
#[path = "persistence.rs"]
mod persistence;
#[path = "runtime_platform.rs"]
mod runtime_platform;
use runtime_platform::{PlatformCompatibility, RuntimePlatform};
#[cfg(test)]
#[path = "task_placement_tests.rs"]
mod task_placement_tests;
use persistence::{PersistError, Persistence};
#[path = "task_overrides.rs"]
mod task_overrides;
use task_overrides::{ContainerOverride, TaskOverrides};
#[path = "task_secrets.rs"]
mod task_secrets;
use task_secrets::{validate_secrets, TaskSecret};

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct Scope {
    account: String,
    region: String,
}
impl Scope {
    fn new(request: &ServiceRequest) -> Self {
        Self {
            account: request.account_id.clone(),
            region: request.region.clone(),
        }
    }
    fn cluster_arn(&self, name: &str) -> String {
        format!(
            "arn:aws:ecs:{}:{}:cluster/{name}",
            self.region, self.account
        )
    }
    fn fargate_provider_arn(&self) -> String {
        format!(
            "arn:aws:ecs:{}:{}:capacity-provider/{FARGATE}",
            self.region, self.account
        )
    }
    fn task_arn(&self, family: &str, revision: usize) -> String {
        format!("{}{family}:{revision}", self.task_definition_prefix())
    }
    fn task_definition_prefix(&self) -> String {
        format!(
            "arn:aws:ecs:{}:{}:task-definition/",
            self.region, self.account
        )
    }
    fn service_arn(&self, cluster: &str, name: &str) -> String {
        format!(
            "arn:aws:ecs:{}:{}:service/{cluster}/{name}",
            self.region, self.account
        )
    }
}

#[derive(Default)]
struct State {
    clusters: BTreeMap<(Scope, String), ClusterRecord>,
    container_instances: BTreeMap<(Scope, String, Uuid), ContainerInstanceRecord>,
    container_instances_by_ec2: BTreeMap<(Scope, String), (String, Uuid)>,
    definitions: BTreeMap<(Scope, String), Vec<Value>>,
    tasks: BTreeMap<(Scope, String), TaskRecord>,
    task_tokens: BTreeMap<(Scope, String), (String, String)>,
    services: BTreeMap<(Scope, String, String), ServiceRecord>,
    inactive_services: BTreeMap<(Scope, String, String), ServiceRecord>,
}

const FARGATE: &str = "FARGATE";
const CONTAINER_EXITED_REASON: &str = "Essential container exited";
const EC2: &str = "EC2";
const AWSVPC: &str = "awsvpc";
const BRIDGE: &str = "bridge";
const DYNAMIC_HOST_PORT: u16 = 0;
// Bound scheduling and scale-down work for each EC2 service while holding reconcile_lock.
const EC2_SERVICE_TASK_BATCH_SIZE: usize = 4;
// Bound retained DescribeServices history independently of the active service quota.
const MAX_INACTIVE_SERVICES: usize = 64;
const MAX_RUN_TASK_CLIENT_TOKEN: usize = 64;
const MAX_AWSVPC_SECURITY_GROUPS: usize = 5;
const MAX_EC2_STOP_REASON_BYTES: usize = 4096;
const MAX_CAPACITY_PROVIDER_BASE: i64 = 100_000;
const MAX_CAPACITY_PROVIDER_WEIGHT: i64 = 1_000;
const MAX_CAPACITY_PROVIDER_FILTERS: usize = 100;
const MAX_CAPACITY_PROVIDER_PAGE_SIZE: i64 = 10;

#[derive(Clone, Deserialize, serde::Serialize)]
struct ClusterRecord {
    active: bool,
    fargate_associated: bool,
    default_strategy: Vec<CapacityProviderStrategyItem>,
}

#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CapacityProviderStrategyItem {
    capacity_provider: String,
    #[serde(default)]
    base: i64,
    #[serde(default)]
    weight: i64,
}

fn validate_strategy(
    strategy: &[CapacityProviderStrategyItem],
    fargate_associated: bool,
) -> Result<(), EcsError> {
    match strategy {
        [] => Ok(()),
        [item]
            if fargate_associated
                && item.capacity_provider == FARGATE
                && (0..=MAX_CAPACITY_PROVIDER_BASE).contains(&item.base)
                && (1..=MAX_CAPACITY_PROVIDER_WEIGHT).contains(&item.weight) =>
        {
            Ok(())
        }
        _ => Err(EcsError::InvalidParameter(
            format!("Use one associated FARGATE capacity provider with base 0..{MAX_CAPACITY_PROVIDER_BASE} and weight 1..{MAX_CAPACITY_PROVIDER_WEIGHT}"),
        )),
    }
}

fn select_strategy(
    cluster: &ClusterRecord,
    launch_type: Option<&str>,
    strategy: Option<Vec<CapacityProviderStrategyItem>>,
) -> Result<Vec<CapacityProviderStrategyItem>, EcsError> {
    let requested = strategy.unwrap_or_default();
    let effective = match (launch_type, requested.is_empty()) {
        (Some(FARGATE), true) => return Ok(Vec::new()),
        (Some(_), _) => {
            return Err(EcsError::InvalidParameter(
                "Use launchType FARGATE or a FARGATE capacity provider strategy".into(),
            ))
        }
        (None, true) => cluster.default_strategy.clone(),
        (None, false) => requested,
    };
    if effective.is_empty() {
        return Err(EcsError::InvalidParameter(
            "A FARGATE launch type or capacity provider strategy is required".into(),
        ));
    }
    validate_strategy(&effective, cluster.fargate_associated)?;
    Ok(effective)
}

#[derive(Clone)]
pub struct TaskLaunch {
    pub ec2: Option<Ec2TaskPlacement>,
    pub task_id: String,
    pub container_name: String,
    pub image: String,
    pub entry_point: Option<Vec<String>>,
    pub command: Option<Vec<String>>,
    pub user: Option<String>,
    pub readonly_root_filesystem: bool,
    pub environment: HashMap<String, String>,
    pub memory_mb: u32,
    pub cpu: u32,
    pub task_cpu_limit: Option<u32>,
    pub container_cpu_shares: u32,
    pub subnets: Vec<String>,
    pub security_groups: Vec<String>,
    pub account: String,
    pub region: String,
    pub port: u16,
    pub task_role_arn: Option<String>,
    pub execution_role_arn: Option<String>,
    pub log_configuration: Option<TaskLogConfiguration>,
}

impl TaskLaunch {
    pub const NO_APPLICATION_PORT: u16 = 0;
    pub const MAX_USER_BYTES: usize = 256;
}

fn valid_container_user(identity: &str) -> bool {
    let mut parts = identity.split(':');
    let valid_part = |part: &str| {
        !part.is_empty()
            && !part.chars().any(char::is_control)
            && (!part.bytes().all(|byte| byte.is_ascii_digit()) || part.parse::<i32>().is_ok())
    };
    identity.len() <= TaskLaunch::MAX_USER_BYTES
        && parts.next().is_some_and(valid_part)
        && parts.next().is_none_or(valid_part)
        && parts.next().is_none()
}

#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskLogConfiguration {
    pub log_driver: String,
    pub options: BTreeMap<String, String>,
}

#[derive(Clone, Deserialize, serde::Serialize)]
pub struct TaskNetworkInfo {
    pub eni_id: String,
    pub private_ip: std::net::Ipv4Addr,
    pub subnet_id: String,
}

#[derive(Clone, Deserialize, serde::Serialize)]
pub struct TaskNetworkBinding {
    pub host_port: u16,
    pub container_port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskRuntimeStatus {
    Running,
    Stopped { exit_code: Option<i32> },
    CleanupPending,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskStartError {
    ImagePull,
    ImagePullDenied,
    PublicImagePullDenied,
    ImageConfiguration,
    MissingCommand,
    InstanceUnavailable,
    HostPortUnavailable(Option<u16>),
    Network,
    GuestPreparation(&'static str),
    RuntimeUnavailable,
    RuntimeStart,
    BridgeUnsupported,
}

impl std::fmt::Display for TaskStartError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ImagePull => "The task image could not be pulled",
            Self::ImagePullDenied => "The execution role does not authorize the task image pull",
            Self::PublicImagePullDenied => "The public registry denied the anonymous image pull",
            Self::ImageConfiguration => {
                "The task image could not be unpacked or has an invalid configuration"
            }
            Self::MissingCommand => "The task image has no command",
            Self::InstanceUnavailable => {
                "The EC2 container instance is disconnected or outside the task placement network"
            }
            Self::HostPortUnavailable(Some(DYNAMIC_HOST_PORT) | None) => {
                "No TCP host port is available on the EC2 container instance"
            }
            Self::HostPortUnavailable(Some(port)) => {
                return write!(
                    formatter,
                    "Unable to reserve TCP host port {port} on the EC2 container instance"
                )
            }
            Self::Network => "The task network could not be prepared",
            Self::GuestPreparation(detail) => detail,
            Self::RuntimeUnavailable => "The required rootless OCI runtime is unavailable",
            Self::RuntimeStart => "The rootless OCI runtime could not start the task",
            Self::BridgeUnsupported => "The task requires bridge networking support",
        })
    }
}

#[async_trait]
pub trait TaskRuntime: Send + Sync {
    fn supports_execution_identity(&self) -> bool {
        false
    }
    fn supports_awslogs(&self) -> bool {
        false
    }
    async fn preflight(
        &self,
        image: &str,
        account: &str,
        region: &str,
        subnets: &[String],
        security_groups: &[String],
    ) -> Result<(), String>;
    async fn preflight_bridge(
        &self,
        _image: &str,
        _account: &str,
        _region: &str,
    ) -> Result<(), String> {
        Ok(())
    }
    async fn start(&self, task: &TaskLaunch) -> Result<TaskNetworkInfo, TaskStartError>;
    async fn start_bridge(
        &self,
        _task: &TaskLaunch,
        _host_port: Option<u16>,
    ) -> Result<Option<TaskNetworkBinding>, TaskStartError> {
        Err(TaskStartError::BridgeUnsupported)
    }
    async fn stop(&self, task_id: &str) -> Result<(), String>;
    async fn stop_status(&self, task_id: &str) -> Result<Option<i32>, String> {
        self.stop(task_id).await.map(|()| None)
    }
    async fn running(&self, task_id: &str) -> bool;
    async fn status(&self, task_id: &str) -> TaskRuntimeStatus {
        if self.running(task_id).await {
            TaskRuntimeStatus::Running
        } else {
            TaskRuntimeStatus::Stopped { exit_code: None }
        }
    }
}

#[derive(Clone, Copy, Deserialize, serde::Serialize)]
enum TaskStopCode {
    TaskFailedToStart,
}

#[derive(Clone, Deserialize, serde::Serialize)]
struct TaskRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ec2: Option<Ec2Reservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(skip)]
    runtime_completed: bool,
    cluster: String,
    definition: String,
    container: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container_override: Option<ContainerOverride>,
    status: String,
    network: Option<TaskNetworkInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bridge_binding: Option<TaskNetworkBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stop_code: Option<TaskStopCode>,
    stopped_reason: Option<String>,
    #[serde(skip, default = "std::time::Instant::now")]
    started_at: std::time::Instant,
    #[serde(skip)]
    drain_until: Option<std::time::Instant>,
    #[serde(default)]
    service_name: Option<String>,
    #[serde(default)]
    uses_capacity_provider: bool,
    #[serde(skip)]
    replacement_pending: bool,
}

// Local diagnostic history per replica service and launch type.
const MAX_STOPPED_SERVICE_TASKS: usize = 32;

impl State {
    fn prune_stopped_service_tasks(&mut self, scope: &Scope, arn: &str, record: &TaskRecord) {
        let Some(service) = record
            .service_name
            .as_deref()
            .filter(|_| record.status == "STOPPED")
        else {
            return;
        };
        let mut history: Vec<_> = self
            .tasks
            .iter()
            .filter(|((owner, id), task)| {
                owner == scope
                    && id != arn
                    && task.ec2.is_some() == record.ec2.is_some()
                    && task.cluster == record.cluster
                    && task.status == "STOPPED"
                    && task.service_name.as_deref() == Some(service)
            })
            .map(|(key, task)| (task.started_at, key.clone()))
            .collect();
        let excess = history.len().saturating_sub(MAX_STOPPED_SERVICE_TASKS - 1);
        if excess > 0 {
            history.sort_unstable();
            for (_, key) in history.into_iter().take(excess) {
                self.tasks.remove(&key);
            }
        }
    }
}

impl TaskRecord {
    fn target_fields(&self, lb: &LoadBalancer) -> Result<[(&'static str, String); 3], EcsError> {
        let (id, port) = match (&self.network, &self.bridge_binding, &self.ec2) {
            (Some(network), None, _) => (network.private_ip.to_string(), lb.container_port),
            (None, Some(binding), Some(reservation))
                if binding.container_port == lb.container_port =>
            {
                (reservation.placement.instance_id.clone(), binding.host_port)
            }
            _ => return Err(EcsError::Internal),
        };
        Ok([
            ("TargetGroupArn", lb.target_group_arn.clone()),
            ("Targets.member.1.Id", id),
            ("Targets.member.1.Port", port.to_string()),
        ])
    }

    fn retain_runtime_completion(&mut self, current: &Self) {
        self.runtime_completed |= current.runtime_completed;
        self.exit_code = self.exit_code.or(current.exit_code);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetHealth {
    Healthy,
    Unhealthy,
    Other,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum ServiceLaunchType {
    #[default]
    Fargate,
    Ec2,
}

impl ServiceLaunchType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Fargate => FARGATE,
            Self::Ec2 => EC2,
        }
    }

    fn maximum_desired_count(self) -> usize {
        match self {
            Self::Ec2 => MAX_EC2_SERVICE_REPLICAS,
            Self::Fargate => MAX_LOCAL_FARGATE_SERVICE_REPLICAS,
        }
    }

    fn validate_desired_count(self, desired: u32) -> Result<usize, EcsError> {
        let desired = desired as usize;
        let maximum = self.maximum_desired_count();
        if desired <= maximum {
            return Ok(desired);
        }
        Err(match self {
            Self::Ec2 => {
                EcsError::InvalidParameter(format!("desiredCount must be at most {maximum}"))
            }
            Self::Fargate => {
                EcsError::Client(format!("Only desiredCount 0..{maximum} is supported"))
            }
        })
    }

    fn task_batch_size(self) -> usize {
        match self {
            Self::Ec2 => EC2_SERVICE_TASK_BATCH_SIZE,
            Self::Fargate => usize::MAX,
        }
    }
}

#[derive(Clone, Deserialize, serde::Serialize)]
struct ServiceRecord {
    #[serde(default)]
    launch_type: ServiceLaunchType,
    cluster: String,
    name: String,
    definition: String,
    desired: usize,
    network: NetworkConfiguration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bridge_target_vpc: Option<String>,
    #[serde(skip)]
    tasks: Vec<String>,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deletion: Option<ServiceDeletion>,
    load_balancers: Vec<LoadBalancer>,
    health_grace_seconds: u32,
    #[serde(default)]
    rolling_deployment: RollingDeployment,
    #[serde(default)]
    capacity_provider_strategy: Vec<CapacityProviderStrategyItem>,
    #[serde(default)]
    deployment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    create_token: Option<ServiceCreateToken>,
    #[serde(skip)]
    deployment_ready: bool,
    #[serde(skip)]
    last_error: Option<String>,
}

#[derive(Clone, Copy, Deserialize, serde::Serialize)]
enum ServiceDeletion {
    Requested,
    Inactive(u64),
}

impl ServiceRecord {
    fn inactive_order(&self) -> Option<u64> {
        match self.deletion {
            Some(ServiceDeletion::Inactive(order)) => Some(order),
            Some(ServiceDeletion::Requested) | None => None,
        }
    }
}

#[derive(Clone, Deserialize, serde::Serialize)]
struct ServiceCreateToken {
    value: String,
    parameters: Value,
}

type ReconcilerSlot = Mutex<Option<tokio::task::JoinHandle<()>>>;

pub(crate) struct EcsHandler {
    state: Arc<Mutex<State>>,
    runtime: Option<Arc<dyn TaskRuntime>>,
    pub(crate) container_runtime: Option<Arc<dyn ContainerInstanceRuntime>>,
    reconcile_lock: Arc<tokio::sync::Mutex<()>>,
    #[cfg(test)]
    dispatcher: Option<Arc<InternalDispatcher>>,
    registry: std::sync::Weak<ServiceRegistry>,
    worker: Arc<ReconcilerSlot>,
    persistence: Option<Arc<Persistence>>,
    launch_lock: Arc<tokio::sync::Mutex<()>>,
}
impl EcsHandler {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_runtime(None)
    }
    pub(crate) fn with_runtime(runtime: Option<Arc<dyn TaskRuntime>>) -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            runtime,
            container_runtime: None,
            reconcile_lock: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            dispatcher: None,
            registry: std::sync::Weak::new(),
            worker: Arc::default(),
            persistence: None,
            launch_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
    pub(crate) fn with_registry(
        runtime: Option<Arc<dyn TaskRuntime>>,
        registry: std::sync::Weak<ServiceRegistry>,
    ) -> Self {
        let mut handler = Self::with_runtime(runtime);
        handler.registry = registry;
        handler
    }
    #[cfg(test)]
    pub(crate) fn with_dispatcher(
        runtime: Option<Arc<dyn TaskRuntime>>,
        dispatcher: Arc<InternalDispatcher>,
        registry: std::sync::Weak<ServiceRegistry>,
    ) -> Self {
        let mut handler = Self::with_registry(runtime, registry);
        handler.dispatcher = Some(dispatcher);
        handler
    }
    pub(crate) async fn with_state(
        runtime: Option<Arc<dyn TaskRuntime>>,
        registry: std::sync::Weak<ServiceRegistry>,
        database: Arc<locallycloud_state::StateDb>,
    ) -> Result<Self, PersistError> {
        let (store, state) = tokio::task::spawn_blocking(move || -> Result<_, PersistError> {
            let store = Arc::new(Persistence::new(
                database,
                locallycloud_state::StateCipher::from_env()?,
            )?);
            let state = store.restore()?;
            Ok((store, state))
        })
        .await??;
        let mut handler = Self::with_registry(runtime, registry);
        handler.state = Arc::new(Mutex::new(state));
        handler.persistence = Some(store);
        Ok(handler)
    }
    fn fork(&self) -> Self {
        Self {
            state: self.state.clone(),
            runtime: self.runtime.clone(),
            container_runtime: self.container_runtime.clone(),
            reconcile_lock: self.reconcile_lock.clone(),
            #[cfg(test)]
            dispatcher: self.dispatcher.clone(),
            registry: self.registry.clone(),
            worker: Arc::default(),
            persistence: self.persistence.clone(),
            launch_lock: self.launch_lock.clone(),
        }
    }
    async fn persist(
        &self,
        scope: &Scope,
        kind: &str,
        name: &str,
        value: Option<Value>,
    ) -> Result<(), EcsError> {
        let Some(store) = self.persistence.clone() else {
            return Ok(());
        };
        let scope = scope.clone();
        let kind = kind.to_owned();
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || match value {
            Some(value) => store.save(&scope, &kind, &name, &value),
            None => store.delete(&scope, &kind, &name),
        })
        .await
        .map_err(|_| EcsError::Internal)?
        .map_err(|_| EcsError::Internal)
    }
    fn persist_sync(
        &self,
        scope: &Scope,
        kind: &str,
        name: &str,
        value: &Value,
    ) -> Result<(), EcsError> {
        if let Some(store) = &self.persistence {
            store
                .save(scope, kind, name, value)
                .map_err(|_| EcsError::Internal)?;
        }
        Ok(())
    }
    pub(crate) fn start_reconciler(&self) {
        self.start_reconciler_in(&self.worker);
    }

    fn start_reconciler_in(&self, slot: &Arc<ReconcilerSlot>) {
        let Ok(mut worker) = slot.lock() else {
            return;
        };
        if worker.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        let handler = self.fork();
        let slot = Arc::downgrade(slot);
        *worker = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                let _guard = handler.reconcile_lock.lock().await;
                let (keys, has_ec2_tasks) = match handler.state.lock() {
                    Ok(state) => (
                        state.services.keys().cloned().collect::<Vec<_>>(),
                        state.tasks.values().any(TaskRecord::holds_ec2_capacity),
                    ),
                    Err(_) => return,
                };
                if keys.is_empty() && !has_ec2_tasks {
                    // Release the slot before allowing a new launch past reconcile_lock.
                    if let Some(slot) = slot.upgrade() {
                        if let Ok(mut worker) = slot.lock() {
                            worker.take();
                        }
                    }
                    return;
                }
                if has_ec2_tasks {
                    handler.refresh_ec2_tasks(None).await;
                }
                for key in keys {
                    // An unsuccessful pass is retried; partial work remains recorded for cleanup.
                    if let Err(error) = handler.reconcile_service(&key).await {
                        if let Ok(mut state) = handler.state.lock() {
                            if let Some(service) = state.services.get_mut(&key) {
                                service.last_error = Some(AwsError::from(error).message);
                            }
                        }
                    }
                }
            }
        }));
    }
    async fn query(
        &self,
        scope: &Scope,
        service: &str,
        action: &str,
        fields: &[(&str, String)],
    ) -> Result<String, EcsError> {
        let from_registry = || {
            self.registry
                .upgrade()
                .and_then(|registry| registry.internal_dispatcher())
        };
        #[cfg(not(test))]
        let dispatcher = from_registry();
        #[cfg(test)]
        let dispatcher = self.dispatcher.clone().or_else(from_registry);
        let dispatcher = dispatcher
            .ok_or_else(|| EcsError::Client("Service integration is unavailable".into()))?;
        let encode = |value: &str| {
            value
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect::<String>()
        };
        let mut body = format!(
            "Action={action}&Version={}",
            if service == "ec2" {
                "2016-11-15"
            } else {
                "2015-12-01"
            }
        );
        for (name, value) in fields {
            body.push_str(&format!("&{name}={}", encode(value)));
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "application/x-www-form-urlencoded"
                .parse()
                .map_err(|_| EcsError::Internal)?,
        );
        headers.insert(
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential=local/19700101/{}/{service}/aws4_request",
                scope.region
            )
            .parse()
            .map_err(|_| EcsError::Internal)?,
        );
        let mut identity = CallerIdentity::ServicePrincipal {
            service: "ecs".into(),
        };
        if let Some(evaluator) = self
            .registry
            .upgrade()
            .and_then(|registry| {
                registry
                    .authorization_evaluator(&locallycloud_core::registry::ServiceName::new("iam"))
            })
            .filter(|evaluator| evaluator.strict_sigv4_required())
        {
            let role_arn = format!(
                "arn:aws:iam::{}:role/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS",
                scope.account
            );
            let resource = if action.starts_with("Describe") {
                "*".into()
            } else {
                fields
                    .iter()
                    .find(|(name, _)| {
                        matches!(*name, "TargetGroupArn" | "TargetGroupArns.member.1")
                    })
                    .map(|(_, value)| value.clone())
                    .unwrap_or_else(|| "*".into())
            };
            evaluator
                .authorize_service_role_execution(ServiceRoleAuthorizationRequest {
                    execution_region: Some(scope.region.clone()),
                    delegated_caller: None,
                    caller_context: Default::default(),
                    source_arn: None,
                    caller: RequestIdentity {
                        account_id: scope.account.clone(),
                        access_key_id: None,
                        arn: None,
                    },
                    role_arn: role_arn.clone(),
                    service_principal: "ecs.amazonaws.com".into(),
                    action: format!("{service}:{action}"),
                    resource,
                })
                .map_err(|_| EcsError::AccessDenied)?;
            identity = CallerIdentity::AssumedRole {
                role_arn,
                session_name: "ecs-service".into(),
            };
        }
        IdentityPropagator::attach(&mut headers, &identity);
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            dispatcher.dispatch_scoped(
                &Method::POST,
                &http::Uri::from_static("/"),
                &headers,
                bytes::Bytes::from(body),
                &Uuid::new_v4().to_string(),
                &scope.account,
                &scope.region,
            ),
        )
        .await
        .map_err(|_| EcsError::Client("Service integration timed out".into()))?;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), MAX_BODY)
            .await
            .map_err(|_| EcsError::Client("Invalid integration response".into()))?;
        if !status.is_success() {
            return Err(EcsError::Client(format!("{action} failed ({status})")));
        }
        String::from_utf8(body.to_vec()).map_err(|_| EcsError::Internal)
    }
    async fn target(
        &self,
        scope: &Scope,
        lb: &LoadBalancer,
        task: &TaskRecord,
        register: bool,
    ) -> Result<(), EcsError> {
        self.query(
            scope,
            "elasticloadbalancing",
            if register {
                "RegisterTargets"
            } else {
                "DeregisterTargets"
            },
            &task.target_fields(lb)?,
        )
        .await?;
        Ok(())
    }

    async fn target_health(
        &self,
        scope: &Scope,
        lb: &LoadBalancer,
        task: &TaskRecord,
    ) -> Result<TargetHealth, EcsError> {
        let health = self
            .query(
                scope,
                "elasticloadbalancing",
                "DescribeTargetHealth",
                &task.target_fields(lb)?,
            )
            .await?;
        Ok(match xml_text(&health, "State") {
            Some("healthy") => TargetHealth::Healthy,
            Some("unhealthy") => TargetHealth::Unhealthy,
            _ => TargetHealth::Other,
        })
    }

    async fn preflight_service_image(
        &self,
        scope: &Scope,
        execution_role: Option<&str>,
        image: &str,
        network: Option<&AwsvpcConfiguration>,
    ) -> Result<(), EcsError> {
        self.authorize_image_execution(scope, execution_role, image)?;
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| EcsError::Client("ECS task runtime is unavailable".into()))?;
        match network {
            Some(network) => {
                runtime
                    .preflight(
                        image,
                        &scope.account,
                        &scope.region,
                        &network.subnets,
                        network.security_groups.as_deref().unwrap_or(&[]),
                    )
                    .await
            }
            None => {
                runtime
                    .preflight_bridge(image, &scope.account, &scope.region)
                    .await
            }
        }
        .map_err(EcsError::Client)
    }
    fn operation<'a>(&self, request: &'a ServiceRequest) -> Result<&'a str, EcsError> {
        if request.method != Method::POST
            || request.uri.path() != "/"
            || request.uri.query().is_some()
        {
            return Err(EcsError::UnknownOperation);
        }
        validate_content_type(&request.headers)?;
        if request.body.len() > MAX_BODY {
            return Err(EcsError::Client("Request body is too large".into()));
        }
        request
            .headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix(TARGET_PREFIX))
            .and_then(|v| v.strip_prefix('.'))
            .ok_or(EcsError::UnknownOperation)
    }
    fn authorize_image_execution(
        &self,
        scope: &Scope,
        role: Option<&str>,
        image: &str,
    ) -> Result<(), EcsError> {
        let registry = self.registry.upgrade();
        let destination_enforces_pull = registry.as_ref().is_some_and(|registry| {
            registry
                .native_handler(&locallycloud_core::registry::ServiceName::new("ecr"))
                .is_some()
        });
        let evaluator = registry.and_then(|registry| {
            registry.authorization_evaluator(&locallycloud_core::registry::ServiceName::new("iam"))
        });
        let Some(role) = role else {
            return if evaluator
                .as_ref()
                .is_some_and(|evaluator| evaluator.strict_sigv4_required())
                && !matches!(
                    ImageSource::parse(image, &scope.account, &scope.region),
                    Ok(ImageSource::DockerHub { .. })
                ) {
                Err(EcsError::AccessDenied)
            } else {
                Ok(())
            };
        };
        let image = ImageSource::parse(image, &scope.account, &scope.region)
            .map_err(|error| EcsError::Client(error.to_string()))?;
        let evaluator = evaluator.ok_or(EcsError::AccessDenied)?;
        let role_request = |action: &str, resource: &str| ServiceRoleAuthorizationRequest {
            execution_region: Some(scope.region.clone()),
            delegated_caller: None,
            caller_context: Default::default(),
            source_arn: None,
            caller: RequestIdentity {
                account_id: scope.account.clone(),
                access_key_id: None,
                arn: None,
            },
            role_arn: role.into(),
            service_principal: "ecs-tasks.amazonaws.com".into(),
            action: action.into(),
            resource: resource.into(),
        };
        let repository = match image {
            ImageSource::LocalEcr { repository, .. } => repository,
            ImageSource::DockerHub { .. } => {
                return evaluator
                    .authorize_service_role_trust(role_request("sts:AssumeRole", role))
                    .map_err(|_| EcsError::AccessDenied);
            }
        };
        let resource = format!(
            "arn:aws:ecr:{}:{}:repository/{repository}",
            scope.region, scope.account
        );
        for (action, resource) in [
            ("ecr:GetAuthorizationToken", "*"),
            ("ecr:BatchGetImage", resource.as_str()),
            ("ecr:GetDownloadUrlForLayer", resource.as_str()),
        ] {
            if destination_enforces_pull && action != "ecr:GetAuthorizationToken" {
                continue;
            }
            evaluator
                .authorize_service_role_execution(role_request(action, resource))
                .map_err(|_| EcsError::AccessDenied)?;
        }
        Ok(())
    }
    fn authorize_roles<'a>(
        &self,
        request: &ServiceRequest,
        roles: impl Iterator<Item = &'a str>,
    ) -> Result<(), EcsError> {
        for role in roles {
            let prefix = format!("arn:aws:iam::{}:role/", request.account_id);
            if !role.starts_with(&prefix) || role.len() <= prefix.len() || role.len() > 2048 {
                return Err(EcsError::Client("Role must belong to this account".into()));
            }
            let evaluator = self
                .registry
                .upgrade()
                .and_then(|registry| {
                    registry.authorization_evaluator(
                        &locallycloud_core::registry::ServiceName::new("iam"),
                    )
                })
                .ok_or(EcsError::AccessDenied)?;
            evaluator
                .authorize_service_role_assignment(ServiceRoleAuthorizationRequest {
                    execution_region: Some(request.region.clone()),
                    delegated_caller: locallycloud_core::integration::identity::trusted_role(
                        request,
                    ),
                    caller_context:
                        locallycloud_core::integration::request_context::verified_request_context(
                            request,
                        ),
                    source_arn: None,
                    caller: RequestIdentity {
                        account_id: request.account_id.clone(),
                        access_key_id: request
                            .headers
                            .get("authorization")
                            .and_then(|value| value.to_str().ok())
                            .and_then(RequestIdentity::access_key_from_authorization),
                        arn: None,
                    },
                    role_arn: role.into(),
                    service_principal: "ecs-tasks.amazonaws.com".into(),
                    action: "sts:AssumeRole".into(),
                    resource: role.into(),
                })
                .map_err(|_| EcsError::AccessDenied)?;
        }
        Ok(())
    }
    fn authorize_definition(
        &self,
        request: &ServiceRequest,
        identifier: &str,
    ) -> Result<String, EcsError> {
        let result = self.describe_task_definition(
            DescribeTaskDefinition {
                task_definition: identifier.into(),
                include: None,
            },
            &Scope::new(request),
        )?;
        let definition = &result["taskDefinition"];
        self.authorize_roles(
            request,
            [
                definition["taskRoleArn"].as_str(),
                definition["executionRoleArn"].as_str(),
            ]
            .into_iter()
            .flatten(),
        )?;
        definition["taskDefinitionArn"]
            .as_str()
            .map(str::to_owned)
            .ok_or(EcsError::Internal)
    }
    fn process(&self, request: &ServiceRequest) -> Result<Value, EcsError> {
        let target = self.operation(request)?;
        let scope = Scope::new(request);
        match target {
            "CreateCluster" => self.create_cluster(decode(&request.body)?, &scope),
            "DescribeClusters" => self.describe_clusters(decode(&request.body)?, &scope),
            "PutClusterCapacityProviders" => {
                self.put_cluster_capacity_providers(decode(&request.body)?, &scope)
            }
            "DescribeCapacityProviders" => {
                self.describe_capacity_providers(decode(&request.body)?, &scope)
            }
            "ListClusters" => self.list_clusters(decode(&request.body)?, &scope),
            "ListContainerInstances" => {
                self.list_container_instances(decode(&request.body)?, &scope)
            }
            "DeleteCluster" => self.delete_cluster(decode(&request.body)?, &scope),
            "DeregisterContainerInstance" => {
                self.deregister_container_instance(decode(&request.body)?, &scope)
            }
            "RegisterTaskDefinition" => {
                let input: RegisterTaskDefinition = decode(&request.body)?;
                self.authorize_roles(
                    request,
                    [
                        input.task_role_arn.as_deref(),
                        input.execution_role_arn.as_deref(),
                    ]
                    .into_iter()
                    .flatten(),
                )?;
                self.register_task_definition(input, &scope)
            }
            "DeregisterTaskDefinition" => {
                self.deregister_task_definition(decode(&request.body)?, &scope)
            }
            "DescribeTaskDefinition" => {
                self.describe_task_definition(decode(&request.body)?, &scope)
            }
            _ => Err(EcsError::UnknownOperation),
        }
    }
    async fn process_async(&self, request: &ServiceRequest) -> Result<Value, EcsError> {
        let operation = self.operation(request)?;
        if !matches!(operation, "RunTask" | "CreateService" | "UpdateService") {
            self.authorize_operator(request, None, false)?;
        }
        match operation {
            "RunTask" => {
                let mut input: RunTask = decode(&request.body)?;
                if input.launch_type.as_deref() == Some(EC2) {
                    input.resolved_definition =
                        Some(self.authorize_definition(request, &input.task_definition)?);
                    let handler = self.fork();
                    let worker = Arc::downgrade(&self.worker);
                    let request = request.clone();
                    // Keep the reservation and launch ordered even if the client disconnects.
                    tokio::spawn(async move {
                        let _guard = handler.reconcile_lock.lock().await;
                        let result = handler
                            .run_task(input, &Scope::new(&request), Some(&request))
                            .await;
                        if let Some(worker) = worker.upgrade() {
                            if handler.state.lock().is_ok_and(|state| {
                                state.tasks.values().any(TaskRecord::holds_ec2_capacity)
                            }) {
                                handler.start_reconciler_in(&worker);
                            }
                        }
                        result
                    })
                    .await
                    .map_err(|_| EcsError::Internal)?
                } else {
                    let _guard = self.reconcile_lock.lock().await;
                    input.resolved_definition =
                        Some(self.authorize_definition(request, &input.task_definition)?);
                    self.run_task(input, &Scope::new(request), Some(request))
                        .await
                }
            }
            "DescribeTasks" => {
                self.describe_tasks(decode(&request.body)?, &Scope::new(request))
                    .await
            }
            "StopTask" => {
                let _guard = self.reconcile_lock.lock().await;
                self.stop_task(decode(&request.body)?, &Scope::new(request))
                    .await
            }
            "CreateService" => {
                let mut input: CreateService = decode(&request.body)?;
                if input.launch_type.as_deref() == Some(EC2) {
                    let handler = self.fork();
                    let worker = Arc::downgrade(&self.worker);
                    let request = request.clone();
                    tokio::spawn(async move {
                        let _guard = handler.reconcile_lock.lock().await;
                        input.task_definition =
                            handler.authorize_definition(&request, &input.task_definition)?;
                        let result = handler
                            .create_service(input, &Scope::new(&request), Some(&request))
                            .await;
                        if result.is_ok() {
                            if let Some(worker) = worker.upgrade() {
                                handler.start_reconciler_in(&worker);
                            }
                        }
                        result
                    })
                    .await
                    .map_err(|_| EcsError::Internal)?
                } else {
                    let _guard = self.reconcile_lock.lock().await;
                    input.task_definition =
                        self.authorize_definition(request, &input.task_definition)?;
                    self.create_service(input, &Scope::new(request), Some(request))
                        .await
                }
            }
            "DescribeServices" => {
                self.describe_services(decode(&request.body)?, &Scope::new(request))
                    .await
            }
            "UpdateService" => {
                let input = decode(&request.body)?;
                let request = request.clone();
                let handler = self.fork();
                // Finish publishing desired state even if the request is cancelled mid-write.
                tokio::spawn(async move { handler.update_service(input, &request).await })
                    .await
                    .map_err(|_| EcsError::Internal)?
            }
            "DeleteService" => {
                let input = decode(&request.body)?;
                let scope = Scope::new(request);
                let handler = self.fork();
                tokio::spawn(async move { handler.delete_service(input, &scope).await })
                    .await
                    .map_err(|_| EcsError::Internal)?
            }
            "ListTasks" => self.list_tasks(decode(&request.body)?, &Scope::new(request)),
            "ListServices" => self.list_services(decode(&request.body)?, &Scope::new(request)),
            "ListTaskDefinitions" => {
                self.list_task_definitions(decode(&request.body)?, &Scope::new(request))
            }
            "RegisterContainerInstance" => {
                self.register_container_instance(decode(&request.body)?, request)
                    .await
            }
            "DescribeContainerInstances" => {
                self.describe_container_instances(decode(&request.body)?, &Scope::new(request))
                    .await
            }
            "UpdateContainerInstancesState" => {
                self.update_container_instances_state(decode(&request.body)?, &Scope::new(request))
                    .await
            }
            _ => {
                if self.persistence.is_none() {
                    return self.process(request);
                }
                let _guard = self.reconcile_lock.lock().await;
                let handler = self.fork();
                let request = request.clone();
                tokio::task::spawn_blocking(move || handler.process(&request))
                    .await
                    .map_err(|_| EcsError::Internal)?
            }
        }
    }
    async fn run_task(
        &self,
        input: RunTask,
        scope: &Scope,
        request: Option<&ServiceRequest>,
    ) -> Result<Value, EcsError> {
        let _launch_guard = self.launch_lock.lock().await;
        let ec2 = input.launch_type.as_deref() == Some(EC2);
        if input.count.unwrap_or(1) != 1 {
            return Err(EcsError::Client(
                "Only one task per RunTask call is supported".into(),
            ));
        }
        if ec2
            && input
                .capacity_provider_strategy
                .as_ref()
                .is_some_and(|strategy| !strategy.is_empty())
        {
            return Err(EcsError::InvalidParameter(
                "Specify launchType or capacityProviderStrategy".into(),
            ));
        }
        if ec2
            && input.client_token.as_deref().is_some_and(|token| {
                token.is_empty()
                    || token.len() > MAX_RUN_TASK_CLIENT_TOKEN
                    || !token.bytes().all(|byte| byte.is_ascii_graphic())
            })
        {
            return Err(EcsError::InvalidParameter(format!(
                "clientToken must contain 1 to {MAX_RUN_TASK_CLIENT_TOKEN} printable non-space ASCII characters"
            )));
        }
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let (family, revision) = task_identifier(
            scope,
            input
                .resolved_definition
                .as_deref()
                .unwrap_or(&input.task_definition),
        )?;
        let strategy_fingerprint = input
            .capacity_provider_strategy
            .as_ref()
            .filter(|strategy| !strategy.is_empty())
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| EcsError::Internal)?;
        let (definition, container) = {
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            let definitions = state
                .definitions
                .get(&(scope.clone(), family))
                .ok_or_else(|| EcsError::Client("Task definition was not found".into()))?;
            let definition = revision
                .and_then(|n| definitions.get(n.saturating_sub(1)))
                .or_else(|| {
                    if revision.is_none() {
                        definitions
                            .iter()
                            .rev()
                            .find(|definition| definition["status"] == "ACTIVE")
                    } else {
                        None
                    }
                })
                .ok_or_else(|| EcsError::Client("Task definition was not found".into()))?
                .clone();
            if definition["status"] != "ACTIVE" && input.service_name.is_none() {
                return Err(EcsError::Client("Task definition is inactive".into()));
            }
            let launch_type = if ec2 { EC2 } else { FARGATE };
            let declares_compatibility = definition["requiresCompatibilities"]
                .as_array()
                .is_some_and(|values| values.iter().any(|value| value == launch_type));
            let inferred_ec2_compatibility = ec2
                && definition["compatibilities"]
                    .as_array()
                    .is_some_and(|values| values.iter().any(|value| value == EC2));
            if !declares_compatibility && !inferred_ec2_compatibility {
                return Err(EcsError::Client(format!(
                    "Task definition is not compatible with {launch_type}"
                )));
            }
            let containers = definition["containerDefinitions"]
                .as_array()
                .ok_or(EcsError::Internal)?;
            if containers.len() != 1 {
                return Err(EcsError::Client(
                    "Only one container per task is supported".into(),
                ));
            }
            (definition.clone(), containers[0].clone())
        };
        let platform = RuntimePlatform::compatibility(&definition)?;
        if !ec2 {
            platform.require_native()?;
        }
        let overrides = input
            .overrides
            .map(|overrides| {
                overrides.resolve(container["name"].as_str().ok_or(EcsError::Internal)?)
            })
            .transpose()?
            .flatten();
        let bridge = ec2 && definition["networkMode"] == BRIDGE;
        if ec2 && !bridge && definition["networkMode"] != AWSVPC {
            return Err(EcsError::UnsupportedMember(
                "EC2 networkMode other than awsvpc or bridge",
            ));
        }
        let network = if bridge {
            if input.network_configuration.is_some() {
                return Err(EcsError::InvalidParameter(
                    "networkConfiguration is only supported with awsvpc".into(),
                ));
            }
            AwsvpcConfiguration {
                subnets: Vec::new(),
                security_groups: None,
                assign_public_ip: None,
            }
        } else {
            let network = input
                .network_configuration
                .and_then(|v| v.awsvpc_configuration)
                .ok_or_else(|| EcsError::Client("RunTask requires awsvpcConfiguration".into()))?;
            if ec2
                && network
                    .security_groups
                    .as_ref()
                    .is_some_and(|groups| groups.len() > MAX_AWSVPC_SECURITY_GROUPS)
            {
                return Err(EcsError::InvalidParameter(format!(
                    "At most {MAX_AWSVPC_SECURITY_GROUPS} security groups are allowed"
                )));
            }
            if network.subnets.len() != 1
                || network
                    .assign_public_ip
                    .as_deref()
                    .is_some_and(|v| v != "DISABLED")
            {
                return Err(EcsError::Client("One private subnet is required".into()));
            }
            network
        };
        let mut token_fingerprint = format!(
            "{}|{}|{}|{}|{:?}{}{}",
            cluster,
            input.task_definition,
            network.subnets.join(","),
            network
                .security_groups
                .as_ref()
                .map(|v| v.join(","))
                .unwrap_or_default(),
            input.launch_type,
            strategy_fingerprint.as_deref().unwrap_or_default(),
            if bridge { "|bridge" } else { "" },
        );
        if let Some(overrides) = &overrides {
            token_fingerprint.push('|');
            token_fingerprint
                .push_str(&serde_json::to_string(overrides).map_err(|_| EcsError::Internal)?);
        }
        let (uses_capacity_provider, replay) = {
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            let cluster_record = active_cluster(&state, scope, &cluster)?;
            let previous = input
                .client_token
                .as_ref()
                .and_then(|token| state.task_tokens.get(&(scope.clone(), token.clone())));
            if previous.is_some_and(|(prior, _)| prior != &token_fingerprint) {
                return Err(EcsError::Client(
                    "Client token reused with different parameters".into(),
                ));
            }
            if let Some((arn, record)) = previous.and_then(|(_, arn)| {
                state
                    .tasks
                    .get(&(scope.clone(), arn.clone()))
                    .map(|record| (arn, record))
            }) {
                (
                    record.uses_capacity_provider,
                    Some(json!({"tasks":[task_value(arn, scope, record)],"failures":[]})),
                )
            } else if ec2 {
                (false, None)
            } else {
                let strategy = select_strategy(
                    cluster_record,
                    input.launch_type.as_deref(),
                    input.capacity_provider_strategy,
                )?;
                (!strategy.is_empty(), None)
            }
        };
        if let Some(request) = request {
            self.authorize_operator(
                request,
                input.resolved_definition.as_deref(),
                uses_capacity_provider,
            )?;
        }
        if let Some(replay) = replay {
            return Ok(replay);
        }
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| EcsError::Client("Fargate runtime is unavailable".into()))?;
        let port = match container["portMappings"].as_array().map(Vec::as_slice) {
            None | Some([]) => TaskLaunch::NO_APPLICATION_PORT,
            Some([mapping]) if mapping["protocol"].as_str().is_none_or(|v| v == "tcp") => mapping
                ["containerPort"]
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())
                .filter(|value| *value > 0)
                .ok_or_else(|| EcsError::Client("Invalid container port".into()))?,
            _ => {
                return Err(EcsError::Client(
                    "At most one TCP port mapping is supported".into(),
                ))
            }
        };
        let host_port = match container["portMappings"].as_array().map(Vec::as_slice) {
            Some([mapping]) if bridge => Some(
                mapping["hostPort"]
                    .as_u64()
                    .and_then(|value| u16::try_from(value).ok())
                    .unwrap_or(DYNAMIC_HOST_PORT),
            ),
            _ => None,
        };
        let resources = TaskResources::from_definition(&definition, &container, ec2)?;
        let size = resources.size;
        let task_id = Uuid::new_v4().to_string();
        let image = container["image"]
            .as_str()
            .ok_or(EcsError::Internal)?
            .to_owned();
        let arguments = |key: &str| {
            container[key].as_array().map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
        };
        let environment = container["environment"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| {
                Some((
                    e["name"].as_str()?.to_owned(),
                    e["value"].as_str()?.to_owned(),
                ))
            })
            .collect();
        let mut task = TaskLaunch {
            ec2: None,
            task_id: task_id.clone(),
            container_name: container["name"]
                .as_str()
                .ok_or(EcsError::Internal)?
                .to_owned(),
            image,
            entry_point: arguments("entryPoint"),
            command: arguments("command"),
            user: container["user"].as_str().map(str::to_owned),
            readonly_root_filesystem: container["readonlyRootFilesystem"]
                .as_bool()
                .unwrap_or_default(),
            environment,
            memory_mb: size.memory_mib,
            cpu: size.cpu_units,
            task_cpu_limit: resources.task_cpu_limit,
            container_cpu_shares: resources.container_cpu_shares,
            subnets: network.subnets,
            security_groups: network.security_groups.unwrap_or_default(),
            account: scope.account.clone(),
            region: scope.region.clone(),
            port,
            task_role_arn: definition["taskRoleArn"].as_str().map(str::to_owned),
            execution_role_arn: definition["executionRoleArn"].as_str().map(str::to_owned),
            log_configuration: container
                .get("logConfiguration")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| EcsError::Internal)?,
        };
        if let Some(overrides) = &overrides {
            overrides.apply(&mut task);
        }
        if (task.task_role_arn.is_some() || task.execution_role_arn.is_some())
            && !runtime.supports_execution_identity()
        {
            return Err(EcsError::Client(
                "Configured ECS runtime does not support task execution identities".into(),
            ));
        }
        if task.log_configuration.is_some() && !runtime.supports_awslogs() {
            return Err(EcsError::Client(
                "Configured ECS runtime does not support awslogs".into(),
            ));
        }
        self.authorize_image_execution(scope, task.execution_role_arn.as_deref(), &task.image)?;
        let arn = format!(
            "arn:aws:ecs:{}:{}:task/{}/{}",
            scope.region, scope.account, cluster, task_id
        );
        let reservation = if ec2 {
            let (preflight, placement_network) = if bridge {
                (
                    runtime
                        .preflight_bridge(&task.image, &task.account, &task.region)
                        .await,
                    Ec2PlacementNetwork::Bridge {
                        host_port,
                        target_vpc: input.bridge_target_vpc.as_deref(),
                    },
                )
            } else {
                let subnet = task.subnets.first().ok_or(EcsError::Internal)?;
                (
                    runtime
                        .preflight(
                            &task.image,
                            &task.account,
                            &task.region,
                            &task.subnets,
                            &task.security_groups,
                        )
                        .await,
                    Ec2PlacementNetwork::AwsVpc(subnet),
                )
            };
            preflight.map_err(|_| {
                EcsError::InvalidParameter("Invalid task image or network configuration".into())
            })?;
            self.refresh_ec2_tasks(Some(scope)).await;
            match self
                .select_ec2_placement(scope, &cluster, placement_network, size, platform)
                .await?
            {
                PlacementOutcome::Selected(placement) => {
                    task.ec2 = Some(placement.clone());
                    Some(Ec2Reservation {
                        placement,
                        size,
                        static_host_port: host_port.filter(|port| *port != DYNAMIC_HOST_PORT),
                        token: input
                            .client_token
                            .as_ref()
                            .map(|token| (token.clone(), token_fingerprint.clone())),
                    })
                }
                PlacementOutcome::Failure(failure) => return Ok(failure),
            }
        } else {
            None
        };
        let initialization_failure = if let Some(secrets) = container.get("secrets") {
            let secrets: Vec<TaskSecret> =
                serde_json::from_value(secrets.clone()).map_err(|_| EcsError::Internal)?;
            match self
                .resolve_task_secrets(
                    &secrets,
                    scope,
                    task.execution_role_arn.as_deref(),
                    &task_id,
                )
                .await
            {
                Ok(environment) => {
                    task.environment.extend(environment);
                    None
                }
                Err(EcsError::Client(message)) => {
                    Some(format!("ResourceInitializationError: {message}"))
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let mut record = TaskRecord {
            ec2: reservation,
            exit_code: None,
            runtime_completed: false,
            cluster: cluster.clone(),
            definition: definition["taskDefinitionArn"]
                .as_str()
                .ok_or(EcsError::Internal)?
                .to_owned(),
            container: container["name"]
                .as_str()
                .ok_or(EcsError::Internal)?
                .to_owned(),
            container_override: overrides,
            status: "PENDING".into(),
            network: None,
            bridge_binding: None,
            stop_code: None,
            stopped_reason: None,
            started_at: std::time::Instant::now(),
            drain_until: None,
            service_name: input.service_name,
            uses_capacity_provider,
            replacement_pending: false,
        };
        let accepted_task = initialization_failure
            .as_ref()
            .filter(|_| record.service_name.is_none())
            .map(|_| task_value(&arn, scope, &record));
        if let Some(reason) = initialization_failure.as_ref() {
            record.status = "STOPPED".into();
            record.stop_code = Some(TaskStopCode::TaskFailedToStart);
            record.stopped_reason = Some(reason.clone());
        }
        if ec2 {
            self.persist_ec2_task(scope, &arn, &record).await?;
        } else if let Some(token) = input.client_token.as_deref() {
            let mut interrupted = record.clone();
            if interrupted.status != "STOPPED" {
                interrupted.status = "STOPPED".into();
                interrupted.stopped_reason = Some(
                    "Task execution was interrupted by emulator restart; outcome is unknown".into(),
                );
            }
            self.persist(
                scope,
                "3token",
                token,
                Some(json!([token_fingerprint, arn, interrupted])),
            )
            .await?;
        }
        {
            let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
            active_cluster(&state, scope, &cluster)?;
            if let Some(token) = input.client_token.as_deref() {
                if let Some((prior, prior_arn)) =
                    state.task_tokens.get(&(scope.clone(), token.to_owned()))
                {
                    if prior != &token_fingerprint {
                        return Err(EcsError::Client(
                            "Client token reused with different parameters".into(),
                        ));
                    }
                    if let Some(prior_task) = state.tasks.get(&(scope.clone(), prior_arn.clone())) {
                        return Ok(
                            json!({"tasks":[task_value(prior_arn, scope, prior_task)],"failures":[]}),
                        );
                    }
                }
                state.task_tokens.insert(
                    (scope.clone(), token.to_owned()),
                    (token_fingerprint, arn.clone()),
                );
            }
            state
                .tasks
                .insert((scope.clone(), arn.clone()), record.clone());
            if initialization_failure.is_some() {
                state.prune_stopped_service_tasks(scope, &arn, &record);
            }
        }
        if let Some(reason) = initialization_failure {
            return Ok(match accepted_task {
                Some(task) => json!({"tasks":[task],"failures":[]}),
                None => task_initialization_failure(&arn, &reason),
            });
        }
        if let Err(error) =
            self.authorize_image_execution(scope, task.execution_role_arn.as_deref(), &task.image)
        {
            record.status = "STOPPED".into();
            record.stop_code = Some(TaskStopCode::TaskFailedToStart);
            record.stopped_reason = Some("Execution role does not authorize the image pull".into());
            if ec2 {
                self.publish_ec2_status(scope, &arn, &mut record).await?;
            } else {
                self.state
                    .lock()
                    .map_err(|_| EcsError::Internal)?
                    .tasks
                    .insert((scope.clone(), arn.clone()), record);
            }
            return Err(error);
        }
        let runtime_network = if bridge {
            runtime
                .start_bridge(&task, host_port)
                .await
                .map(|binding| (None, binding))
        } else {
            runtime
                .start(&task)
                .await
                .map(|network| (Some(network), None))
        };
        match runtime_network {
            Ok((network, binding)) => {
                record.network = network;
                record.bridge_binding = binding;
            }
            Err(reason) => {
                let cleanup = runtime.stop(&task_id).await;
                record.status = if cleanup.is_ok() {
                    "STOPPED"
                } else {
                    "STOPPING"
                }
                .into();
                let reason = if cleanup.is_ok() {
                    reason.to_string()
                } else {
                    format!("{reason}; cleanup pending")
                };
                record.stop_code = Some(TaskStopCode::TaskFailedToStart);
                record.stopped_reason = Some(reason.clone());
                if ec2 {
                    self.publish_ec2_status(scope, &arn, &mut record).await?;
                } else {
                    self.state
                        .lock()
                        .map_err(|_| EcsError::Internal)?
                        .tasks
                        .insert((scope.clone(), arn.clone()), record.clone());
                }
                return Ok(task_initialization_failure(&arn, &reason));
            }
        }
        let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
        // StopTask may have requested teardown while the runtime was starting.
        if let Some(current) = state.tasks.get(&(scope.clone(), arn.clone())) {
            if matches!(current.status.as_str(), "STOPPING" | "STOPPED") {
                return Ok(json!({"tasks":[task_value(&arn, scope, current)],"failures":[]}));
            }
        }
        record.status = "RUNNING".into();
        state
            .tasks
            .insert((scope.clone(), arn.clone()), record.clone());
        Ok(json!({"tasks":[task_value(&arn, scope, &record)],"failures":[]}))
    }
    async fn describe_tasks(&self, input: DescribeTasks, scope: &Scope) -> Result<Value, EcsError> {
        if input.tasks.len() > 100 {
            return Err(EcsError::Client("Too many tasks".into()));
        }
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let mut tasks = Vec::new();
        let mut failures = Vec::new();
        for id in input.tasks {
            let arn = if id.starts_with("arn:") {
                id.clone()
            } else {
                format!(
                    "arn:aws:ecs:{}:{}:task/{}/{}",
                    scope.region, scope.account, cluster, id
                )
            };
            let record = self
                .state
                .lock()
                .map_err(|_| EcsError::Internal)?
                .tasks
                .get(&(scope.clone(), arn.clone()))
                .cloned();
            match record {
                Some(mut record) if record.cluster == cluster => {
                    if record.ec2.is_none() && record.status == "RUNNING" {
                        let status = self.observe_fargate_runtime(scope, &arn, &record).await?;
                        record = self
                            .state
                            .lock()
                            .map_err(|_| EcsError::Internal)?
                            .tasks
                            .get(&(scope.clone(), arn.clone()))
                            .cloned()
                            .ok_or(EcsError::Internal)?;
                        if record.status == "RUNNING" {
                            match status {
                                TaskRuntimeStatus::Running => {}
                                TaskRuntimeStatus::CleanupPending => {
                                    record.status = "STOPPING".into()
                                }
                                TaskRuntimeStatus::Stopped { exit_code } => {
                                    record.status = "STOPPED".into();
                                    record.exit_code = exit_code.or(record.exit_code);
                                    record
                                        .stopped_reason
                                        .get_or_insert_with(|| CONTAINER_EXITED_REASON.into());
                                }
                            }
                        }
                    }
                    tasks.push(task_value(&arn, scope, &record));
                }
                _ => failures.push(json!({"arn":id,"reason":"MISSING"})),
            }
        }
        Ok(json!({"tasks":tasks,"failures":failures}))
    }

    // A terminal observation can race with StopTask or service reconciliation.
    // Merge only runtime metadata into the current record.
    async fn observe_fargate_runtime(
        &self,
        scope: &Scope,
        arn: &str,
        record: &TaskRecord,
    ) -> Result<TaskRuntimeStatus, EcsError> {
        if record.runtime_completed {
            return Ok(TaskRuntimeStatus::Stopped {
                exit_code: record.exit_code,
            });
        }
        let (_, task_id) = arn.rsplit_once('/').ok_or(EcsError::Internal)?;
        let runtime = self.runtime.as_ref().ok_or(EcsError::Internal)?;
        let status = runtime.status(task_id).await;
        if let TaskRuntimeStatus::Stopped { exit_code } = status {
            let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
            let task = state
                .tasks
                .get_mut(&(scope.clone(), arn.to_owned()))
                .ok_or(EcsError::Internal)?;
            task.runtime_completed = true;
            task.exit_code = task.exit_code.or(exit_code);
            // Services still need to deregister their target and finish draining.
            if task.service_name.is_none() && task.status == "RUNNING" {
                task.status = "STOPPED".into();
                task.stopped_reason
                    .get_or_insert_with(|| CONTAINER_EXITED_REASON.into());
            }
        }
        Ok(status)
    }

    async fn stop_task(&self, input: StopTask, scope: &Scope) -> Result<Value, EcsError> {
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let arn = if input.task.starts_with("arn:") {
            input.task
        } else {
            format!(
                "arn:aws:ecs:{}:{}:task/{}/{}",
                scope.region, scope.account, cluster, input.task
            )
        };
        let record = self
            .state
            .lock()
            .map_err(|_| EcsError::Internal)?
            .tasks
            .get(&(scope.clone(), arn.clone()))
            .cloned()
            .filter(|r| r.cluster == cluster)
            .ok_or_else(|| EcsError::Client("Task was not found".into()))?;
        if record.ec2.is_some()
            && input
                ._reason
                .as_ref()
                .is_some_and(|reason| reason.len() > MAX_EC2_STOP_REASON_BYTES)
        {
            return Err(EcsError::Client(format!(
                "The local StopTask reason limit is {MAX_EC2_STOP_REASON_BYTES} bytes"
            )));
        }
        let associations: Vec<_> = self
            .state
            .lock()
            .map_err(|_| EcsError::Internal)?
            .services
            .iter()
            .filter(|((s, _, _), service)| s == scope && service.tasks.contains(&arn))
            .flat_map(|(_, service)| service.load_balancers.clone())
            .collect();
        let mut record = record;
        if input._reason.is_some() {
            record.stopped_reason = input._reason.clone();
        }
        if !associations.is_empty()
            && (record.network.is_some() || record.bridge_binding.is_some())
            && record.status != "STOPPED"
        {
            if record.drain_until.is_none() {
                let mut delay = 0;
                for lb in &associations {
                    let attributes = self
                        .query(
                            scope,
                            "elasticloadbalancing",
                            "DescribeTargetGroupAttributes",
                            &[("TargetGroupArn", lb.target_group_arn.clone())],
                        )
                        .await?;
                    let seconds = attributes
                        .split_once("<Key>deregistration_delay.timeout_seconds</Key>")
                        .and_then(|(_, suffix)| xml_text(suffix, "Value"))
                        .and_then(|value| value.parse::<u64>().ok())
                        .filter(|value| *value <= 3600)
                        .ok_or_else(|| {
                            EcsError::Client("Invalid target deregistration delay".into())
                        })?;
                    delay = delay.max(seconds);
                    self.target(scope, lb, &record, false).await?;
                }
                record.status = "STOPPING".into();
                record.drain_until =
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(delay));
                let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
                let current = state
                    .tasks
                    .get_mut(&(scope.clone(), arn.clone()))
                    .ok_or(EcsError::Internal)?;
                record.retain_runtime_completion(current);
                *current = record.clone();
            }
            if record
                .drain_until
                .is_some_and(|deadline| deadline > std::time::Instant::now())
            {
                return Ok(json!({"task":task_value(&arn,scope,&record)}));
            }
        }
        if record.status != "STOPPED" && !record.runtime_completed {
            let mut stopping = record.clone();
            stopping.status = "STOPPING".into();
            {
                let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
                let current = state
                    .tasks
                    .get_mut(&(scope.clone(), arn.clone()))
                    .ok_or(EcsError::Internal)?;
                stopping.retain_runtime_completion(current);
                *current = stopping.clone();
            }
            let task_id = arn.rsplit('/').next().unwrap_or("");
            let runtime = self.runtime.as_ref().ok_or(EcsError::Internal)?;
            let result = if stopping.runtime_completed {
                Ok(stopping.exit_code)
            } else {
                runtime.stop_status(task_id).await
            };
            match result {
                Ok(exit_code) => record.exit_code = record.exit_code.or(exit_code),
                Err(error) => {
                    let refusal = if record.ec2.is_some() {
                        stopping
                            .stopped_reason
                            .get_or_insert_with(|| "EC2 task cleanup pending".into());
                        EcsError::Internal
                    } else {
                        stopping.stopped_reason =
                            Some(format!("Cleanup pending for {task_id}: {error}"));
                        EcsError::Client(error)
                    };
                    let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
                    let current = state
                        .tasks
                        .get_mut(&(scope.clone(), arn.clone()))
                        .ok_or(EcsError::Internal)?;
                    stopping.retain_runtime_completion(current);
                    *current = stopping;
                    return Err(refusal);
                }
            }
        }
        record.status = "STOPPED".into();
        if input._reason.is_some() {
            record.stopped_reason = input._reason;
        }
        if record.ec2.is_some() {
            self.publish_ec2_status(scope, &arn, &mut record).await?;
            if record.status == "STOPPED" {
                if let Some(name) = &record.service_name {
                    let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
                    if let Some(service) =
                        state
                            .services
                            .get_mut(&(scope.clone(), cluster, name.clone()))
                    {
                        service.tasks.retain(|task| task != &arn);
                    }
                }
            }
            return Ok(json!({"task":task_value(&arn, scope, &record)}));
        }
        {
            let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
            let current = state
                .tasks
                .get_mut(&(scope.clone(), arn.clone()))
                .ok_or(EcsError::Internal)?;
            record.retain_runtime_completion(current);
            *current = record.clone();
            for service in state.services.values_mut() {
                service.tasks.retain(|task| task != &arn);
            }
        }
        Ok(json!({"task":task_value(&arn, scope, &record)}))
    }
    async fn create_service(
        &self,
        input: CreateService,
        scope: &Scope,
        request: Option<&ServiceRequest>,
    ) -> Result<Value, EcsError> {
        valid_name(&input.service_name)?;
        input.validate_provider_options()?;
        if matches!(
            input.scheduling_strategy,
            Some(ServiceSchedulingStrategy::Daemon)
        ) {
            return Err(EcsError::UnsupportedMember("DAEMON schedulingStrategy"));
        }
        let launch_type = match input.launch_type.as_deref() {
            Some(EC2) => ServiceLaunchType::Ec2,
            _ => ServiceLaunchType::Fargate,
        };
        let desired = launch_type.validate_desired_count(input.desired_count)?;
        let rolling_deployment = input
            .deployment_configuration
            .map(|configuration| configuration.resolve(RollingDeployment::default()))
            .transpose()?
            .unwrap_or_default();
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let (family, revision) = task_identifier(scope, &input.task_definition)?;
        let (
            image,
            pinned_definition,
            container_name,
            container_port,
            execution_role,
            strategy,
            bridge,
        ) = {
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            let cluster_record = active_cluster(&state, scope, &cluster)?;
            let strategy = match launch_type {
                ServiceLaunchType::Ec2 => {
                    if input
                        .capacity_provider_strategy
                        .is_some_and(|strategy| !strategy.is_empty())
                    {
                        return Err(EcsError::InvalidParameter(
                            "Specify launchType or capacityProviderStrategy".into(),
                        ));
                    }
                    Vec::new()
                }
                ServiceLaunchType::Fargate => select_strategy(
                    cluster_record,
                    input.launch_type.as_deref(),
                    input.capacity_provider_strategy,
                )?,
            };
            let definitions = state
                .definitions
                .get(&(scope.clone(), family))
                .ok_or_else(|| EcsError::Client("Task definition was not found".into()))?;
            let definition = revision
                .and_then(|n| definitions.get(n.saturating_sub(1)))
                .or_else(|| {
                    if revision.is_none() {
                        definitions
                            .iter()
                            .rev()
                            .find(|definition| definition["status"] == "ACTIVE")
                    } else {
                        None
                    }
                })
                .ok_or_else(|| EcsError::Client("Task definition was not found".into()))?;
            let container = service_container(definition, launch_type)?;
            (
                container["image"]
                    .as_str()
                    .ok_or(EcsError::Internal)?
                    .to_owned(),
                definition["taskDefinitionArn"]
                    .as_str()
                    .ok_or(EcsError::Internal)?
                    .to_owned(),
                container["name"]
                    .as_str()
                    .ok_or(EcsError::Internal)?
                    .to_owned(),
                container["portMappings"][0]["containerPort"].as_u64(),
                definition["executionRoleArn"].as_str().map(str::to_owned),
                strategy,
                definition["networkMode"] == BRIDGE,
            )
        };
        if let Some(request) = request {
            self.authorize_operator(request, Some(&pinned_definition), !strategy.is_empty())?;
        }
        let network = match (bridge, input.network_configuration) {
            (true, None) => NetworkConfiguration {
                awsvpc_configuration: None,
            },
            (true, Some(_)) => {
                return Err(EcsError::InvalidParameter(
                    "networkConfiguration is only supported with awsvpc".into(),
                ))
            }
            (false, Some(network))
                if network
                    .awsvpc_configuration
                    .as_ref()
                    .is_some_and(|config| config.subnets.len() == 1) =>
            {
                network
            }
            (false, Some(_)) => {
                return Err(EcsError::Client("One private subnet is required".into()))
            }
            (false, None) => {
                return Err(EcsError::Client("Network configuration is required".into()))
            }
        };
        let awsvpc = network.awsvpc_configuration.as_ref();
        if launch_type == ServiceLaunchType::Ec2 {
            if self.container_runtime.is_none() {
                return Err(EcsError::UnsupportedMember(
                    "native EC2 container instances",
                ));
            }
            if awsvpc.is_some_and(|config| {
                config
                    .assign_public_ip
                    .as_deref()
                    .is_some_and(|value| value != "DISABLED")
                    || config.security_groups.as_ref().is_some_and(|groups| {
                        groups.len() > MAX_AWSVPC_SECURITY_GROUPS
                            || groups
                                .iter()
                                .collect::<std::collections::BTreeSet<_>>()
                                .len()
                                != groups.len()
                    })
            }) {
                return Err(EcsError::InvalidParameter(
                    "EC2 services require a private subnet and valid security groups".into(),
                ));
            }
        }
        let health_grace_seconds = health_check_grace(
            input
                .health_check_grace_period_seconds
                .unwrap_or(DEFAULT_HEALTH_CHECK_GRACE_PERIOD_SECONDS),
        )?;
        let load_balancers = input.load_balancers.unwrap_or_default();
        if load_balancers.len() > 1 {
            return Err(EcsError::Client(
                "Only one target group is supported".into(),
            ));
        }
        let create_token = input.client_token.map(|value| {
            let mut parameters = json!({
                "serviceName": input.service_name,
                "taskDefinition": pinned_definition,
                "launchType": launch_type,
                "desiredCount": input.desired_count,
                "networkConfiguration": network,
                "loadBalancers": load_balancers,
                "healthCheckGracePeriodSeconds": health_grace_seconds,
                "capacityProviderStrategy": strategy,
            });
            if rolling_deployment != RollingDeployment::default() {
                parameters["deploymentConfiguration"] = json!(rolling_deployment);
            }
            ServiceCreateToken { value, parameters }
        });
        if let Some(token) = &create_token {
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            let matching = state
                .services
                .iter()
                .filter(|((owner, name, _), _)| owner == scope && name == &cluster)
                .find_map(|(_, service)| {
                    let previous = service.create_token.as_ref()?;
                    (previous.value == token.value).then_some((service, previous))
                });
            if let Some((service, previous)) = matching {
                if previous.parameters != token.parameters || service.status != "ACTIVE" {
                    return Err(EcsError::InvalidParameter(
                        "ClientToken was already used for a different request or inactive service"
                            .into(),
                    ));
                }
                return Ok(json!({"service": service_value(&state, scope, service)}));
            }
        }
        let mut bridge_target_vpc = None;
        for lb in &load_balancers {
            if lb.container_name != container_name
                || Some(u64::from(lb.container_port)) != container_port
                || !lb.target_group_arn.starts_with(&format!(
                    "arn:aws:elasticloadbalancing:{}:{}:targetgroup/",
                    scope.region, scope.account
                ))
            {
                return Err(EcsError::Client(
                    "Target group, container and port must match this task and scope".into(),
                ));
            }
            let group = self
                .query(
                    scope,
                    "elasticloadbalancing",
                    "DescribeTargetGroups",
                    &[("TargetGroupArns.member.1", lb.target_group_arn.clone())],
                )
                .await?;
            let (target_type, requirement) = if bridge {
                ("instance", "Service requires an HTTP instance target group")
            } else {
                ("ip", "Service requires an HTTP IP target group")
            };
            if xml_text(&group, "TargetType") != Some(target_type)
                || xml_text(&group, "Protocol") != Some("HTTP")
            {
                return Err(EcsError::Client(requirement.into()));
            }
            if !group.contains("<LoadBalancerArns><member>") {
                return Err(EcsError::InvalidParameter(
                    "Target group must be associated with a load balancer listener".into(),
                ));
            }
            let vpc = xml_text(&group, "VpcId").ok_or(EcsError::Internal)?;
            if let Some(awsvpc) = awsvpc {
                let subnet = self
                    .query(
                        scope,
                        "ec2",
                        "DescribeSubnets",
                        &[(
                            "SubnetId.1",
                            awsvpc.subnets.first().ok_or(EcsError::Internal)?.clone(),
                        )],
                    )
                    .await?;
                if xml_text(&subnet, "vpcId") != Some(vpc) {
                    return Err(EcsError::Client(
                        "Target group and subnet must share a VPC".into(),
                    ));
                }
            } else {
                bridge_target_vpc = Some(vpc.to_owned());
            }
        }
        self.preflight_service_image(scope, execution_role.as_deref(), &image, awsvpc)
            .await?;
        let key = (scope.clone(), cluster.clone(), input.service_name.clone());
        {
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            active_cluster(&state, scope, &cluster)?;
            if state.services.len() >= 64 {
                return Err(EcsError::Client("Local service capacity reached".into()));
            }
            if state.services.contains_key(&key) {
                return Err(EcsError::Client("Service already exists".into()));
            }
        }
        let service = ServiceRecord {
            launch_type,
            cluster: cluster.clone(),
            name: input.service_name,
            definition: pinned_definition,
            desired,
            network,
            bridge_target_vpc,
            tasks: Vec::new(),
            status: match launch_type {
                ServiceLaunchType::Fargate => "PROVISIONING",
                ServiceLaunchType::Ec2 => "ACTIVE",
            }
            .into(),
            load_balancers,
            health_grace_seconds,
            rolling_deployment,
            capacity_provider_strategy: strategy,
            deployment_id: (launch_type == ServiceLaunchType::Ec2)
                .then(|| format!("ecs-svc/{}", Uuid::new_v4())),
            create_token,
            deletion: None,
            deployment_ready: false,
            last_error: None,
        };
        self.persist(
            scope,
            "2service",
            &format!("{}/{}", service.cluster, service.name),
            Some(serde_json::to_value(&service).map_err(|_| EcsError::Internal)?),
        )
        .await?;
        {
            let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
            state.inactive_services.remove(&key);
            state.services.insert(key.clone(), service);
        }
        if launch_type == ServiceLaunchType::Ec2 {
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            return Ok(json!({"service": service_value(
                &state, scope, state.services.get(&key).ok_or(EcsError::Internal)?
            )}));
        }
        let result = match self.reconcile_service(&key).await {
            Ok(()) => {
                let mut active = self
                    .state
                    .lock()
                    .map_err(|_| EcsError::Internal)?
                    .services
                    .get(&key)
                    .cloned()
                    .ok_or(EcsError::Internal)?;
                active.status = "ACTIVE".into();
                match self
                    .persist(
                        scope,
                        "2service",
                        &format!("{}/{}", active.cluster, active.name),
                        Some(serde_json::to_value(&active).map_err(|_| EcsError::Internal)?),
                    )
                    .await
                {
                    Ok(()) => {
                        self.state
                            .lock()
                            .map_err(|_| EcsError::Internal)?
                            .services
                            .insert(key.clone(), active);
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            let mut draining = self
                .state
                .lock()
                .map_err(|_| EcsError::Internal)?
                .services
                .get(&key)
                .cloned()
                .ok_or(EcsError::Internal)?;
            draining.desired = 0;
            draining.status = "DRAINING".into();
            // PROVISIONING is already durable and restores as cleanup-only if this write fails.
            self.state
                .lock()
                .map_err(|_| EcsError::Internal)?
                .services
                .insert(key.clone(), draining.clone());
            let _cleanup_intent = self
                .persist(
                    scope,
                    "2service",
                    &format!("{}/{}", draining.cluster, draining.name),
                    Some(serde_json::to_value(&draining).map_err(|_| EcsError::Internal)?),
                )
                .await;
            // Never let a failed state write prevent teardown of processes started by this request.
            let _cleanup = self.reconcile_service(&key).await;
            return Err(error);
        }
        let state = self.state.lock().map_err(|_| EcsError::Internal)?;
        Ok(
            json!({"service":service_value(&state, scope, state.services.get(&key).ok_or(EcsError::Internal)?)}),
        )
    }
    async fn describe_services(
        &self,
        input: DescribeServices,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        if input.services.len() > 10 {
            return Err(EcsError::Client("Too many services".into()));
        }
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let requested = input
            .services
            .into_iter()
            .map(|id| {
                let name = service_name(scope, &cluster, &id)?;
                Ok((id, (scope.clone(), cluster.clone(), name)))
            })
            .collect::<Result<Vec<_>, EcsError>>()?;
        let mut stopped = BTreeSet::new();
        if let Some(runtime) = &self.runtime {
            let running = {
                let state = self.state.lock().map_err(|_| EcsError::Internal)?;
                requested
                    .iter()
                    .filter_map(|(_, key)| state.services.get(key))
                    .flat_map(|service| &service.tasks)
                    .filter(|arn| {
                        state
                            .tasks
                            .get(&(scope.clone(), (*arn).clone()))
                            .is_some_and(|task| task.status == "RUNNING" && !task.runtime_completed)
                    })
                    .cloned()
                    .collect::<BTreeSet<_>>()
            };
            for arn in running {
                let (_, id) = arn.rsplit_once('/').ok_or(EcsError::Internal)?;
                if !runtime.running(id).await {
                    stopped.insert(arn);
                }
            }
        }

        let state = self.state.lock().map_err(|_| EcsError::Internal)?;
        let mut services = Vec::new();
        let mut failures = Vec::new();
        for (id, key) in requested {
            if let Some(service) = state
                .services
                .get(&key)
                .or_else(|| state.inactive_services.get(&key))
            {
                let mut value = service_value_with_runtime(&state, scope, service, &stopped);
                if input
                    .include
                    .iter()
                    .any(|item| matches!(item, ServiceInclude::Tags))
                {
                    value["tags"] = json!([]);
                }
                services.push(value);
            } else {
                failures.push(json!({"arn":id,"reason":"MISSING"}));
            }
        }
        Ok(json!({"services":services,"failures":failures}))
    }
    async fn update_service(
        &self,
        input: UpdateService,
        request: &ServiceRequest,
    ) -> Result<Value, EcsError> {
        let _guard = self.reconcile_lock.lock().await;
        let scope = &Scope::new(request);
        let requested_definition = input
            .task_definition
            .as_deref()
            .map(|identifier| self.authorize_definition(request, identifier))
            .transpose()?;
        self.authorize_operator(request, requested_definition.as_deref(), false)?;
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let name = service_name(scope, &cluster, &input.service)?;
        let key = (scope.clone(), cluster, name);
        if input.desired_count.is_none()
            && input.capacity_provider_strategy.is_none()
            && input.deployment_configuration.is_none()
            && input.health_check_grace_period_seconds.is_none()
            && requested_definition.is_none()
            && !input.force_new_deployment
        {
            return Err(EcsError::Client(
                "A supported service update is required".into(),
            ));
        }
        let mut service = self
            .state
            .lock()
            .map_err(|_| EcsError::Internal)?
            .services
            .get(&key)
            .cloned()
            .ok_or_else(|| EcsError::Client("Service was not found".into()))?;
        let desired = input
            .desired_count
            .map(|desired| service.launch_type.validate_desired_count(desired))
            .transpose()?;
        if service.status != "ACTIVE" {
            return Err(EcsError::Client("Service is draining".into()));
        }
        if let Some(configuration) = input.deployment_configuration {
            service.rolling_deployment = configuration.resolve(service.rolling_deployment)?;
        }
        if let Some(grace) = input.health_check_grace_period_seconds {
            service.health_grace_seconds = health_check_grace(grace)?;
        }
        let definition_changed = requested_definition
            .as_deref()
            .is_some_and(|definition| definition != service.definition);
        let deploy = definition_changed || input.force_new_deployment;
        if let Some(definition_arn) = requested_definition.filter(|_| definition_changed) {
            let result = self.describe_task_definition(
                DescribeTaskDefinition {
                    task_definition: definition_arn.clone(),
                    include: None,
                },
                scope,
            )?;
            let definition = &result["taskDefinition"];
            let container = service_container(definition, service.launch_type)?;
            for lb in &service.load_balancers {
                if container["name"].as_str() != Some(lb.container_name.as_str())
                    || container["portMappings"][0]["containerPort"].as_u64()
                        != Some(u64::from(lb.container_port))
                {
                    return Err(EcsError::InvalidParameter(
                        "Target group container and port must match the updated task definition"
                            .into(),
                    ));
                }
            }
            let image = container["image"].as_str().ok_or(EcsError::Internal)?;
            let network = service.network.awsvpc_configuration.as_ref();
            if (definition["networkMode"] == BRIDGE) != network.is_none() {
                return Err(EcsError::InvalidParameter(
                    "A service task revision cannot change networkMode".into(),
                ));
            }
            self.preflight_service_image(
                scope,
                definition["executionRoleArn"].as_str(),
                image,
                network,
            )
            .await?;
            service.definition = definition_arn;
        }
        if let Some(strategy) = input.capacity_provider_strategy {
            if service.launch_type == ServiceLaunchType::Ec2 {
                return Err(EcsError::UnsupportedMember("EC2 capacityProviderStrategy"));
            }
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            validate_strategy(
                &strategy,
                active_cluster(&state, scope, &key.1)?.fargate_associated,
            )?;
            if service.capacity_provider_strategy.is_empty()
                && !strategy.is_empty()
                && !input.force_new_deployment
            {
                return Err(EcsError::InvalidParameter(
                    "Switching from launch type to a capacity provider strategy requires forceNewDeployment"
                        .into(),
                ));
            }
            service.capacity_provider_strategy = strategy;
        }
        if deploy {
            service.deployment_id = Some(format!("ecs-svc/{}", uuid::Uuid::new_v4()));
            service.deployment_ready = false;
            service.last_error = None;
        }
        if let Some(desired) = desired {
            if service.launch_type == ServiceLaunchType::Ec2 && service.desired != desired {
                service.deployment_ready = false;
                service.last_error = None;
            }
            service.desired = desired;
        }
        self.persist(
            scope,
            "2service",
            &format!("{}/{}", service.cluster, service.name),
            Some(serde_json::to_value(&service).map_err(|_| EcsError::Internal)?),
        )
        .await?;
        let service_launch_type = service.launch_type;
        {
            let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
            if deploy {
                for arn in &service.tasks {
                    if let Some(task) = state.tasks.get_mut(&(scope.clone(), arn.clone())) {
                        task.replacement_pending =
                            input.force_new_deployment || task.definition != service.definition;
                    }
                }
            }
            state.services.insert(key.clone(), service);
        }
        let reconciliation = match service_launch_type {
            ServiceLaunchType::Ec2 => Ok(()),
            ServiceLaunchType::Fargate => self.reconcile_service(&key).await,
        };
        let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
        if let Err(error) = reconciliation {
            if !deploy {
                return Err(error);
            }
            // The rollout was accepted durably. The worker retries startup while
            // existing tasks remain registered and exposes any failure as an event.
            let service = state.services.get_mut(&key).ok_or(EcsError::Internal)?;
            service.last_error = Some(AwsError::from(error).message);
        }
        Ok(
            json!({"service":service_value(&state, scope, state.services.get(&key).ok_or(EcsError::Internal)?)}),
        )
    }
    async fn delete_service(&self, input: DeleteService, scope: &Scope) -> Result<Value, EcsError> {
        let _guard = self.reconcile_lock.lock().await;
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let name = service_name(scope, &cluster, &input.service)?;
        let key = (scope.clone(), cluster.clone(), name);
        let service = {
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            if let Some(service) = state.inactive_services.get(&key) {
                return Ok(json!({"service":service_value(&state, scope, service)}));
            }
            state
                .services
                .get(&key)
                .cloned()
                .ok_or_else(|| EcsError::Client("Service was not found".into()))?
        };
        if !input.force.unwrap_or(false) && service.desired != 0 {
            return Err(EcsError::Client(
                "Service must be scaled to zero before deletion".into(),
            ));
        }
        let mut draining = service.clone();
        draining.desired = 0;
        draining.status = "DRAINING".into();
        draining.deletion = Some(ServiceDeletion::Requested);
        self.persist(
            scope,
            "2service",
            &format!("{}/{}", service.cluster, service.name),
            Some(serde_json::to_value(&draining).map_err(|_| EcsError::Internal)?),
        )
        .await?;
        self.state
            .lock()
            .map_err(|_| EcsError::Internal)?
            .services
            .insert(key.clone(), draining);
        for arn in service
            .tasks
            .iter()
            .take(service.launch_type.task_batch_size())
        {
            self.stop_task(
                StopTask {
                    cluster: Some(cluster.clone()),
                    task: arn.clone(),
                    _reason: None,
                },
                scope,
            )
            .await?;
        }
        {
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            let pending = state.services.get(&key).ok_or(EcsError::Internal)?;
            if !pending.tasks.is_empty() {
                return Ok(json!({"service":service_value(&state, scope,pending)}));
            }
        }
        let deleted = self.finish_service_deletion(&key, service).await?;
        let state = self.state.lock().map_err(|_| EcsError::Internal)?;
        Ok(json!({"service":service_value(&state, scope, &deleted)}))
    }

    // Callers hold reconcile_lock and have confirmed that the service owns no live tasks.
    async fn finish_service_deletion(
        &self,
        key: &(Scope, String, String),
        mut service: ServiceRecord,
    ) -> Result<ServiceRecord, EcsError> {
        let (oldest, order) = {
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            let entries = &state.inactive_services;
            let oldest = (entries.len() >= MAX_INACTIVE_SERVICES)
                .then(|| {
                    entries
                        .iter()
                        .min_by_key(|(_, entry)| entry.inactive_order())
                })
                .flatten()
                .map(|(key, _)| key.clone());
            let order = entries
                .values()
                .filter_map(ServiceRecord::inactive_order)
                .max()
                .unwrap_or_default()
                .checked_add(1)
                .ok_or(EcsError::Internal)?;
            (oldest, order)
        };
        service.desired = 0;
        service.tasks.clear();
        service.status = "INACTIVE".into();
        service.deletion = Some(ServiceDeletion::Inactive(order));
        service.create_token = None;
        service.last_error = None;
        if let Some(store) = self.persistence.clone() {
            let scope = key.0.clone();
            let name = format!("{}/{}", key.1, key.2);
            let value = serde_json::to_value(&service).map_err(|_| EcsError::Internal)?;
            let evicted = oldest
                .as_ref()
                .map(|(scope, cluster, service)| (scope.clone(), format!("{cluster}/{service}")));
            tokio::task::spawn_blocking(move || {
                store.save_inactive_service(&scope, &name, &value, evicted)
            })
            .await
            .map_err(|_| EcsError::Internal)?
            .map_err(|_| EcsError::Internal)?;
        }
        let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
        if let Some(oldest) = oldest {
            state.inactive_services.remove(&oldest);
        }
        state.services.remove(key);
        state.inactive_services.insert(key.clone(), service.clone());
        Ok(service)
    }
    fn list_tasks(&self, input: ListTasks, scope: &Scope) -> Result<Value, EcsError> {
        let desired =
            DesiredTaskStatus::parse(input.desired_status.as_deref().unwrap_or("RUNNING"))?;
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let family = input.family.as_deref();
        if let Some(family) = family {
            valid_name(family)?;
        }
        let maximum = discovery::page_size(input.max_results, discovery::MAX_PAGE_SIZE)?;
        if let Some(token) = &input.next_token {
            let prefix = format!(
                "arn:aws:ecs:{}:{}:task/{cluster}/",
                scope.region, scope.account
            );
            discovery::cursor_name(token, &prefix)?;
        }
        let service = input
            .service_name
            .as_deref()
            .map(|id| service_name(scope, &cluster, id))
            .transpose()?;
        let state = self.state.lock().map_err(|_| EcsError::Internal)?;
        if let Some(service) = &service {
            let exists =
                state
                    .services
                    .contains_key(&(scope.clone(), cluster.clone(), service.clone()));
            let recorded = state.tasks.iter().any(|((task_scope, _), task)| {
                task_scope == scope
                    && task.cluster == cluster
                    && task.service_name.as_deref() == Some(service)
            });
            if !exists && !recorded {
                return Err(EcsError::Client(
                    "Service task ownership is unavailable".into(),
                ));
            }
        }
        let tasks = state
            .tasks
            .iter()
            .filter(|((task_scope, _), task)| {
                task_scope == scope
                    && task.cluster == cluster
                    && desired.matches(&task.status)
                    && family.is_none_or(|family| task_family(&task.definition) == Some(family))
                    && service
                        .as_deref()
                        .is_none_or(|service| task.service_name.as_deref() == Some(service))
            })
            .map(|((_, arn), _)| arn)
            .filter(|arn| input.next_token.as_ref().is_none_or(|token| *arn > token))
            .cloned();
        Ok(discovery::page("taskArns", tasks, maximum))
    }
    async fn reconcile_service(&self, key: &(Scope, String, String)) -> Result<(), EcsError> {
        let (scope, cluster, _) = key;
        let service = self
            .state
            .lock()
            .map_err(|_| EcsError::Internal)?
            .services
            .get(key)
            .cloned()
            .ok_or(EcsError::Internal)?;
        let runtime = self.runtime.as_ref().ok_or(EcsError::Internal)?;
        let mut active = service.tasks.clone();
        let mut draining = BTreeSet::new();
        let mut waiting_for_stop = BTreeSet::new();
        let batch_size = service.launch_type.task_batch_size();
        let mut remaining_stops = batch_size;
        let drain_reason = || {
            format!(
                "Service {}: container instance is in DRAINING state",
                service.name
            )
        };
        for arn in &service.tasks {
            let (record, on_draining_instance) = {
                let state = self.state.lock().map_err(|_| EcsError::Internal)?;
                let record = state
                    .tasks
                    .get(&(scope.clone(), arn.clone()))
                    .ok_or(EcsError::Internal)?;
                (
                    record.clone(),
                    state.task_on_draining_instance(scope, record),
                )
            };
            if on_draining_instance {
                draining.insert(arn.as_str());
            }
            let drain_pending = on_draining_instance && record.status == "PENDING";
            if record.status == "STOPPING" || drain_pending {
                if record.ec2.is_some()
                    && record
                        .drain_until
                        .is_some_and(|deadline| deadline > std::time::Instant::now())
                {
                    waiting_for_stop.insert(arn.clone());
                    continue;
                }
                if remaining_stops == 0 {
                    return Ok(());
                }
                remaining_stops -= 1;
                let stopped = self
                    .stop_task(
                        StopTask {
                            cluster: Some(cluster.clone()),
                            task: arn.clone(),
                            _reason: drain_pending.then(&drain_reason),
                        },
                        scope,
                    )
                    .await?;
                if stopped["task"]["lastStatus"] == "STOPPED" {
                    active.retain(|task| task != arn);
                } else if record.ec2.is_some() {
                    waiting_for_stop.insert(arn.clone());
                }
                continue;
            }
            let mut unhealthy = false;
            if service.status == "ACTIVE"
                && record.started_at.elapsed().as_secs() >= u64::from(service.health_grace_seconds)
            {
                for lb in &service.load_balancers {
                    unhealthy |=
                        self.target_health(scope, lb, &record).await? == TargetHealth::Unhealthy;
                }
            }
            let task_id = arn.rsplit_once('/').ok_or(EcsError::Internal)?.1;
            let running = if unhealthy {
                false
            } else if record.ec2.is_some() {
                match runtime.status(task_id).await {
                    TaskRuntimeStatus::Running => true,
                    TaskRuntimeStatus::Stopped { exit_code } => {
                        if let Some(task) = self
                            .state
                            .lock()
                            .map_err(|_| EcsError::Internal)?
                            .tasks
                            .get_mut(&(scope.clone(), arn.clone()))
                        {
                            task.runtime_completed = true;
                            task.exit_code = exit_code.or(task.exit_code);
                        }
                        false
                    }
                    TaskRuntimeStatus::CleanupPending => false,
                }
            } else {
                matches!(
                    self.observe_fargate_runtime(scope, arn, &record).await?,
                    TaskRuntimeStatus::Running
                )
            };
            if !running {
                if remaining_stops == 0 {
                    return Ok(());
                }
                remaining_stops -= 1;
                let stopped = self
                    .stop_task(
                        StopTask {
                            cluster: Some(cluster.clone()),
                            task: arn.clone(),
                            _reason: Some(
                                if unhealthy {
                                    "Task failed ELB health checks"
                                } else {
                                    CONTAINER_EXITED_REASON
                                }
                                .into(),
                            ),
                        },
                        scope,
                    )
                    .await?;
                if stopped["task"]["lastStatus"] == "STOPPED" {
                    active.retain(|task| task != arn);
                } else if record.ec2.is_some() {
                    waiting_for_stop.insert(arn.clone());
                }
            }
        }
        let mut retiring = self.replacement_tasks(scope, &active, &draining)?;
        let excess = active
            .len()
            .saturating_sub(service.desired + waiting_for_stop.len());
        for _ in 0..excess.min(remaining_stops) {
            let next = if retiring.is_empty() {
                active
                    .iter()
                    .rev()
                    .find(|arn| !waiting_for_stop.contains(arn.as_str()))
            } else {
                retiring
                    .iter()
                    .find(|arn| !waiting_for_stop.contains(arn.as_str()))
            };
            let Some(arn) = next.cloned() else {
                break;
            };
            if service.desired > 0
                && retiring.contains(&arn)
                && !self
                    .replacements_ready(scope, &service.load_balancers, &active, &retiring)
                    .await?
            {
                return Ok(());
            }
            let stopped = self
                .stop_task(
                    StopTask {
                        cluster: Some(cluster.clone()),
                        _reason: draining.contains(arn.as_str()).then(&drain_reason),
                        task: arn.clone(),
                    },
                    scope,
                )
                .await?;
            remaining_stops -= 1;
            if stopped["task"]["lastStatus"] == "STOPPED" {
                active.retain(|task| task != &arn);
                retiring.retain(|task| task != &arn);
            } else if service.launch_type == ServiceLaunchType::Ec2 {
                waiting_for_stop.insert(arn);
            } else {
                return Ok(());
            }
        }
        if active.len() > service.desired {
            return Ok(());
        }
        let (minimum_healthy, maximum_tasks) = service.rolling_deployment.bounds(service.desired);
        if let Some(arn) = retiring
            .iter()
            .find(|arn| !waiting_for_stop.contains(arn.as_str()))
            .filter(|_| service.desired > 0 && active.len() == maximum_tasks)
            .cloned()
        {
            if remaining_stops == 0 {
                return Ok(());
            }
            if active.len() <= minimum_healthy {
                self.state
                    .lock()
                    .map_err(|_| EcsError::Internal)?
                    .services
                    .get_mut(key)
                    .ok_or(EcsError::Internal)?
                    .last_error = Some(
                    "Deployment configuration permits neither launching nor stopping a task".into(),
                );
                return Ok(());
            }
            if minimum_healthy > 0 {
                let survivors = {
                    let state = self.state.lock().map_err(|_| EcsError::Internal)?;
                    active
                        .iter()
                        .filter(|task| {
                            **task != arn
                                && state
                                    .tasks
                                    .get(&(scope.clone(), (*task).clone()))
                                    .is_some_and(|record| record.status == "RUNNING")
                        })
                        .cloned()
                        .collect::<Vec<_>>()
                };
                if survivors.len() < minimum_healthy
                    || !self
                        .replacements_ready(scope, &service.load_balancers, &survivors, &[])
                        .await?
                {
                    return Ok(());
                }
            }
            let stopped = self
                .stop_task(
                    StopTask {
                        cluster: Some(cluster.clone()),
                        _reason: draining.contains(arn.as_str()).then(&drain_reason),
                        task: arn.clone(),
                    },
                    scope,
                )
                .await?;
            if stopped["task"]["lastStatus"] != "STOPPED" {
                return Ok(());
            }
            active.retain(|task| task != &arn);
            retiring.retain(|task| task != &arn);
        }
        // Existing targets are retried too: a lost registration response cannot orphan a task.
        for arn in &active {
            let record = self
                .state
                .lock()
                .map_err(|_| EcsError::Internal)?
                .tasks
                .get(&(scope.clone(), arn.clone()))
                .cloned()
                .ok_or(EcsError::Internal)?;
            if record.status == "RUNNING" {
                for lb in &service.load_balancers {
                    self.target(scope, lb, &record, true).await?;
                }
            }
        }
        // A drain can replace every retiring task on a draining host within the deployment limit.
        // Ordinary deployments continue rolling forward one task at a time.
        let surge = retiring
            .iter()
            .filter(|arn| draining.contains(arn.as_str()))
            .count()
            .max(usize::from(!retiring.is_empty()));
        let target_count = (service.desired + surge).min(maximum_tasks);
        let launches = target_count.saturating_sub(active.len()).min(batch_size);
        for _ in 0..launches {
            let result = self
                .run_task(
                    RunTask {
                        cluster: Some(cluster.clone()),
                        task_definition: service.definition.clone(),
                        launch_type: service
                            .capacity_provider_strategy
                            .is_empty()
                            .then(|| service.launch_type.as_str().into()),
                        capacity_provider_strategy: Some(
                            service.capacity_provider_strategy.clone(),
                        ),
                        count: Some(1),
                        client_token: None,
                        overrides: None,
                        resolved_definition: None,
                        service_name: Some(service.name.clone()),
                        network_configuration: service
                            .network
                            .awsvpc_configuration
                            .as_ref()
                            .map(|_| service.network.clone()),
                        bridge_target_vpc: service.bridge_target_vpc.clone(),
                    },
                    scope,
                    None,
                )
                .await?;
            let Some(arn) = result["tasks"]
                .as_array()
                .and_then(|v| v.first())
                .and_then(|v| v["taskArn"].as_str())
            else {
                let failure = result["failures"]
                    .as_array()
                    .and_then(|failures| failures.first());
                let mut detail = failure
                    .and_then(|failure| failure["detail"].as_str())
                    .map(str::to_owned);
                if let Some(arn) = failure.and_then(|failure| failure["arn"].as_str()) {
                    let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
                    if let Some(record) = state.tasks.get_mut(&(scope.clone(), arn.to_owned())) {
                        record.service_name = Some(service.name.clone());
                        if record.stopped_reason.is_some() {
                            detail = record.stopped_reason.clone();
                        }
                        if record.status == "STOPPING" {
                            state
                                .services
                                .get_mut(key)
                                .ok_or(EcsError::Internal)?
                                .tasks
                                .push(arn.to_owned());
                        }
                    }
                }
                let detail: String = detail
                    .as_deref()
                    .unwrap_or("Runtime provided no failure details")
                    .chars()
                    .take(1024)
                    .collect();
                return Err(EcsError::Client(format!(
                    "Service task failed to start: {detail}"
                )));
            };
            self.state
                .lock()
                .map_err(|_| EcsError::Internal)?
                .tasks
                .get_mut(&(scope.clone(), arn.to_owned()))
                .ok_or(EcsError::Internal)?
                .service_name = Some(service.name.clone());
            active.push(arn.to_owned());
            // Track ownership before registration; any failure leaves a retryable owned task.
            self.state
                .lock()
                .map_err(|_| EcsError::Internal)?
                .services
                .get_mut(key)
                .ok_or(EcsError::Internal)?
                .tasks = active.clone();
            let record = self
                .state
                .lock()
                .map_err(|_| EcsError::Internal)?
                .tasks
                .get(&(scope.clone(), arn.to_owned()))
                .cloned()
                .ok_or(EcsError::Internal)?;
            for lb in &service.load_balancers {
                if let Err(error) = self.target(scope, lb, &record, true).await {
                    // Retain the service ownership record if deregistration or stop fails.
                    self.stop_task(
                        StopTask {
                            cluster: Some(cluster.clone()),
                            task: arn.to_owned(),
                            _reason: Some("Target registration failed".into()),
                        },
                        scope,
                    )
                    .await?;
                    return Err(error);
                }
            }
        }
        if service.status == "ACTIVE"
            && service.deployment_id.is_some()
            && !service.deployment_ready
            && retiring.is_empty()
            && active.len() == service.desired
            && self
                .replacements_ready(scope, &service.load_balancers, &active, &[])
                .await?
        {
            let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
            let service = state.services.get_mut(key).ok_or(EcsError::Internal)?;
            service.deployment_ready = true;
            service.last_error = None;
        }
        if service.status == "DRAINING" && active.is_empty() {
            if matches!(service.deletion, Some(ServiceDeletion::Requested)) {
                self.finish_service_deletion(key, service).await?;
                return Ok(());
            }
            self.persist(
                scope,
                "2service",
                &format!("{}/{}", service.cluster, service.name),
                None,
            )
            .await?;
            self.state
                .lock()
                .map_err(|_| EcsError::Internal)?
                .services
                .remove(key);
        }
        Ok(())
    }
    fn replacement_tasks(
        &self,
        scope: &Scope,
        active: &[String],
        draining: &BTreeSet<&str>,
    ) -> Result<Vec<String>, EcsError> {
        let state = self.state.lock().map_err(|_| EcsError::Internal)?;
        Ok(active
            .iter()
            .filter(|arn| {
                draining.contains(arn.as_str())
                    || state
                        .tasks
                        .get(&(scope.clone(), (*arn).clone()))
                        .is_some_and(|task| task.replacement_pending)
            })
            .cloned()
            .collect())
    }
    async fn replacements_ready(
        &self,
        scope: &Scope,
        load_balancers: &[LoadBalancer],
        active: &[String],
        retiring: &[String],
    ) -> Result<bool, EcsError> {
        for arn in active.iter().filter(|arn| !retiring.contains(arn)) {
            let task = {
                let state = self.state.lock().map_err(|_| EcsError::Internal)?;
                let task = state
                    .tasks
                    .get(&(scope.clone(), arn.clone()))
                    .ok_or(EcsError::Internal)?;
                if task.status != "RUNNING" {
                    return Ok(false);
                }
                if load_balancers.is_empty() {
                    continue;
                }
                task.clone()
            };
            for lb in load_balancers {
                if self.target_health(scope, lb, &task).await? != TargetHealth::Healthy {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
    fn create_cluster(&self, input: CreateCluster, scope: &Scope) -> Result<Value, EcsError> {
        let name = input.cluster_name.unwrap_or_else(|| "default".into());
        valid_name(&name)?;
        let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
        let record = cluster_configuration(
            input.capacity_providers.unwrap_or_default(),
            input.default_capacity_provider_strategy.unwrap_or_default(),
        )?;
        let key = (scope.clone(), name.clone());
        if let Some(existing) = state.clusters.get(&key).filter(|record| record.active) {
            return Ok(json!({"cluster": cluster_value(self, &state, scope, &name, existing)}));
        }
        self.persist_sync(scope, "0cluster", &name, &json!(record))?;
        let value = cluster_value(self, &state, scope, &name, &record);
        state.clusters.insert(key, record);
        Ok(json!({"cluster": value}))
    }
    fn put_cluster_capacity_providers(
        &self,
        input: PutClusterCapacityProviders,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        let name = cluster_name(scope, &input.cluster)?;
        let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
        let existing = active_cluster(&state, scope, &name)?;
        let record = cluster_configuration(
            input.capacity_providers,
            input.default_capacity_provider_strategy,
        )?;
        if existing.fargate_associated && !record.fargate_associated {
            let service_uses_provider =
                state
                    .services
                    .iter()
                    .any(|((service_scope, cluster, _), service)| {
                        service_scope == scope
                            && cluster == &name
                            && !service.capacity_provider_strategy.is_empty()
                    });
            let task_uses_provider = state.tasks.iter().any(|((task_scope, _), task)| {
                task_scope == scope
                    && task.cluster == name
                    && task.uses_capacity_provider
                    && task.status != "STOPPED"
            });
            if service_uses_provider || task_uses_provider {
                return Err(EcsError::ResourceInUse(
                    "FARGATE is in use by a task or service in this cluster".into(),
                ));
            }
        }
        self.persist_sync(scope, "0cluster", &name, &json!(record))?;
        let value = cluster_value(self, &state, scope, &name, &record);
        state.clusters.insert((scope.clone(), name), record);
        Ok(json!({"cluster": value}))
    }
    fn describe_capacity_providers(
        &self,
        input: DescribeCapacityProviders,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        if input
            .max_results
            .is_some_and(|max| !(1..=MAX_CAPACITY_PROVIDER_PAGE_SIZE).contains(&max))
            || input.next_token.is_some()
        {
            return Err(EcsError::InvalidParameter(
                "Invalid capacity provider pagination parameters".into(),
            ));
        }
        let include = input.include.unwrap_or_default();
        if include.iter().any(|item| item != "TAGS") {
            return Err(EcsError::InvalidParameter(
                "Invalid capacity provider include field".into(),
            ));
        }
        let providers = input.capacity_providers.unwrap_or_default();
        if providers.len() > MAX_CAPACITY_PROVIDER_FILTERS {
            return Err(EcsError::InvalidParameter(format!(
                "capacityProviders can contain at most {MAX_CAPACITY_PROVIDER_FILTERS} entries"
            )));
        }
        let associated = if let Some(cluster) = input.cluster {
            let name = cluster_name(scope, &cluster)?;
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            active_cluster(&state, scope, &name)?.fargate_associated
        } else {
            true
        };
        let arn = scope.fargate_provider_arn();
        let available = associated
            && (providers.is_empty() || providers.iter().any(|id| id == FARGATE || id == &arn));
        let failures: Vec<_> = providers
            .iter()
            .filter(|id| !associated || (*id != FARGATE && *id != &arn))
            .map(|id| json!({"arn": id, "reason":"MISSING"}))
            .collect();
        let capacity_providers = if available {
            let mut provider =
                json!({"capacityProviderArn":arn,"name":FARGATE,"status":"ACTIVE","type":FARGATE});
            if !include.is_empty() {
                provider["tags"] = json!([]);
            }
            vec![provider]
        } else {
            Vec::new()
        };
        Ok(json!({"capacityProviders": capacity_providers, "failures": failures}))
    }
    fn list_clusters(&self, input: ListClusters, scope: &Scope) -> Result<Value, EcsError> {
        let maximum = discovery::page_size(input.max_results, discovery::MAX_PAGE_SIZE)?;
        let cursor = input
            .next_token
            .as_deref()
            .map(|token| discovery::cursor_name(token, &scope.cluster_arn("")))
            .transpose()?;
        let state = self.state.lock().map_err(|_| EcsError::Internal)?;
        let names = state
            .clusters
            .iter()
            .filter(|((entry_scope, name), active)| {
                entry_scope == scope
                    && active.active
                    && cursor.is_none_or(|cursor| name.as_str() > cursor)
            })
            .map(|((_, name), _)| scope.cluster_arn(name));
        Ok(discovery::page("clusterArns", names, maximum))
    }
    fn describe_clusters(&self, input: DescribeClusters, scope: &Scope) -> Result<Value, EcsError> {
        if input.include.as_ref().is_some_and(|include| {
            include.iter().any(|field| {
                !matches!(
                    field.as_str(),
                    "TAGS" | "CONFIGURATIONS" | "SETTINGS" | "STATISTICS" | "ATTACHMENTS"
                )
            })
        }) {
            return Err(EcsError::InvalidParameter(
                "Invalid cluster include field".into(),
            ));
        }
        let requested = input.clusters.unwrap_or_else(|| vec!["default".into()]);
        if requested.len() > 100 {
            return Err(EcsError::Client(
                "clusters can contain at most 100 entries".into(),
            ));
        }
        let state = self.state.lock().map_err(|_| EcsError::Internal)?;
        let mut clusters = Vec::new();
        let mut failures = Vec::new();
        for identifier in requested {
            let name = cluster_name(scope, &identifier)?;
            match state.clusters.get(&(scope.clone(), name.clone())) {
                Some(record) => clusters.push(cluster_value(self, &state, scope, &name, record)),
                None => failures.push(json!({"arn": identifier, "reason": "MISSING"})),
            }
        }
        Ok(json!({"clusters": clusters, "failures": failures}))
    }
    fn delete_cluster(&self, input: ClusterId, scope: &Scope) -> Result<Value, EcsError> {
        let name = cluster_name(scope, &input.cluster)?;
        let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
        let mut record = active_cluster(&state, scope, &name)?.clone();
        if state
            .cluster_container_instances(scope, &name)
            .any(|instance| self.container_terminated_at(scope, instance).is_none())
        {
            return Err(EcsError::ClusterContainsContainerInstances);
        }
        if state
            .services
            .iter()
            .any(|((service_scope, service_cluster, _), _)| {
                service_scope == scope && service_cluster == &name
            })
        {
            return Err(EcsError::ClusterContainsServices);
        }
        if state.tasks.iter().any(|((task_scope, _), task)| {
            task_scope == scope && task.cluster == name && task.status != "STOPPED"
        }) {
            return Err(EcsError::ClusterContainsTasks);
        }
        record.active = false;
        let retired = state
            .cluster_container_instances(scope, &name)
            .map(|instance| (instance.id, instance.row_name()))
            .collect::<Vec<_>>();
        if let Some(store) = &self.persistence {
            store
                .save_deleted_cluster(
                    scope,
                    &name,
                    &json!(record),
                    retired.iter().map(|(_, row)| row.as_str()),
                )
                .map_err(|_| EcsError::Internal)?;
        }
        for (id, _) in retired {
            state.remove_container_instance(&(scope.clone(), name.clone(), id));
        }
        let value = cluster_value(self, &state, scope, &name, &record);
        state.clusters.insert((scope.clone(), name), record);
        Ok(json!({"cluster": value}))
    }
    fn register_task_definition(
        &self,
        input: RegisterTaskDefinition,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        valid_name(&input.family)?;
        if let Some(platform) = &input.runtime_platform {
            platform.validate()?;
        }
        let compatibilities = input
            .requires_compatibilities
            .as_deref()
            .unwrap_or_default();
        if compatibilities
            .iter()
            .any(|value| !matches!(value.as_str(), "EC2" | "FARGATE"))
        {
            return Err(EcsError::Client(
                "Supported task definition compatibilities are EC2 and FARGATE".into(),
            ));
        }
        let fargate = compatibilities.iter().any(|value| value == "FARGATE");
        let network_mode = input.network_mode.as_deref().unwrap_or("bridge");
        if !matches!(network_mode, "bridge" | "host" | "awsvpc" | "none")
            || (fargate && network_mode != "awsvpc")
        {
            return Err(EcsError::Client(
                "Fargate requires networkMode=awsvpc".into(),
            ));
        }
        let cpu = input.cpu.as_deref().map(parse_cpu).transpose()?;
        let memory = input.memory.as_deref().map(parse_memory).transpose()?;
        if fargate
            && !cpu
                .zip(memory)
                .is_some_and(|(cpu, memory)| valid_fargate_size(cpu, memory))
        {
            return Err(EcsError::Client(
                "No Fargate configuration exists for given values".into(),
            ));
        }
        if input.container_definitions.is_empty() {
            return Err(EcsError::Client(
                "At least one container definition is required".into(),
            ));
        }
        let mut names = std::collections::BTreeSet::new();
        for container in &input.container_definitions {
            valid_name(&container.name)?;
            if container
                .user
                .as_deref()
                .is_some_and(|user| !valid_container_user(user))
            {
                return Err(EcsError::InvalidParameter("Invalid container user".into()));
            }
            if matches!(network_mode, AWSVPC | "host")
                && container.port_mappings.iter().flatten().any(|mapping| {
                    mapping
                        .host_port
                        .is_some_and(|host_port| host_port != mapping.container_port)
                })
            {
                return Err(EcsError::InvalidParameter(
                    "hostPort must match containerPort in awsvpc or host mode".into(),
                ));
            }
            if container.cpu.is_some_and(|cpu| u32::try_from(cpu).is_err())
                || container.memory.is_some_and(|memory| memory <= 0)
                || container
                    .memory_reservation
                    .is_some_and(|memory| memory <= 0)
                || container
                    .memory
                    .zip(container.memory_reservation)
                    .is_some_and(|(hard, soft)| hard <= soft)
                || (!fargate
                    && memory.is_none()
                    && container.memory.is_none()
                    && container.memory_reservation.is_none())
            {
                return Err(EcsError::Client(
                    "Invalid container CPU or memory limits".into(),
                ));
            }
            if !names.insert(&container.name) || container.image.trim().is_empty() {
                return Err(EcsError::Client(
                    "Container names must be unique and images nonempty".into(),
                ));
            }
        }
        for role in [
            input.task_role_arn.as_deref(),
            input.execution_role_arn.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let prefix = format!("arn:aws:iam::{}:role/", scope.account);
            if !role.starts_with(&prefix) || role.len() <= prefix.len() || role.len() > 2048 {
                return Err(EcsError::Client("Role must belong to this account".into()));
            }
        }
        for container in &input.container_definitions {
            if !container.secrets.is_empty() {
                if input.execution_role_arn.is_none() {
                    return Err(EcsError::InvalidParameter(
                        "Container secrets require an execution role".into(),
                    ));
                }
                validate_secrets(&container.secrets, scope)?;
            }
            if let Some(log) = &container.log_configuration {
                if input.execution_role_arn.is_none()
                    || log.log_driver != "awslogs"
                    || log.options.len() != 3
                    || !["awslogs-group", "awslogs-region", "awslogs-stream-prefix"]
                        .iter()
                        .all(|key| {
                            log.options
                                .get(*key)
                                .is_some_and(|value| !value.is_empty() && value.len() <= 512)
                        })
                    || log.options.get("awslogs-region") != Some(&scope.region)
                {
                    return Err(EcsError::Client("awslogs requires an execution role and scoped group, region and stream prefix".into()));
                }
            }
        }
        let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
        let definitions = state
            .definitions
            .entry((scope.clone(), input.family.clone()))
            .or_default();
        let revision = definitions.len() + 1;
        let containers =
            serde_json::to_value(&input.container_definitions).map_err(|_| EcsError::Internal)?;
        let mut value = json!({
            "taskDefinitionArn": scope.task_arn(&input.family, revision),
            "family": input.family,
            "revision": revision,
            "status": "ACTIVE",
            "networkMode": network_mode,
            "requiresCompatibilities": compatibilities,
            "compatibilities": if fargate { vec!["FARGATE"] } else { vec!["EC2"] },
            "containerDefinitions": containers,
            "volumes": [],
            "taskRoleArn": input.task_role_arn,
            "executionRoleArn": input.execution_role_arn
        });
        if let Some(cpu) = cpu {
            value["cpu"] = cpu.to_string().into();
        }
        if let Some(memory) = memory {
            value["memory"] = memory.to_string().into();
        }
        if let Some(platform) = input.runtime_platform {
            value[runtime_platform::MEMBER] =
                serde_json::to_value(platform).map_err(|_| EcsError::Internal)?;
        }
        self.persist_sync(
            scope,
            "1definition",
            &format!("{}:{revision}", input.family),
            &value,
        )?;
        definitions.push(value.clone());
        Ok(json!({"taskDefinition": task_definition_value(&value)}))
    }
    fn deregister_task_definition(
        &self,
        input: DeregisterTaskDefinition,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        let (family, revision) = task_identifier(scope, &input.task_definition)?;
        let revision = revision
            .ok_or_else(|| EcsError::Client("Deregistration requires a revision".into()))?;
        let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
        let definition = state
            .definitions
            .get_mut(&(scope.clone(), family.clone()))
            .and_then(|definitions| definitions.get_mut(revision.saturating_sub(1)))
            .ok_or_else(|| EcsError::Client("Task definition was not found".into()))?;
        let mut inactive = definition.clone();
        inactive["status"] = "INACTIVE".into();
        self.persist_sync(
            scope,
            "1definition",
            &format!("{family}:{revision}"),
            &inactive,
        )?;
        *definition = inactive.clone();
        Ok(json!({"taskDefinition":task_definition_value(&inactive)}))
    }
    fn describe_task_definition(
        &self,
        input: DescribeTaskDefinition,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        if input
            .include
            .as_ref()
            .is_some_and(|values| values.iter().any(|value| value != "TAGS"))
        {
            return Err(EcsError::Client("Only include=TAGS is supported".into()));
        }
        let (family, revision) = task_identifier(scope, &input.task_definition)?;
        let state = self.state.lock().map_err(|_| EcsError::Internal)?;
        let definitions = state
            .definitions
            .get(&(scope.clone(), family.clone()))
            .ok_or_else(|| EcsError::Client("Unable to describe task definition".into()))?;
        let value = revision
            .and_then(|n| definitions.get(n.saturating_sub(1)))
            .or_else(|| {
                if revision.is_none() {
                    definitions
                        .iter()
                        .rev()
                        .find(|definition| definition["status"] == "ACTIVE")
                } else {
                    None
                }
            })
            .ok_or_else(|| EcsError::Client("Unable to describe task definition".into()))?;
        let mut response = json!({"taskDefinition": task_definition_value(value)});
        if input.include.is_some() {
            response["tags"] = json!([]);
        }
        Ok(response)
    }
}

fn service_container(
    definition: &Value,
    launch_type: ServiceLaunchType,
) -> Result<&Value, EcsError> {
    if definition["status"] != "ACTIVE" {
        return Err(EcsError::Client("Task definition is inactive".into()));
    }
    if !definition["compatibilities"]
        .as_array()
        .is_some_and(|values| values.iter().any(|value| value == launch_type.as_str()))
    {
        return Err(EcsError::InvalidParameter(format!(
            "Task definition is not compatible with {}",
            launch_type.as_str()
        )));
    }
    if launch_type == ServiceLaunchType::Fargate {
        RuntimePlatform::compatibility(definition)?.require_native()?;
    }
    let bridge = match (launch_type, definition["networkMode"].as_str()) {
        (_, Some(AWSVPC)) => false,
        (ServiceLaunchType::Ec2, Some(BRIDGE)) => true,
        _ => return Err(EcsError::UnsupportedMember("service networkMode")),
    };
    let containers = definition["containerDefinitions"]
        .as_array()
        .ok_or(EcsError::Internal)?;
    let [container] = containers.as_slice() else {
        return Err(EcsError::Client(
            "Service requires one container and TCP port".into(),
        ));
    };
    match container["portMappings"].as_array().map(Vec::as_slice) {
        Some([mapping])
            if mapping["containerPort"]
                .as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .is_some_and(|port| port != 0)
                && mapping["protocol"]
                    .as_str()
                    .is_none_or(|protocol| protocol == "tcp") => {}
        None | Some([]) if bridge => {}
        _ => {
            return Err(EcsError::InvalidParameter(format!(
                "{} service requires a valid TCP port mapping",
                launch_type.as_str()
            )))
        }
    }
    if launch_type == ServiceLaunchType::Ec2 {
        TaskResources::from_definition(definition, container, true)?;
    }
    Ok(container)
}

fn task_definition_value(record: &Value) -> Value {
    let mut value = record.clone();
    if value["networkMode"] == AWSVPC {
        for container in value["containerDefinitions"]
            .as_array_mut()
            .into_iter()
            .flatten()
        {
            for mapping in container
                .get_mut("portMappings")
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
            {
                if mapping.get("hostPort").is_none() {
                    mapping["hostPort"] = mapping["containerPort"].clone();
                }
            }
        }
    }
    value
}

fn task_family(definition_arn: &str) -> Option<&str> {
    let (_, definition) = definition_arn.rsplit_once('/')?;
    definition.split_once(':').map(|(family, _)| family)
}

fn task_initialization_failure(arn: &str, reason: &str) -> Value {
    json!({"tasks":[],"failures":[{"arn":arn,"reason":"RESOURCE:INIT_ERROR","detail":reason}]})
}

fn task_value(arn: &str, scope: &Scope, record: &TaskRecord) -> Value {
    let attachments = record
        .network
        .as_ref()
        .map(|network| {
            json!([{"id": network.eni_id, "type": "ElasticNetworkInterface",
            "status": if record.status == "RUNNING" {"ATTACHED"} else {"DETACHED"},
            "details": [
                {"name": "subnetId", "value": network.subnet_id},
                {"name": "networkInterfaceId", "value": network.eni_id},
                {"name": "privateIPv4Address", "value": network.private_ip.to_string()}
            ]}])
        })
        .unwrap_or_else(|| json!([]));
    let mut value = json!({"taskArn":arn,"clusterArn":scope.cluster_arn(&record.cluster),
        "taskDefinitionArn":record.definition,"lastStatus":record.status,
        "desiredStatus":if matches!(record.status.as_str(), "RUNNING" | "PENDING") {"RUNNING"} else {"STOPPED"},
        "launchType":if record.ec2.is_some() {EC2} else {FARGATE},
        "containers":[{"name":record.container,"lastStatus":record.status}],
        "attachments":attachments,"attributes":[]});
    if let Some(overrides) = &record.container_override {
        value["overrides"] = json!({"containerOverrides":[overrides]});
    }
    if let Some(group) = record
        .service_name
        .as_ref()
        .map(|service| format!("service:{service}"))
        .or_else(|| task_family(&record.definition).map(|family| format!("family:{family}")))
    {
        value["group"] = json!(group);
    }
    if let Some(network) = &record.network {
        value["containers"][0]["networkInterfaces"] = json!([{
            "attachmentId": network.eni_id,
            "privateIpv4Address": network.private_ip,
        }]);
    }
    if let Some(binding) = &record.bridge_binding {
        value["containers"][0]["networkBindings"] = json!([{
            "bindIP": std::net::Ipv4Addr::UNSPECIFIED.to_string(),
            "containerPort": binding.container_port,
            "hostPort": binding.host_port,
            "protocol": "tcp"
        }]);
    }
    if let Some(reservation) = &record.ec2 {
        value["containerInstanceArn"] = json!(reservation.placement.container_instance_arn);
    } else {
        value["platformVersion"] = json!("1.4.0");
    }
    if let Some(exit_code) = record.exit_code {
        value["containers"][0]["exitCode"] = json!(exit_code);
    }
    if record.uses_capacity_provider {
        value["capacityProviderName"] = json!(FARGATE);
    }
    if let Some(reason) = &record.stopped_reason {
        value["stoppedReason"] = json!(reason);
    }
    if let Some(code) = record.stop_code {
        value["stopCode"] = json!(code);
    }
    value
}

impl Drop for EcsHandler {
    fn drop(&mut self) {
        if let Ok(mut worker) = self.worker.lock() {
            if let Some(worker) = worker.take() {
                worker.abort();
            }
        }
    }
}
fn xml_text<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    body.split_once(&format!("<{tag}>"))?
        .1
        .split_once(&format!("</{tag}>"))
        .map(|(value, _)| value)
}
fn service_name(scope: &Scope, cluster: &str, id: &str) -> Result<String, EcsError> {
    let prefix = format!(
        "arn:aws:ecs:{}:{}:service/{cluster}/",
        scope.region, scope.account
    );
    let name = id.strip_prefix(&prefix).unwrap_or(id);
    if name.starts_with("arn:") {
        return Err(EcsError::Client("Service was not found".into()));
    }
    valid_name(name)?;
    Ok(name.to_owned())
}
fn service_value(state: &State, scope: &Scope, service: &ServiceRecord) -> Value {
    service_value_with_runtime(state, scope, service, &BTreeSet::new())
}

fn service_value_with_runtime(
    state: &State,
    scope: &Scope,
    service: &ServiceRecord,
    observed_stopped: &BTreeSet<String>,
) -> Value {
    let mut running = 0;
    let mut pending = 0;
    let mut deployment_running = 0;
    let mut deployment_pending = 0;
    for arn in &service.tasks {
        let Some(task) = state.tasks.get(&(scope.clone(), arn.clone())) else {
            continue;
        };
        match task.status.as_str() {
            "RUNNING" if !task.runtime_completed && !observed_stopped.contains(arn) => {
                running += 1;
                deployment_running += usize::from(!task.replacement_pending);
            }
            "PENDING" => {
                pending += 1;
                deployment_pending += usize::from(!task.replacement_pending);
            }
            _ => {}
        }
    }
    let mut value = json!({"serviceArn":scope.service_arn(&service.cluster, &service.name),
        "serviceName":service.name,"clusterArn":scope.cluster_arn(&service.cluster),"status":service.status,
        "desiredCount":service.desired,"runningCount":running,"pendingCount":pending,
        "taskDefinition":service.definition,"launchType":service.launch_type.as_str(),
        "loadBalancers":service.load_balancers,"healthCheckGracePeriodSeconds":service.health_grace_seconds,
        "networkConfiguration": service.network, "schedulingStrategy": "REPLICA",
        "deploymentController": {"type": "ECS"},
        "deploymentConfiguration": service.rolling_deployment,
        "enableECSManagedTags": false, "propagateTags": "NONE", "deployments":[],"events":service.last_error.as_ref().map(|message| vec![json!({"id":"locallycloud-reconcile","message":message})]).unwrap_or_default(),"enableExecuteCommand":false});
    if service.network.awsvpc_configuration.is_none() {
        if let Some(object) = value.as_object_mut() {
            object.remove("networkConfiguration");
        }
    }
    if service.launch_type == ServiceLaunchType::Fargate {
        value["platformVersion"] = json!("1.4.0");
    }
    if let Some(id) = &service.deployment_id {
        let completed = service.deployment_ready
            && deployment_running == service.desired
            && (service.launch_type == ServiceLaunchType::Fargate
                || service.tasks.len() == service.desired);
        value["deployments"] = json!([{
            "id": id, "status": "PRIMARY", "taskDefinition": service.definition,
            "desiredCount": service.desired, "runningCount": deployment_running, "pendingCount": deployment_pending,
            "rolloutState": if completed { "COMPLETED" } else { "IN_PROGRESS" }
        }]);
    }
    if !service.capacity_provider_strategy.is_empty() {
        value["capacityProviderStrategy"] = json!(service.capacity_provider_strategy);
        if let Some(fields) = value.as_object_mut() {
            fields.remove("launchType");
        }
    }
    value
}

fn active_cluster<'a>(
    state: &'a State,
    scope: &Scope,
    name: &str,
) -> Result<&'a ClusterRecord, EcsError> {
    state
        .clusters
        .get(&(scope.clone(), name.to_owned()))
        .filter(|record| record.active)
        .ok_or_else(|| EcsError::ClusterNotFound(name.into()))
}

fn cluster_configuration(
    providers: Vec<String>,
    default_strategy: Vec<CapacityProviderStrategyItem>,
) -> Result<ClusterRecord, EcsError> {
    let fargate_associated = match providers.as_slice() {
        [] => false,
        [provider] if provider == FARGATE => true,
        _ => {
            return Err(EcsError::InvalidParameter(
                "Only the FARGATE capacity provider is supported".into(),
            ))
        }
    };
    validate_strategy(&default_strategy, fargate_associated)?;
    Ok(ClusterRecord {
        active: true,
        fargate_associated,
        default_strategy,
    })
}

fn cluster_value(
    handler: &EcsHandler,
    state: &State,
    scope: &Scope,
    name: &str,
    record: &ClusterRecord,
) -> Value {
    let tasks = || {
        state
            .tasks
            .iter()
            .filter(|((task_scope, _), task)| task_scope == scope && task.cluster == name)
    };
    let active_services = state
        .services
        .keys()
        .filter(|(service_scope, service_cluster, _)| {
            service_scope == scope && service_cluster == name
        })
        .count();
    let providers = if record.fargate_associated {
        &[FARGATE][..]
    } else {
        &[]
    };
    json!({"clusterArn": scope.cluster_arn(name), "clusterName": name,
        "status": if record.active {"ACTIVE"} else {"INACTIVE"},
        "registeredContainerInstancesCount": state.cluster_container_instances(scope, name)
            .filter(|instance| handler.container_terminated_at(scope, instance).is_none()).count(),
        "runningTasksCount": tasks().filter(|(_, task)| task.status == "RUNNING").count(),
        "pendingTasksCount": tasks().filter(|(_, task)| task.status == "PENDING").count(),
        "activeServicesCount": active_services,
        "statistics": [], "tags": [], "settings": [], "capacityProviders": providers, "defaultCapacityProviderStrategy": record.default_strategy})
}
fn cluster_name(scope: &Scope, id: &str) -> Result<String, EcsError> {
    let name = id
        .strip_prefix(&format!(
            "arn:aws:ecs:{}:{}:cluster/",
            scope.region, scope.account
        ))
        .unwrap_or(id);
    valid_name(name)?;
    if name.starts_with("arn:") {
        return Err(EcsError::ClusterNotFound(id.into()));
    }
    Ok(name.into())
}
fn task_identifier(scope: &Scope, id: &str) -> Result<(String, Option<usize>), EcsError> {
    let base = id
        .strip_prefix(&scope.task_definition_prefix())
        .unwrap_or(id);
    if base.starts_with("arn:") {
        return Err(EcsError::Client(
            "Unable to describe task definition".into(),
        ));
    }
    let (family, revision) = match base.rsplit_once(':') {
        Some((family, revision)) => (
            family,
            Some(
                revision
                    .parse::<usize>()
                    .map_err(|_| EcsError::Client("Invalid task definition revision".into()))?,
            ),
        ),
        None => (base, None),
    };
    valid_name(family)?;
    if revision == Some(0) {
        return Err(EcsError::Client("Invalid task definition revision".into()));
    }
    Ok((family.into(), revision))
}
fn valid_name(name: &str) -> Result<(), EcsError> {
    if name.is_empty()
        || name.len() > 255
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(EcsError::Client("Invalid ECS resource name".into()));
    }
    Ok(())
}
fn parse_cpu(value: &str) -> Result<u32, EcsError> {
    let normalized = value.trim().to_ascii_lowercase();
    if let Ok(units) = normalized.parse::<u32>() {
        return Ok(units);
    }
    let vcpu = normalized
        .strip_suffix("vcpu")
        .or_else(|| normalized.strip_suffix("vcpus"))
        .and_then(|n| n.trim().parse::<f64>().ok())
        .ok_or_else(|| EcsError::Client("Invalid cpu value".into()))?;
    let units = vcpu * 1024.0;
    if !units.is_finite() || units.fract() != 0.0 || units < 0.0 || units > u32::MAX as f64 {
        return Err(EcsError::Client("Invalid cpu value".into()));
    }
    Ok(units as u32)
}
fn parse_memory(value: &str) -> Result<u32, EcsError> {
    let normalized = value.trim().to_ascii_lowercase().replace(' ', "");
    if let Ok(mib) = normalized.parse::<u32>() {
        return Ok(mib);
    }
    let gb = normalized
        .strip_suffix("gb")
        .or_else(|| normalized.strip_suffix("gib"))
        .and_then(|n| n.parse::<u32>().ok())
        .ok_or_else(|| EcsError::Client("Invalid memory value".into()))?;
    gb.checked_mul(1024)
        .ok_or_else(|| EcsError::Client("Invalid memory value".into()))
}
fn valid_fargate_size(cpu: u32, mem: u32) -> bool {
    match cpu {
        256 => matches!(mem, 512 | 1024 | 2048),
        512 => (1024..=4096).contains(&mem) && mem.is_multiple_of(1024),
        1024 => (2048..=8192).contains(&mem) && mem.is_multiple_of(1024),
        2048 => (4096..=16384).contains(&mem) && mem.is_multiple_of(1024),
        4096 => (8192..=30720).contains(&mem) && mem.is_multiple_of(1024),
        8192 => (16384..=61440).contains(&mem) && mem.is_multiple_of(4096),
        16384 => (32768..=122880).contains(&mem) && mem.is_multiple_of(8192),
        _ => false,
    }
}
fn validate_content_type(headers: &HeaderMap) -> Result<(), EcsError> {
    let value = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if value
        .split(';')
        .next()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case(CONTENT_TYPE))
    {
        Ok(())
    } else {
        Err(EcsError::Serialization(
            "Content-Type must be application/x-amz-json-1.1".into(),
        ))
    }
}
fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, EcsError> {
    serde_json::from_slice(body)
        .map_err(|_| EcsError::Serialization("Invalid ECS request body".into()))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateCluster {
    cluster_name: Option<String>,
    capacity_providers: Option<Vec<String>>,
    default_capacity_provider_strategy: Option<Vec<CapacityProviderStrategyItem>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PutClusterCapacityProviders {
    cluster: String,
    capacity_providers: Vec<String>,
    default_capacity_provider_strategy: Vec<CapacityProviderStrategyItem>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DescribeCapacityProviders {
    cluster: Option<String>,
    capacity_providers: Option<Vec<String>>,
    include: Option<Vec<String>>,
    max_results: Option<i64>,
    next_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DescribeClusters {
    clusters: Option<Vec<String>>,
    include: Option<Vec<String>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ListClusters {
    max_results: Option<i64>,
    next_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClusterId {
    cluster: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegisterTaskDefinition {
    family: String,
    container_definitions: Vec<ContainerDefinition>,
    cpu: Option<String>,
    memory: Option<String>,
    network_mode: Option<String>,
    requires_compatibilities: Option<Vec<String>>,
    task_role_arn: Option<String>,
    execution_role_arn: Option<String>,
    runtime_platform: Option<RuntimePlatform>,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ContainerDefinition {
    name: String,
    image: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_reservation: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    essential: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entry_point: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    docker_labels: Option<BTreeMap<String, String>>,
    #[serde(
        rename = "readonlyRootFilesystem",
        skip_serializing_if = "Option::is_none"
    )]
    readonly_root_filesystem: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    environment: Option<Vec<EnvironmentVariable>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    secrets: Vec<TaskSecret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port_mappings: Option<Vec<PortMapping>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_configuration: Option<TaskLogConfiguration>,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortMapping {
    container_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
}
#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnvironmentVariable {
    name: String,
    value: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DescribeTaskDefinition {
    task_definition: String,
    include: Option<Vec<String>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeregisterTaskDefinition {
    task_definition: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunTask {
    cluster: Option<String>,
    task_definition: String,
    launch_type: Option<String>,
    capacity_provider_strategy: Option<Vec<CapacityProviderStrategyItem>>,
    count: Option<u32>,
    client_token: Option<String>,
    network_configuration: Option<NetworkConfiguration>,
    overrides: Option<TaskOverrides>,
    #[serde(skip)]
    resolved_definition: Option<String>,
    #[serde(skip)]
    service_name: Option<String>,
    #[serde(skip)]
    bridge_target_vpc: Option<String>,
}
#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NetworkConfiguration {
    awsvpc_configuration: Option<AwsvpcConfiguration>,
}
#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AwsvpcConfiguration {
    subnets: Vec<String>,
    security_groups: Option<Vec<String>>,
    assign_public_ip: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DescribeTasks {
    cluster: Option<String>,
    tasks: Vec<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StopTask {
    cluster: Option<String>,
    task: String,
    #[serde(rename = "reason")]
    _reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum ServiceSchedulingStrategy {
    Replica,
    Daemon,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateService {
    client_token: Option<String>,
    deployment_configuration: Option<ServiceDeploymentConfiguration>,
    deployment_controller: Option<ServiceDeploymentController>,
    propagate_tags: Option<ServicePropagateTags>,
    #[serde(rename = "enableECSManagedTags", default)]
    enable_ecs_managed_tags: bool,
    #[serde(default)]
    enable_execute_command: bool,
    #[serde(default)]
    tags: Vec<Value>,
    #[serde(default)]
    vpc_lattice_configurations: Vec<Value>,
    cluster: Option<String>,
    service_name: String,
    task_definition: String,
    launch_type: Option<String>,
    capacity_provider_strategy: Option<Vec<CapacityProviderStrategyItem>>,
    scheduling_strategy: Option<ServiceSchedulingStrategy>,
    desired_count: u32,
    network_configuration: Option<NetworkConfiguration>,
    load_balancers: Option<Vec<LoadBalancer>>,
    health_check_grace_period_seconds: Option<u32>,
}
impl CreateService {
    fn validate_provider_options(&self) -> Result<(), EcsError> {
        if self.client_token.as_deref().is_some_and(|token| {
            token.is_empty()
                || token.len() > MAX_CREATE_SERVICE_TOKEN_BYTES
                || !token.bytes().all(|byte| byte.is_ascii_graphic())
        }) {
            return Err(EcsError::InvalidParameter(format!(
                "clientToken must be 1..={MAX_CREATE_SERVICE_TOKEN_BYTES} printable ASCII characters without spaces"
            )));
        }
        for (enabled, option) in [
            (self.enable_ecs_managed_tags, "enableECSManagedTags"),
            (self.enable_execute_command, "enableExecuteCommand"),
            (
                self.propagate_tags
                    .as_ref()
                    .is_some_and(|value| value != &ServicePropagateTags::None),
                "propagateTags",
            ),
            (!self.tags.is_empty(), "tags"),
            (
                !self.vpc_lattice_configurations.is_empty(),
                "vpcLatticeConfigurations",
            ),
            (
                self.deployment_controller
                    .as_ref()
                    .is_some_and(|controller| {
                        controller.kind != ServiceDeploymentControllerKind::Ecs
                    }),
                "deploymentController",
            ),
        ] {
            if enabled {
                return Err(EcsError::UnsupportedMember(option));
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServiceDeploymentConfiguration {
    minimum_healthy_percent: Option<u32>,
    maximum_percent: Option<u32>,
    strategy: Option<String>,
}

impl ServiceDeploymentConfiguration {
    fn resolve(self, current: RollingDeployment) -> Result<RollingDeployment, EcsError> {
        if !matches!(self.strategy.as_deref(), None | Some("ROLLING")) {
            return Err(EcsError::UnsupportedMember(
                "deploymentConfiguration.strategy",
            ));
        }
        let resolved = RollingDeployment {
            minimum_healthy_percent: self
                .minimum_healthy_percent
                .unwrap_or(current.minimum_healthy_percent),
            maximum_percent: self.maximum_percent.unwrap_or(current.maximum_percent),
        };
        if resolved.minimum_healthy_percent > DEFAULT_MINIMUM_HEALTHY_PERCENT
            || !(MIN_DEPLOYMENT_MAXIMUM_PERCENT..=MAX_DEPLOYMENT_PERCENT)
                .contains(&resolved.maximum_percent)
        {
            return Err(EcsError::InvalidParameter(format!(
                "minimumHealthyPercent must be 0..={DEFAULT_MINIMUM_HEALTHY_PERCENT} and maximumPercent must be {MIN_DEPLOYMENT_MAXIMUM_PERCENT}..={MAX_DEPLOYMENT_PERCENT}"
            )));
        }
        Ok(resolved)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct RollingDeployment {
    minimum_healthy_percent: u32,
    maximum_percent: u32,
}

impl Default for RollingDeployment {
    fn default() -> Self {
        Self {
            minimum_healthy_percent: DEFAULT_MINIMUM_HEALTHY_PERCENT,
            maximum_percent: DEFAULT_MAXIMUM_DEPLOYMENT_PERCENT,
        }
    }
}

impl RollingDeployment {
    fn bounds(self, desired: usize) -> (usize, usize) {
        (
            (desired * self.minimum_healthy_percent as usize).div_ceil(100),
            desired * self.maximum_percent as usize / 100,
        )
    }
}

fn health_check_grace(seconds: u32) -> Result<u32, EcsError> {
    if seconds > MAX_HEALTH_CHECK_GRACE_SECONDS {
        return Err(EcsError::InvalidParameter(format!(
            "healthCheckGracePeriodSeconds must be 0..={MAX_HEALTH_CHECK_GRACE_SECONDS}"
        )));
    }
    Ok(seconds)
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum ServicePropagateTags {
    None,
    Service,
    TaskDefinition,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceDeploymentController {
    #[serde(rename = "type")]
    kind: ServiceDeploymentControllerKind,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum ServiceDeploymentControllerKind {
    Ecs,
    CodeDeploy,
    External,
}

#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LoadBalancer {
    target_group_arn: String,
    container_name: String,
    container_port: u16,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DescribeServices {
    cluster: Option<String>,
    services: Vec<String>,
    #[serde(default)]
    include: Vec<ServiceInclude>,
}
#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum ServiceInclude {
    Tags,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateService {
    cluster: Option<String>,
    service: String,
    desired_count: Option<u32>,
    capacity_provider_strategy: Option<Vec<CapacityProviderStrategyItem>>,
    deployment_configuration: Option<ServiceDeploymentConfiguration>,
    health_check_grace_period_seconds: Option<u32>,
    task_definition: Option<String>,
    #[serde(default)]
    force_new_deployment: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeleteService {
    cluster: Option<String>,
    service: String,
    force: Option<bool>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ListTasks {
    cluster: Option<String>,
    service_name: Option<String>,
    desired_status: Option<String>,
    family: Option<String>,
    max_results: Option<i64>,
    next_token: Option<String>,
}

#[derive(Clone, Copy)]
enum DesiredTaskStatus {
    Running,
    Stopped,
    Pending,
}
impl DesiredTaskStatus {
    fn parse(value: &str) -> Result<Self, EcsError> {
        match value {
            "RUNNING" => Ok(Self::Running),
            "STOPPED" => Ok(Self::Stopped),
            "PENDING" => Ok(Self::Pending),
            _ => Err(EcsError::InvalidParameter(
                "desiredStatus must be RUNNING, STOPPED or PENDING".into(),
            )),
        }
    }
    fn matches(self, status: &str) -> bool {
        match self {
            Self::Running => matches!(status, "RUNNING" | "PENDING"),
            Self::Stopped => matches!(status, "STOPPING" | "STOPPED"),
            Self::Pending => false,
        }
    }
}

#[derive(Debug)]
enum EcsError {
    AccessDenied,
    /// A same-account IAM denial with the AWS explanation.
    AccessDeniedExplained(String),
    Serialization(String),
    Client(String),
    InvalidParameter(String),
    ClusterNotFound(String),
    ClusterContainsContainerInstances,
    ClusterContainsServices,
    ClusterContainsTasks,
    ContainerInstanceInUse,
    UnsupportedMember(&'static str),
    ResourceInUse(String),
    UnknownOperation,
    Internal,
}
const ACCESS_DENIED: &str = "AccessDeniedException";
const UNEXPLAINED_DENIAL: &str = "Request is not authorized";
/// ECS reports AccessDeniedException with HTTP 400.
const ACCESS_DENIED_STATUS: u16 = 400;

/// AWS explains same-account IAM denials; other refusals keep the generic message.
impl From<Refusal> for EcsError {
    fn from(refusal: Refusal) -> Self {
        match refusal.denial {
            Some(denial) => EcsError::AccessDeniedExplained(denial.message()),
            None => EcsError::AccessDenied,
        }
    }
}

impl From<EcsError> for AwsError {
    fn from(value: EcsError) -> Self {
        match value {
            EcsError::AccessDenied => {
                AwsError::new(ACCESS_DENIED, UNEXPLAINED_DENIAL, ACCESS_DENIED_STATUS)
            }
            EcsError::AccessDeniedExplained(message) => {
                AwsError::new(ACCESS_DENIED, message, ACCESS_DENIED_STATUS)
            }
            EcsError::Serialization(message) => {
                AwsError::new("SerializationException", message, 400)
            }
            EcsError::Client(message) => AwsError::new("ClientException", message, 400),
            EcsError::InvalidParameter(message) => {
                AwsError::new("InvalidParameterException", message, 400)
            }
            EcsError::ClusterNotFound(name) => AwsError::new(
                "ClusterNotFoundException",
                format!("Cluster {name} was not found"),
                400,
            ),
            EcsError::ClusterContainsContainerInstances => AwsError::new(
                "ClusterContainsContainerInstancesException",
                "Cluster contains registered container instances",
                400,
            ),
            EcsError::ClusterContainsServices => AwsError::new(
                "ClusterContainsServicesException",
                "Cluster contains services",
                400,
            ),
            EcsError::ClusterContainsTasks => AwsError::new(
                "ClusterContainsTasksException",
                "Cluster contains running tasks",
                400,
            ),
            EcsError::ContainerInstanceInUse => AwsError::new(
                "InvalidParameterException",
                "Container instance has active tasks",
                400,
            ),
            EcsError::UnsupportedMember(member) => AwsError::new(
                "UnsupportedOperation",
                format!("ECS does not support {member}"),
                400,
            ),
            EcsError::ResourceInUse(message) => {
                AwsError::new("ResourceInUseException", message, 400)
            }
            EcsError::UnknownOperation => AwsError::new(
                "UnknownOperationException",
                "ECS operation is not supported",
                400,
            ),
            EcsError::Internal => AwsError::new("ServerException", "ECS state is unavailable", 500),
        }
    }
}
#[async_trait]
impl NativeHandler for EcsHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let s = self.state.lock().map_err(|_| "ECS inventory unavailable")?;
        let mut regions: Vec<_> = s
            .clusters
            .iter()
            .filter(|((k, _), active)| k.account == account && active.active)
            .map(|((k, _), _)| k.region.clone())
            .collect();
        regions.extend(
            s.definitions
                .iter()
                .filter(|((k, _), v)| k.account == account && !v.is_empty())
                .map(|((k, _), _)| k.region.clone()),
        );
        regions.extend(
            s.services
                .iter()
                .filter(|((k, _, _), v)| k.account == account && v.status != "INACTIVE")
                .map(|((k, _, _), _)| k.region.clone()),
        );
        Ok(regions)
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let result = self.process_async(&request).await;
        if self
            .state
            .lock()
            .is_ok_and(|state| !state.services.is_empty())
        {
            self.start_reconciler();
        }
        match result {
            Ok(value) => Response::builder()
                .status(200)
                .header(http::header::CONTENT_TYPE, CONTENT_TYPE)
                .header("x-amzn-RequestId", &request.request_id)
                .body(Body::from(
                    serde_json::to_vec(&value).expect("ECS JSON response"),
                ))
                .expect("ECS response"),
            Err(error) => AwsError::from(error)
                .with_request_id(request.request_id)
                .render(AwsProtocol::Json11)
                .into_response(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    pub(super) fn request(op: &str, body: Value, account: &str, region: &str) -> ServiceRequest {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::CONTENT_TYPE, CONTENT_TYPE.parse().unwrap());
        headers.insert(
            "x-amz-target",
            format!("{TARGET_PREFIX}.{op}").parse().unwrap(),
        );
        ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers,
            body: Bytes::from(serde_json::to_vec(&body).unwrap()),
            account_id: account.into(),
            region: region.into(),
            request_id: "test".into(),
        }
    }
    fn task(family: &str, cpu: &str, memory: &str) -> Value {
        json!({"family":family,"containerDefinitions":[{"name":"app","image":"example.com/app:1"}],
            "requiresCompatibilities":["FARGATE"],"networkMode":"awsvpc","cpu":cpu,"memory":memory})
    }
    struct FailedStartRuntime {
        cleanup_fails: std::sync::atomic::AtomicBool,
        starts: std::sync::atomic::AtomicUsize,
    }
    #[async_trait]
    impl TaskRuntime for FailedStartRuntime {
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
        async fn start(&self, _: &TaskLaunch) -> Result<TaskNetworkInfo, TaskStartError> {
            self.starts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(TaskStartError::RuntimeStart)
        }
        async fn stop(&self, _: &str) -> Result<(), String> {
            if self.cleanup_fails.load(std::sync::atomic::Ordering::SeqCst) {
                Err("rootfs removal denied".into())
            } else {
                Ok(())
            }
        }
        async fn running(&self, _: &str) -> bool {
            false
        }
    }
    #[tokio::test]
    async fn failed_start_preserves_task_identity_reason_token_and_cleanup_retry() {
        let runtime = Arc::new(FailedStartRuntime {
            cleanup_fails: std::sync::atomic::AtomicBool::new(true),
            starts: std::sync::atomic::AtomicUsize::new(0),
        });
        let handler = EcsHandler::with_runtime(Some(runtime.clone()));
        let account = "111111111111";
        let region = "us-east-1";
        handler
            .process(&request(
                "CreateCluster",
                json!({"clusterName":"web"}),
                account,
                region,
            ))
            .ok()
            .unwrap();
        let mut definition = task("web", "256", "1024");
        definition["containerDefinitions"][0]["portMappings"] = json!([{"containerPort":8080}]);
        handler
            .process(&request(
                "RegisterTaskDefinition",
                definition,
                account,
                region,
            ))
            .ok()
            .unwrap();
        let input = json!({"cluster":"web", "taskDefinition":"web", "launchType":"FARGATE", "clientToken":"stable-failure", "networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}});
        let failed = handler
            .process_async(&request("RunTask", input.clone(), account, region))
            .await
            .ok()
            .unwrap();
        let arn = failed["failures"][0]["arn"].as_str().unwrap();
        assert!(arn.starts_with("arn:aws:ecs:us-east-1:111111111111:task/web/"));
        assert!(failed["failures"][0]["detail"]
            .as_str()
            .unwrap()
            .contains(&TaskStartError::RuntimeStart.to_string()));
        assert!(!failed["failures"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("rootfs removal denied"));
        let repeated = handler
            .process_async(&request("RunTask", input, account, region))
            .await
            .ok()
            .unwrap();
        assert_eq!(repeated["tasks"][0]["taskArn"], arn);
        assert_eq!(repeated["tasks"][0]["lastStatus"], "STOPPING");
        assert!(repeated["tasks"][0]["stoppedReason"]
            .as_str()
            .unwrap()
            .contains("cleanup pending"));
        assert_eq!(runtime.starts.load(std::sync::atomic::Ordering::SeqCst), 1);
        let stop = request(
            "StopTask",
            json!({"cluster":"web", "task":arn}),
            account,
            region,
        );
        assert!(handler.process_async(&stop).await.is_err());
        runtime
            .cleanup_fails
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let stopped = handler.process_async(&stop).await.ok().unwrap();
        assert_eq!(stopped["task"]["lastStatus"], "STOPPED");
        let described = handler
            .process_async(&request(
                "DescribeTasks",
                json!({"cluster":"web","tasks":[arn]}),
                account,
                region,
            ))
            .await
            .ok()
            .unwrap();
        assert_eq!(described["tasks"][0]["lastStatus"], "STOPPED");
    }

    #[tokio::test]
    async fn list_clusters_paginates_active_scope_and_describe_accepts_provider_projection() {
        async fn call(
            handler: &EcsHandler,
            op: &str,
            payload: Value,
            account: &str,
            region: &str,
        ) -> (u16, Value) {
            let response = handler.handle(request(op, payload, account, region)).await;
            let status = response.status().as_u16();
            let body = axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap();
            (status, serde_json::from_slice(&body).unwrap())
        }
        let handler = EcsHandler::new();
        let account = "111111111111";
        let region = "us-east-1";
        for (name, owner, location) in [
            ("alpha", account, region),
            ("beta", account, region),
            ("deleted", account, region),
            ("foreign", "222222222222", region),
            ("west", account, "us-west-2"),
        ] {
            assert_eq!(
                call(
                    &handler,
                    "CreateCluster",
                    json!({"clusterName":name}),
                    owner,
                    location
                )
                .await
                .0,
                200
            );
        }
        assert_eq!(
            call(
                &handler,
                "DeleteCluster",
                json!({"cluster":"deleted"}),
                account,
                region
            )
            .await
            .0,
            200
        );
        let (status, first) = call(
            &handler,
            "ListClusters",
            json!({"maxResults":1}),
            account,
            region,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            first["clusterArns"],
            json!(["arn:aws:ecs:us-east-1:111111111111:cluster/alpha"])
        );
        let token = first["nextToken"].as_str().unwrap();
        let (status, second) = call(
            &handler,
            "ListClusters",
            json!({"maxResults":1,"nextToken":token}),
            account,
            region,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            second["clusterArns"],
            json!(["arn:aws:ecs:us-east-1:111111111111:cluster/beta"])
        );
        assert!(second.get("nextToken").is_none());
        for (owner, location) in [("222222222222", region), (account, "us-west-2")] {
            let (status, error) = call(
                &handler,
                "ListClusters",
                json!({"nextToken":token}),
                owner,
                location,
            )
            .await;
            assert_eq!(status, 400);
            assert!(error["__type"]
                .as_str()
                .unwrap()
                .ends_with("InvalidParameterException"));
        }
        for payload in [
            json!({"maxResults":0}),
            json!({"maxResults":101}),
            json!({"nextToken":"invalid"}),
        ] {
            assert_eq!(
                call(&handler, "ListClusters", payload, account, region)
                    .await
                    .0,
                400
            );
        }
        let (_, all) = call(&handler, "ListClusters", json!({}), account, region).await;
        assert_eq!(all["clusterArns"].as_array().unwrap().len(), 2);
        let (status, described) = call(
            &handler,
            "DescribeClusters",
            json!({"clusters":["beta"],"include":["TAGS","CONFIGURATIONS","SETTINGS"]}),
            account,
            region,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(described["clusters"][0]["status"], "ACTIVE");
        assert_eq!(
            call(
                &handler,
                "DescribeClusters",
                json!({"include":["UNKNOWN"]}),
                account,
                region
            )
            .await
            .0,
            400
        );
    }

    #[test]
    fn cluster_lifecycle_scope_and_failures() {
        let handler = EcsHandler::new();
        let a = "111111111111";
        let b = "222222222222";
        let created = handler
            .process(&request(
                "CreateCluster",
                json!({"clusterName":"app"}),
                a,
                "us-east-1",
            ))
            .ok()
            .unwrap();
        assert_eq!(created["cluster"]["status"], "ACTIVE");
        let other = handler
            .process(&request(
                "DescribeClusters",
                json!({"clusters":["app"]}),
                b,
                "us-east-1",
            ))
            .ok()
            .unwrap();
        assert_eq!(other["clusters"].as_array().unwrap().len(), 0);
        assert_eq!(other["failures"][0]["reason"], "MISSING");
        let deleted = handler
            .process(&request(
                "DeleteCluster",
                json!({"cluster":"app"}),
                a,
                "us-east-1",
            ))
            .ok()
            .unwrap();
        assert_eq!(deleted["cluster"]["status"], "INACTIVE");
        let after = handler
            .process(&request(
                "DescribeClusters",
                json!({"clusters":["app"]}),
                a,
                "us-east-1",
            ))
            .ok()
            .unwrap();
        assert_eq!(after["clusters"][0]["status"], "INACTIVE");
    }
    #[test]
    fn task_definition_accepts_container_resources_and_optional_task_resources() {
        let handler = EcsHandler::new();
        let minimal = json!({"family":"minimal","containerDefinitions":[{"name":"app","image":"example.invalid/app:1","cpu":128,"memory":128,"essential":true}]});
        let value = handler
            .process(&request(
                "RegisterTaskDefinition",
                minimal.clone(),
                "111111111111",
                "us-east-1",
            ))
            .unwrap();
        assert_eq!(value["taskDefinition"]["networkMode"], "bridge");
        assert_eq!(
            value["taskDefinition"]["containerDefinitions"][0]["memory"],
            128
        );
        assert!(value["taskDefinition"].get("cpu").is_none());
        let mut fargate = task("resources", "256", "512");
        fargate["containerDefinitions"][0]["cpu"] = 128.into();
        fargate["containerDefinitions"][0]["memory"] = 128.into();
        let value = handler
            .process(&request(
                "RegisterTaskDefinition",
                fargate,
                "111111111111",
                "us-east-1",
            ))
            .unwrap();
        assert_eq!(
            value["taskDefinition"]["containerDefinitions"][0]["cpu"],
            128
        );
        let mut invalid = minimal;
        invalid["containerDefinitions"][0]["memory"] = (-1).into();
        assert!(handler
            .process(&request(
                "RegisterTaskDefinition",
                invalid,
                "111111111111",
                "us-east-1"
            ))
            .is_err());
    }

    #[test]
    fn fargate_revision_validation_and_scope() {
        let handler = EcsHandler::new();
        let a = "111111111111";
        assert!(handler
            .process(&request(
                "RegisterTaskDefinition",
                task("web", "256", "1024"),
                a,
                "us-east-1"
            ))
            .is_ok());
        let mut wrong_network = task("web", "256", "1024");
        wrong_network["networkMode"] = "bridge".into();
        assert!(handler
            .process(&request(
                "RegisterTaskDefinition",
                wrong_network,
                a,
                "us-east-1"
            ))
            .is_err());
        assert!(handler
            .process(&request(
                "RegisterTaskDefinition",
                task("web", "256", "4096"),
                a,
                "us-east-1"
            ))
            .is_err());
        let second = handler
            .process(&request(
                "RegisterTaskDefinition",
                task("web", "1 vCPU", "2 GB"),
                a,
                "us-east-1",
            ))
            .ok()
            .unwrap();
        assert_eq!(second["taskDefinition"]["revision"], 2);
        let latest = handler
            .process(&request(
                "DescribeTaskDefinition",
                json!({"taskDefinition":"web"}),
                a,
                "us-east-1",
            ))
            .ok()
            .unwrap();
        assert_eq!(latest["taskDefinition"]["revision"], 2);
        let first = handler
            .process(&request(
                "DescribeTaskDefinition",
                json!({"taskDefinition":"web:1"}),
                a,
                "us-east-1",
            ))
            .ok()
            .unwrap();
        assert_eq!(first["taskDefinition"]["revision"], 1);
        assert!(handler
            .process(&request(
                "DescribeTaskDefinition",
                json!({"taskDefinition":"web:0"}),
                a,
                "us-east-1"
            ))
            .is_err());
        assert!(handler
            .process(&request(
                "DescribeTaskDefinition",
                json!({"taskDefinition":"web"}),
                a,
                "eu-west-1"
            ))
            .is_err());
    }
    #[tokio::test]
    async fn json11_wire_success_and_unsupported_error() {
        let handler = EcsHandler::new();
        let account = "111111111111";
        let response = handler
            .handle(request(
                "CreateCluster",
                json!({"clusterName":"web"}),
                account,
                "us-east-1",
            ))
            .await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()[http::header::CONTENT_TYPE], CONTENT_TYPE);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value["cluster"]["clusterArn"],
            "arn:aws:ecs:us-east-1:111111111111:cluster/web"
        );
        let rejected = handler
            .handle(request(
                "RunTask",
                json!({"cluster":"web"}),
                account,
                "us-east-1",
            ))
            .await;
        assert_eq!(rejected.status(), 400);
        let body = axum::body::to_bytes(rejected.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["__type"], "SerializationException");
    }

    #[test]
    fn execution_ops_and_unknown_fields_never_mutate() {
        let handler = EcsHandler::new();
        let a = "111111111111";
        assert!(handler
            .process(&request(
                "RunTask",
                json!({"taskDefinition":"web"}),
                a,
                "us-east-1"
            ))
            .is_err());
        assert!(handler
            .process(&request(
                "CreateService",
                json!({"serviceName":"web"}),
                a,
                "us-east-1"
            ))
            .is_err());
        let mut unsupported = task("web", "256", "1024");
        unsupported["taskRoleArn"] = "arn:aws:iam::111111111111:role/r".into();
        assert!(handler
            .process(&request(
                "RegisterTaskDefinition",
                unsupported,
                a,
                "us-east-1"
            ))
            .is_err());
        let first = handler
            .process(&request(
                "RegisterTaskDefinition",
                task("web", "256", "1024"),
                a,
                "us-east-1",
            ))
            .ok()
            .unwrap();
        assert_eq!(first["taskDefinition"]["revision"], 1);
    }
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod lifecycle_tests;
