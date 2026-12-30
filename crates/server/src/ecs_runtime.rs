//! ECR-backed OCI task runtime with bounded OCI image layers.
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;

use flate2::read::MultiGzDecoder;
use locallycloud_compute::guest_ids::GuestIdMappings;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use crate::ec2_runtime::{Ec2HostLifetime, Ec2OciRuntime, Ec2TaskBoot};
use crate::ecs_guest::{GuestEndpoints, PreparedGuest};
use crate::ecs_network::NetworkEndpoints;
use locallycloud_compute::oci_image::{LayerCompression, UnpackError, UnpackLimits, Unpacker};
use locallycloud_compute::runtime::{ComputeRuntime, RuntimeError, TaskSpec, TaskState, TaskUser};
use locallycloud_compute::youki::{IsolatedGuestSetup, TaskCpu, TaskRootFilesystem, YoukiRuntime};
use locallycloud_core::integration::ecr::linux_oci_architecture;
use locallycloud_core::integration::ecs::{Ec2TaskPlacement, ImageSource};
use locallycloud_core::registry::ServiceRegistry;
use locallycloud_ec2::InstanceRuntime;
use locallycloud_ecs::{
    TaskLaunch, TaskNetworkBinding, TaskNetworkInfo, TaskRuntime, TaskRuntimeStatus, TaskStartError,
};
use serde_json::Value;

pub(crate) mod delegated;
mod registry;
use registry::{DockerHub, PullError};
use tokio::io;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub struct EcsOciRuntime {
    registry: Weak<ServiceRegistry>,
    ecr: Arc<locallycloud_ecr::EcrHandler>,
    docker_hub: DockerHub,
    ec2: Arc<locallycloud_ec2::Ec2Handler>,
    instances: Arc<Ec2OciRuntime>,
    runtime: Arc<Mutex<Option<Arc<YoukiRuntime>>>>,
    roots: Arc<Mutex<TaskRoots>>,
    endpoint: String,
    guest_tls: tokio::sync::OnceCell<Arc<locallycloud_core::tls::GuestCallbackTls>>,
    guest_ids: tokio::sync::OnceCell<Option<GuestIdMappings>>,
}

#[async_trait::async_trait]
impl locallycloud_lambda::executor::PrivateConnectionRuntime for EcsOciRuntime {
    async fn connect(
        &self,
        target: &locallycloud_ec2::PrivateConnectionTarget,
        address: std::net::SocketAddrV4,
    ) -> std::io::Result<tokio::net::TcpStream> {
        match &target.owner {
            locallycloud_ec2::PrivateTargetOwner::Task(id) => {
                self.connect_registered_task(id, *address.ip(), address.port())
                    .await
            }
            locallycloud_ec2::PrivateTargetOwner::Instance(id) => self
                .instances
                .connect_instance(id, address.port())
                .await
                .map_err(std::io::Error::other),
            locallycloud_ec2::PrivateTargetOwner::HostSocket => {
                tokio::net::TcpStream::connect(target.endpoint).await
            }
        }
    }
}

#[derive(Default)]
struct TaskRoots {
    closing: bool,
    tasks: HashMap<String, TaskResources>,
}

impl TaskRoots {
    fn register(&mut self, task_id: String, resources: TaskResources) -> Result<(), String> {
        use std::collections::hash_map::Entry;

        if self.closing {
            return Err("ECS runtime is shutting down".into());
        }
        match self.tasks.entry(task_id) {
            Entry::Vacant(entry) => {
                entry.insert(resources);
                Ok(())
            }
            Entry::Occupied(_) => Err("ECS task is already owned".into()),
        }
    }

    fn close(&mut self) -> Vec<String> {
        self.closing = true;
        self.tasks.keys().cloned().collect()
    }
}

struct TaskResources {
    root: PathBuf,
    network: Option<Arc<locallycloud_ec2::TaskNetworkLease>>,
    lifecycle: Arc<tokio::sync::Mutex<()>>,
    proxy: Option<JoinHandle<()>>,
    guest: Option<GuestEndpoints>,
    egress: Option<NetworkEndpoints>,
    exit_code: Option<i32>,
    host_lifetime: Option<Ec2HostLifetime>,
    ingress: Option<TaskNetworkBinding>,
}

impl TaskResources {
    fn new(root: PathBuf, lifecycle: Arc<tokio::sync::Mutex<()>>) -> Self {
        Self {
            root,
            network: None,
            lifecycle,
            proxy: None,
            guest: None,
            egress: None,
            exit_code: None,
            host_lifetime: None,
            ingress: None,
        }
    }
}

#[derive(Clone, Copy)]
enum TaskNetworkMode<'a> {
    Awsvpc(&'a str),
    Bridge {
        placement: &'a Ec2TaskPlacement,
        host_port: Option<u16>,
    },
}

impl<'a> TaskNetworkMode<'a> {
    fn subnet(self) -> Option<&'a str> {
        match self {
            Self::Awsvpc(subnet) => Some(subnet),
            Self::Bridge { .. } => None,
        }
    }
}

struct StartedTask {
    network: TaskNetworkInfo,
    ingress: Option<TaskNetworkBinding>,
}

#[derive(Clone)]
pub(super) struct TaskConnector {
    roots: Weak<Mutex<TaskRoots>>,
    runtime: Arc<YoukiRuntime>,
}
impl TaskConnector {
    pub(super) async fn connect(
        &self,
        task_id: &str,
        private_ip: std::net::Ipv4Addr,
        port: u16,
    ) -> std::io::Result<tokio::net::TcpStream> {
        let roots = self
            .roots
            .upgrade()
            .ok_or_else(|| std::io::Error::other("ECS owner unavailable"))?;
        let container_port = roots
            .lock()
            .map_err(|_| std::io::Error::other("ECS roots unavailable"))?
            .tasks
            .get(task_id)
            .and_then(|resources| {
                let network = resources.network.as_ref()?;
                let ingress = resources.ingress.as_ref()?;
                (network.private_ip == private_ip
                    && ingress.host_port == port
                    && resources
                        .host_lifetime
                        .as_ref()
                        .is_none_or(|host| !host.ended())
                    && network.is_active())
                .then_some(ingress.container_port)
            })
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))?;
        self.runtime
            .connect_isolated_tcp(task_id, container_port, Duration::from_secs(2))
            .await
            .map_err(std::io::Error::other)
    }
}
struct GuestSetup {
    prepared: Mutex<Option<PreparedGuest>>,
    roots: Arc<Mutex<TaskRoots>>,
    ec2: Arc<locallycloud_ec2::Ec2Handler>,
    network: Arc<locallycloud_ec2::TaskNetworkLease>,
    instances: Arc<dyn locallycloud_ec2::InstanceRuntime>,
    scope: (String, String, String),
    private_api: locallycloud_ec2::private_api::PrivateApiTransport,
}
#[async_trait::async_trait]
impl IsolatedGuestSetup for GuestSetup {
    async fn prepare(&self, runtime: Arc<YoukiRuntime>, task_id: &str) -> Result<(), RuntimeError> {
        let prepared = self
            .prepared
            .lock()
            .map_err(|_| RuntimeError::ExecutionFailed {
                reason: "Guest setup unavailable".into(),
            })?
            .take()
            .ok_or_else(|| RuntimeError::ExecutionFailed {
                reason: "Guest setup already consumed".into(),
            })?;
        let egress = NetworkEndpoints::start(
            runtime.clone(),
            task_id,
            self.ec2.clone(),
            self.network.clone(),
            self.scope.clone(),
            (
                TaskConnector {
                    roots: Arc::downgrade(&self.roots),
                    runtime: runtime.clone(),
                },
                self.instances.clone(),
            ),
            (
                self.private_api.clone(),
                prepared.task_endpoint_transport(self.network.clone()),
            ),
        )
        .await
        .map_err(|reason| RuntimeError::ExecutionFailed { reason })?;
        let guest = prepared
            .start(runtime, task_id)
            .await
            .map_err(|reason| RuntimeError::ExecutionFailed { reason })?;
        let mut roots = self
            .roots
            .lock()
            .map_err(|_| RuntimeError::ExecutionFailed {
                reason: "Task ownership unavailable".into(),
            })?;
        let resources =
            roots
                .tasks
                .get_mut(task_id)
                .ok_or_else(|| RuntimeError::ExecutionFailed {
                    reason: "Task no longer owned".into(),
                })?;
        resources.guest = Some(guest);
        resources.egress = Some(egress);
        Ok(())
    }
}
// Cancellation owns the same cleanup path as explicit StopTask. The worker holds the
// lifecycle lock while materializing, so dropping the request cannot delete its live files.
struct StartupCleanup {
    runtime: Arc<Mutex<Option<Arc<YoukiRuntime>>>>,
    roots: Arc<Mutex<TaskRoots>>,
    task_id: String,
    lock: Option<tokio::sync::OwnedMutexGuard<()>>,
    armed: bool,
}
impl StartupCleanup {
    async fn fail(&mut self, reason: TaskStartError) -> TaskStartError {
        self.lock.take();
        if cleanup_task(&self.runtime, &self.roots, &self.task_id)
            .await
            .is_err()
        {
            tracing::warn!(task_id = %self.task_id, cause_code = "startup_cleanup_pending", "ECS task cleanup pending");
        }
        self.armed = false;
        reason
    }
}
impl Drop for StartupCleanup {
    fn drop(&mut self) {
        if self.armed {
            let runtime = self.runtime.clone();
            let roots = self.roots.clone();
            let task_id = self.task_id.clone();
            tokio::spawn(async move {
                if cleanup_task(&runtime, &roots, &task_id).await.is_err() {
                    tracing::warn!(%task_id, cause_code = "startup_cancelled_cleanup_pending", "ECS task cleanup pending");
                }
            });
        }
    }
}
async fn cleanup_task(
    runtime: &Mutex<Option<Arc<YoukiRuntime>>>,
    roots: &Mutex<TaskRoots>,
    task_id: &str,
) -> Result<Option<i32>, String> {
    let lifecycle = roots
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .tasks
        .get(task_id)
        .map(|resources| resources.lifecycle.clone());
    let lifecycle = match lifecycle {
        Some(gate) => Some(gate.lock_owned().await),
        None => None,
    };
    let runtime = runtime
        .lock()
        .map_err(|_| "ECS runtime lock unavailable")?
        .clone();
    let exit_code = if let Some(runtime) = runtime {
        match runtime.stop_task(task_id).await {
            Ok(_)
            | Err(RuntimeError::TaskAlreadyCompleted { .. })
            | Err(RuntimeError::TaskNotFound { .. }) => {}
            Err(error) => return Err(error.to_string()),
        }
        let guest = roots
            .lock()
            .map_err(|_| "Task ownership unavailable")?
            .tasks
            .get_mut(task_id)
            .and_then(|resources| resources.guest.take());
        if let Some(mut guest) = guest {
            guest.shutdown().await;
            let dropped = guest.dropped_log_bytes();
            if dropped > 0 {
                tracing::warn!(%task_id, dropped, "ECS task log bytes were dropped");
            }
        }
        let egress = roots
            .lock()
            .map_err(|_| "Task ownership unavailable")?
            .tasks
            .get_mut(task_id)
            .and_then(|resources| resources.egress.take());
        if let Some(mut egress) = egress {
            egress.shutdown().await;
        }
        let observed_exit = runtime.exit_code(task_id).await;
        let exit_code = roots
            .lock()
            .map_err(|_| "Task ownership unavailable")?
            .tasks
            .get_mut(task_id)
            .map_or(observed_exit, |entry| {
                entry.exit_code = entry.exit_code.or(observed_exit);
                entry.exit_code
            });
        runtime
            .release_task(task_id)
            .await
            .map_err(|error| error.to_string())?;
        exit_code
    } else {
        None
    };
    let files = roots
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .tasks
        .get_mut(task_id)
        .map(|resources| (resources.root.clone(), resources.proxy.take()));
    if let Some((root, proxy)) = files {
        if let Some(proxy) = proxy {
            proxy.abort();
            // The proxy retains the network lease until it drops its sockets.
            let _ = proxy.await;
        }
        let (_lifecycle, removed) = tokio::task::spawn_blocking(move || {
            let result = delegated::remove(&root);
            (lifecycle, result)
        })
        .await
        .map_err(|error| error.to_string())?;
        removed.map_err(|error| error.to_string())?;
        roots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tasks
            .remove(task_id);
    }
    Ok(exit_code)
}

impl EcsOciRuntime {
    pub fn new(
        registry: Weak<ServiceRegistry>,
        ecr: Arc<locallycloud_ecr::EcrHandler>,
        ec2: Arc<locallycloud_ec2::Ec2Handler>,
        instances: Arc<Ec2OciRuntime>,
    ) -> Self {
        Self {
            registry,
            ecr,
            docker_hub: DockerHub::default(),
            ec2,
            instances,
            runtime: Arc::new(Mutex::new(None)),
            roots: Arc::new(Mutex::new(TaskRoots::default())),
            endpoint: format!(
                "https://aws.localhost:{}",
                crate::ecs_guest::AWS_GATEWAY_PORT
            ),
            guest_tls: tokio::sync::OnceCell::new(),
            guest_ids: tokio::sync::OnceCell::new(),
        }
    }
    pub fn with_endpoint(mut self, endpoint: String) -> Self {
        self.endpoint = endpoint;
        self
    }
    pub async fn shutdown(&self) {
        let ids = match self.roots.lock() {
            Ok(mut roots) => roots.close(),
            Err(_) => return,
        };
        for id in ids {
            if let Err(error) = self.stop(&id).await {
                tracing::warn!(task_id = %id, error = %error, "ECS task shutdown failed");
            }
        }
    }
    pub async fn connect_registered_task(
        &self,
        task_id: &str,
        private_ip: std::net::Ipv4Addr,
        port: u16,
    ) -> std::io::Result<tokio::net::TcpStream> {
        TaskConnector {
            roots: Arc::downgrade(&self.roots),
            runtime: self.runtime().map_err(std::io::Error::other)?,
        }
        .connect(task_id, private_ip, port)
        .await
    }

    fn runtime(&self) -> Result<Arc<YoukiRuntime>, String> {
        let mut guard = self
            .runtime
            .lock()
            .map_err(|_| "ECS runtime lock unavailable")?;
        if guard.is_none() {
            *guard = Some(Arc::new(
                YoukiRuntime::discover().ok_or("crun or youki is required")?,
            ));
        }
        Ok(guard.as_ref().expect("runtime initialized").clone())
    }
}

#[async_trait::async_trait]
impl TaskRuntime for EcsOciRuntime {
    fn supports_execution_identity(&self) -> bool {
        true
    }
    fn supports_awslogs(&self) -> bool {
        true
    }
    async fn preflight(
        &self,
        image: &str,
        account: &str,
        region: &str,
        subnets: &[String],
        security_groups: &[String],
    ) -> Result<(), String> {
        let subnet = subnets.first().ok_or("One subnet is required")?;
        self.ec2
            .network_selection(account, region, subnet, security_groups)
            .ok_or("Subnet or security group is unavailable")?;
        // Pull permissions and image bytes are checked together once the execution role
        // is available in start; admission must not decrypt unauthorized image layers.
        ImageSource::parse(image, account, region).map_err(|error| error.to_string())?;
        Ok(())
    }

    async fn preflight_bridge(
        &self,
        image: &str,
        account: &str,
        region: &str,
    ) -> Result<(), String> {
        ImageSource::parse(image, account, region)
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    async fn start(&self, task: &TaskLaunch) -> Result<TaskNetworkInfo, TaskStartError> {
        let subnet = task.subnets.first().ok_or(TaskStartError::Network)?;
        self.ec2
            .network_selection(&task.account, &task.region, subnet, &task.security_groups)
            .ok_or(TaskStartError::Network)?;
        self.start_task(task, TaskNetworkMode::Awsvpc(subnet))
            .await
            .map(|started| started.network)
    }

    async fn start_bridge(
        &self,
        task: &TaskLaunch,
        host_port: Option<u16>,
    ) -> Result<Option<TaskNetworkBinding>, TaskStartError> {
        let placement = task
            .ec2
            .as_ref()
            .ok_or(TaskStartError::InstanceUnavailable)?;
        if host_port.is_some() != (task.port != TaskLaunch::NO_APPLICATION_PORT) {
            return Err(TaskStartError::Network);
        }
        self.start_task(
            task,
            TaskNetworkMode::Bridge {
                placement,
                host_port,
            },
        )
        .await
        .map(|started| started.ingress)
    }
    async fn stop(&self, task_id: &str) -> Result<(), String> {
        self.stop_status(task_id).await.map(|_| ())
    }
    async fn running(&self, task_id: &str) -> bool {
        let running = match self.runtime() {
            Ok(runtime) => matches!(runtime.task_state(task_id).await, Ok(TaskState::Running)),
            Err(_) => false,
        };
        let host_ended = self
            .roots
            .lock()
            .ok()
            .and_then(|roots| {
                roots
                    .tasks
                    .get(task_id)
                    .and_then(|task| task.host_lifetime.as_ref())
                    .map(Ec2HostLifetime::ended)
            })
            .unwrap_or(false);
        running && !host_ended
    }
    async fn status(&self, task_id: &str) -> TaskRuntimeStatus {
        if self.running(task_id).await {
            return TaskRuntimeStatus::Running;
        }
        match self.stop_status(task_id).await {
            Ok(exit_code) => TaskRuntimeStatus::Stopped { exit_code },
            Err(_) => TaskRuntimeStatus::CleanupPending,
        }
    }
    async fn stop_status(&self, task_id: &str) -> Result<Option<i32>, String> {
        let tracked = self
            .roots
            .lock()
            .map_err(|_| "Task ownership unavailable")?
            .tasks
            .contains_key(task_id);
        if !tracked && uuid::Uuid::parse_str(task_id).is_ok() {
            let root = locallycloud_compute::private_dir::work_dir("ecs").join(task_id);
            let recovered_root = root.clone();
            let delegated =
                tokio::task::spawn_blocking(move || delegated::has_marker(&recovered_root))
                    .await
                    .map_err(|error| error.to_string())?
                    .map_err(|error| error.to_string())?;
            if delegated {
                let stopped = self
                    .runtime()?
                    .reconcile_orphaned_task(task_id)
                    .await
                    .map_err(|error| error.to_string())?;
                if !stopped {
                    return Err(
                        "OCI termination could not be verified; retaining ECS rootfs".into(),
                    );
                }
                tokio::task::spawn_blocking(move || delegated::remove(&root))
                    .await
                    .map_err(|error| error.to_string())?
                    .map_err(|error| error.to_string())?;
                return Ok(None);
            }
        }
        cleanup_task(&self.runtime, &self.roots, task_id).await
    }
}

impl EcsOciRuntime {
    async fn pull_image(
        &self,
        task: &TaskLaunch,
    ) -> Result<locallycloud_ecr::ImageBlobs, TaskStartError> {
        match ImageSource::parse(&task.image, &task.account, &task.region)
            .map_err(|_| TaskStartError::ImageConfiguration)?
        {
            ImageSource::LocalEcr {
                repository,
                reference,
            } => self.pull_local_image(task, repository, reference).await,
            ImageSource::DockerHub {
                repository,
                reference,
            } => self
                .docker_hub
                .pull(&repository, reference)
                .await
                .map_err(|error| match error {
                    PullError::Denied => TaskStartError::PublicImagePullDenied,
                    PullError::Reference | PullError::Manifest => {
                        TaskStartError::ImageConfiguration
                    }
                    PullError::Unavailable
                    | PullError::Limit
                    | PullError::Integrity
                    | PullError::Redirect
                    | PullError::Transport(_) => TaskStartError::ImagePull,
                }),
        }
    }

    async fn pull_local_image(
        &self,
        task: &TaskLaunch,
        repo: &str,
        reference: &str,
    ) -> Result<locallycloud_ecr::ImageBlobs, TaskStartError> {
        if let Some(role_arn) = &task.execution_role_arn {
            self.ecr
                .authorize_image_pull(
                    &task.account,
                    &task.region,
                    repo,
                    locallycloud_core::integration::identity::CallerIdentity::AssumedRole {
                        role_arn: role_arn.clone(),
                        session_name: "ecs".into(),
                    },
                )
                .await
                .map_err(|_| TaskStartError::ImagePullDenied)?;
        } else if self
            .registry
            .upgrade()
            .and_then(|registry| {
                registry
                    .authorization_evaluator(&locallycloud_core::registry::ServiceName::new("iam"))
            })
            .is_some_and(|evaluator| evaluator.strict_sigv4_required())
        {
            return Err(TaskStartError::ImagePullDenied);
        }
        self.ecr
            .image_blobs_async(&task.account, &task.region, repo, reference)
            .await
            .map_err(|_| TaskStartError::ImagePull)?
            .ok_or(TaskStartError::ImagePull)
    }

    async fn start_task(
        &self,
        task: &TaskLaunch,
        mode: TaskNetworkMode<'_>,
    ) -> Result<StartedTask, TaskStartError> {
        let (config, layers) = self.pull_image(task).await?;
        let task_id = task.task_id.clone();
        let work = locallycloud_compute::private_dir::work_dir("ecs");
        locallycloud_compute::private_dir::ensure(&work)
            .map_err(|_| TaskStartError::RuntimeStart)?;
        let root = work.join(&task_id);
        if root.exists() {
            return Err(TaskStartError::RuntimeStart);
        }
        let lifecycle = Arc::new(tokio::sync::Mutex::new(()));
        let start_lock = lifecycle.clone().lock_owned().await;
        self.roots
            .lock()
            .map_err(|_| TaskStartError::RuntimeStart)?
            .register(
                task_id.clone(),
                TaskResources::new(root.clone(), lifecycle.clone()),
            )
            .map_err(|_| TaskStartError::RuntimeStart)?;
        let mut startup = StartupCleanup {
            runtime: self.runtime.clone(),
            roots: self.roots.clone(),
            task_id: task_id.clone(),
            lock: None,
            armed: true,
        };
        let root_for_build = root.clone();
        let task_user = task.user.clone();
        let mappings = *self
            .guest_ids
            .get_or_init(|| async {
                tokio::task::spawn_blocking(delegated::probe)
                    .await
                    .ok()
                    .flatten()
            })
            .await;
        let materialized = tokio::task::spawn_blocking(move || {
            let result = materialize(
                &root_for_build,
                &config,
                &layers,
                task_user.as_deref(),
                mappings,
            );
            (result, start_lock)
        })
        .await;
        let (result, start_lock) = match materialized {
            Ok(result) => result,
            Err(_) => return Err(startup.fail(TaskStartError::RuntimeStart).await),
        };
        startup.lock = Some(start_lock);
        let image = match result {
            Ok(defaults) => defaults,
            Err(_) => return Err(startup.fail(TaskStartError::ImageConfiguration).await),
        };
        let command = image.arguments(task.entry_point.as_deref(), task.command.as_deref());
        if command.is_empty() {
            return Err(startup.fail(TaskStartError::MissingCommand).await);
        }
        let mut env = image.env;
        env.extend(task.environment.clone());
        let boot = match &task.ec2 {
            Some(placement) => match self
                .instances
                .acquire_task_boot(&task.account, &task.region, placement, mode.subnet())
                .await
            {
                Some(boot) => Some(boot),
                None => return Err(startup.fail(TaskStartError::InstanceUnavailable).await),
            },
            None => None,
        };
        // ECS Linux container CPU shares are relative; a task-level CPU value is a hard quota.
        // https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDefinition.html
        let cpu = match &boot {
            Some(boot) => {
                TaskCpu::on_instance(boot.vcpus, task.task_cpu_limit, task.container_cpu_shares)
            }
            None => Ok(TaskCpu::quota(task.cpu)),
        };
        let Ok(cpu) = cpu else {
            return Err(startup.fail(TaskStartError::RuntimeStart).await);
        };
        let network = match mode {
            TaskNetworkMode::Awsvpc(subnet) => self
                .ec2
                .reserve_task_network(
                    &task.account,
                    &task.region,
                    subnet,
                    &task.security_groups,
                    &task_id,
                )
                .ok_or(TaskStartError::Network),
            TaskNetworkMode::Bridge {
                placement,
                host_port,
            } => self
                .ec2
                .reserve_bridge_task_network(
                    &task.account,
                    &task.region,
                    &placement.instance_id,
                    &task_id,
                    host_port,
                )
                .map_err(|error| match error {
                    locallycloud_ec2::BridgeNetworkError::InstanceUnavailable => {
                        TaskStartError::InstanceUnavailable
                    }
                    locallycloud_ec2::BridgeNetworkError::PortUnavailable => {
                        TaskStartError::HostPortUnavailable(host_port)
                    }
                    locallycloud_ec2::BridgeNetworkError::Internal => TaskStartError::Network,
                }),
        };
        let network = match network {
            Ok(network) => Arc::new(network),
            Err(reason) => return Err(startup.fail(reason).await),
        };
        let hostname = match self
            .endpoint
            .parse::<http::Uri>()
            .ok()
            .and_then(|uri| uri.host().map(str::to_owned))
        {
            Some(hostname) => hostname,
            None => {
                return Err(startup.fail(TaskStartError::Network).await);
            }
        };
        let tls = match self
            .guest_tls
            .get_or_try_init(|| async {
                locallycloud_core::tls::GuestCallbackTls::for_hostname(hostname.clone())
                    .await
                    .map(Arc::new)
            })
            .await
        {
            Ok(tls) => tls.clone(),
            Err(_) => {
                tracing::warn!(service = "ecs", %task_id, cause_code = "guest_tls_unavailable", "ECS guest preparation failed");
                return Err(startup
                    .fail(TaskStartError::GuestPreparation(
                        "The task SDK TLS listener could not be prepared",
                    ))
                    .await);
            }
        };
        let prepared = match PreparedGuest::prepare_with_endpoint(
            self.registry.clone(),
            self.ec2.clone(),
            task,
            &network,
            self.endpoint.clone(),
            tls.clone(),
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(error) => {
                let (cause_code, detail) = error.diagnostic();
                tracing::warn!(service = "ecs", %task_id, cause_code, "ECS guest preparation failed");
                return Err(startup.fail(TaskStartError::GuestPreparation(detail)).await);
            }
        };
        prepared.inject_env(&mut env);
        let setup = Arc::new(GuestSetup {
            prepared: Mutex::new(Some(prepared)),
            roots: self.roots.clone(),
            ec2: self.ec2.clone(),
            network: network.clone(),
            instances: self.instances.clone(),
            scope: (task.account.clone(), task.region.clone(), hostname),
            private_api: locallycloud_ec2::private_api::PrivateApiTransport::new(
                self.ec2.clone(),
                network.clone(),
                (task.account.clone(), task.region.clone()),
                self.registry.clone(),
                tls.clone(),
            ),
        });
        let root_for_trust = root.clone();
        let ca = tls.ca_pem().to_owned();
        let mappings = image.mappings;
        let trust_lock = startup.lock.take();
        let trust = tokio::task::spawn_blocking(move || {
            let configured = ["AWS_CA_BUNDLE", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"]
                .iter()
                .filter_map(|key| env.get(*key).map(String::as_str))
                .collect::<Vec<_>>();
            let bundle = match mappings {
                Some(_) => delegated::trust(&root_for_trust, configured, &ca),
                None => install_trust(&root_for_trust, &configured, &ca).map(str::to_owned),
            };
            (env, bundle, trust_lock)
        })
        .await;
        let (mut env, bundle, trust_lock) = match trust {
            Ok(result) => result,
            Err(_) => return Err(startup.fail(TaskStartError::RuntimeStart).await),
        };
        startup.lock = trust_lock;
        let bundle = match bundle {
            Ok(bundle) => bundle,
            Err(_) => return Err(startup.fail(TaskStartError::ImageConfiguration).await),
        };
        for key in ["AWS_CA_BUNDLE", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"] {
            env.insert(key.into(), bundle.clone());
        }
        let spec = TaskSpec {
            working_dir: image.working_dir,
            mounts: Vec::new(),
            user: image.user,
            name: task_id.clone(),
            image: root.display().to_string(),
            command,
            env,
            memory_mb: task.memory_mb,
            vcpu_count: (task.cpu / 1024).max(1),
        };
        let runtime = match self.runtime() {
            Ok(runtime) => runtime,
            Err(_) => {
                return Err(startup.fail(TaskStartError::RuntimeUnavailable).await);
            }
        };
        let advertised_port = match mode {
            TaskNetworkMode::Awsvpc(_) => {
                (task.port != TaskLaunch::NO_APPLICATION_PORT).then_some(task.port)
            }
            TaskNetworkMode::Bridge { .. } => network.bridge_host_port(),
        };
        let started = StartedTask {
            network: TaskNetworkInfo {
                eni_id: network.eni_id.clone(),
                private_ip: network.private_ip,
                subnet_id: network.subnet_id.clone(),
            },
            ingress: advertised_port.map(|host_port| TaskNetworkBinding {
                host_port,
                container_port: task.port,
            }),
        };
        self.roots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tasks
            .get_mut(&task_id)
            .expect("startup lifecycle owns tracked root")
            .network = Some(network.clone());
        let root_filesystem = if task.readonly_root_filesystem {
            TaskRootFilesystem::ReadOnly
        } else {
            TaskRootFilesystem::Writable
        };
        let launch = runtime
            .start_isolated_task(&task_id, &spec, cpu, setup, root_filesystem, mappings)
            .await;
        if let Err(error) = launch {
            tracing::warn!(%task_id, %error, cause_code = "oci_launch_failed", "ECS task launch failed");
            let reason = match error {
                RuntimeError::OciRuntimeNotFound { .. } => TaskStartError::RuntimeUnavailable,
                RuntimeError::ExecutionFailed { .. }
                | RuntimeError::TaskNotFound { .. }
                | RuntimeError::TaskAlreadyCompleted { .. } => TaskStartError::RuntimeStart,
            };
            return Err(startup.fail(reason).await);
        }
        let host_lifetime = boot.map(Ec2TaskBoot::watch);
        if let Some(host_lifetime) = &host_lifetime {
            if let Some(resources) = self
                .roots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .tasks
                .get_mut(&task_id)
            {
                resources.host_lifetime = Some(host_lifetime.clone());
            }
            if let Some(mut task_completed) = runtime.completion(&task_id).await {
                let runtime = runtime.clone();
                let task_id = task_id.clone();
                let host_lifetime = host_lifetime.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = async { let _ = task_completed.wait_for(|finished| *finished).await; } => {}
                        _ = host_lifetime.wait_for_end() => {
                            let _lifecycle = lifecycle.lock().await;
                            match runtime.stop_task(&task_id).await {
                                Ok(_) | Err(RuntimeError::TaskAlreadyCompleted { .. } | RuntimeError::TaskNotFound { .. }) => {}
                                Err(_) => tracing::warn!(%task_id, cause_code = "ec2_boot_ended", "ECS task stop pending"),
                            }
                        }
                    }
                });
            }
        }
        let Some(binding) = &started.ingress else {
            startup.armed = false;
            return Ok(started);
        };
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(_) => {
                return Err(startup.fail(TaskStartError::Network).await);
            }
        };
        let endpoint = match listener.local_addr() {
            Ok(endpoint) => endpoint,
            Err(_) => {
                return Err(startup.fail(TaskStartError::Network).await);
            }
        };
        let published = self
            .roots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .tasks
            .get_mut(&task_id)
            .is_some_and(|resources| {
                if !network.set_isolated_endpoint(binding.host_port, endpoint) {
                    return false;
                }
                resources.ingress = Some(binding.clone());
                true
            });
        if !published {
            return Err(startup.fail(TaskStartError::Network).await);
        }
        let proxy = tokio::spawn(serve_task_proxy(
            listener,
            TaskProxyContext {
                ec2: self.ec2.clone(),
                runtime,
                account: task.account.clone(),
                region: task.region.clone(),
                task_id: task_id.clone(),
                network,
                binding: binding.clone(),
                host_lifetime,
            },
        ));
        let mut roots = self
            .roots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(resources) = roots.tasks.get_mut(&task_id) {
            resources.proxy = Some(proxy);
        } else {
            proxy.abort();
            return Err(TaskStartError::RuntimeStart);
        }
        startup.armed = false;
        Ok(started)
    }
}

struct TaskProxyContext {
    ec2: Arc<locallycloud_ec2::Ec2Handler>,
    runtime: Arc<YoukiRuntime>,
    account: String,
    region: String,
    task_id: String,
    network: Arc<locallycloud_ec2::TaskNetworkLease>,
    binding: TaskNetworkBinding,
    host_lifetime: Option<Ec2HostLifetime>,
}

async fn serve_task_proxy(listener: TcpListener, context: TaskProxyContext) {
    let TaskProxyContext {
        ec2,
        runtime,
        account,
        region,
        task_id,
        network,
        binding,
        host_lifetime,
    } = context;
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept(), if connections.len() < 64 => accepted,
            _ = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Ok((mut inbound, peer)) = accepted else {
            break;
        };
        let std::net::IpAddr::V4(source) = peer.ip() else {
            continue;
        };
        if host_lifetime.as_ref().is_some_and(Ec2HostLifetime::ended)
            || !network.is_active()
            || !ec2.security_groups_allow_ingress(
                &account,
                &region,
                &network.security_group_ids,
                source,
                binding.host_port,
            )
        {
            continue;
        }
        let runtime = runtime.clone();
        let task_id = task_id.clone();
        let container_port = binding.container_port;
        connections.spawn(async move {
            if let Ok(mut outbound) = runtime
                .connect_isolated_tcp(&task_id, container_port, Duration::from_secs(2))
                .await
            {
                let _ = tokio::time::timeout(
                    Duration::from_secs(30),
                    io::copy_bidirectional(&mut inbound, &mut outbound),
                )
                .await;
            }
        });
    }
}

fn install_resolver(root: &Path) -> std::io::Result<()> {
    let etc = root.join("etc");
    match fs::symlink_metadata(&etc) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "guest etc must be an owned directory",
            ))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&etc)?,
        Err(error) => return Err(error),
    }
    let temporary = etc.join(format!(".locallycloud-resolv-{}", uuid::Uuid::new_v4()));
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(b"nameserver 169.254.169.253\noptions timeout:2 attempts:1\n")?;
        drop(file);
        fs::rename(&temporary, etc.join("resolv.conf"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn install_trust(root: &Path, configured: &[&str], ca: &str) -> std::io::Result<&'static str> {
    let bundle = locallycloud_compute::runtime_pack::install_guest_ca(root, configured, ca)?;
    install_resolver(root)?;
    Ok(bundle)
}

#[derive(Debug)]
struct ImageDefaults {
    entry_point: Vec<String>,
    command: Vec<String>,
    env: HashMap<String, String>,
    user: Option<TaskUser>,
    working_dir: Option<String>,
    mappings: Option<GuestIdMappings>,
}

impl ImageDefaults {
    fn arguments(&self, entry_point: Option<&[String]>, command: Option<&[String]>) -> Vec<String> {
        let command = command.unwrap_or_default();
        // An explicit entry point replaces the image command defaults as in ContainerCreate.
        let command = if command.is_empty() && entry_point.is_none_or(<[String]>::is_empty) {
            &self.command
        } else {
            command
        };
        let entry_point = match entry_point {
            Some([empty]) if empty.is_empty() => &[],
            Some(entry_point) => entry_point,
            None => &self.entry_point,
        };
        entry_point.iter().chain(command).cloned().collect()
    }
}

const MAX_IMAGE_IDENTITY_FILE_BYTES: u64 = 1024 * 1024;
const MAX_IMAGE_WORK_DIR_BYTES: usize = libc::PATH_MAX as usize - 1;

fn image_identity_file(root: &Path, file: &str) -> Result<String, String> {
    let etc = root.join("etc");
    let read = || -> std::io::Result<String> {
        if !fs::symlink_metadata(&etc)?.is_dir() {
            return Err(std::io::Error::other("expected image etc directory"));
        }
        let path = etc.join(file);
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(std::io::Error::other("expected regular identity file"));
        }
        let mut contents = String::new();
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?
            .take(MAX_IMAGE_IDENTITY_FILE_BYTES + 1)
            .read_to_string(&mut contents)?;
        if contents.len() as u64 > MAX_IMAGE_IDENTITY_FILE_BYTES {
            return Err(std::io::Error::other("identity file is too large"));
        }
        Ok(contents)
    };
    match read() {
        Ok(contents) => Ok(contents),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(_) => Err(format!("Cannot read OCI image /etc/{file}")),
    }
}

// Match the OCI runtime's Linux user and group range.
fn guest_id(value: &str) -> Result<Option<u32>, String> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(None);
    }
    value
        .parse::<i32>()
        .ok()
        .and_then(|id| u32::try_from(id).ok())
        .map(Some)
        .ok_or_else(|| "Invalid OCI image numeric user or group".into())
}

fn image_user(root: &Path, identity: &str) -> Result<Option<TaskUser>, String> {
    if root_identity(identity) {
        return Ok(None);
    }
    let (user, group) = identity
        .split_once(':')
        .map_or((identity, None), |(user, group)| (user, Some(group)));
    if [Some(user), group]
        .into_iter()
        .flatten()
        .any(|part| part.is_empty() || part.contains(':') || part.chars().any(char::is_control))
    {
        return Err("Invalid OCI image User".into());
    }
    let numeric_uid = guest_id(user)?;
    let explicit_gid = group.map(guest_id).transpose()?.flatten();
    let (uid, primary_gid) = match (numeric_uid, group) {
        (Some(uid), Some(_)) => (uid, 0),
        (numeric_uid, _) => {
            let passwd = image_identity_file(root, "passwd")?;
            let mut found = None;
            for line in passwd.lines() {
                let mut fields = line.split(':');
                let (Some(name), Some(uid), Some(gid)) =
                    (fields.next(), fields.nth(1), fields.next())
                else {
                    continue;
                };
                let (Ok(Some(uid)), Ok(Some(gid))) = (guest_id(uid), guest_id(gid)) else {
                    continue;
                };
                if numeric_uid.map_or(name == user, |requested| requested == uid) {
                    found = Some((uid, gid));
                    break;
                }
            }
            found
                .or(numeric_uid.map(|uid| (uid, 0)))
                .ok_or_else(|| "OCI image User was not found in /etc/passwd".to_owned())?
        }
    };
    let gid = match (explicit_gid, group) {
        (Some(gid), _) => gid,
        (None, Some(group)) => image_identity_file(root, "group")?
            .lines()
            .find_map(|line| {
                let mut fields = line.split(':');
                if fields.next()? != group {
                    return None;
                }
                guest_id(fields.nth(1)?).ok().flatten()
            })
            .ok_or_else(|| "OCI image group was not found in /etc/group".to_owned())?,
        (None, None) => primary_gid,
    };
    match (uid, gid) {
        (0, 0) => Ok(None),
        (0, _) => Err("OCI image root User with a non-root group is unsupported".into()),
        _ => Ok(Some(TaskUser { uid, gid })),
    }
}

fn root_identity(identity: &str) -> bool {
    matches!(identity, "" | "0" | "root" | "0:0" | "root:root")
}

fn materialize(
    root: &Path,
    config: &[u8],
    layers: &[(impl AsRef<[u8]>, bool)],
    task_user: Option<&str>,
    available_mappings: Option<GuestIdMappings>,
) -> Result<ImageDefaults, String> {
    let image: Value = serde_json::from_slice(config).map_err(|_| "Invalid OCI image config")?;
    let architecture = linux_oci_architecture().ok_or("Unsupported host architecture")?;
    if image["architecture"] != architecture || image["os"] != "linux" {
        return Err("OCI image must be Linux and match the host architecture".into());
    }
    let config = image.get("config").ok_or("OCI image config is missing")?;
    let identity = match (task_user, config.get("User")) {
        (Some(user), _) if !user.is_empty() && user.len() <= TaskLaunch::MAX_USER_BYTES => user,
        (Some(_), _) => return Err("Invalid ECS container user".into()),
        (None, None | Some(Value::Null)) => "",
        (None, Some(Value::String(user))) if user.len() <= TaskLaunch::MAX_USER_BYTES => user,
        (None, Some(_)) => return Err("Invalid OCI image User".into()),
    };
    let working_dir = match config.get("WorkingDir") {
        None | Some(Value::Null) => None,
        Some(Value::String(directory)) if directory.is_empty() => None,
        Some(Value::String(directory))
            if directory.starts_with('/')
                && !directory.contains('\0')
                && directory.len() <= MAX_IMAGE_WORK_DIR_BYTES
                && !directory.split('/').any(|component| component == "..") =>
        {
            Some(directory.clone())
        }
        Some(_) => return Err("Invalid OCI image WorkingDir".into()),
    };
    let arguments = |key: &str| -> Result<Vec<String>, String> {
        match config.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("Invalid image {key}"))
                })
                .collect(),
            Some(_) => Err(format!("Invalid image {key}")),
        }
    };
    let entry_point = arguments("Entrypoint")?;
    let command = arguments("Cmd")?;
    let mut env = HashMap::new();
    if let Some(items) = config.get("Env").and_then(Value::as_array) {
        for item in items {
            let item = item.as_str().ok_or("Invalid image environment")?;
            let (key, value) = item.split_once('=').ok_or("Invalid image environment")?;
            env.insert(key.to_owned(), value.to_owned());
        }
    }
    if layers.len() > MAX_LAYERS {
        return Err("Too many OCI layers".into());
    }
    if root.exists() {
        return Err("Task rootfs already exists".into());
    }
    let mappings = available_mappings.filter(|_| root_identity(identity));
    if let Some(mappings) = mappings {
        delegated::unpack(root, mappings, layers).map_err(|error| error.to_string())?;
    } else {
        unpack_single_identity(root, layers)?;
    }
    Ok(ImageDefaults {
        entry_point,
        command,
        env,
        user: image_user(root, identity)?,
        working_dir,
        mappings,
    })
}

fn unpack_single_identity(root: &Path, layers: &[(impl AsRef<[u8]>, bool)]) -> Result<(), String> {
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let mut unpacker = Unpacker::new(
        root,
        UnpackLimits {
            max_entries: MAX_IMAGE_ENTRIES,
            max_unpacked_bytes: MAX_UNPACKED_IMAGE_BYTES,
        },
    );
    let mut remaining = MAX_UNPACKED_IMAGE_BYTES;
    for (layer, compressed) in layers {
        let layer = layer.as_ref();
        if *compressed {
            unpack_image_layer(&mut unpacker, MultiGzDecoder::new(layer), &mut remaining)?;
        } else {
            unpack_image_layer(&mut unpacker, layer, &mut remaining)?;
        }
    }
    Ok(())
}

fn unpack_image_layer(
    unpacker: &mut Unpacker,
    reader: impl Read,
    remaining: &mut u64,
) -> Result<(), String> {
    let limit = *remaining + 1;
    let mut bounded = reader.take(limit);
    let extracted = unpacker.apply_layer(LayerCompression::None, &mut bounded);
    // Read through the gzip footer and charge even bytes beyond the tar end marker.
    let drained = if extracted.is_ok() {
        std::io::copy(&mut bounded, &mut std::io::sink()).map(|_| ())
    } else {
        Ok(())
    };
    let decoded = limit - bounded.limit();
    if decoded > *remaining {
        return Err("Image too large".into());
    }
    extracted.map_err(|error| match error {
        UnpackError::UnsafePath(_) => "Unsafe OCI layer path".into(),
        _ => error.to_string(),
    })?;
    drained.map_err(|error| error.to_string())?;
    *remaining -= decoded;
    Ok(())
}

const MAX_LAYERS: usize = 32;
const MAX_IMAGE_ENTRIES: u64 = 128 * 1024;
// A disk and CPU safeguard for all decoded layers, including archive metadata.
const MAX_UNPACKED_IMAGE_BYTES: u64 = 512 * 1024 * 1024;

#[cfg(test)]
mod cleanup_tests {
    use super::*;

    #[test]
    fn image_layer_stream_counts_bytes_after_tar_end_against_shared_budget() {
        let root = std::env::temp_dir().join(format!("ecs-layer-stream-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let mut unpacker = Unpacker::new(
            &root,
            UnpackLimits {
                max_entries: MAX_IMAGE_ENTRIES,
                max_unpacked_bytes: MAX_UNPACKED_IMAGE_BYTES,
            },
        );
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&[0; 1536]).unwrap();
        let gzip = encoder.finish().unwrap();
        let mut remaining = 2048;
        let first = unpack_image_layer(
            &mut unpacker,
            MultiGzDecoder::new(gzip.as_slice()),
            &mut remaining,
        );
        let after_first = remaining;
        let too_large = unpack_image_layer(
            &mut unpacker,
            MultiGzDecoder::new(gzip.as_slice()),
            &mut remaining,
        );
        let mut corrupt = gzip.clone();
        let footer = corrupt.len() - 8;
        corrupt[footer] ^= 1;
        remaining = 2048;
        let bad_crc = unpack_image_layer(
            &mut unpacker,
            MultiGzDecoder::new(corrupt.as_slice()),
            &mut remaining,
        );
        fs::remove_dir(root).unwrap();
        assert!(first.is_ok());
        assert_eq!(after_first, 512);
        assert_eq!(too_large.unwrap_err(), "Image too large");
        assert!(bad_crc.is_err());
    }

    #[test]
    fn task_arguments_merge_with_image_defaults() {
        let image = ImageDefaults {
            entry_point: vec!["/busybox".into()],
            command: vec!["echo".into(), "default".into()],
            env: HashMap::new(),
            user: None,
            working_dir: None,
            mappings: None,
        };
        let entry_point = ["/other".into()];
        let command = ["sh".into(), "-c".into(), "exit 0".into()];
        for (entry, args, expected) in [
            (None, None, &["/busybox", "echo", "default"][..]),
            (
                None,
                Some(&command[..]),
                &["/busybox", "sh", "-c", "exit 0"][..],
            ),
            (Some(&entry_point[..]), None, &["/other"][..]),
            (
                Some(&[][..]),
                Some(&command[..]),
                &["sh", "-c", "exit 0"][..],
            ),
        ] {
            assert_eq!(image.arguments(entry, args), expected);
        }
    }

    #[test]
    fn shutdown_includes_admitted_tasks_and_rejects_late_startup() {
        let task = |name: &str| {
            TaskResources::new(PathBuf::from(name), Arc::new(tokio::sync::Mutex::new(())))
        };
        let mut roots = TaskRoots::default();
        roots.register("admitted".into(), task("admitted")).unwrap();
        assert_eq!(roots.close(), vec!["admitted"]);
        assert!(roots.register("late".into(), task("late")).is_err());
        assert!(!roots.tasks.contains_key("late"));
    }

    #[test]
    fn resolver_overlay_replaces_shared_files_and_rejects_symlink_parent() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("ecs-resolver-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(root.join("etc")).unwrap();
        let outside = root.with_extension("shared");
        fs::write(&outside, b"original resolver").unwrap();
        fs::hard_link(&outside, root.join("etc/resolv.conf")).unwrap();
        install_resolver(&root).unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"original resolver");
        fs::remove_file(root.join("etc/resolv.conf")).unwrap();
        symlink(&outside, root.join("etc/resolv.conf")).unwrap();
        install_resolver(&root).unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"original resolver");
        fs::remove_dir_all(root.join("etc")).unwrap();
        symlink(root.parent().unwrap(), root.join("etc")).unwrap();
        assert_eq!(
            install_resolver(&root).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        fs::remove_dir_all(root).unwrap();
        fs::remove_file(outside).unwrap();
    }

    #[test]
    fn invalid_image_platform_user_and_workdir_fail_before_extraction() {
        let root = std::env::temp_dir().join(format!("ecs-image-{}", uuid::Uuid::new_v4()));
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            _ => "amd64",
        };
        let original = serde_json::json!({
            "architecture": architecture, "os": "linux", "config": {"Cmd": ["/bin/app"]}
        });
        let layers: Vec<(Vec<u8>, bool)> = Vec::new();
        for (field, value, message) in [
            ("architecture", serde_json::json!("foreign"), "architecture"),
            ("User", serde_json::json!(10001), "User"),
            ("WorkingDir", serde_json::json!("relative"), "WorkingDir"),
            ("WorkingDir", serde_json::json!("/../app"), "WorkingDir"),
        ] {
            let mut image = original.clone();
            if field == "architecture" {
                image[field] = value;
            } else {
                image["config"][field] = value;
            }
            let error = materialize(
                &root,
                &serde_json::to_vec(&image).unwrap(),
                &layers,
                None,
                None,
            )
            .unwrap_err();
            assert!(error.contains(message), "{error}");
            assert!(!root.exists());
        }
    }

    #[test]
    fn materialized_image_preserves_numeric_user_and_working_directory() {
        let root = std::env::temp_dir().join(format!("ecs-image-{}", uuid::Uuid::new_v4()));
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            _ => "amd64",
        };
        let config = serde_json::json!({
            "architecture": architecture,
            "os": "linux",
            "config": {"User": "10001:10002", "WorkingDir": "/app"}
        });
        let layers: [(Vec<u8>, bool); 0] = [];
        let config = serde_json::to_vec(&config).unwrap();
        let result = materialize(&root, &config, &layers, None, None);
        fs::remove_dir_all(&root).unwrap();
        let image = result.unwrap();
        assert_eq!(
            image.user,
            Some(TaskUser {
                uid: 10001,
                gid: 10002
            })
        );
        assert_eq!(image.working_dir.as_deref(), Some("/app"));
        let overridden = materialize(&root, &config, &layers, Some("20001:20002"), None);
        fs::remove_dir_all(root).unwrap();
        assert_eq!(
            overridden.unwrap().user,
            Some(TaskUser {
                uid: 20001,
                gid: 20002
            })
        );
    }

    #[test]
    fn image_user_resolves_only_regular_guest_identity_files() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("ecs-image-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(root.join("etc")).unwrap();
        let passwd = root.join("etc/passwd");
        fs::write(&passwd, "service:x:10001:10002::/:/bin/sh\n").unwrap();
        fs::write(root.join("etc/group"), "shared:x:10003:\n").unwrap();
        let named = image_user(&root, "service:shared");
        let primary = image_user(&root, "10001");
        let unknown_numeric = image_user(&root, "10004");
        let invalid_numeric = image_user(&root, "4294967295");
        let invalid_root_group = image_user(&root, "0:10002");
        fs::remove_file(&passwd).unwrap();
        symlink("/etc/passwd", passwd).unwrap();
        let symlinked_identity = image_user(&root, "service");
        fs::remove_dir_all(root).unwrap();
        assert_eq!(
            named.unwrap(),
            Some(TaskUser {
                uid: 10001,
                gid: 10003
            })
        );
        assert_eq!(
            primary.unwrap(),
            Some(TaskUser {
                uid: 10001,
                gid: 10002
            })
        );
        assert_eq!(
            unknown_numeric.unwrap(),
            Some(TaskUser { uid: 10004, gid: 0 })
        );
        assert!(invalid_numeric.is_err());
        assert!(invalid_root_group.is_err());
        assert!(symlinked_identity.is_err());
    }
    #[tokio::test]
    async fn stopped_task_cleans_restricted_directories_without_following_guest_links() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let base =
            std::env::temp_dir().join(format!("locallycloud-ecs-mode-{}", uuid::Uuid::new_v4()));
        let root = base.join("task");
        let locked = root.join("locked");
        let outside = base.join("outside");
        fs::create_dir_all(&locked).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(locked.join("file"), b"guest data").unwrap();
        fs::write(outside.join("keep"), b"host data").unwrap();
        symlink(&outside, locked.join("link")).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let runtime = Mutex::new(None);
        let roots = Mutex::new(TaskRoots::default());
        roots.lock().unwrap().tasks.insert(
            "stopped".into(),
            TaskResources::new(root.clone(), Arc::new(tokio::sync::Mutex::new(()))),
        );
        let result = cleanup_task(&runtime, &roots, "stopped").await;
        let removed = !root.exists();
        let released = roots.lock().unwrap().tasks.is_empty();
        let outside_mode = fs::metadata(&outside).unwrap().permissions().mode() & 0o777;
        let outside_data = fs::read(outside.join("keep")).unwrap();
        if locked.exists() {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::remove_dir_all(base).unwrap();

        assert!(result.is_ok(), "{result:?}");
        assert!(removed && released);
        assert_eq!(outside_mode, 0o750);
        assert_eq!(outside_data, b"host data");
    }

    #[tokio::test]
    async fn cancelled_materialization_waits_for_worker_and_failed_cleanup_remains_retryable() {
        let base = std::env::temp_dir().join(format!(
            "locallycloud-ecs-cleanup-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let root = base.join("root");
        fs::create_dir(&root).unwrap();
        let runtime = Arc::new(Mutex::new(None));
        let roots = Arc::new(Mutex::new(TaskRoots::default()));
        let lifecycle = Arc::new(tokio::sync::Mutex::new(()));
        let worker_lock = lifecycle.clone().lock_owned().await;
        roots.lock().unwrap().tasks.insert(
            "building".into(),
            TaskResources::new(root.clone(), lifecycle),
        );
        let startup = StartupCleanup {
            runtime: runtime.clone(),
            roots: roots.clone(),
            task_id: "building".into(),
            lock: None,
            armed: true,
        };
        let (finish, worker_wait) = std::sync::mpsc::channel();
        let worker_root = root.clone();
        let worker = tokio::task::spawn_blocking(move || {
            worker_wait.recv().unwrap();
            fs::write(
                worker_root.join("last-file"),
                b"worker still owns its files",
            )
            .unwrap();
            drop(worker_lock);
        });
        drop(startup);
        tokio::task::yield_now().await;
        assert!(root.exists());
        finish.send(()).unwrap();
        worker.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while roots.lock().unwrap().tasks.contains_key("building") {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!root.exists());
        let retry = base.join("retry");
        fs::write(&retry, b"a file makes directory cleanup fail").unwrap();
        roots.lock().unwrap().tasks.insert(
            "retry".into(),
            TaskResources::new(retry.clone(), Arc::new(tokio::sync::Mutex::new(()))),
        );
        assert!(cleanup_task(&runtime, &roots, "retry").await.is_err());
        assert!(roots.lock().unwrap().tasks.contains_key("retry"));
        fs::remove_file(&retry).unwrap();
        fs::create_dir(&retry).unwrap();
        cleanup_task(&runtime, &roots, "retry").await.unwrap();
        assert!(roots.lock().unwrap().tasks.is_empty());
        fs::remove_dir_all(base).unwrap();
    }
}
