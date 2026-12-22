//! ECR-backed OCI task runtime with bounded OCI image layers.
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};

use flate2::read::GzDecoder;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use crate::ec2_runtime::{Ec2HostLifetime, Ec2OciRuntime, Ec2TaskBoot};
use crate::ecs_guest::{GuestEndpoints, PreparedGuest};
use crate::ecs_network::NetworkEndpoints;
use locallycloud_compute::runtime::{ComputeRuntime, RuntimeError, TaskSpec, TaskState};
use locallycloud_compute::youki::{IsolatedGuestSetup, YoukiRuntime};
use locallycloud_core::integration::ecs::Ec2TaskPlacement;
use locallycloud_core::registry::ServiceRegistry;
use locallycloud_ec2::InstanceRuntime;
use locallycloud_ecs::{
    TaskLaunch, TaskNetworkBinding, TaskNetworkInfo, TaskRuntime, TaskRuntimeStatus,
};
use serde_json::Value;
use tokio::io;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub struct EcsOciRuntime {
    registry: Weak<ServiceRegistry>,
    ecr: Arc<locallycloud_ecr::EcrHandler>,
    ec2: Arc<locallycloud_ec2::Ec2Handler>,
    instances: Arc<Ec2OciRuntime>,
    runtime: Arc<Mutex<Option<Arc<YoukiRuntime>>>>,
    roots: Arc<Mutex<TaskRoots>>,
    endpoint: String,
    guest_tls: tokio::sync::OnceCell<Arc<locallycloud_core::tls::GuestCallbackTls>>,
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
            self.private_api.clone(),
        )
        .await
        .map_err(|reason| RuntimeError::ExecutionFailed { reason })?;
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
    async fn fail(&mut self, reason: String) -> String {
        self.lock.take();
        let cleanup = cleanup_task(&self.runtime, &self.roots, &self.task_id).await;
        self.armed = false;
        match cleanup {
            Ok(_) => reason,
            Err(error) => format!("{reason}; cleanup pending for {}: {error}", self.task_id),
        }
    }
}
impl Drop for StartupCleanup {
    fn drop(&mut self) {
        if self.armed {
            let runtime = self.runtime.clone();
            let roots = self.roots.clone();
            let task_id = self.task_id.clone();
            tokio::spawn(async move {
                if let Err(error) = cleanup_task(&runtime, &roots, &task_id).await {
                    tracing::warn!(%task_id, %error, "cancelled ECS startup cleanup pending");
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
    let _lifecycle = match lifecycle {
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
        match tokio::fs::remove_dir_all(root).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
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
            ec2,
            instances,
            runtime: Arc::new(Mutex::new(None)),
            roots: Arc::new(Mutex::new(TaskRoots::default())),
            endpoint: format!(
                "https://aws.localhost:{}",
                crate::ecs_guest::AWS_GATEWAY_PORT
            ),
            guest_tls: tokio::sync::OnceCell::new(),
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
    fn minimum_ec2_cpu_units(&self) -> u32 {
        locallycloud_compute::youki::MIN_CPU_UNITS
    }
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
        parse_ecr_image(image, account, region)?;
        Ok(())
    }

    async fn preflight_bridge(
        &self,
        image: &str,
        account: &str,
        region: &str,
    ) -> Result<(), String> {
        parse_ecr_image(image, account, region).map(|_| ())
    }

    async fn start(&self, task: &TaskLaunch) -> Result<TaskNetworkInfo, String> {
        let subnet = task.subnets.first().ok_or("One subnet is required")?;
        self.ec2
            .network_selection(&task.account, &task.region, subnet, &task.security_groups)
            .ok_or("Subnet or security group is unavailable")?;
        self.start_task(task, TaskNetworkMode::Awsvpc(subnet))
            .await
            .map(|started| started.network)
    }

    async fn start_bridge(
        &self,
        task: &TaskLaunch,
        host_port: Option<u16>,
    ) -> Result<Option<TaskNetworkBinding>, String> {
        let placement = task.ec2.as_ref().ok_or("Bridge requires EC2 placement")?;
        if host_port.is_some() != (task.port != TaskLaunch::NO_APPLICATION_PORT) {
            return Err("Bridge host and container ports must be supplied together".into());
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
        matches!(self.status(task_id).await, TaskRuntimeStatus::Running)
    }
    async fn status(&self, task_id: &str) -> TaskRuntimeStatus {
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
        if running && !host_ended {
            return TaskRuntimeStatus::Running;
        }
        match self.stop_status(task_id).await {
            Ok(exit_code) => TaskRuntimeStatus::Stopped { exit_code },
            Err(_) => TaskRuntimeStatus::CleanupPending,
        }
    }
    async fn stop_status(&self, task_id: &str) -> Result<Option<i32>, String> {
        cleanup_task(&self.runtime, &self.roots, task_id).await
    }
}

impl EcsOciRuntime {
    async fn start_task(
        &self,
        task: &TaskLaunch,
        mode: TaskNetworkMode<'_>,
    ) -> Result<StartedTask, String> {
        let (repo, reference) = parse_ecr_image(&task.image, &task.account, &task.region)?;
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
                .await?;
        } else if self
            .registry
            .upgrade()
            .and_then(|registry| {
                registry
                    .authorization_evaluator(&locallycloud_core::registry::ServiceName::new("iam"))
            })
            .is_some_and(|evaluator| evaluator.strict_sigv4_required())
        {
            return Err("An execution role is required to pull an ECR image in strict mode".into());
        }
        let (config, layers) = self
            .ecr
            .image_blobs_async(&task.account, &task.region, repo, reference)
            .await?
            .ok_or("ECR image was not found or has unsupported layer media type")?;
        let task_id = task.task_id.clone();
        let work = locallycloud_compute::private_dir::work_dir("ecs");
        locallycloud_compute::private_dir::ensure(&work).map_err(|error| error.to_string())?;
        let root = work.join(&task_id);
        if root.exists() {
            return Err("Task rootfs already exists".into());
        }
        let lifecycle = Arc::new(tokio::sync::Mutex::new(()));
        let start_lock = lifecycle.clone().lock_owned().await;
        self.roots
            .lock()
            .map_err(|_| "Task ownership unavailable")?
            .register(
                task_id.clone(),
                TaskResources::new(root.clone(), lifecycle.clone()),
            )?;
        let mut startup = StartupCleanup {
            runtime: self.runtime.clone(),
            roots: self.roots.clone(),
            task_id: task_id.clone(),
            lock: None,
            armed: true,
        };
        let root_for_build = root.clone();
        let materialized = tokio::task::spawn_blocking(move || {
            let result = materialize(&root_for_build, &config, &layers);
            (result, start_lock)
        })
        .await;
        let (result, start_lock) = match materialized {
            Ok(result) => result,
            Err(error) => return Err(startup.fail(error.to_string()).await),
        };
        startup.lock = Some(start_lock);
        let image_defaults = match result {
            Ok(defaults) => defaults,
            Err(error) => return Err(startup.fail(error).await),
        };
        let command = if task.command.is_empty() {
            image_defaults.0
        } else {
            task.command.clone()
        };
        if command.is_empty() {
            return Err(startup.fail("Image has no command".into()).await);
        }
        let mut env = image_defaults.1;
        env.extend(task.environment.clone());
        let boot = match &task.ec2 {
            Some(placement) => match self.instances.acquire_task_boot(
                &task.account, &task.region, placement, mode.subnet(),
            ).await {
                Some(boot) => Some(boot),
                None => return Err(startup.fail("EC2 container instance is disconnected or outside the task subnet's VPC and Availability Zone".into()).await),
            },
            None => None,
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
                .ok_or("Unable to reserve task network interface"),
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
                        "EC2 instance network is unavailable"
                    }
                    locallycloud_ec2::BridgeNetworkError::PortUnavailable => {
                        "EC2 host port is unavailable"
                    }
                    locallycloud_ec2::BridgeNetworkError::Internal => {
                        "Unable to reserve EC2 task network"
                    }
                }),
        };
        let network = match network {
            Ok(network) => Arc::new(network),
            Err(reason) => return Err(startup.fail(reason.into()).await),
        };
        let hostname = match self
            .endpoint
            .parse::<http::Uri>()
            .ok()
            .and_then(|uri| uri.host().map(str::to_owned))
        {
            Some(hostname) => hostname,
            None => {
                return Err(startup
                    .fail("Invalid task SDK endpoint hostname".into())
                    .await)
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
            Err(error) => {
                return Err(startup
                    .fail(format!("Task TLS setup failed: {error}"))
                    .await)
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
            Err(error) => return Err(startup.fail(error).await),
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
        env = match tokio::task::spawn_blocking(move || {
            let configured = ["AWS_CA_BUNDLE", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"]
                .iter()
                .filter_map(|key| env.get(*key).map(String::as_str))
                .collect::<Vec<_>>();
            let bundle = locallycloud_compute::runtime_pack::install_guest_ca(
                &root_for_trust,
                &configured,
                &ca,
            )
            .map_err(|error| format!("Task trust setup failed: {error}"))?;
            install_resolver(&root_for_trust)
                .map_err(|error| format!("Task resolver setup failed: {error}"))?;
            for key in ["AWS_CA_BUNDLE", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"] {
                env.insert(key.into(), bundle.into());
            }
            Ok::<_, String>(env)
        })
        .await
        {
            Ok(Ok(env)) => env,
            Ok(Err(error)) => return Err(startup.fail(error).await),
            Err(error) => {
                return Err(startup
                    .fail(format!("Task trust worker failed: {error}"))
                    .await)
            }
        };
        let spec = TaskSpec {
            working_dir: None,
            mounts: Vec::new(),
            user: None,
            name: task_id.clone(),
            image: root.display().to_string(),
            command,
            env,
            memory_mb: task.memory_mb,
            vcpu_count: (task.cpu / 1024).max(1),
        };
        let runtime = match self.runtime() {
            Ok(runtime) => runtime,
            Err(error) => {
                return Err(startup.fail(error).await);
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
        let launch = if boot.is_some() {
            runtime
                .start_isolated_command(&task_id, &spec, task.cpu, setup)
                .await
        } else {
            runtime
                .start_isolated_service_with_setup(
                    &task_id,
                    &spec,
                    task.port,
                    Duration::from_secs(5),
                    task.cpu,
                    setup,
                )
                .await
        };
        if let Err(error) = launch {
            let reason = if boot.is_some() {
                "Unable to start isolated EC2 task".into()
            } else {
                error.to_string()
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
            Err(error) => {
                return Err(startup.fail(error.to_string()).await);
            }
        };
        let endpoint = match listener.local_addr() {
            Ok(endpoint) => endpoint,
            Err(error) => {
                return Err(startup.fail(error.to_string()).await);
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
            return Err(startup.fail("Unable to publish task endpoint".into()).await);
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
            return Err("Task cleanup raced with startup".into());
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

fn parse_ecr_image<'a>(
    image: &'a str,
    account: &str,
    region: &str,
) -> Result<(&'a str, &'a str), String> {
    let prefix = format!("{account}.dkr.ecr.{region}.amazonaws.com/");
    let path = image
        .strip_prefix(&prefix)
        .ok_or("Image must be in the task account and region ECR registry")?;
    let (repo, reference) = path.rsplit_once(':').ok_or("ECR image tag is required")?;
    if repo.is_empty() || reference.is_empty() || repo.contains("..") || reference.contains('/') {
        return Err("Invalid ECR image reference".into());
    }
    Ok((repo, reference))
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

fn materialize(
    root: &Path,
    config: &[u8],
    layers: &[(impl AsRef<[u8]>, bool)],
) -> Result<(Vec<String>, HashMap<String, String>), String> {
    let image: Value = serde_json::from_slice(config).map_err(|_| "Invalid OCI image config")?;
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return Err("Unsupported host architecture".into()),
    };
    if image["architecture"] != architecture || image["os"] != "linux" {
        return Err("OCI image must be Linux and match the host architecture".into());
    }
    let config = image.get("config").ok_or("OCI image config is missing")?;
    if config
        .get("User")
        .is_some_and(|user| !matches!(user.as_str(), Some("" | "0" | "root" | "0:0" | "root:root")))
    {
        return Err(
            "OCI image User is unsupported; only guest root mapped to the host user is admitted"
                .into(),
        );
    }
    if config
        .get("WorkingDir")
        .is_some_and(|directory| !matches!(directory.as_str(), Some("" | "/")))
    {
        return Err("OCI image WorkingDir is unsupported; use absolute application paths".into());
    }
    let mut command = Vec::new();
    for key in ["Entrypoint", "Cmd"] {
        if let Some(items) = config.get(key).and_then(Value::as_array) {
            for item in items {
                command.push(item.as_str().ok_or("Invalid image command")?.to_owned());
            }
        }
    }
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
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let mut total_unpacked = 0usize;
    let result = layers.iter().try_for_each(|(layer, compressed)| {
        let layer = layer.as_ref();
        if *compressed {
            let mut decoder = GzDecoder::new(layer);
            let mut unpacked = Vec::new();
            decoder
                .by_ref()
                .take(MAX_UNPACKED_LAYER_BYTES as u64 + 1)
                .read_to_end(&mut unpacked)
                .map_err(|_| "Invalid gzip OCI layer")?;
            if unpacked.len() > MAX_UNPACKED_LAYER_BYTES {
                return Err("Layer too large".into());
            }
            total_unpacked = total_unpacked
                .checked_add(unpacked.len())
                .ok_or("Image too large")?;
            if total_unpacked > MAX_UNPACKED_IMAGE_BYTES {
                return Err("Image too large".into());
            }
            extract_layer(root, &unpacked)
        } else {
            total_unpacked = total_unpacked
                .checked_add(layer.len())
                .ok_or("Image too large")?;
            if total_unpacked > MAX_UNPACKED_IMAGE_BYTES {
                return Err("Image too large".into());
            }
            extract_layer(root, layer)
        }
    });
    result?;
    Ok((command, env))
}

const MAX_LAYERS: usize = 32;
const MAX_UNPACKED_LAYER_BYTES: usize = 128 * 1024 * 1024;
const MAX_UNPACKED_IMAGE_BYTES: usize = 256 * 1024 * 1024;

fn extract_layer(root: &Path, layer: &[u8]) -> Result<(), String> {
    if layer.len() > MAX_UNPACKED_LAYER_BYTES {
        return Err("Layer too large".into());
    }
    let mut offset = 0usize;
    let mut total = 0usize;
    while offset
        .checked_add(512)
        .is_some_and(|end| end <= layer.len())
    {
        let header = &layer[offset..offset + 512];
        if header.iter().all(|byte| *byte == 0) {
            return Ok(());
        }
        let name = std::str::from_utf8(&header[..100])
            .map_err(|_| "Invalid tar path")?
            .split('\0')
            .next()
            .unwrap_or("");
        let prefix = std::str::from_utf8(&header[345..500])
            .map_err(|_| "Invalid tar prefix")?
            .split('\0')
            .next()
            .unwrap_or("");
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let relative = Path::new(&path);
        if relative.is_absolute()
            || relative
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
            || path.contains(".wh.")
        {
            return Err("Unsafe OCI layer path".into());
        }
        let size_text = std::str::from_utf8(&header[124..136])
            .map_err(|_| "Invalid tar size")?
            .trim_matches('\0')
            .trim();
        let size = usize::from_str_radix(size_text, 8).map_err(|_| "Invalid tar size")?;
        total = total.checked_add(size).ok_or("Layer too large")?;
        if total > MAX_UNPACKED_LAYER_BYTES {
            return Err("Layer too large".into());
        }
        let data_start = offset + 512;
        let data_end = data_start.checked_add(size).ok_or("Layer too large")?;
        if data_end > layer.len() {
            return Err("Truncated OCI layer".into());
        }
        let target = root.join(relative);
        let file_type = header[156];
        match file_type {
            b'5' => fs::create_dir_all(&target).map_err(|e| e.to_string())?,
            b'0' | 0 => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let mut file = File::create(&target).map_err(|e| e.to_string())?;
                file.write_all(&layer[data_start..data_end])
                    .map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::str::from_utf8(&header[100..108])
                        .map_err(|_| "Invalid tar mode")?
                        .trim_matches('\0')
                        .trim();
                    let mode =
                        u32::from_str_radix(mode, 8).map_err(|_| "Invalid tar mode")? & 0o777;
                    fs::set_permissions(&target, fs::Permissions::from_mode(mode))
                        .map_err(|e| e.to_string())?;
                }
            }
            _ => return Err("OCI layer contains unsupported entry type".into()),
        }
        offset = data_start
            .checked_add(size.div_ceil(512) * 512)
            .ok_or("Layer too large")?;
    }
    Err("Truncated OCI layer".into())
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;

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
    fn unsupported_image_platform_user_and_workdir_fail_before_extraction() {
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
            ("architecture", "foreign", "architecture"),
            ("User", "10001", "User"),
            ("WorkingDir", "/app", "WorkingDir"),
        ] {
            let mut image = original.clone();
            if field == "architecture" {
                image[field] = serde_json::json!(value);
            } else {
                image["config"][field] = serde_json::json!(value);
            }
            let error =
                materialize(&root, &serde_json::to_vec(&image).unwrap(), &layers).unwrap_err();
            assert!(error.contains(message), "{error}");
            assert!(!root.exists());
        }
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
