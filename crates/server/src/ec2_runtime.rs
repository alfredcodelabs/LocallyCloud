//! EC2 adapter for bundled HTTP and ECS hosts on rootless OCI.

use serde::{Deserialize, Deserializer};
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use locallycloud_compute::runtime::{ComputeRuntime, RuntimeError, TaskSpec, TaskState};
use locallycloud_compute::youki::{
    IsolatedServiceStartError, RecoveryInventory, TaskRootFilesystem, YoukiRuntime,
};
use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::ecs::{
    ContainerInstanceRuntime, ContainerInstanceVerificationError, Ec2TaskPlacement,
    VerifiedContainerInstance,
};
use locallycloud_core::registry::ServiceRegistry;
use locallycloud_ec2::{
    local_image, InstanceCapacity, InstanceLaunchIdentity, InstanceMetadataOptions,
    InstanceRuntime, InstanceSpec, InstanceStartError, LocalImageKind, PreparedMetadataUpdate,
    IMAGE_ROOTFS_ENV,
};
use tokio::net::TcpStream;

#[path = "ec2_metadata.rs"]
mod metadata;
use metadata::{EcsBootstrapError, MetadataSetup};

#[path = "ec2_image.rs"]
mod image;

#[path = "ec2_volume.rs"]
mod volume;

const CPU_UNITS_PER_VCPU: u32 = 1024;
const DEFAULT_ECS_CLUSTER: &str = "default";

// Bound retries when EC2 and the ECS cluster are created in parallel.
const ECS_BOOTSTRAP_RETRY_LIMIT: usize = 30;
const ECS_BOOTSTRAP_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const ECS_BOOTSTRAP_MAX_ATTEMPT_SECS: u64 = 5;

fn configured_path<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PathBuf>, D::Error> {
    PathBuf::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ec2RuntimeConfig {
    #[serde(deserialize_with = "configured_path")]
    pub image_rootfs: Option<PathBuf>,
    pub startup_timeout_secs: u64,
    pub connect_timeout_secs: u64,
}

impl Default for Ec2RuntimeConfig {
    fn default() -> Self {
        Self {
            image_rootfs: None,
            startup_timeout_secs: 5,
            connect_timeout_secs: 2,
        }
    }
}

impl Ec2RuntimeConfig {
    pub fn resolve_with(
        mut self,
        get: &dyn Fn(&str) -> Option<OsString>,
        current_dir: &Path,
    ) -> Result<Self, String> {
        if let Some(path) = get(IMAGE_ROOTFS_ENV) {
            self.image_rootfs = Some(path.into());
        }
        for (name, target) in [
            (
                "LOCALLYCLOUD_EC2_STARTUP_TIMEOUT_SECS",
                &mut self.startup_timeout_secs,
            ),
            (
                "LOCALLYCLOUD_EC2_CONNECT_TIMEOUT_SECS",
                &mut self.connect_timeout_secs,
            ),
        ] {
            if let Some(value) = get(name) {
                *target = value
                    .to_str()
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(|| format!("{name} must be an integer"))?;
            }
        }
        for (name, value) in [
            ("startup_timeout_secs", self.startup_timeout_secs),
            ("connect_timeout_secs", self.connect_timeout_secs),
        ] {
            if !(1..=300).contains(&value) {
                return Err(format!("ec2.{name} must be between 1 and 300"));
            }
        }
        if let Some(path) = &mut self.image_rootfs {
            if path.as_os_str().is_empty() {
                return Err("ec2.image_rootfs must not be empty".into());
            }
            if path.is_relative() {
                *path = current_dir.join(&*path);
            }
        }
        Ok(self)
    }
}

#[derive(Default)]
pub struct Ec2OciRuntime {
    runtime: Mutex<Option<Arc<YoukiRuntime>>>,
    boots: Mutex<HashMap<String, Arc<InstanceBoot>>>,
    topology: OnceLock<Weak<locallycloud_ec2::Ec2Handler>>,
    registry: Weak<ServiceRegistry>,
    config: Ec2RuntimeConfig,
    image_cache: PathBuf,
    bundle_root: Option<PathBuf>,
    volumes: Option<Arc<volume::RootVolumes>>,
    recovery_inventory: Mutex<RecoveryInventory>,
}

struct InstanceBoot {
    metadata: Arc<MetadataSetup>,
    starting: AtomicBool,
    vpc_id: String,
    zone: String,
    capacity: InstanceCapacity,
    boot_listener_port: u16,
    placement: Arc<tokio::sync::Mutex<()>>,
    stopping: tokio::sync::watch::Sender<bool>,
}

pub(super) struct Ec2TaskBoot {
    _placement: tokio::sync::OwnedMutexGuard<()>,
    lifetime: Ec2HostLifetime,
    pub vcpus: u32,
}

#[derive(Clone)]
pub(super) struct Ec2HostLifetime {
    stopping: tokio::sync::watch::Receiver<bool>,
    completed: tokio::sync::watch::Receiver<bool>,
}

impl Ec2HostLifetime {
    pub fn ended(&self) -> bool {
        fn terminal(signal: &tokio::sync::watch::Receiver<bool>) -> bool {
            *signal.borrow() || signal.has_changed().is_err()
        }

        terminal(&self.stopping) || terminal(&self.completed)
    }

    pub async fn wait_for_end(mut self) {
        tokio::select! {
            _ = self.stopping.wait_for(|stopping| *stopping) => {}
            _ = self.completed.wait_for(|finished| *finished) => {}
        }
    }
}

impl Ec2TaskBoot {
    pub fn watch(self) -> Ec2HostLifetime {
        self.lifetime
    }
}

async fn register_ecs_while_running(
    metadata: &MetadataSetup,
    runtime: &YoukiRuntime,
    cluster: &str,
    timeout: Duration,
    lifetime: &Ec2HostLifetime,
) -> Option<Result<(), EcsBootstrapError>> {
    tokio::select! {
        biased;
        _ = lifetime.clone().wait_for_end() => None,
        result = metadata.register_ecs_boot(runtime, cluster, timeout) => Some(result),
    }
}

fn log_ecs_bootstrap_failure(instance_id: &str, error: EcsBootstrapError) {
    tracing::warn!(
        service = "ec2",
        operation = "RegisterContainerInstance",
        cause_code = error.cause_code(),
        instance_id,
        "EC2 guest could not register as ECS capacity"
    );
}

impl Ec2OciRuntime {
    pub fn new(
        config: Ec2RuntimeConfig,
        registry: Weak<ServiceRegistry>,
        state_path: Option<&Path>,
    ) -> Self {
        use sha2::{Digest, Sha256};
        let bundle_root = state_path.map(|path| {
            let identity = Sha256::digest(path.as_os_str().as_encoded_bytes());
            locallycloud_compute::private_dir::work_dir("ec2-oci").join(format!("{identity:x}"))
        });
        Self {
            config,
            registry,
            bundle_root,
            volumes: state_path.map(volume::RootVolumes::beside).map(Arc::new),
            image_cache: locallycloud_compute::private_dir::work_dir("ec2-images"),
            ..Self::default()
        }
    }

    fn configured_rootfs(&self, image: LocalImageKind) -> Option<&Path> {
        match image {
            LocalImageKind::Http => self.config.image_rootfs.as_deref(),
            LocalImageKind::Ecs => None,
        }
    }

    async fn rootfs(&self, image: LocalImageKind) -> Result<PathBuf, InstanceStartError> {
        let Some(configured) = self.configured_rootfs(image) else {
            let cache = self.image_cache.clone();
            return tokio::task::spawn_blocking(move || image::materialize(&cache))
                .await
                .map_err(|_| InstanceStartError::BuiltinRootfsUnavailable)?
                .map_err(|error| {
                    tracing::warn!(
                        service = "ec2",
                        cause_code = "builtin_rootfs_unavailable",
                        error_kind = ?error.kind(),
                        "could not prepare the built-in EC2 image"
                    );
                    InstanceStartError::BuiltinRootfsUnavailable
                });
        };
        let rootfs = tokio::fs::canonicalize(configured)
            .await
            .map_err(|_| InstanceStartError::RootfsUnavailable)?;
        if !tokio::fs::metadata(&rootfs)
            .await
            .map_err(|_| InstanceStartError::RootfsUnavailable)?
            .is_dir()
        {
            return Err(InstanceStartError::RootfsNotDirectory);
        }
        Ok(rootfs)
    }

    fn runtime(&self) -> Result<Arc<YoukiRuntime>, InstanceStartError> {
        let mut runtime = self
            .runtime
            .lock()
            .map_err(|_| InstanceStartError::RuntimeUnavailable)?;
        if runtime.is_none() {
            let bundle_root = self
                .bundle_root
                .as_ref()
                .ok_or(InstanceStartError::RuntimeUnavailable)?;
            *runtime = Some(Arc::new(
                YoukiRuntime::discover()
                    .ok_or(InstanceStartError::RuntimeUnavailable)?
                    .with_bundle_root(bundle_root.clone()),
            ));
        }
        Ok(runtime.as_ref().expect("runtime initialized").clone())
    }

    pub fn attach_topology(&self, topology: &Arc<locallycloud_ec2::Ec2Handler>) {
        let _ = self.topology.set(Arc::downgrade(topology));
    }

    fn boot_for(&self, instance_id: &str) -> Option<Arc<InstanceBoot>> {
        self.boots.lock().ok()?.get(instance_id).cloned()
    }

    async fn current_boot_is_running(&self, instance_id: &str, boot: &Arc<InstanceBoot>) -> bool {
        !*boot.stopping.borrow()
            && self.instance_running(instance_id).await
            && self
                .boot_for(instance_id)
                .is_some_and(|current| Arc::ptr_eq(&current, boot))
    }

    async fn eligible_boot(
        &self,
        account: &str,
        region: &str,
        placement: &Ec2TaskPlacement,
        subnet: Option<&str>,
    ) -> Option<Arc<InstanceBoot>> {
        let boot = self.boot_for(&placement.instance_id)?;
        if boot.metadata.boot_id(account, region) != Some(placement.boot_id.as_str()) {
            return None;
        }
        if let Some(subnet) = subnet {
            let topology = self.topology.get()?.upgrade()?;
            let (vpc, zone, _) = topology.subnet_description(account, region, subnet)?;
            if vpc != boot.vpc_id || zone != boot.zone {
                return None;
            }
        }
        self.current_boot_is_running(&placement.instance_id, &boot)
            .await
            .then_some(boot)
    }

    pub(super) async fn acquire_task_boot(
        &self,
        account: &str,
        region: &str,
        placement: &Ec2TaskPlacement,
        subnet: Option<&str>,
    ) -> Option<Ec2TaskBoot> {
        let boot = self
            .eligible_boot(account, region, placement, subnet)
            .await?;
        let guard = boot.placement.clone().lock_owned().await;
        if !self
            .current_boot_is_running(&placement.instance_id, &boot)
            .await
        {
            return None;
        }
        let completed = self
            .runtime()
            .ok()?
            .completion(&placement.instance_id)
            .await?;
        if *completed.borrow() {
            return None;
        }
        Some(Ec2TaskBoot {
            _placement: guard,
            lifetime: Ec2HostLifetime {
                stopping: boot.stopping.subscribe(),
                completed,
            },
            vcpus: boot.capacity.vcpus,
        })
    }
}

#[async_trait::async_trait]
impl InstanceRuntime for Ec2OciRuntime {
    fn supports_orphan_recovery(&self) -> bool {
        true
    }

    async fn recover_instance(&self, instance_id: &str) -> Result<(), String> {
        let mut inventory = self
            .recovery_inventory
            .lock()
            .map_err(|_| "EC2 recovery inventory unavailable")?
            .clone();
        let result = self
            .runtime()
            .map_err(|error| error.to_string())?
            .recover_shared_service(instance_id, &mut inventory)
            .await;
        *self
            .recovery_inventory
            .lock()
            .map_err(|_| "EC2 recovery inventory unavailable")? = inventory;
        result.map_err(|error| error.to_string())
    }

    fn finish_orphan_recovery(&self) {
        if let Ok(mut inventory) = self.recovery_inventory.lock() {
            *inventory = RecoveryInventory::default();
        }
    }

    async fn start_instance(
        &self,
        spec: &InstanceSpec,
        identity: InstanceLaunchIdentity<'_>,
    ) -> Result<(), InstanceStartError> {
        let image = local_image(&spec.image_id).ok_or(InstanceStartError::UnsupportedImage)?;
        if spec.capacity.architecture != image.architecture || spec.guest_port != image.port {
            return Err(InstanceStartError::UnsupportedImage);
        }
        let runtime = self.runtime()?;
        let (rootfs, access) = match image.kind {
            LocalImageKind::Http => (self.rootfs(image.kind).await?, TaskRootFilesystem::ReadOnly),
            LocalImageKind::Ecs => {
                let volumes = self
                    .volumes
                    .clone()
                    .ok_or(InstanceStartError::RootVolumeUnavailable)?;
                let id = spec.instance_id.clone();
                let path = tokio::task::spawn_blocking(move || volumes.prepare(&id))
                    .await
                    .map_err(|_| InstanceStartError::RootVolumeUnavailable)?
                    .map_err(|error| {
                        tracing::warn!(
                            service = "ec2",
                            cause_code = "root_volume_unavailable",
                            error_kind = ?error.kind(),
                            "could not prepare the EC2 root volume"
                        );
                        InstanceStartError::RootVolumeUnavailable
                    })?;
                (path, TaskRootFilesystem::Writable)
            }
        };
        let capacity = spec.capacity;
        let task = TaskSpec {
            working_dir: None,
            mounts: Vec::new(),
            user: None,
            name: spec.instance_id.clone(),
            image: rootfs.display().to_string(),
            command: vec![image.executable.into(), spec.guest_port.to_string()],
            env: Default::default(),
            memory_mb: capacity.memory_mib,
            vcpu_count: capacity.vcpus,
        };
        let zone = identity.availability_zone.to_owned();
        let tls = if identity.profile.is_some() {
            Some(
                MetadataSetup::registration_tls()
                    .await
                    .map_err(|_| InstanceStartError::MetadataUnavailable)?,
            )
        } else {
            None
        };
        let setup = Arc::new(
            MetadataSetup::new(spec, identity, self.registry.clone(), tls)
                .map_err(|_| InstanceStartError::MetadataUnavailable)?,
        );
        let boot = Arc::new(InstanceBoot {
            metadata: setup.clone(),
            starting: AtomicBool::new(true),
            vpc_id: spec.vpc_id.clone(),
            zone,
            capacity,
            boot_listener_port: spec.guest_port,
            placement: Arc::new(tokio::sync::Mutex::new(())),
            stopping: tokio::sync::watch::channel(false).0,
        });
        {
            use std::collections::hash_map::Entry;
            let mut boots = self
                .boots
                .lock()
                .map_err(|_| InstanceStartError::MetadataUnavailable)?;
            let Entry::Vacant(entry) = boots.entry(spec.instance_id.clone()) else {
                return Err(InstanceStartError::BootAlreadyActive);
            };
            entry.insert(boot.clone());
        }
        let result = runtime
            .start_instance_service(
                &spec.instance_id,
                &task,
                spec.guest_port,
                Duration::from_secs(self.config.startup_timeout_secs),
                setup,
                access,
            )
            .await;
        if let Err(error) = result {
            boot.stopping.send_replace(true);
            if let Ok(mut boots) = self.boots.lock() {
                if boots
                    .get(&spec.instance_id)
                    .is_some_and(|current| Arc::ptr_eq(current, &boot))
                {
                    boots.remove(&spec.instance_id);
                }
            }
            return Err(match error {
                IsolatedServiceStartError::Launch(RuntimeError::OciRuntimeNotFound { .. }) => {
                    InstanceStartError::RuntimeUnavailable
                }
                IsolatedServiceStartError::Launch(_) => InstanceStartError::GuestLaunchFailed,
                IsolatedServiceStartError::Readiness(_) => InstanceStartError::GuestPortNotReady,
            });
        }
        boot.starting.store(false, Ordering::Release);
        Ok(())
    }

    async fn instance_started(&self, spec: &InstanceSpec) {
        let Some(image) = local_image(&spec.image_id) else {
            return;
        };
        if self.configured_rootfs(image.kind).is_some() {
            return;
        }
        let cluster = match (image.kind, spec.user_data.as_deref()) {
            (_, Some(data)) => locallycloud_ec2::ecs_cluster_from_user_data(data),
            (LocalImageKind::Ecs, None) => Some(DEFAULT_ECS_CLUSTER.into()),
            (LocalImageKind::Http, None) => None,
        };
        let Some(cluster) = cluster else {
            return;
        };
        let (Some(boot), Ok(runtime)) = (self.boot_for(&spec.instance_id), self.runtime()) else {
            return;
        };
        let Some(completed) = runtime.completion(&spec.instance_id).await else {
            return;
        };
        let lifetime = Ec2HostLifetime {
            stopping: boot.stopping.subscribe(),
            completed,
        };
        let timeout = Duration::from_secs(
            self.config
                .connect_timeout_secs
                .min(ECS_BOOTSTRAP_MAX_ATTEMPT_SECS),
        );
        let Some(Err(error)) =
            register_ecs_while_running(&boot.metadata, &runtime, &cluster, timeout, &lifetime)
                .await
        else {
            return;
        };
        if !error.retryable() {
            log_ecs_bootstrap_failure(&spec.instance_id, error);
            return;
        }
        let metadata = boot.metadata.clone();
        let instance_id = spec.instance_id.clone();
        tokio::spawn(async move {
            let mut last_error = error;
            for _ in 1..ECS_BOOTSTRAP_RETRY_LIMIT {
                tokio::select! {
                    biased;
                    _ = lifetime.clone().wait_for_end() => return,
                    _ = tokio::time::sleep(ECS_BOOTSTRAP_RETRY_INTERVAL) => {}
                }
                match register_ecs_while_running(&metadata, &runtime, &cluster, timeout, &lifetime)
                    .await
                {
                    None | Some(Ok(())) => return,
                    Some(Err(error)) => {
                        last_error = error;
                        if !error.retryable() {
                            break;
                        }
                    }
                }
            }
            log_ecs_bootstrap_failure(&instance_id, last_error);
        });
    }

    async fn connect_instance(
        &self,
        instance_id: &str,
        guest_port: u16,
    ) -> Result<TcpStream, String> {
        self.runtime()
            .map_err(|error| error.to_string())?
            .connect_isolated_tcp(
                instance_id,
                guest_port,
                Duration::from_secs(self.config.connect_timeout_secs),
            )
            .await
            .map_err(|error| error.to_string())
    }

    async fn prepare_metadata_update(
        &self,
        instance_id: &str,
        options: InstanceMetadataOptions,
    ) -> Result<PreparedMetadataUpdate, InstanceStartError> {
        let boot = self
            .boot_for(instance_id)
            .ok_or(InstanceStartError::MetadataUnavailable)?;
        if !self.current_boot_is_running(instance_id, &boot).await {
            return Err(InstanceStartError::MetadataUnavailable);
        }
        let runtime = self.runtime()?;
        boot.metadata
            .prepare_update(&runtime, instance_id, options)
            .await
            .map_err(|_| InstanceStartError::MetadataUnavailable)
    }

    async fn connected_ecs_boot(&self, account: &str, region: &str, id: &str) -> Option<String> {
        let boot = self.boot_for(id)?;
        let boot_id = boot.metadata.boot_id(account, region)?;
        self.current_boot_is_running(id, &boot)
            .await
            .then(|| boot_id.to_owned())
    }

    async fn stop_instance(&self, instance_id: &str) -> Result<(), String> {
        let current = self.boot_for(instance_id);
        let _placement = match &current {
            Some(boot) => Some(boot.placement.lock().await),
            None => None,
        };
        let boot = self
            .boots
            .lock()
            .map_err(|_| "EC2 metadata ownership state is unavailable".to_owned())?
            .remove(instance_id);
        if let Some(boot) = boot {
            boot.stopping.send_replace(true);
        }
        let runtime = self
            .runtime
            .lock()
            .map_err(|_| "EC2 runtime state is unavailable".to_owned())?
            .clone();
        let Some(runtime) = runtime else {
            return Ok(());
        };
        match runtime.stop_task(instance_id).await {
            Ok(_)
            | Err(RuntimeError::TaskNotFound { .. })
            | Err(RuntimeError::TaskAlreadyCompleted { .. }) => runtime
                .release_task(instance_id)
                .await
                .map_err(|error| error.to_string()),
            Err(error) => Err(error.to_string()),
        }
    }

    async fn instance_running(&self, instance_id: &str) -> bool {
        let Ok(runtime) = self.runtime() else {
            return false;
        };
        let previous = self
            .boot_for(instance_id)
            .filter(|boot| !boot.starting.load(Ordering::Acquire));
        let running = matches!(
            runtime.task_state(instance_id).await,
            Ok(TaskState::Running)
        );
        if !running {
            if let (Some(previous), Ok(mut workers)) = (previous, self.boots.lock()) {
                if workers
                    .get(instance_id)
                    .is_some_and(|current| Arc::ptr_eq(current, &previous))
                {
                    workers.remove(instance_id);
                }
            }
        }
        running
    }

    async fn delete_instance_storage(&self, instance_id: &str) -> Result<(), String> {
        let volumes = self
            .volumes
            .clone()
            .ok_or("EC2 root volume store unavailable")?;
        let id = instance_id.to_owned();
        tokio::task::spawn_blocking(move || volumes.remove(&id))
            .await
            .map_err(|_| "EC2 root volume cleanup worker unavailable")?
            .map_err(|error| {
                tracing::warn!(
                    service = "ec2",
                    cause_code = "root_volume_cleanup_pending",
                    error_kind = ?error.kind(),
                    "could not remove the EC2 root volume"
                );
                "EC2 root volume cleanup failed".into()
            })
    }
}

#[async_trait::async_trait]
impl ContainerInstanceRuntime for Ec2OciRuntime {
    async fn verify_registration(
        &self,
        request: &ServiceRequest,
        document: &str,
        signature: &str,
    ) -> Result<VerifiedContainerInstance, ContainerInstanceVerificationError> {
        use ContainerInstanceVerificationError::InvalidIdentity;

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct InstanceDocument {
            instance_id: String,
        }

        let InstanceDocument { instance_id } =
            serde_json::from_str(document).map_err(|_| InvalidIdentity)?;
        let boot = self.boot_for(&instance_id).ok_or(InvalidIdentity)?;
        let setup = &boot.metadata;
        setup.verify_registration(request, document, signature)?;
        let boot_id = setup
            .boot_id(&request.account_id, &request.region)
            .ok_or(InvalidIdentity)?;
        if !self.current_boot_is_running(&instance_id, &boot).await {
            return Err(InvalidIdentity);
        }
        Ok(VerifiedContainerInstance {
            instance_id,
            boot_id: boot_id.to_owned(),
            cpu_units: boot.capacity.vcpus * CPU_UNITS_PER_VCPU,
            memory_mib: boot.capacity.memory_mib,
            boot_listener_port: boot.boot_listener_port,
        })
    }

    async fn is_connected(
        &self,
        account: &str,
        region: &str,
        instance_id: &str,
        boot_id: &str,
    ) -> bool {
        let Some(boot) = self.boot_for(instance_id) else {
            return false;
        };
        boot.metadata.boot_id(account, region) == Some(boot_id)
            && self.current_boot_is_running(instance_id, &boot).await
    }

    fn terminated_at(
        &self,
        account: &str,
        region: &str,
        instance_id: &str,
        boot_id: &str,
    ) -> Option<std::time::SystemTime> {
        self.topology.get()?.upgrade()?.ecs_host_terminated_at(
            account,
            region,
            instance_id,
            boot_id,
        )
    }

    async fn can_place(
        &self,
        account: &str,
        region: &str,
        placement: &Ec2TaskPlacement,
        subnet: &str,
    ) -> bool {
        self.eligible_boot(account, region, placement, Some(subnet))
            .await
            .is_some()
    }

    async fn can_place_bridge(
        &self,
        account: &str,
        region: &str,
        placement: &Ec2TaskPlacement,
        host_port: Option<u16>,
        vpc_id: Option<&str>,
    ) -> bool {
        self.eligible_boot(account, region, placement, None)
            .await
            .is_some_and(|boot| vpc_id.is_none_or(|vpc_id| boot.vpc_id == vpc_id))
            && self
                .topology
                .get()
                .and_then(Weak::upgrade)
                .is_some_and(|topology| {
                    topology.bridge_port_available(
                        account,
                        region,
                        &placement.instance_id,
                        host_port,
                    )
                })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn task_host_lifetime_ends_when_the_boot_is_stopped_or_exits() {
        for stop_requested in [false, true] {
            let (stop, stopping) = tokio::sync::watch::channel(false);
            let (finish, completed) = tokio::sync::watch::channel(false);
            let lifetime = Ec2HostLifetime {
                stopping,
                completed,
            };
            assert!(!lifetime.ended());
            if stop_requested {
                stop.send_replace(true);
            } else {
                finish.send_replace(true);
            }
            tokio::time::timeout(Duration::from_secs(1), lifetime.clone().wait_for_end())
                .await
                .unwrap();
            assert!(lifetime.ended());
        }
    }

    #[tokio::test]
    async fn missing_explicit_rootfs_does_not_fall_back() {
        let config = Ec2RuntimeConfig {
            image_rootfs: Some(
                std::env::temp_dir()
                    .join(uuid::Uuid::new_v4().to_string())
                    .join("missing-rootfs"),
            ),
            ..Default::default()
        };
        let error = Ec2OciRuntime::new(config, Weak::new(), None)
            .rootfs(LocalImageKind::Http)
            .await
            .unwrap_err();
        assert_eq!(error, InstanceStartError::RootfsUnavailable);
    }
}
