//! Narrow EC2 adapter for a local OCI HTTP image.

use serde::{Deserialize, Deserializer};
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use locallycloud_compute::runtime::{ComputeRuntime, RuntimeError, TaskSpec, TaskState};
use locallycloud_compute::youki::YoukiRuntime;
use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::ecs::{
    ContainerInstanceRuntime, ContainerInstanceVerificationError, VerifiedContainerInstance,
};
use locallycloud_core::registry::ServiceRegistry;
use locallycloud_ec2::{InstanceLaunchIdentity, InstanceRuntime, InstanceSpec};
use tokio::net::TcpStream;

#[path = "ec2_metadata.rs"]
mod metadata;
use metadata::MetadataSetup;

const DEMO_MEMORY_MIB: u32 = 1024;
const DEMO_VCPU_COUNT: u32 = 2;
const CPU_UNITS_PER_VCPU: u32 = 1024;
const DEMO_CPU_UNITS: u32 = DEMO_VCPU_COUNT * CPU_UNITS_PER_VCPU;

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
        if let Some(path) = get("LOCALLYCLOUD_EC2_IMAGE_ROOTFS") {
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
    metadata: Mutex<HashMap<String, Arc<MetadataSetup>>>,
    registry: Weak<ServiceRegistry>,
    config: Ec2RuntimeConfig,
}

impl Ec2OciRuntime {
    pub fn new(config: Ec2RuntimeConfig, registry: Weak<ServiceRegistry>) -> Self {
        Self {
            config,
            registry,
            ..Self::default()
        }
    }
    fn runtime(&self) -> Result<Arc<YoukiRuntime>, String> {
        let mut runtime = self
            .runtime
            .lock()
            .map_err(|_| "EC2 runtime state is unavailable".to_owned())?;
        if runtime.is_none() {
            *runtime = Some(Arc::new(YoukiRuntime::discover().ok_or_else(|| {
                "crun or youki is required for EC2 instances".to_owned()
            })?));
        }
        Ok(runtime.as_ref().expect("runtime initialized").clone())
    }

    fn metadata_for(&self, instance_id: &str) -> Option<Arc<MetadataSetup>> {
        self.metadata.lock().ok()?.get(instance_id).cloned()
    }

    async fn current_boot_is_running(&self, instance_id: &str, setup: &Arc<MetadataSetup>) -> bool {
        self.instance_running(instance_id).await
            && self
                .metadata_for(instance_id)
                .is_some_and(|current| Arc::ptr_eq(&current, setup))
    }
}

#[async_trait::async_trait]
impl InstanceRuntime for Ec2OciRuntime {
    async fn start_instance(
        &self,
        spec: &InstanceSpec,
        identity: InstanceLaunchIdentity<'_>,
    ) -> Result<(), String> {
        if spec.image_id != "ami-locallycloud-http"
            || spec.instance_type != "t3.micro"
            || spec.guest_port != 8080
        {
            return Err("Only ami-locallycloud-http on t3.micro port 8080 is supported".into());
        }
        let configured = self.config.image_rootfs.as_ref().ok_or_else(|| {
            "Configure ec2.image_rootfs or LOCALLYCLOUD_EC2_IMAGE_ROOTFS to run EC2 instances"
                .to_owned()
        })?;
        let rootfs = tokio::fs::canonicalize(configured)
            .await
            .map_err(|_| "EC2 image rootfs is unavailable".to_owned())?;
        if !tokio::fs::metadata(&rootfs)
            .await
            .map_err(|_| "EC2 image rootfs is unavailable".to_owned())?
            .is_dir()
        {
            return Err("EC2 image rootfs must be a directory".into());
        }
        let runtime = self.runtime()?;
        let task = TaskSpec {
            working_dir: None,
            mounts: Vec::new(),
            user: None,
            name: spec.instance_id.clone(),
            image: rootfs.display().to_string(),
            command: vec!["/bin/httpd".into(), spec.guest_port.to_string()],
            env: Default::default(),
            memory_mb: DEMO_MEMORY_MIB,
            vcpu_count: DEMO_VCPU_COUNT,
        };
        let setup = Arc::new(MetadataSetup::new(spec, identity, self.registry.clone())?);
        runtime
            .start_isolated_service_with_setup(
                &spec.instance_id,
                &task,
                spec.guest_port,
                Duration::from_secs(self.config.startup_timeout_secs),
                DEMO_CPU_UNITS,
                setup.clone(),
            )
            .await
            .map_err(|error| error.to_string())?;
        self.metadata
            .lock()
            .map_err(|_| "EC2 metadata ownership state is unavailable".to_owned())?
            .insert(spec.instance_id.clone(), setup);
        Ok(())
    }

    async fn connect_instance(
        &self,
        instance_id: &str,
        guest_port: u16,
    ) -> Result<TcpStream, String> {
        self.runtime()?
            .connect_isolated_tcp(
                instance_id,
                guest_port,
                Duration::from_secs(self.config.connect_timeout_secs),
            )
            .await
            .map_err(|error| error.to_string())
    }

    async fn stop_instance(&self, instance_id: &str) -> Result<(), String> {
        self.metadata
            .lock()
            .map_err(|_| "EC2 metadata ownership state is unavailable".to_owned())?
            .remove(instance_id);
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
        let previous = self.metadata_for(instance_id);
        let running = matches!(
            runtime.task_state(instance_id).await,
            Ok(TaskState::Running)
        );
        if !running {
            if let (Some(previous), Ok(mut workers)) = (previous, self.metadata.lock()) {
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
        let setup = self.metadata_for(&instance_id).ok_or(InvalidIdentity)?;
        setup.verify_registration(request, document, signature)?;
        let boot_id = setup
            .boot_id(&request.account_id, &request.region)
            .ok_or(InvalidIdentity)?;
        if !self.current_boot_is_running(&instance_id, &setup).await {
            return Err(InvalidIdentity);
        }
        Ok(VerifiedContainerInstance {
            instance_id,
            boot_id: boot_id.to_owned(),
            cpu_units: DEMO_CPU_UNITS,
            memory_mib: DEMO_MEMORY_MIB,
        })
    }

    async fn is_connected(
        &self,
        account: &str,
        region: &str,
        instance_id: &str,
        boot_id: &str,
    ) -> bool {
        let Some(setup) = self.metadata_for(instance_id) else {
            return false;
        };
        setup.boot_id(account, region) == Some(boot_id)
            && self.current_boot_is_running(instance_id, &setup).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn absent_or_missing_rootfs_fails_only_when_an_instance_is_started() {
        let spec = InstanceSpec {
            instance_id: "i-owned-test".into(),
            image_id: "ami-locallycloud-http".into(),
            instance_type: "t3.micro".into(),
            vpc_id: "vpc-owned".into(),
            subnet_id: "subnet-owned".into(),
            private_ip: std::net::Ipv4Addr::new(10, 0, 0, 1),
            security_group_ids: Vec::new(),
            guest_port: 8080,
        };
        let identity = || InstanceLaunchIdentity {
            account_id: "111122223333",
            region: "us-east-1",
            availability_zone: "us-east-1a",
            profile: None,
        };
        let runtime = Ec2OciRuntime::new(Ec2RuntimeConfig::default(), Weak::new());
        let error = runtime.start_instance(&spec, identity()).await.unwrap_err();
        assert!(error.contains("ec2.image_rootfs"));
        let config = Ec2RuntimeConfig {
            image_rootfs: Some(
                std::env::temp_dir()
                    .join(uuid::Uuid::new_v4().to_string())
                    .join("missing-rootfs"),
            ),
            ..Default::default()
        };
        let error = Ec2OciRuntime::new(config, Weak::new())
            .start_instance(&spec, identity())
            .await
            .unwrap_err();
        assert_eq!(error, "EC2 image rootfs is unavailable");
    }
}
