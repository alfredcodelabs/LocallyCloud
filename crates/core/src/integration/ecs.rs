//! Native EC2 boot verification and ECS task placement.

use crate::handler::ServiceRequest;
use serde::{Deserialize, Serialize};

pub const REGISTER_CONTAINER_INSTANCE_TARGET: &str =
    "AmazonEC2ContainerServiceV20141113.RegisterContainerInstance";

pub const DEFAULT_MINIMUM_HEALTHY_PERCENT: u32 = 100;
pub const DEFAULT_MAXIMUM_DEPLOYMENT_PERCENT: u32 = 200;
pub const DEFAULT_HEALTH_CHECK_GRACE_PERIOD_SECONDS: u32 = 0;

/// AWS tasks-per-service quota, applied to the desired count for EC2-backed services.
/// https://docs.aws.amazon.com/general/latest/gr/ecs-service.html
pub const MAX_EC2_SERVICE_REPLICAS: usize = 5_000;

/// Local safeguard for synchronous service provisioning on Fargate.
pub const MAX_LOCAL_FARGATE_SERVICE_REPLICAS: usize = 2;

// Admission limits for OCI images loaded for execution, independent of registry storage.
pub const MAX_IMAGE_CONFIG_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_EXECUTION_LAYERS: usize = 32;
pub const MAX_EXECUTION_BLOB_BYTES: u64 = 256 * 1024 * 1024;

pub const OCI_IMAGE_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
pub const DOCKER_IMAGE_CONFIG: &str = "application/vnd.docker.container.image.v1+json";

pub fn execution_layer_compressed(media_type: &str) -> Option<bool> {
    match media_type {
        "application/vnd.oci.image.layer.v1.tar" => Some(false),
        "application/vnd.oci.image.layer.v1.tar+gzip"
        | "application/vnd.docker.image.rootfs.diff.tar.gzip" => Some(true),
        _ => None,
    }
}

pub const DOCKER_HUB_REGISTRY: &str = "registry-1.docker.io";
const HUB: &str = "docker.io";
const MAX_REPOSITORY_BYTES: usize = 255;
const MAX_TAG_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("Unsupported or invalid ECS image reference")]
pub struct ImageReferenceError;

#[derive(Debug, PartialEq, Eq)]
pub enum ImageSource<'a> {
    LocalEcr {
        repository: &'a str,
        reference: &'a str,
    },
    DockerHub {
        repository: String,
        reference: &'a str,
    },
}

impl<'a> ImageSource<'a> {
    pub fn parse(image: &'a str, account: &str, region: &str) -> Result<Self, ImageReferenceError> {
        let local = format!("{account}.dkr.ecr.{region}.amazonaws.com/");
        if let Some(path) = image.strip_prefix(&local) {
            let (repository, reference) = split_reference(path)?;
            return Ok(Self::LocalEcr {
                repository,
                reference,
            });
        }
        let path = match image.split_once('/') {
            Some((HUB | DOCKER_HUB_REGISTRY | "index.docker.io", path)) => path,
            Some((host, _)) if host == "localhost" || host.contains(['.', ':']) => {
                return Err(ImageReferenceError)
            }
            _ => image,
        };
        let (repository, reference) = split_reference(path)?;
        let repository = if repository.contains('/') {
            repository.to_owned()
        } else {
            format!("library/{repository}")
        };
        if repository.len() > MAX_REPOSITORY_BYTES {
            return Err(ImageReferenceError);
        }
        Ok(Self::DockerHub {
            repository,
            reference,
        })
    }
}

fn split_reference(image: &str) -> Result<(&str, &str), ImageReferenceError> {
    let (path, digest) = match image.split_once('@') {
        Some((path, digest)) => {
            if !digest.strip_prefix("sha256:").is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            }) {
                return Err(ImageReferenceError);
            }
            (path, Some(digest))
        }
        None => (image, None),
    };
    let (repository, tag) = path.rsplit_once(':').unwrap_or((path, "latest"));
    if repository.len() > MAX_REPOSITORY_BYTES
        || !repository.split('/').all(|component| {
            let alphanumeric = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
            component.as_bytes().first().is_some_and(alphanumeric)
                && component.as_bytes().last().is_some_and(alphanumeric)
                && !component.contains("..")
                && component
                    .as_bytes()
                    .iter()
                    .all(|byte| alphanumeric(byte) || matches!(byte, b'.' | b'_' | b'-'))
        })
        || tag.len() > MAX_TAG_BYTES
        || !tag
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(ImageReferenceError);
    }
    Ok((repository, digest.unwrap_or(tag)))
}

/// The ECS agent's local HTTP introspection port.
pub const ECS_AGENT_INTROSPECTION_PORT: u16 = 51678;

// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_PortMapping.html
const RESERVED_HOST_TCP_PORTS: [u16; 6] =
    [22, 2375, 2376, ECS_AGENT_INTROSPECTION_PORT, 51679, 51680];

pub fn reserved_host_tcp_ports(boot_listener_port: u16) -> impl Iterator<Item = u16> {
    RESERVED_HOST_TCP_PORTS.into_iter().chain(
        (!RESERVED_HOST_TCP_PORTS.contains(&boot_listener_port)).then_some(boot_listener_port),
    )
}

pub struct VerifiedContainerInstance {
    pub instance_id: String,
    pub boot_id: String,
    pub cpu_units: u32,
    pub memory_mib: u32,
    pub boot_listener_port: u16,
}

pub enum ContainerInstanceVerificationError {
    InvalidIdentity,
    AccessDenied,
    Unavailable,
}

/// AWS regional service endpoints terminated by the ECS task gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionalTaskService {
    Ecs,
    Ec2,
    SecretsManager,
    S3,
    Sts,
    Kms,
}

impl RegionalTaskService {
    pub const ALL: [Self; 6] = [
        Self::Ecs,
        Self::Ec2,
        Self::SecretsManager,
        Self::S3,
        Self::Sts,
        Self::Kms,
    ];

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|service| service.as_str() == name)
    }

    pub fn is_discovery(self) -> bool {
        matches!(self, Self::Ecs | Self::Ec2)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ecs => "ecs",
            Self::Ec2 => "ec2",
            Self::SecretsManager => "secretsmanager",
            Self::S3 => "s3",
            Self::Sts => "sts",
            Self::Kms => "kms",
        }
    }

    pub fn regional_hostname(self, region: &str) -> String {
        format!("{}.{region}.amazonaws.com", self.as_str())
    }

    pub fn from_regional_hostname(hostname: &str, region: &str) -> Option<Self> {
        let suffix = hostname
            .strip_suffix(".amazonaws.com")?
            .strip_suffix(region)?;
        let service = suffix.strip_suffix('.')?;
        Self::from_name(service).or_else(|| {
            let bucket = service.strip_suffix(".s3")?;
            // The regional S3 wildcard certificate covers exactly one DNS label.
            crate::endpoint::valid_dns_label(bucket).then_some(Self::S3)
        })
    }
}

/// Container instance identity and EC2 boot selected for a standalone task.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Ec2TaskPlacement {
    pub container_instance_arn: String,
    pub instance_id: String,
    pub boot_id: String,
}

#[async_trait::async_trait]
pub trait ContainerInstanceRuntime: Send + Sync {
    async fn verify_registration(
        &self,
        request: &ServiceRequest,
        document: &str,
        signature: &str,
    ) -> Result<VerifiedContainerInstance, ContainerInstanceVerificationError>;

    async fn is_connected(
        &self,
        account: &str,
        region: &str,
        instance_id: &str,
        boot_id: &str,
    ) -> bool;

    /// Report a completed termination of this exact connected EC2 boot.
    fn terminated_at(
        &self,
        _account: &str,
        _region: &str,
        _instance_id: &str,
        _boot_id: &str,
    ) -> Option<std::time::SystemTime> {
        None
    }

    /// Verify that a task's subnet is compatible with the selected live boot.
    async fn can_place(
        &self,
        _account: &str,
        _region: &str,
        _placement: &Ec2TaskPlacement,
        _subnet: &str,
    ) -> bool {
        false
    }

    /// Check live EC2 capacity for a host port in the target group's VPC, when specified.
    /// Zero requests a dynamic port.
    async fn can_place_bridge(
        &self,
        _account: &str,
        _region: &str,
        _placement: &Ec2TaskPlacement,
        _host_port: Option<u16>,
        _vpc_id: Option<&str>,
    ) -> bool {
        false
    }
}
