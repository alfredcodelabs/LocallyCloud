//! Native EC2 boot verification and ECS task placement.

use crate::handler::ServiceRequest;
use serde::{Deserialize, Serialize};

pub const REGISTER_CONTAINER_INSTANCE_TARGET: &str =
    "AmazonEC2ContainerServiceV20141113.RegisterContainerInstance";

pub const DEFAULT_MINIMUM_HEALTHY_PERCENT: u32 = 100;
pub const DEFAULT_MAXIMUM_DEPLOYMENT_PERCENT: u32 = 200;
pub const DEFAULT_HEALTH_CHECK_GRACE_PERIOD_SECONDS: u32 = 0;

pub struct VerifiedContainerInstance {
    pub instance_id: String,
    pub boot_id: String,
    pub cpu_units: u32,
    pub memory_mib: u32,
}

pub enum ContainerInstanceVerificationError {
    InvalidIdentity,
    AccessDenied,
    Unavailable,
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
