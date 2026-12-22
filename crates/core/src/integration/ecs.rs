//! Native EC2 boot verification for ECS container-instance registration.

use crate::handler::ServiceRequest;

pub const REGISTER_CONTAINER_INSTANCE_TARGET: &str =
    "AmazonEC2ContainerServiceV20141113.RegisterContainerInstance";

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
}
