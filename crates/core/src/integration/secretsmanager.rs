use async_trait::async_trait;

use crate::handler::ServiceRequest;

/// The scoped Secrets Manager capability used for RDS-owned credentials.
#[async_trait]
pub trait RdsManagedSecrets: Send + Sync {
    async fn create(
        &self,
        request: &ServiceRequest,
        dbi_resource_id: &str,
        ownership_token: &str,
        username: &str,
    ) -> Result<RdsCreatedSecret, RdsManagedSecretError>;

    /// Remove the secret owned by this DB resource. Missing secrets are already deleted.
    async fn delete(
        &self,
        account: &str,
        region: &str,
        dbi_resource_id: &str,
        ownership_token: &str,
    ) -> Result<(), RdsManagedSecretError>;
}

pub struct RdsCreatedSecret {
    pub arn: String,
    pub kms_key_id: Option<String>,
    pub password: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdsManagedSecretError {
    AccessDenied,
    KmsKeyNotAccessible,
    Internal,
}
