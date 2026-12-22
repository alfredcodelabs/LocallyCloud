//! Side-effect-free delivery preflight owned by the native S3 handler.
use crate::registry::ServiceName;
use async_trait::async_trait;

pub const S3_DELIVERY_AUTHORIZATION_VERSION: u16 = 1;

pub struct S3DeliveryAuthorizationRequest {
    pub account_id: String,
    pub region: String,
    pub source_service: ServiceName,
    pub source_arn: String,
    pub bucket: String,
    pub key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S3DeliveryAuthorizationError {
    Denied,
    Unavailable,
}

#[derive(Debug, PartialEq, Eq)]
pub struct S3DeliveryBucket {
    pub region: String,
    pub default_retention_enabled: bool,
}

#[async_trait]
pub trait S3DeliveryAuthorizationApi: Send + Sync {
    fn version(&self) -> u16 {
        S3_DELIVERY_AUTHORIZATION_VERSION
    }
    /// Reuse PutObject's authorization without creating a test object or changing bucket state.
    async fn authorize_delivery(
        &self,
        request: S3DeliveryAuthorizationRequest,
    ) -> Result<(), S3DeliveryAuthorizationError>;

    /// Read only the local destination metadata needed by a trusted service preflight.
    /// Callers must authorize the public operation separately. This does not grant access
    /// to the bucket or authorize delivery.
    async fn delivery_bucket(
        &self,
        _bucket: &str,
    ) -> Result<Option<S3DeliveryBucket>, S3DeliveryAuthorizationError> {
        Err(S3DeliveryAuthorizationError::Unavailable)
    }
}
