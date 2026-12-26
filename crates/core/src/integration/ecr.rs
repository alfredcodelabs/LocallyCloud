//! Container image resolution and blob reads owned by the native ECR handler.
use std::io::Read;

use async_trait::async_trait;
use bytes::Bytes;
use serde::Deserialize;

use crate::handler::ServiceRequest;

pub const ECR_IMAGE_API_VERSION: u16 = 1;

pub fn linux_oci_architecture() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

#[derive(Deserialize)]
pub struct ImagePlatform {
    os: String,
    architecture: String,
}

impl ImagePlatform {
    pub fn is_native_linux(&self) -> bool {
        self.os == "linux" && linux_oci_architecture() == Some(self.architecture.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcrImageReference {
    Tag(String),
    Digest(String),
}

/// A service pulling an image for its caller, authorized as if the caller called ECR.
pub struct EcrImagePullRequest {
    /// The caller's verified request; only its scope and identity headers are used.
    pub caller: ServiceRequest,
    pub repository: String,
    pub reference: EcrImageReference,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcrImageLayer {
    pub digest: String,
    pub media_type: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct EcrImage {
    pub manifest_digest: String,
    /// The image configuration JSON (OCI or Docker), bounded by ECR.
    pub config: Bytes,
    pub layers: Vec<EcrImageLayer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcrImageError {
    RepositoryNotFound,
    ImageNotFound,
    AccessDenied,
    /// The manifest has no runnable native image or uses an unsupported media type.
    UnsupportedManifest(String),
    Unavailable,
}

#[async_trait]
pub trait EcrImageApi: Send + Sync {
    fn version(&self) -> u16 {
        ECR_IMAGE_API_VERSION
    }

    /// Resolve a tag or digest after checking `ecr:BatchGetImage` and
    /// `ecr:GetDownloadUrlForLayer` for the caller, as a direct pull would.
    async fn resolve_image(&self, request: EcrImagePullRequest) -> Result<EcrImage, EcrImageError>;

    /// Blocking reader over a stored blob of an image already resolved for an authorized
    /// caller. It fails at end of stream if the content does not match `digest`.
    fn open_blob(
        &self,
        account_id: &str,
        region: &str,
        repository: &str,
        digest: &str,
    ) -> Result<Box<dyn Read + Send>, EcrImageError>;
}
