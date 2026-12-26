//! Typed, protocol-neutral Lambda invocation for native service integrations.

use std::{error::Error, fmt};

use async_trait::async_trait;
use axum::body::to_bytes;
use axum::response::Response;
use bytes::Bytes;
use http::header::CONTENT_LENGTH;
use http_body_util::LengthLimitError;

/// Contract version understood by the registry and internal callers.
pub const LAMBDA_INTERNAL_API_VERSION: u16 = 1;

/// AWS maximum payload of a synchronous (`RequestResponse`) invocation.
pub const MAX_SYNC_PAYLOAD_BYTES: usize = 6 * 1024 * 1024;
/// AWS maximum payload of an asynchronous (`Event`) invocation.
pub const MAX_ASYNC_PAYLOAD_BYTES: usize = 1024 * 1024;

/// LocallyCloud's buffer ceiling for S3-backed Lambda deployment archives.
pub const MAX_S3_DEPLOYMENT_PACKAGE_BYTES: usize = 250 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum DeploymentPackageReadError {
    #[error("S3 deployment package exceeds the LocallyCloud package download limit of {MAX_S3_DEPLOYMENT_PACKAGE_BYTES} bytes")]
    TooLarge,
    #[error("Could not read S3 deployment package")]
    Read,
}

/// Buffer a successful S3 response before transferring its archive to Lambda.
pub async fn read_s3_deployment_package(
    response: Response,
) -> Result<Bytes, DeploymentPackageReadError> {
    read_deployment_package(response, MAX_S3_DEPLOYMENT_PACKAGE_BYTES).await
}

async fn read_deployment_package(
    response: Response,
    limit: usize,
) -> Result<Bytes, DeploymentPackageReadError> {
    if response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|length| length > limit as u64)
    {
        return Err(DeploymentPackageReadError::TooLarge);
    }
    to_bytes(response.into_body(), limit)
        .await
        .map_err(|error| match error.source() {
            Some(source) if source.is::<LengthLimitError>() => DeploymentPackageReadError::TooLarge,
            _ => DeploymentPackageReadError::Read,
        })
}

#[cfg(test)]
mod deployment_package_tests {
    use super::*;
    use axum::body::Body;

    #[tokio::test]
    async fn actual_body_limit_applies_even_without_an_accurate_content_length() {
        let payload = Bytes::from_static(b"zip");
        let limit = payload.len();
        let exact = Response::new(Body::from(payload.clone()));
        assert_eq!(
            read_deployment_package(exact, limit).await.unwrap(),
            payload
        );

        for declared_length in [None, Some(limit)] {
            let mut response = Response::new(Body::from("zip!"));
            if let Some(length) = declared_length {
                response.headers_mut().insert(CONTENT_LENGTH, length.into());
            }
            assert!(matches!(
                read_deployment_package(response, limit).await,
                Err(DeploymentPackageReadError::TooLarge)
            ));
        }
    }
}

/// Layer archive downloads carry their own short-lived authorization capability.
/// Keep the anonymous front-door exception narrower than the layer management API.
pub fn is_layer_download_path(path: &str) -> bool {
    let mut segments = path.split('/');
    matches!(
        (segments.next(), segments.next(), segments.next()),
        (Some(""), Some("2018-10-31"), Some("layers"))
    ) && segments.next().is_some_and(|name| !name.is_empty())
        && segments.next() == Some("versions")
        && segments.next().is_some_and(|version| {
            !version.starts_with('0')
                && !version.is_empty()
                && version.bytes().all(|byte| byte.is_ascii_digit())
        })
        && segments.next() == Some("content")
        && segments.next().is_none()
}

#[cfg(test)]
mod download_path_tests {
    use super::is_layer_download_path;

    #[test]
    fn layer_download_exception_requires_exact_path_and_positive_version() {
        assert!(is_layer_download_path(
            "/2018-10-31/layers/arn%3Aaws%3Alambda%3Aus-west-2%3A123456789012%3Alayer%3Ashared/versions/1/content"
        ));
        for path in [
            "/2018-10-31/layers/shared/versions/1",
            "/2018-10-31/layers//versions/1/content",
            "/2018-10-31/layers/shared/versions/0/content",
            "/2018-10-31/layers/shared/versions/01/content",
            "/2018-10-31/layers/shared/versions/-1/content",
            "/2018-10-31/layers/shared/versions/1/content/",
            "/2018-10-31/layers/shared/versions/1/content/policy",
            "/2015-03-31/layers/shared/versions/1/content",
        ] {
            assert!(!is_layer_download_path(path), "{path}");
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LambdaCallContext {
    pub source_service: String,
    pub account_id: String,
    pub region: String,
    pub request_id: String,
    pub caller_arn: Option<String>,
}

pub struct SensitivePayload(Vec<u8>);

impl SensitivePayload {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl fmt::Debug for SensitivePayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SensitivePayload")
            .field("length", &self.0.len())
            .field("value", &"[redacted]")
            .finish()
    }
}

impl Drop for SensitivePayload {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

pub struct LambdaInvokeRequest {
    pub call: LambdaCallContext,
    pub function_name: String,
    pub qualifier: Option<String>,
    pub payload: SensitivePayload,
    /// Caller's `X-Amzn-Trace-Id`; the function continues its `Root` when valid. Values longer
    /// than [`MAX_TRACE_HEADER_LEN`] are ignored rather than rejected.
    pub trace_header: Option<String>,
}

/// Upper bound on a propagated `X-Amzn-Trace-Id` value.
pub const MAX_TRACE_HEADER_LEN: usize = 1024;

impl fmt::Debug for LambdaInvokeRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LambdaInvokeRequest")
            .field("call", &self.call)
            .field("function_name", &self.function_name)
            .field("qualifier", &self.qualifier)
            .field("payload", &self.payload)
            .field("trace_header", &self.trace_header.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LambdaFunctionError {
    Handled,
    Unhandled,
}

pub struct LambdaInvokeOutput {
    pub payload: SensitivePayload,
    pub function_error: Option<LambdaFunctionError>,
    pub executed_version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LambdaInternalError {
    #[error("Lambda internal capability is unavailable")]
    Unavailable,
    #[error("Lambda internal invocation is invalid")]
    InvalidRequest,
    #[error("Lambda function was not found")]
    NotFound,
    #[error("Lambda function is not invokable")]
    InvalidState,
    #[error("Lambda internal invocation was throttled")]
    Throttled,
    #[error("Local Lambda compute capacity is exhausted")]
    LocalCapacityExceeded,
    #[error("Lambda internal invocation failed")]
    Internal,
}

#[async_trait]
pub trait LambdaInternalApi: Send + Sync {
    /// Registration may expose only Lambda's control plane when compute is unavailable.
    fn unavailable_reason(&self) -> Option<&'static str> {
        None
    }

    fn version(&self) -> u16 {
        LAMBDA_INTERNAL_API_VERSION
    }

    async fn invoke(
        &self,
        request: LambdaInvokeRequest,
    ) -> Result<LambdaInvokeOutput, LambdaInternalError>;
}
