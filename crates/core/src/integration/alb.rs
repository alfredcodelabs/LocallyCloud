//! Internal access to a native application load balancer's listeners and certificates.
use crate::tls::TlsIdentity;
use axum::body::Body;
use http::{Request, Response};
use std::net::Ipv4Addr;

#[derive(Debug)]
pub enum AlbCertificateError {
    NotFound,
    Unusable,
    Unavailable,
}

/// Account- and region-scoped access to the listener's default certificate.
pub trait AlbCertificates: Send + Sync {
    fn associate(
        &self,
        account: &str,
        region: &str,
        certificate: &str,
        listener: &str,
    ) -> Result<(), AlbCertificateError>;

    fn identity(
        &self,
        account: &str,
        region: &str,
        certificate: &str,
    ) -> Result<TlsIdentity, AlbCertificateError>;

    fn release(&self, account: &str, region: &str, certificate: &str, listener: &str);
}

pub const ALB_ORIGIN_API_VERSION: u16 = 3;
pub const ALB_TLS_POLICY: &str = "ELBSecurityPolicy-TLS13-1-2-2021-06";

#[derive(Clone, Copy)]
pub enum AlbOriginProtocol<'a> {
    Http,
    Https { hostname: &'a str },
}

pub enum AlbOriginTarget {
    Published(Ipv4Addr),
    Vpc(String),
}

#[async_trait::async_trait]
pub trait AlbOriginApi: Send + Sync {
    fn version(&self) -> u16 {
        ALB_ORIGIN_API_VERSION
    }

    /// Check the modeled network prerequisites for an internal ALB owned by the account.
    fn vpc_origin_available(&self, account: &str, arn: &str) -> bool;

    /// Routes through an owned ALB listener using the selected ingress.
    async fn request(
        &self,
        account: &str,
        target: AlbOriginTarget,
        port: u16,
        protocol: AlbOriginProtocol<'_>,
        request: Request<Body>,
    ) -> Option<Response<Body>>;
}
