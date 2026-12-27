//! Internal access to a native application load balancer's HTTP listener.
use axum::body::Body;
use http::{Request, Response};
use std::net::Ipv4Addr;

pub const ALB_ORIGIN_API_VERSION: u16 = 1;

#[async_trait::async_trait]
pub trait AlbOriginApi: Send + Sync {
    fn version(&self) -> u16 {
        ALB_ORIGIN_API_VERSION
    }

    /// Routes through a listener published by an internet-facing ALB in this account.
    async fn request(
        &self,
        account: &str,
        address: Ipv4Addr,
        port: u16,
        request: Request<Body>,
    ) -> Option<Response<Body>>;
}
