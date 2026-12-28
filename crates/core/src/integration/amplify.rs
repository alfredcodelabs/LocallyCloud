//! Internal read access to a public Amplify Hosting site.
use axum::body::Body;
use axum::response::Response;
use http::Request;

pub const HOSTING_SITE_PREFIX: &str = "amplify-site-";
pub const SITE_SUFFIX: &str = ".aws.localhost";
pub const CAPABILITY_LEN: usize = 32;

pub fn hosting_site_id(host: &str) -> Option<&str> {
    let id = host
        .strip_prefix(HOSTING_SITE_PREFIX)?
        .strip_suffix(SITE_SUFFIX)?;
    (id.len() == CAPABILITY_LEN && id.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(id)
}

#[async_trait::async_trait]
pub trait HostingOrigin: Send + Sync {
    async fn asset(&self, site_id: &str, request: Request<Body>) -> Response;
}
