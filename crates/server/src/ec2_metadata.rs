//! Instance-local IMDSv2 subset for metadata from the native EC2 control plane.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::Router;
use http::{HeaderMap, StatusCode, Version};
use locallycloud_compute::runtime::RuntimeError;
use locallycloud_compute::youki::{IsolatedGuestSetup, YoukiRuntime};
use locallycloud_ec2::{InstanceLaunchIdentity, InstanceSpec};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use uuid::Uuid;

use crate::ecs_guest::LimitedListener;

const METADATA_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
const METADATA_PORT: u16 = 80;
const TOKEN_TTL_HEADER: &str = "x-aws-ec2-metadata-token-ttl-seconds";
const TOKEN_HEADER: &str = "x-aws-ec2-metadata-token";
const MAX_TOKEN_TTL_SECS: u64 = 21_600;
const MAX_ACTIVE_SESSIONS: usize = 64;
const MAX_METADATA_CONNECTIONS: usize = 8;

struct Metadata {
    document: String,
    sessions: Mutex<HashMap<Uuid, Instant>>,
}

impl Metadata {
    fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/latest/api/token", put(issue_token))
            .route("/latest/dynamic/instance-identity/document", get(document))
            .with_state(self)
    }
}

async fn issue_token(
    State(metadata): State<Arc<Metadata>>,
    version: Version,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    if !matches!(version, Version::HTTP_10 | Version::HTTP_11) {
        return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
    }
    if headers.contains_key("x-forwarded-for") {
        return Err(StatusCode::FORBIDDEN);
    }
    let ttl = headers
        .get(TOKEN_TTL_HEADER)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.parse::<u64>().ok())
        .filter(|ttl| (1..=MAX_TOKEN_TTL_SECS).contains(ttl))
        .ok_or(StatusCode::BAD_REQUEST)?;
    let mut sessions = metadata
        .sessions
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let now = Instant::now();
    sessions.retain(|_, expires| *expires > now);
    if sessions.len() >= MAX_ACTIVE_SESSIONS {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let token = Uuid::new_v4();
    sessions.insert(token, now + Duration::from_secs(ttl));
    Ok(([(TOKEN_TTL_HEADER, ttl.to_string())], token.to_string()).into_response())
}

async fn document(
    State(metadata): State<Arc<Metadata>>,
    version: Version,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    if !matches!(version, Version::HTTP_10 | Version::HTTP_11) {
        return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
    }
    let token = headers
        .get(TOKEN_HEADER)
        .and_then(|header| Uuid::try_parse_ascii(header.as_bytes()).ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let sessions = metadata
        .sessions
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if sessions
        .get(&token)
        .is_none_or(|expires| *expires <= Instant::now())
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(metadata.document.clone().into_response())
}

pub(super) struct MetadataSetup {
    metadata: Arc<Metadata>,
    closed: Arc<AtomicBool>,
    server: Mutex<Option<JoinHandle<()>>>,
}

impl MetadataSetup {
    pub(super) fn new(
        spec: &InstanceSpec,
        identity: InstanceLaunchIdentity<'_>,
    ) -> Result<Self, String> {
        let pending_time = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(|_| "EC2 launch time is unavailable".to_owned())?;
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            architecture => architecture,
        };
        let document = serde_json::json!({
            "accountId": identity.account_id,
            "architecture": architecture,
            "availabilityZone": identity.availability_zone,
            "imageId": spec.image_id,
            "instanceId": spec.instance_id,
            "instanceType": spec.instance_type,
            "pendingTime": pending_time,
            "privateIp": spec.private_ip,
            "region": identity.region,
            "version": "2017-09-30"
        })
        .to_string();
        Ok(Self {
            metadata: Arc::new(Metadata {
                document,
                sessions: Mutex::new(HashMap::new()),
            }),
            closed: Arc::new(AtomicBool::new(false)),
            server: Mutex::new(None),
        })
    }
}

#[async_trait::async_trait]
impl IsolatedGuestSetup for MetadataSetup {
    async fn prepare(&self, runtime: Arc<YoukiRuntime>, task_id: &str) -> Result<(), RuntimeError> {
        // The compute adapter verifies the owned OCI namespace before binding.
        let listener = runtime
            .bind_isolated_private_tcp(task_id, METADATA_IP, METADATA_PORT)
            .await?;
        let router = self.metadata.clone().router();
        let listener =
            LimitedListener::new(listener, MAX_METADATA_CONNECTIONS, self.closed.clone());
        let mut server = self
            .server
            .lock()
            .map_err(|_| RuntimeError::ExecutionFailed {
                reason: "EC2 metadata ownership state is unavailable".into(),
            })?;
        *server = Some(tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        }));
        Ok(())
    }
}

impl Drop for MetadataSetup {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(Some(server)) = self.server.get_mut() {
            server.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Method;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn request(
        addr: std::net::SocketAddr,
        method: Method,
        path: &str,
        headers: &str,
    ) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(format!("{method} {path} HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n{headers}\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    async fn isolated_server() -> (std::net::SocketAddr, Arc<Metadata>, JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let metadata = Arc::new(Metadata {
            document: r#"{"accountId":"111122223333","region":"us-east-1"}"#.into(),
            sessions: Mutex::new(HashMap::new()),
        });
        let router = metadata.clone().router();
        let worker = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (addr, metadata, worker)
    }

    #[tokio::test]
    async fn imdsv2_token_is_required_instance_scoped_and_expires() {
        // https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
        let (first, metadata, first_worker) = isolated_server().await;
        let (other, _, other_worker) = isolated_server().await;
        let document_path = "/latest/dynamic/instance-identity/document";
        let token_path = "/latest/api/token";
        let ttl = "X-aws-ec2-metadata-token-ttl-seconds: 21600\r\n";
        assert!(request(first, Method::GET, document_path, "")
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(request(first, Method::PUT, token_path, "")
            .await
            .starts_with("HTTP/1.1 400"));
        assert!(request(
            first,
            Method::PUT,
            token_path,
            &format!("{ttl}X-Forwarded-For: 127.0.0.1\r\n")
        )
        .await
        .starts_with("HTTP/1.1 403"));
        let issued = request(first, Method::PUT, token_path, ttl).await;
        assert!(issued.starts_with("HTTP/1.1 200"));
        let token = issued.split_once("\r\n\r\n").unwrap().1;
        let auth = format!("X-aws-ec2-metadata-token: {token}\r\n");
        assert!(request(first, Method::GET, document_path, &auth)
            .await
            .ends_with(&metadata.document));
        assert!(request(other, Method::GET, document_path, &auth)
            .await
            .starts_with("HTTP/1.1 401"));
        metadata
            .sessions
            .lock()
            .unwrap()
            .insert(Uuid::parse_str(token).unwrap(), Instant::now());
        assert!(request(first, Method::GET, document_path, &auth)
            .await
            .starts_with("HTTP/1.1 401"));
        first_worker.abort();
        other_worker.abort();
    }
}
