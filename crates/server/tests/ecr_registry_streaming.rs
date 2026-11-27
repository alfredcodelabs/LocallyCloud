//! Registry layer uploads stream through the front door past the buffered body limit.
#![cfg(feature = "services")]

use axum::body::to_bytes;
use base64::Engine;
use bytes::Bytes;
use http::{HeaderMap, Method};
use locallycloud::server::LocallyCloudServer;
use locallycloud_core::config::{LambdaConcurrencyConfig, LocallyCloudConfig};
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::registry::ServiceRegistry;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const ACCOUNT: &str = "000000000000";
const BODY_LIMIT: usize = 1024 * 1024;

struct Server {
    base: String,
    client: reqwest::Client,
    basic: String,
}

async fn control(
    ecr: &locallycloud_ecr::EcrHandler,
    host: &str,
    operation: &str,
    body: Value,
) -> Value {
    let mut headers = HeaderMap::new();
    headers.insert("host", host.parse().unwrap());
    headers.insert(
        "x-amz-target",
        format!("AmazonEC2ContainerRegistry_V20150921.{operation}")
            .parse()
            .unwrap(),
    );
    headers.insert(
        "authorization",
        "AWS4-HMAC-SHA256 Credential=test/20261127/us-east-1/ecr/aws4_request"
            .parse()
            .unwrap(),
    );
    // Models Core's SigV4 attestation for token issuance; the front door strips client copies.
    headers.insert("x-locallycloud-verified-ecr-sigv4", "1".parse().unwrap());
    let response = ecr
        .handle(ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers,
            body: Bytes::from(body.to_string()),
            region: "us-east-1".into(),
            account_id: ACCOUNT.into(),
            request_id: "ecr-control".into(),
        })
        .await;
    assert_eq!(response.status(), 200, "{operation}");
    serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap()
}

impl Server {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let host = address.to_string();
        let registry = ServiceRegistry::with_known_services();
        locallycloud_iam_sts::register(&registry);
        let ecr = locallycloud_ecr::register_with_handle_and_endpoint(
            &registry,
            &format!("http://{host}"),
        )
        .unwrap();
        control(
            &ecr,
            &host,
            "CreateRepository",
            json!({"repositoryName":"team/app"}),
        )
        .await;
        let token = control(&ecr, &host, "GetAuthorizationToken", json!({})).await
            ["authorizationData"][0]["authorizationToken"]
            .as_str()
            .unwrap()
            .to_owned();
        let config = LocallyCloudConfig {
            listen_addr: address,
            legacy_backend_url: "http://127.0.0.1:1".into(),
            external_endpoint: None,
            upstream_timeout: Duration::from_secs(2),
            legacy_health_check_interval: Duration::from_secs(60),
            max_request_body_bytes: BODY_LIMIT,
            shutdown_grace_period: Duration::from_secs(1),
            ignored_settings: vec![],
            account_id: ACCOUNT.into(),
            default_region: "us-east-1".into(),
            tls: None,
            allow_http: true,
            ui_enabled: false,
            lambda_concurrency: LambdaConcurrencyConfig::default(),
            sqs_esm_max_pollers: 2,
        };
        let (ready, started) = tokio::sync::oneshot::channel();
        let server_registry: Arc<ServiceRegistry> = registry.clone();
        tokio::spawn(async move {
            LocallyCloudServer::new(config, server_registry)
                .run_on_listener(listener, std::future::pending::<()>(), move || {
                    let _ = ready.send(());
                })
                .await
                .unwrap();
        });
        tokio::time::timeout(Duration::from_secs(5), started)
            .await
            .unwrap()
            .unwrap();
        Self {
            base: format!("http://{host}"),
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap(),
            basic: format!("Basic {token}"),
        }
    }

    async fn registry(&self, method: Method, path: &str, body: Vec<u8>) -> reqwest::Response {
        self.client
            .request(method, format!("{}{path}", self.base))
            .header("authorization", &self.basic)
            .header("content-type", "application/octet-stream")
            .body(body)
            .send()
            .await
            .unwrap()
    }

    async fn begin(&self) -> String {
        let response = self
            .registry(Method::POST, "/v2/team/app/blobs/uploads/", Vec::new())
            .await;
        assert_eq!(response.status(), 202);
        response.headers()["location"].to_str().unwrap().to_owned()
    }

    async fn assert_blob(&self, digest: &str, content: &[u8]) {
        let response = self
            .registry(
                Method::GET,
                &format!("/v2/team/app/blobs/{digest}"),
                Vec::new(),
            )
            .await;
        assert_eq!(response.status(), 200);
        assert!(response.bytes().await.unwrap() == content);
    }
}

fn layer(size: usize, seed: u8) -> (Vec<u8>, String) {
    let content: Vec<u8> = (0..size)
        .map(|index| (index as u8).wrapping_mul(31).wrapping_add(seed))
        .collect();
    let digest = format!("sha256:{:x}", Sha256::digest(&content));
    (content, digest)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn layer_uploads_larger_than_the_body_limit_stream_into_the_registry() {
    let server = Server::start().await;

    // docker push: one PATCH with the whole layer, then an empty PUT.
    let (chunked, chunked_digest) = layer(3 * BODY_LIMIT + 17, 1);
    let upload = server.begin().await;
    let patched = server
        .registry(Method::PATCH, &upload, chunked.clone())
        .await;
    assert_eq!(patched.status(), 202);
    assert_eq!(
        patched.headers()["range"],
        format!("0-{}", chunked.len() - 1).as_str()
    );
    let completed = server
        .registry(
            Method::PUT,
            &format!("{upload}?digest={chunked_digest}"),
            Vec::new(),
        )
        .await;
    assert_eq!(completed.status(), 201);
    server.assert_blob(&chunked_digest, &chunked).await;

    // Monolithic upload: the whole layer in the completing PUT.
    let (monolithic, monolithic_digest) = layer(2 * BODY_LIMIT, 7);
    let upload = server.begin().await;
    let completed = server
        .registry(
            Method::PUT,
            &format!("{upload}?digest={monolithic_digest}"),
            monolithic.clone(),
        )
        .await;
    assert_eq!(completed.status(), 201);
    server.assert_blob(&monolithic_digest, &monolithic).await;

    // Everything else keeps the buffered limit.
    let oversized = server
        .client
        .post(&server.base)
        .header(
            "x-amz-target",
            "AmazonEC2ContainerRegistry_V20150921.ListImages",
        )
        .body(vec![b' '; BODY_LIMIT + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(oversized.status(), 413);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_registry_tokens_never_reach_the_upload() {
    let server = Server::start().await;
    let upload = server.begin().await;
    let forged =
        base64::engine::general_purpose::STANDARD.encode(format!("AWS:{}", "0".repeat(64)));
    let denied = server
        .client
        .patch(format!("{}{upload}", server.base))
        .header("authorization", format!("Basic {forged}"))
        .body(vec![1; 4096])
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 401);
    let (content, digest) = layer(4096, 3);
    assert_eq!(
        server
            .registry(
                Method::PUT,
                &format!("{upload}?digest={digest}"),
                content.clone()
            )
            .await
            .status(),
        201
    );
    server.assert_blob(&digest, &content).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transport_truncation_rolls_back_fixed_and_chunked_uploads() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = Server::start().await;
    let lost = vec![b'x'; 2 * BODY_LIMIT + 17];
    for (framing, partial) in [
        (format!("Content-Length: {}", lost.len() + 1), lost.clone()),
        (
            "Transfer-Encoding: chunked".into(),
            [format!("{:x}\r\n", lost.len() + 1).as_bytes(), &lost].concat(),
        ),
        (
            "Transfer-Encoding: chunked".into(),
            [format!("{:x}\r\n", lost.len()).as_bytes(), &lost, b"\r\n"].concat(),
        ),
    ] {
        let upload = server.begin().await;
        assert_eq!(
            server
                .registry(Method::PATCH, &upload, b"kept".to_vec())
                .await
                .status(),
            202
        );
        let host = server.base.strip_prefix("http://").unwrap();
        let mut socket = tokio::net::TcpStream::connect(host).await.unwrap();
        let request = format!("PATCH {upload} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {}\r\n{framing}\r\nExpect: 100-continue\r\n\r\n", server.basic);
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut interim = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !interim.ends_with(b"\r\n\r\n") {
                assert!(interim.len() < 1024);
                interim.push(socket.read_u8().await.unwrap());
            }
        })
        .await
        .unwrap();
        assert!(interim.starts_with(b"HTTP/1.1 100"));
        socket.write_all(&partial).await.unwrap();
        socket.shutdown().await.unwrap();
        drop(socket);
        let content = b"kepttail";
        let digest = format!("sha256:{:x}", Sha256::digest(content));
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let response = server
                    .registry(
                        Method::PUT,
                        &format!("{upload}?digest={digest}"),
                        b"tail".to_vec(),
                    )
                    .await;
                if response.status() == 201 {
                    break;
                }
                assert_eq!(
                    response.status(),
                    404,
                    "only a busy upload may refuse the retry ({framing})"
                );
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        server.assert_blob(&digest, content).await;
    }
}
