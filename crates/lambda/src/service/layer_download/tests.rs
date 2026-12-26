use super::*;
use std::io::{Cursor, Write};

const OWNER: &str = "481516234200";
const CONSUMER: &str = "481516234201";
const REGION: &str = "eu-west-1";
const TEST_NOW: i64 = 1_800_000_000;

fn archive(contents: &[u8]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file("value.txt", zip::write::SimpleFileOptions::default())
        .unwrap();
    writer.write_all(contents).unwrap();
    writer.finish().unwrap().into_inner()
}
fn publish(handler: &LambdaHandler, account: &str, contents: &[u8]) -> Vec<u8> {
    let bytes = archive(contents);
    publish_layer_version(
        &handler.layers,
        REGION,
        account,
        "shared",
        &json!({"Content":{"ZipFile":base64::engine::general_purpose::STANDARD.encode(&bytes)}}),
    )
    .unwrap();
    bytes
}
fn layer_reference(account: &str, version: u64) -> LayerReference {
    LayerReference {
        owner: account.into(),
        name: "shared".into(),
        version,
    }
}
fn request(path: &str) -> ServiceRequest {
    ServiceRequest {
        method: Method::GET,
        uri: path.parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
        region: "ap-south-1".into(),
        account_id: CONSUMER.into(),
        request_id: "layer-download-test".into(),
    }
}
fn download_path(reference: &LayerReference, token: &str) -> String {
    let name = crate::model::layer_arn(REGION, &reference.owner, &reference.name);
    format!(
        "/2018-10-31/layers/{}/versions/{}/content?token={token}",
        encode_path(&name, false),
        reference.version
    )
}
async fn body(response: Response) -> Value {
    assert_eq!(response.status(), 200);
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn metadata_links_download_owner_bytes_and_by_arn_uses_same_capability() {
    let handler = LambdaHandler::new();
    handler
        .set_layer_download_endpoint("https://127.0.0.1:14812/")
        .unwrap();
    let bytes = publish(&handler, OWNER, b"owner");
    publish(&handler, CONSUMER, b"same name, different owner");
    let reference = layer_reference(OWNER, 1);
    handler.layers.add_layer_permission(&reference, REGION, &json!({"StatementId":"consumer", "Action":"lambda:GetLayerVersion", "Principal":CONSUMER}), None).unwrap();
    for path in [
        format!(
            "/2018-10-31/layers/{}/versions/01",
            encode_path(&crate::model::layer_arn(REGION, OWNER, "shared"), false)
        ),
        format!(
            "/2018-10-31/layers?find=LayerVersion&Arn={}",
            encode_path(&reference.arn(REGION), false)
        ),
    ] {
        let mut req = request(&path);
        req.region = REGION.into();
        let metadata = body(handler.handle(req).await).await;
        let location = metadata["Content"]["Location"].as_str().unwrap();
        let uri: http::Uri = location.parse().unwrap();
        assert_eq!(uri.scheme_str(), Some("https"));
        assert_eq!(uri.authority().unwrap().as_str(), "127.0.0.1:14812");
        assert!(uri.path().ends_with("/versions/1/content"));
        assert!(!location.contains("code.zip"));
        let response = handler
            .handle(request(uri.path_and_query().unwrap().as_str()))
            .await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers()[http::header::CONTENT_TYPE],
            "application/zip"
        );
        assert_eq!(
            response.headers()[http::header::CACHE_CONTROL],
            "private, no-store"
        );
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .as_ref(),
            bytes
        );
    }
}

#[test]
fn capabilities_bind_resource_key_hash_and_lifetime_without_server_side_token_storage() {
    let handler = LambdaHandler::new();
    let bytes = publish(&handler, OWNER, b"owner");
    publish(&handler, OWNER, b"second version");
    publish(&handler, CONSUMER, b"other account");
    let reference = layer_reference(OWNER, 1);
    let hash = handler
        .layers
        .get_version(OWNER, REGION, "shared", 1)
        .unwrap()
        .code_sha256;
    let token = handler
        .layer_download_token(&reference, REGION, &hash, TEST_NOW)
        .unwrap();
    let path = download_path(&reference, &token);
    let req = request(&path);
    assert_eq!(handler.layer_download_bytes(&req, TEST_NOW).unwrap(), bytes);
    assert!(handler.layer_download_bytes(&req, TEST_NOW - 1).is_err());
    assert!(handler
        .layer_download_bytes(&req, TEST_NOW + LINK_LIFETIME_SECONDS - 1)
        .is_ok());
    assert!(handler
        .layer_download_bytes(&req, TEST_NOW + LINK_LIFETIME_SECONDS)
        .is_err());
    for invalid in [
        download_path(&layer_reference(CONSUMER, 1), &token),
        download_path(&layer_reference(OWNER, 2), &token),
        path.replace(REGION, "us-west-2"),
        path.replace("shared", "other"),
        format!("{path}&token={token}"),
        format!("{path}&other=x"),
        format!("{path}="),
        download_path(&reference, ""),
        download_path(&reference, &"x".repeat(MAX_DOWNLOAD_TOKEN_LENGTH + 1)),
    ] {
        assert!(
            handler
                .layer_download_bytes(&request(&invalid), TEST_NOW)
                .is_err(),
            "must reject altered binding or query"
        );
    }
    let mut encrypted = URL_SAFE_NO_PAD.decode(&token).unwrap();
    let last = encrypted.len() - 1;
    encrypted[last] ^= 1;
    assert!(handler
        .layer_download_bytes(
            &request(&download_path(
                &reference,
                &URL_SAFE_NO_PAD.encode(encrypted)
            )),
            TEST_NOW
        )
        .is_err());
    let wrong_hash = handler
        .layer_download_token(&reference, REGION, "different", TEST_NOW)
        .unwrap();
    assert!(handler
        .layer_download_bytes(&request(&download_path(&reference, &wrong_hash)), TEST_NOW)
        .is_err());
    let independent = LambdaHandler::new();
    publish(&independent, OWNER, b"owner");
    assert!(
        independent.layer_download_bytes(&req, TEST_NOW).is_err(),
        "independent ephemeral signers cannot accept each other's capabilities"
    );
    let mut post = req;
    post.method = Method::POST;
    assert!(handler.layer_download_bytes(&post, TEST_NOW).is_err());
}

#[tokio::test]
async fn durable_links_survive_delete_and_restart_but_new_metadata_is_denied() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("layer-download-{}", uuid::Uuid::new_v4()));
    let directory = root.clone();
    let db = tokio::task::spawn_blocking(move || {
        Arc::new(locallycloud_state::StateDb::open(directory.join("state.sqlite3")).unwrap())
    })
    .await
    .unwrap();
    async fn restore(db: Arc<locallycloud_state::StateDb>, key: [u8; 32]) -> LambdaHandler {
        tokio::task::spawn_blocking(move || {
            let handler = LambdaHandler::new();
            let persistence = Arc::new(
                crate::persistence::LambdaPersistence::with_cipher(
                    db.clone(),
                    StateCipher::with_key(&key),
                )
                .unwrap(),
            );
            handler.initialize_state(db, persistence).unwrap();
            handler
        })
        .await
        .unwrap()
    }
    let handler = restore(db.clone(), [0x76; 32]).await;
    let zip = archive(b"durable owner content");
    let mut publish = request("/2018-10-31/layers/shared/versions");
    publish.account_id = OWNER.into();
    publish.region = REGION.into();
    publish.method = Method::POST;
    publish.body = Bytes::from(
        json!({"Content":{"ZipFile":base64::engine::general_purpose::STANDARD.encode(&zip)}})
            .to_string(),
    );
    let response = handler.handle(publish).await;
    assert_eq!(response.status(), 201);
    let metadata: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let location: http::Uri = metadata["Content"]["Location"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let download = request(location.path_and_query().unwrap().as_str());
    let metadata_path = format!(
        "/2018-10-31/layers/{}/versions/1",
        encode_path(&crate::model::layer_arn(REGION, OWNER, "shared"), false)
    );
    let mut denied = request(&metadata_path);
    denied.region = REGION.into();
    assert_eq!(handler.handle(denied.clone()).await.status(), 403);
    let mut delete = denied.clone();
    delete.account_id = OWNER.into();
    delete.method = Method::DELETE;
    assert_eq!(handler.handle(delete).await.status(), 204);
    drop(handler);
    let restored = restore(db.clone(), [0x76; 32]).await;
    assert_eq!(restored.handle(denied).await.status(), 403);
    assert!(restored
        .layers
        .get_version(OWNER, REGION, "shared", 1)
        .is_none());
    assert!(restored
        .layers
        .get_version_for_execution(OWNER, REGION, "shared", 1)
        .is_some());
    let response = restored.handle(download.clone()).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .as_ref(),
        zip
    );
    // A different master key cannot authenticate a valid capability, even with matching bytes.
    let other = restore(db.clone(), [0x76; 32]).await;
    let other_db = db.clone();
    let wrong = tokio::task::spawn_blocking(move || {
        Arc::new(
            crate::persistence::LambdaPersistence::with_cipher(
                other_db,
                StateCipher::with_key(&[0x77; 32]),
            )
            .unwrap(),
        )
    })
    .await
    .unwrap();
    *other.persistence.lock().unwrap() = Some(wrong);
    assert_eq!(other.handle(download).await.status(), 403);
    drop((restored, other, db));
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[test]
fn endpoint_rejects_credentials_and_non_origin_urls() {
    let handler = LambdaHandler::new();
    for invalid in [
        "ftp://localhost",
        "http://user:pass@localhost",
        "http://localhost/base",
        "http://localhost?secret=x",
        "http://localhost/#fragment",
        "http://localhost:0",
        "http://localhost:70000",
        "http://localhost:invalid",
        "/relative",
    ] {
        assert!(handler.set_layer_download_endpoint(invalid).is_err());
    }
    for valid in ["http://localhost:4566", "https://[::1]:14781/"] {
        handler.set_layer_download_endpoint(valid).unwrap();
    }
}

#[tokio::test]
async fn registration_preserves_custom_origin_on_control_plane_fallback_and_rejects_bad_origin_first(
) {
    let mut settings = crate::config::LambdaExecutionConfig::default()
        .resolve_with(&|_| None, std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
        .unwrap();
    // Force the existing control-plane-only fallback before runtime discovery or bind.
    settings.memory_budget_mb = 0;
    let registry = Arc::new(ServiceRegistry::new());
    let handler = register_with_execution_settings(
        &registry,
        "https://[::1]:14819/",
        LambdaConcurrencyConfig::default(),
        4,
        settings.clone(),
    )
    .await
    .unwrap();
    assert!(!handler.execution.configured());
    publish(&handler, OWNER, b"fallback");
    let mut req = request("/2018-10-31/layers/shared/versions/1");
    req.account_id = OWNER.into();
    req.region = REGION.into();
    let metadata = body(handler.handle(req).await).await;
    let uri: http::Uri = metadata["Content"]["Location"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(uri.scheme_str(), Some("https"));
    assert_eq!(uri.authority().unwrap().as_str(), "[::1]:14819");
    let registry = Arc::new(ServiceRegistry::new());
    assert!(register_with_execution_settings(
        &registry,
        "https://localhost/non-origin",
        LambdaConcurrencyConfig::default(),
        4,
        settings,
    )
    .await
    .is_none());
    assert!(registry
        .native_handler(&ServiceName::new("lambda"))
        .is_none());
    assert!(register_with_execution(&registry, "https://localhost:0")
        .await
        .is_none());
    assert!(registry
        .native_handler(&ServiceName::new("lambda"))
        .is_none());
}

#[tokio::test]
async fn maximum_short_layer_name_publishes_downloadable_content_and_longer_name_has_no_effect() {
    let handler = LambdaHandler::new();
    let name = "n".repeat(140);
    let zip = archive(b"maximum layer name");
    let mut publish = request(&format!("/2018-10-31/layers/{name}/versions"));
    publish.account_id = OWNER.into();
    publish.region = REGION.into();
    publish.method = Method::POST;
    publish.body = Bytes::from(
        json!({"Content":{"ZipFile":base64::engine::general_purpose::STANDARD.encode(&zip)}})
            .to_string(),
    );
    let response = handler.handle(publish.clone()).await;
    assert_eq!(response.status(), 201);
    let metadata: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let location: http::Uri = metadata["Content"]["Location"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let response = handler
        .handle(request(location.path_and_query().unwrap().as_str()))
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .as_ref(),
        zip
    );
    let too_long = format!("{name}n");
    publish.uri = format!("/2018-10-31/layers/{too_long}/versions")
        .parse()
        .unwrap();
    assert_eq!(handler.handle(publish).await.status(), 400);
    assert!(handler
        .layers
        .get_version(OWNER, REGION, &too_long, 1)
        .is_none());
}
