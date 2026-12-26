use super::*;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use registry_v2::{sha256, OCI_INDEX, OCI_MANIFEST};
use serde_json::json;

struct TestDb {
    root: std::path::PathBuf,
    database: Arc<StateDb>,
}
impl TestDb {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("ecr-state-{}", Uuid::new_v4()));
        StateDb::private_dir(&root).unwrap();
        let database = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        Self { root, database }
    }
    fn handler(&self, key: u8) -> Result<Arc<EcrHandler>, EcrStateError> {
        let persistence = Arc::new(Persistence::new(
            self.database.clone(),
            StateCipher::with_key(&[key; 32]),
        )?);
        let mut handler = EcrHandler::new();
        handler.registry_v2 = Arc::new(registry_v2::RegistryV2Handler::with_persistence(
            persistence.clone(),
            crate::EcrConfig::default(),
        ));
        persistence.restore(&handler)?;
        Ok(Arc::new(handler))
    }
    fn sql(&self, sql: &str) {
        self.database
            .connection()
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }
    /// Flip every byte of every blob file while keeping lengths, so restore still admits them.
    fn corrupt_blob_files(&self) {
        let blobs = self.root.join("state.sqlite3.ecr-blobs-v1/blobs");
        for scope in std::fs::read_dir(blobs).unwrap() {
            for file in std::fs::read_dir(scope.unwrap().path()).unwrap() {
                let path = file.unwrap().path();
                let flipped: Vec<u8> = std::fs::read(&path).unwrap().iter().map(|b| !b).collect();
                std::fs::write(path, flipped).unwrap();
            }
        }
    }
    fn count(&self) -> i64 {
        self.database
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM ecr_records", [], |row| row.get(0))
            .unwrap()
    }
}
impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn legacy_repository_metadata_restores_and_v2_cannot_be_silently_downgraded() {
    let db = TestDb::new();
    let cipher = StateCipher::with_key(&[27; 32]);
    let persistence =
        Persistence::new(db.database.clone(), StateCipher::with_key(&[27; 32])).unwrap();
    let metadata = json!({"name":"legacy","created_at":1.0,"image_tag_mutability":"MUTABLE","scan_on_push":false,"encryption_type":"AES256","kms_key":null});
    let legacy = cipher
        .seal(
            &[
                "ecr",
                "111111111111",
                "us-east-1",
                "legacy",
                "repository",
                "",
            ],
            metadata.to_string().as_bytes(),
        )
        .unwrap();
    db.database.connection().unwrap().execute(
        "INSERT INTO ecr_records(account,region,repository,kind,id,version,payload) VALUES ('111111111111','us-east-1','legacy','repository','',1,?1)", [legacy],
    ).unwrap();
    let restored = db.handler(27).unwrap();
    assert!(restored
        .repos
        .get("111111111111:us-east-1:legacy")
        .unwrap()
        .policy
        .is_none());
    let key = registry_v2::RepoKey {
        account: "111111111111".into(),
        region: "us-east-1".into(),
        name: "legacy".into(),
    };
    persistence
        .update_repository(&key, metadata.to_string().as_bytes())
        .unwrap();
    let version: u32 = db
        .database
        .connection()
        .unwrap()
        .query_row(
            "SELECT version FROM ecr_records WHERE kind='repository'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(version, 2);
    assert!(db.handler(27).is_ok());
    // Version is part of the authenticated envelope, not just a mutable SQLite marker.
    db.sql("UPDATE ecr_records SET version=1 WHERE kind='repository'");
    assert!(db.handler(27).is_err());
}
fn request(method: Method, path: &str, body: Bytes) -> ServiceRequest {
    ServiceRequest {
        method,
        uri: path.parse().unwrap(),
        headers: HeaderMap::new(),
        body,
        account_id: "111111111111".into(),
        region: "us-east-1".into(),
        request_id: "ecr-state-test".into(),
    }
}
async fn control(handler: &EcrHandler, operation: &str, body: Value) -> (StatusCode, Value) {
    let mut request = request(Method::POST, "/", Bytes::from(body.to_string()));
    request.headers.insert(
        "x-amz-target",
        HeaderValue::from_str(&format!("{TARGET_PREFIX}.{operation}")).unwrap(),
    );
    request.headers.insert(
        "x-locallycloud-verified-ecr-sigv4",
        HeaderValue::from_static("1"),
    );
    request.headers.insert(
        http::header::HOST,
        HeaderValue::from_static("127.0.0.1:4566"),
    );
    let response = handler.handle(request).await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}
async fn token(handler: &EcrHandler) -> String {
    let (status, body) = control(handler, "GetAuthorizationToken", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    format!(
        "Basic {}",
        body["authorizationData"][0]["authorizationToken"]
            .as_str()
            .unwrap()
    )
}
async fn registry(
    handler: &EcrHandler,
    authorization: &str,
    method: Method,
    path: &str,
    body: &[u8],
    media: Option<&str>,
) -> Response {
    let mut request = request(method, path, Bytes::copy_from_slice(body));
    request.headers.insert(
        http::header::HOST,
        HeaderValue::from_static("111111111111.dkr.ecr.us-east-1.amazonaws.com"),
    );
    request.headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(authorization).unwrap(),
    );
    if let Some(media) = media {
        request.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_str(media).unwrap(),
        );
    }
    handler.handle(request).await
}
async fn start(handler: &EcrHandler, token: &str) -> String {
    let response = registry(
        handler,
        token,
        Method::POST,
        "/v2/team/app/blobs/uploads/",
        b"",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    response.headers()[http::header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned()
}
async fn blob(handler: &EcrHandler, token: &str, body: &[u8]) -> String {
    let upload = start(handler, token).await;
    let digest = sha256(body);
    let response = registry(
        handler,
        token,
        Method::PUT,
        &format!("{upload}?digest={digest}"),
        body,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    digest
}
fn manifest(config: &str, config_size: usize, layer: &str, layer_size: usize) -> String {
    json!({"schemaVersion":2,"mediaType":OCI_MANIFEST,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":config,"size":config_size},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":layer,"size":layer_size}]}).to_string()
}

#[tokio::test]
async fn describe_images_groups_tags_and_pages_digests_with_scoped_tokens() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let repo = json!({"repositoryName":"team/app"});
    assert_eq!(
        control(&handler, "CreateRepository", repo.clone()).await.0,
        StatusCode::OK
    );
    let auth = token(&handler).await;
    let config = blob(&handler, &auth, b"{}").await;
    let layer = blob(&handler, &auth, b"layer").await;
    let tagged = manifest(&config, 2, &layer, 5);
    let mut untagged: Value = serde_json::from_str(&tagged).unwrap();
    untagged["annotations"] = json!({"example":"second image"});
    let untagged = untagged.to_string();
    let untagged_digest = sha256(untagged.as_bytes());
    for (reference, body) in [
        ("latest", tagged.as_str()),
        ("stable", tagged.as_str()),
        (&untagged_digest, &untagged),
    ] {
        assert_eq!(
            registry(
                &handler,
                &auth,
                Method::PUT,
                &format!("/v2/team/app/manifests/{reference}"),
                body.as_bytes(),
                Some(OCI_MANIFEST)
            )
            .await
            .status(),
            StatusCode::CREATED
        );
    }
    let (_, flagged) = control(
        &handler,
        "DescribeImages",
        json!({"repositoryName":"team/app","filter":{"tagStatus":"TAGGED"}}),
    )
    .await;
    assert_eq!(flagged["imageDetails"].as_array().unwrap().len(), 1);
    assert_eq!(
        flagged["imageDetails"][0]["imageTags"],
        json!(["latest", "stable"])
    );
    let (_, first) = control(
        &handler,
        "DescribeImages",
        json!({"repositoryName":"team/app","maxResults":1}),
    )
    .await;
    let cursor = &first["nextToken"];
    assert!(cursor.is_string());
    let (_, second) = control(
        &handler,
        "DescribeImages",
        json!({"repositoryName":"team/app","nextToken":cursor,"maxResults":1}),
    )
    .await;
    assert!(second.get("nextToken").is_none());
    let first_digest = first["imageDetails"][0]["imageDigest"].as_str().unwrap();
    let second_digest = second["imageDetails"][0]["imageDigest"].as_str().unwrap();
    assert!(first_digest < second_digest);
    assert!([first_digest, second_digest].contains(&untagged_digest.as_str()));
    assert_eq!(control(&handler, "DescribeImages",
        json!({"repositoryName":"team/app","nextToken":cursor,"filter":{"tagStatus":"UNTAGGED"}})).await.0,
        StatusCode::BAD_REQUEST);
    let legacy = StateCipher::with_key(&[7; 32])
        .seal(
            &[
                "ecr",
                "111111111111",
                "us-east-1",
                "team/app",
                "manifest",
                &untagged_digest,
            ],
            untagged.as_bytes(),
        )
        .unwrap();
    db.database
        .connection()
        .unwrap()
        .execute(
            "UPDATE ecr_records SET version=1,payload=?1 WHERE kind='manifest' AND id=?2",
            rusqlite::params![legacy, untagged_digest],
        )
        .unwrap();
    drop(handler);
    let handler = db.handler(7).unwrap();
    let (status, restored) = control(
        &handler,
        "DescribeImages",
        json!({"repositoryName":"team/app","filter":{"tagStatus":"UNTAGGED"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(restored["imageDetails"][0]["imageDigest"], untagged_digest);
    assert!(restored["imageDetails"][0].get("imagePushedAt").is_none());
}

#[tokio::test]
async fn committed_images_restore_lazily_scoped_and_delete_durably() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    assert_eq!(
        control(
            &handler,
            "CreateRepository",
            json!({"repositoryName":"team/app","imageTagMutability":"IMMUTABLE"})
        )
        .await
        .0,
        StatusCode::OK
    );
    let auth = token(&handler).await;
    let config = b"{}";
    let layer = b"bounded saved layer content";
    let config_digest = blob(&handler, &auth, config).await;
    let layer_digest = blob(&handler, &auth, layer).await;
    let body = manifest(&config_digest, config.len(), &layer_digest, layer.len());
    assert_eq!(
        registry(
            &handler,
            &auth,
            Method::PUT,
            "/v2/team/app/manifests/latest",
            body.as_bytes(),
            Some(OCI_MANIFEST)
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let tagged = json!({"repositoryName":"team/app","imageIds":[{"imageTag":"latest"}]});
    let (status, details) = control(&handler, "DescribeImages", tagged.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let detail = &details["imageDetails"][0];
    assert_eq!(
        detail["imageDigest"],
        crate::registry_v2::sha256(body.as_bytes())
    );
    assert_eq!(detail["imageTags"], json!(["latest"]));
    assert_eq!(detail["imageSizeInBytes"], layer.len());
    assert_eq!(detail["imageManifestMediaType"], OCI_MANIFEST);
    assert!(detail["imagePushedAt"]
        .as_f64()
        .is_some_and(|timestamp| timestamp > 0.0));
    let (status, error) = control(
        &handler,
        "DescribeImages",
        json!({"repositoryName":"team/app","imageIds":[{"imageTag":"missing"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(error["__type"]
        .as_str()
        .unwrap()
        .ends_with("ImageNotFoundException"));
    let unfinished = start(&handler, &auth).await;
    assert_eq!(
        control(
            &handler,
            "DeleteRepository",
            json!({"repositoryName":"team/app"})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let count = db.count();
    drop(handler);
    assert!(db.handler(8).is_err());
    let handler = db.handler(7).unwrap();
    let (status, restored) = control(&handler, "DescribeImages", tagged).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(restored, details);
    assert_eq!(
        registry(
            &handler,
            &auth,
            Method::GET,
            "/v2/team/app/manifests/latest",
            b"",
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let auth = token(&handler).await;
    assert_eq!(
        registry(
            &handler,
            &auth,
            Method::PUT,
            &format!("{unfinished}?digest={layer_digest}"),
            layer,
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    let response = registry(
        &handler,
        &auth,
        Method::GET,
        "/v2/team/app/manifests/latest",
        b"",
        None,
    )
    .await;
    assert_eq!(
        axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap(),
        body.as_bytes()
    );
    assert_eq!(
        registry(
            &handler,
            &auth,
            Method::PUT,
            "/v2/team/app/manifests/latest",
            body.as_bytes(),
            Some(OCI_MANIFEST)
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    let (actual_config, layers) = handler
        .image_blobs_async("111111111111", "us-east-1", "team/app", "latest")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(actual_config, config.as_slice());
    assert_eq!(layers, vec![(Bytes::copy_from_slice(layer), false)]);
    assert!(handler
        .image_blobs_async("222222222222", "us-east-1", "team/app", "latest")
        .await
        .unwrap()
        .is_none());
    assert!(handler
        .image_blobs_async("111111111111", "us-west-2", "team/app", "latest")
        .await
        .unwrap()
        .is_none());
    assert_eq!(db.count(), count);
    // Blob payload corruption is not eagerly read on restart; use fails closed.
    db.corrupt_blob_files();
    drop(handler);
    let handler = db.handler(7).unwrap();
    assert!(handler
        .image_blobs_async("111111111111", "us-east-1", "team/app", "latest")
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        control(
            &handler,
            "DeleteRepository",
            json!({"repositoryName":"team/app","force":true})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(db.count(), 0);
    drop(handler);
    let handler = db.handler(7).unwrap();
    assert_eq!(
        control(
            &handler,
            "DescribeRepositories",
            json!({"repositoryNames":["team/app"]})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        control(
            &handler,
            "CreateRepository",
            json!({"repositoryName":"team/app"})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(handler
        .image_blobs_async("111111111111", "us-east-1", "team/app", "latest")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn failed_durable_mutations_preserve_uploads_tags_and_repositories() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    db.sql("CREATE TRIGGER fail_repo BEFORE INSERT ON ecr_records WHEN NEW.kind='repository' BEGIN SELECT RAISE(ABORT,'injected repository failure'); END;");
    assert_eq!(
        control(
            &handler,
            "CreateRepository",
            json!({"repositoryName":"team/app"})
        )
        .await
        .0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(db.count(), 0);
    assert_eq!(
        control(
            &handler,
            "DescribeRepositories",
            json!({"repositoryNames":["team/app"]})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    db.sql("DROP TRIGGER fail_repo;");
    assert_eq!(
        control(
            &handler,
            "CreateRepository",
            json!({"repositoryName":"team/app"})
        )
        .await
        .0,
        StatusCode::OK
    );
    let auth = token(&handler).await;
    let upload = start(&handler, &auth).await;
    let layer = b"layer";
    let digest = sha256(layer);
    db.sql("CREATE TRIGGER fail_index BEFORE INSERT ON ecr_records WHEN NEW.kind='blob-index' BEGIN SELECT RAISE(ABORT,'injected index failure'); END;");
    assert_eq!(
        registry(
            &handler,
            &auth,
            Method::PUT,
            &format!("{upload}?digest={digest}"),
            layer,
            None
        )
        .await
        .status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(db.count(), 1);
    assert_eq!(
        registry(
            &handler,
            &auth,
            Method::GET,
            &format!("/v2/team/app/blobs/{digest}"),
            b"",
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    db.sql("DROP TRIGGER fail_index;");
    assert_eq!(
        registry(
            &handler,
            &auth,
            Method::PUT,
            &format!("{upload}?digest={digest}"),
            layer,
            None
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let config = blob(&handler, &auth, b"{}").await;
    let body = manifest(&config, 2, &digest, layer.len());
    let before = db.count();
    db.sql("CREATE TRIGGER fail_tag BEFORE INSERT ON ecr_records WHEN NEW.kind='tag' BEGIN SELECT RAISE(ABORT,'injected tag failure'); END;");
    assert_eq!(
        registry(
            &handler,
            &auth,
            Method::PUT,
            "/v2/team/app/manifests/latest",
            body.as_bytes(),
            Some(OCI_MANIFEST)
        )
        .await
        .status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(db.count(), before);
    assert_eq!(
        registry(
            &handler,
            &auth,
            Method::GET,
            "/v2/team/app/manifests/latest",
            b"",
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    db.sql("DROP TRIGGER fail_tag;");
    assert_eq!(
        registry(
            &handler,
            &auth,
            Method::PUT,
            "/v2/team/app/manifests/latest",
            body.as_bytes(),
            Some(OCI_MANIFEST)
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let before = db.count();
    db.sql("CREATE TRIGGER fail_delete BEFORE DELETE ON ecr_records WHEN OLD.kind='blob-index' BEGIN SELECT RAISE(ABORT,'injected deletion failure'); END;");
    assert_eq!(
        control(
            &handler,
            "DeleteRepository",
            json!({"repositoryName":"team/app","force":true})
        )
        .await
        .0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(db.count(), before);
    assert!(handler
        .image_blobs_async("111111111111", "us-east-1", "team/app", "latest")
        .await
        .unwrap()
        .is_some());
    drop(handler);
    let handler = db.handler(7).unwrap();
    assert!(handler
        .image_blobs_async("111111111111", "us-east-1", "team/app", "latest")
        .await
        .unwrap()
        .is_some());
    db.sql("DROP TRIGGER fail_delete;");
    assert_eq!(
        control(
            &handler,
            "DeleteRepository",
            json!({"repositoryName":"team/app","force":true})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(db.count(), 0);
}

async fn fetch_blob(handler: &EcrHandler, token: &str, digest: &str) -> (Option<u64>, Vec<u8>) {
    let response = registry(
        handler,
        token,
        Method::GET,
        &format!("/v2/team/app/blobs/{digest}"),
        b"",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let length = response
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse().ok());
    let body = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (length, body.to_vec())
}

#[tokio::test]
async fn multi_part_blobs_stream_from_files_and_legacy_rows_stay_readable() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    assert_eq!(
        control(
            &handler,
            "CreateRepository",
            json!({"repositoryName":"team/app"})
        )
        .await
        .0,
        StatusCode::OK
    );
    let auth = token(&handler).await;
    let chunk = crate::blob_store::CHUNK;
    let parts: [Vec<u8>; 3] = [
        (0..chunk + 5).map(|i| (i % 251) as u8).collect(),
        vec![3; chunk],
        b"tail".to_vec(),
    ];
    let content = parts.concat();
    let digest = sha256(&content);
    let upload = start(&handler, &auth).await;
    let mut uploaded = 0;
    for part in &parts {
        let response = registry(&handler, &auth, Method::PATCH, &upload, part, None).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        uploaded += part.len();
        assert_eq!(
            response.headers()[http::header::RANGE],
            format!("0-{}", uploaded - 1).as_str()
        );
    }
    let completed = registry(
        &handler,
        &auth,
        Method::PUT,
        &format!("{upload}?digest={digest}"),
        b"",
        None,
    )
    .await;
    assert_eq!(completed.status(), StatusCode::CREATED);
    assert_eq!(
        fetch_blob(&handler, &auth, &digest).await,
        (Some(content.len() as u64), content.clone())
    );
    // Blob content never enters SQLite; only the index row does.
    assert_eq!(
        db.database
            .connection()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM ecr_records WHERE kind='blob'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );

    let legacy = b"legacy single-row blob";
    let legacy_digest = sha256(legacy);
    let cipher = StateCipher::with_key(&[7; 32]);
    let scope = ["ecr", "111111111111", "us-east-1", "team/app"];
    let seal = |kind: &str, value: &[u8]| {
        let context: Vec<&str> = scope
            .iter()
            .copied()
            .chain([kind, legacy_digest.as_str()])
            .collect();
        cipher.seal(&context, value).unwrap()
    };
    let connection = db.database.connection().unwrap();
    for (kind, payload) in [
        ("blob", seal("blob", legacy)),
        (
            "blob-index",
            seal("blob-index", legacy.len().to_string().as_bytes()),
        ),
    ] {
        connection
            .execute(
                "INSERT INTO ecr_records(account,region,repository,kind,id,version,payload) VALUES ('111111111111','us-east-1','team/app',?1,?2,1,?3)",
                rusqlite::params![kind, legacy_digest, payload],
            )
            .unwrap();
    }
    let stray = db.root.join("state.sqlite3.ecr-blobs-v1/blobs/stray-scope");
    std::fs::create_dir_all(&stray).unwrap();
    std::fs::write(stray.join("stray"), b"orphan").unwrap();

    drop(handler);
    let handler = db.handler(7).unwrap();
    assert!(!stray.exists());
    let auth = token(&handler).await;
    assert_eq!(
        fetch_blob(&handler, &auth, &digest).await,
        (Some(content.len() as u64), content)
    );
    assert_eq!(
        fetch_blob(&handler, &auth, &legacy_digest).await,
        (Some(legacy.len() as u64), legacy.to_vec())
    );
    assert_eq!(
        control(
            &handler,
            "DeleteRepository",
            json!({"repositoryName":"team/app","force":true})
        )
        .await
        .0,
        StatusCode::OK
    );
    let blobs = db.root.join("state.sqlite3.ecr-blobs-v1/blobs");
    assert_eq!(std::fs::read_dir(blobs).unwrap().count(), 0);
}

#[tokio::test]
async fn image_api_resolves_references_and_streams_verified_blobs() {
    use locallycloud_core::integration::ecr::{
        EcrImageApi, EcrImageError, EcrImagePullRequest, EcrImageReference,
    };
    use std::io::Read;
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    control(
        &handler,
        "CreateRepository",
        json!({"repositoryName":"team/app"}),
    )
    .await;
    let auth = token(&handler).await;
    let config = br#"{"architecture":"arm64","os":"linux"}"#;
    // Spans several 1 MiB frames so reads cross frame boundaries.
    let layer: Vec<u8> = (0..2_500_000u32).map(|index| (index % 251) as u8).collect();
    let config_digest = blob(&handler, &auth, config).await;
    let layer_digest = blob(&handler, &auth, &layer).await;
    let body = manifest(&config_digest, config.len(), &layer_digest, layer.len());
    let pushed = registry(
        &handler,
        &auth,
        Method::PUT,
        "/v2/team/app/manifests/v1",
        body.as_bytes(),
        Some(OCI_MANIFEST),
    )
    .await;
    assert_eq!(pushed.status(), StatusCode::CREATED);
    let pull = |repository: &str, reference: EcrImageReference| EcrImagePullRequest {
        caller: request(Method::POST, "/", Bytes::new()),
        repository: repository.into(),
        reference,
    };
    let by_tag = handler
        .resolve_image(pull("team/app", EcrImageReference::Tag("v1".into())))
        .await
        .unwrap();
    assert_eq!(by_tag.manifest_digest, sha256(body.as_bytes()));
    assert_eq!(by_tag.config, config.as_slice());
    assert_eq!(by_tag.layers.len(), 1);
    assert_eq!(by_tag.layers[0].digest, layer_digest);
    assert_eq!(
        by_tag.layers[0].media_type,
        "application/vnd.oci.image.layer.v1.tar"
    );
    assert_eq!(by_tag.layers[0].size, layer.len() as u64);
    let by_digest = handler
        .resolve_image(pull(
            "team/app",
            EcrImageReference::Digest(by_tag.manifest_digest.clone()),
        ))
        .await
        .unwrap();
    assert_eq!(by_digest.manifest_digest, by_tag.manifest_digest);
    for (repository, reference, expected) in [
        (
            "team/app",
            EcrImageReference::Tag("missing".into()),
            EcrImageError::ImageNotFound,
        ),
        (
            "team/other",
            EcrImageReference::Tag("v1".into()),
            EcrImageError::RepositoryNotFound,
        ),
        (
            "../app",
            EcrImageReference::Tag("v1".into()),
            EcrImageError::RepositoryNotFound,
        ),
    ] {
        let error = handler
            .resolve_image(pull(repository, reference))
            .await
            .unwrap_err();
        assert_eq!(error, expected, "{repository}");
    }
    let mut other_account = pull("team/app", EcrImageReference::Tag("v1".into()));
    other_account.caller.account_id = "222222222222".into();
    assert_eq!(
        handler.resolve_image(other_account).await.unwrap_err(),
        EcrImageError::RepositoryNotFound
    );

    let mut content = Vec::new();
    handler
        .open_blob("111111111111", "us-east-1", "team/app", &layer_digest)
        .unwrap()
        .read_to_end(&mut content)
        .unwrap();
    assert_eq!(content, layer);
    assert!(matches!(
        handler.open_blob("111111111111", "us-east-1", "team/app", &sha256(b"absent")),
        Err(EcrImageError::ImageNotFound)
    ));

    db.corrupt_blob_files();
    let mut corrupted = Vec::new();
    assert!(handler
        .open_blob("111111111111", "us-east-1", "team/app", &layer_digest)
        .unwrap()
        .read_to_end(&mut corrupted)
        .is_err());
    assert_eq!(
        handler
            .resolve_image(pull("team/app", EcrImageReference::Tag("v1".into())))
            .await
            .unwrap_err(),
        EcrImageError::Unavailable
    );
}

// https://docs.docker.com/build/metadata/attestations/attestation-storage/
#[tokio::test]
async fn oci_index_restores_with_attestation_and_selects_the_native_image() {
    let db = TestDb::new();
    let handler = db.handler(31).unwrap();
    let (status, _) = control(
        &handler,
        "CreateRepository",
        json!({"repositoryName":"team/app"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let auth = token(&handler).await;
    let config = b"{}";
    let image_layer = b"native image";
    let config_digest = blob(&handler, &auth, config).await;
    let layer_digest = blob(&handler, &auth, image_layer).await;
    let attestation = b"{}";
    let attestation_digest = blob(&handler, &auth, attestation).await;
    let image = manifest(
        &config_digest,
        config.len(),
        &layer_digest,
        image_layer.len(),
    );
    let attest = json!({"schemaVersion":2,"mediaType":OCI_MANIFEST,
        "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":config_digest,"size":config.len()},
        "layers":[{"mediaType":"application/vnd.in-toto+json","digest":attestation_digest,"size":attestation.len()}]}).to_string();
    let image_digest = sha256(image.as_bytes());
    let attest_digest = sha256(attest.as_bytes());
    let architecture = locallycloud_core::integration::ecr::linux_oci_architecture().unwrap();
    let index = json!({"schemaVersion":2,"mediaType":OCI_INDEX,"manifests":[
        {"mediaType":OCI_MANIFEST,"digest":attest_digest,"size":attest.len(),
         "platform":{"os":"unknown","architecture":"unknown"},
         "annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":image_digest}},
        {"mediaType":OCI_MANIFEST,"digest":image_digest,"size":image.len(),
         "platform":{"os":"linux","architecture":architecture}}
    ]});
    let path = "/v2/team/app/manifests/latest";
    let attempted = registry(
        &handler,
        &auth,
        Method::PUT,
        path,
        index.to_string().as_bytes(),
        Some(OCI_INDEX),
    )
    .await;
    assert_eq!(attempted.status(), StatusCode::BAD_REQUEST);
    for (digest, leaf) in [(&image_digest, &image), (&attest_digest, &attest)] {
        let response = registry(
            &handler,
            &auth,
            Method::PUT,
            &format!("/v2/team/app/manifests/{digest}"),
            leaf.as_bytes(),
            Some(OCI_MANIFEST),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }
    let mut wrong_size = index.clone();
    wrong_size["manifests"][1]["size"] = json!(image.len() + 1);
    let invalid = registry(
        &handler,
        &auth,
        Method::PUT,
        path,
        wrong_size.to_string().as_bytes(),
        Some(OCI_INDEX),
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    let accepted = registry(
        &handler,
        &auth,
        Method::PUT,
        path,
        index.to_string().as_bytes(),
        Some(OCI_INDEX),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::CREATED);
    drop(handler);

    let restored = db.handler(31).unwrap();
    let auth = token(&restored).await;
    let response = registry(&restored, &auth, Method::GET, path, b"", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[http::header::CONTENT_TYPE], OCI_INDEX);
    let raw = axum::body::to_bytes(response.into_body(), registry_v2::MAX_MANIFEST)
        .await
        .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap(), index);
    let (_, images) = control(
        &restored,
        "DescribeImages",
        json!({"repositoryName":"team/app","imageIds":[{"imageTag":"latest"}]}),
    )
    .await;
    assert_eq!(
        images["imageDetails"][0]["imageSizeInBytes"],
        image_layer.len()
    );
    assert_eq!(images["imageDetails"][0]["imageDigest"], sha256(&raw));
    let (runtime_config, layers) = restored
        .image_blobs("111111111111", "us-east-1", "team/app", "latest")
        .unwrap();
    assert_eq!(runtime_config.as_ref(), config);
    assert_eq!(layers, [(Bytes::from_static(image_layer), false)]);
    let (_, deletion) = control(
        &restored,
        "BatchDeleteImage",
        json!({"repositoryName":"team/app","imageIds":[{"imageDigest":image_digest}]}),
    )
    .await;
    assert_eq!(
        deletion["failures"][0]["failureCode"],
        "ImageReferencedByManifestList"
    );
}

#[tokio::test]
async fn batch_image_deletion_preserves_other_tags_and_rolls_back_failed_storage() {
    // https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_BatchDeleteImage.html
    let db = TestDb::new();
    let handler = db.handler(19).unwrap();
    assert_eq!(
        control(
            &handler,
            "CreateRepository",
            json!({"repositoryName":"team/app"})
        )
        .await
        .0,
        StatusCode::OK
    );
    let auth = token(&handler).await;
    let config = blob(&handler, &auth, b"{}").await;
    let layer = blob(&handler, &auth, b"shared layer").await;
    let body = manifest(&config, 2, &layer, b"shared layer".len());
    let digest = sha256(body.as_bytes());
    for tag in ["latest", "stable"] {
        assert_eq!(
            registry(
                &handler,
                &auth,
                Method::PUT,
                &format!("/v2/team/app/manifests/{tag}"),
                body.as_bytes(),
                Some(OCI_MANIFEST)
            )
            .await
            .status(),
            StatusCode::CREATED
        );
    }
    let (status, result) = control(&handler, "BatchDeleteImage", json!({"repositoryName":"team/app","imageIds":[{"imageTag":"latest"},{"imageTag":"missing"}]})).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(
        result["imageIds"],
        json!([{"imageTag":"latest","imageDigest":digest}])
    );
    assert_eq!(result["failures"][0]["failureCode"], "ImageNotFound");
    drop(handler);
    let handler = db.handler(19).unwrap();
    let (_, list) = control(&handler, "ListImages", json!({"repositoryName":"team/app"})).await;
    assert_eq!(
        list["imageIds"],
        json!([{"imageTag":"stable","imageDigest":digest}])
    );
    let (status, _) = control(
        &handler,
        "BatchDeleteImage",
        json!({"repositoryName":"team/app","imageIds":[{"imageTag":"stable"},{}]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, mismatch) = control(&handler, "BatchDeleteImage", json!({"repositoryName":"team/app","imageIds":[{"imageTag":"stable","imageDigest":format!("sha256:{}", "0".repeat(64))}]})).await;
    assert_eq!(
        mismatch["failures"][0]["failureCode"],
        "ImageTagDoesNotMatchDigest"
    );
    assert_eq!(mismatch["imageIds"], json!([]));
    db.sql("CREATE TRIGGER reject_image_delete BEFORE DELETE ON ecr_records WHEN OLD.kind='manifest' BEGIN SELECT RAISE(ABORT,'injected'); END;");
    let request = json!({"repositoryName":"team/app","imageIds":[{"imageDigest":digest}]});
    let (status, _) = control(&handler, "BatchDeleteImage", request.clone()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let (_, list) = control(&handler, "ListImages", json!({"repositoryName":"team/app"})).await;
    assert_eq!(
        list["imageIds"],
        json!([{"imageTag":"stable","imageDigest":digest}])
    );
    drop(handler);
    let handler = db.handler(19).unwrap();
    let (_, list) = control(&handler, "ListImages", json!({"repositoryName":"team/app"})).await;
    assert_eq!(
        list["imageIds"],
        json!([{"imageTag":"stable","imageDigest":digest}])
    );
    db.sql("DROP TRIGGER reject_image_delete;");
    assert_eq!(
        control(&handler, "BatchDeleteImage", request).await.0,
        StatusCode::OK
    );
    drop(handler);
    let handler = db.handler(19).unwrap();
    let (_, list) = control(&handler, "ListImages", json!({"repositoryName":"team/app"})).await;
    assert_eq!(list["imageIds"], json!([]));
    assert_eq!(
        registry(
            &handler,
            &token(&handler).await,
            Method::GET,
            &format!("/v2/team/app/blobs/{layer}"),
            b"",
            None
        )
        .await
        .status(),
        StatusCode::OK
    );
}
