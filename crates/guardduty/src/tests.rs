use super::*;
use axum::body::to_bytes;
use locallycloud_core::integration::authorization::AuthorizationError;

const ACCOUNT: &str = "123456789012";
const OTHER: &str = "999999999999";
const REGION: &str = "us-east-1";
const WEST: &str = "us-west-2";

struct Fixture {
    db: Arc<StateDb>,
    directory: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let directory =
            std::env::temp_dir().join(format!("locallycloud-guardduty-{}", Uuid::new_v4()));
        let db = Arc::new(StateDb::open(directory.join("state.sqlite3")).unwrap());
        Self { db, directory }
    }

    fn handler(&self, registry: &Arc<ServiceRegistry>) -> Handler {
        Handler {
            store: Arc::new(Store::new(self.db.clone(), StateCipher::with_key(&[25; 32])).unwrap()),
            registry: Arc::downgrade(registry),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn request(method: Method, path: &str, body: Value) -> ServiceRequest {
    ServiceRequest {
        method,
        uri: path.parse().unwrap(),
        headers: Default::default(),
        body: if body.is_null() {
            Default::default()
        } else {
            body.to_string().into()
        },
        region: REGION.into(),
        account_id: ACCOUNT.into(),
        request_id: "guardduty-test".into(),
    }
}

async fn read(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), BODY_LIMIT).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// https://docs.aws.amazon.com/guardduty/latest/APIReference/API_CreateDetector.html
// https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListDetectors.html
// https://docs.aws.amazon.com/guardduty/latest/APIReference/API_UpdateDetector.html
#[tokio::test]
async fn detector_lifecycle_survives_reopen_and_respects_scope() {
    let fixture = Fixture::new();
    let registry = ServiceRegistry::with_known_services();
    let handler = fixture.handler(&registry);
    let list = request(Method::GET, "/detector?maxResults=1", Value::Null);
    assert_eq!(
        read(handler.handle(list.clone()).await).await,
        json!({"detectorIds": []})
    );
    let create = request(
        Method::POST,
        "/detector",
        json!({
            "enable": true,
            "clientToken": "stable",
            "tags": {"team": "support"},
        }),
    );
    let creation = handler.handle(create.clone()).await;
    assert_eq!(creation.status(), 200);
    let id = read(creation).await["detectorId"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("/detector/{id}");
    assert_eq!(
        read(handler.handle(create).await).await,
        json!({"detectorId": id})
    );
    let conflict = handler
        .handle(request(Method::POST, "/detector", json!({"enable": false})))
        .await;
    assert_eq!(conflict.status(), 400);
    assert_eq!(
        conflict.headers()["x-amzn-errortype"],
        "BadRequestException"
    );

    let unsupported = handler
        .handle(request(
            Method::POST,
            &path,
            json!({
                "enable": false, "features": [{"name": "RUNTIME_MONITORING", "status": "ENABLED"}],
            }),
        ))
        .await;
    assert_eq!(unsupported.status(), 501);
    let get = request(Method::GET, &path, Value::Null);
    let before = read(handler.handle(get.clone()).await).await;
    assert_eq!(before["status"], "ENABLED");
    assert_eq!(before["findingPublishingFrequency"], "SIX_HOURS");
    assert_eq!(before["tags"], json!({"team": "support"}));
    assert_eq!(
        before["serviceRole"],
        format!("arn:aws:iam::{ACCOUNT}:{SERVICE_ROLE}")
    );
    let creation_time =
        OffsetDateTime::parse(before["createdAt"].as_str().unwrap(), &Rfc3339).unwrap();
    let unchanged = handler
        .handle(request(Method::POST, &path, json!({})))
        .await;
    assert_eq!(unchanged.status(), 200);
    assert_eq!(read(handler.handle(get.clone()).await).await, before);

    let updated = handler
        .handle(request(
            Method::POST,
            &path,
            json!({
                "enable": false, "findingPublishingFrequency": "FIFTEEN_MINUTES",
            }),
        ))
        .await;
    assert_eq!(updated.status(), 200);
    assert!(to_bytes(updated.into_body(), BODY_LIMIT)
        .await
        .unwrap()
        .is_empty());
    drop(handler);
    let handler = fixture.handler(&registry);

    assert_eq!(
        read(handler.handle(list.clone()).await).await,
        json!({"detectorIds": [id]})
    );
    assert_eq!(
        handler.resource_regions(ACCOUNT).await.unwrap(),
        vec![REGION]
    );
    assert!(handler.resource_regions(OTHER).await.unwrap().is_empty());
    for (account, region) in [(OTHER, REGION), (ACCOUNT, WEST)] {
        let mut other_get = get.clone();
        other_get.account_id = account.to_owned();
        other_get.region = region.to_owned();
        let missing = handler.handle(other_get).await;
        assert_eq!(missing.status(), 400);
        assert_eq!(missing.headers()["x-amzn-errortype"], "BadRequestException");
        assert_eq!(read(missing).await["type"], "InvalidInputException");
        let mut other_list = list.clone();
        other_list.account_id = account.to_owned();
        other_list.region = region.to_owned();
        assert_eq!(
            read(handler.handle(other_list).await).await,
            json!({"detectorIds": []})
        );
    }
    let detector = read(handler.handle(get).await).await;
    assert_eq!(detector["status"], "DISABLED");
    assert_eq!(detector["findingPublishingFrequency"], "FIFTEEN_MINUTES");
    assert_eq!(detector["tags"], before["tags"]);
    assert_eq!(detector["createdAt"], before["createdAt"]);
    assert!(
        OffsetDateTime::parse(detector["updatedAt"].as_str().unwrap(), &Rfc3339).unwrap()
            >= creation_time
    );

    let deleted = handler
        .handle(request(Method::DELETE, &path, Value::Null))
        .await;
    assert_eq!(deleted.status(), 200);
    assert_eq!(
        read(handler.handle(list).await).await,
        json!({"detectorIds": []})
    );
    assert!(handler.resource_regions(ACCOUNT).await.unwrap().is_empty());
}

#[tokio::test]
async fn concurrent_create_preserves_single_detector_and_invalid_input_cannot_write() {
    let fixture = Fixture::new();
    let registry = ServiceRegistry::with_known_services();
    let handler = fixture.handler(&registry);
    for invalid in [
        json!({}),
        json!({"enable": "false"}),
        json!({"enable": false, "findingPublishingFrequency": "THIRTY_MINUTES"}),
        json!({"enable": false, "clientToken": "a".repeat(CLIENT_TOKEN_LIMIT + 1)}),
    ] {
        assert_eq!(
            handler
                .handle(request(Method::POST, "/detector", invalid))
                .await
                .status(),
            400
        );
    }
    for invalid in [
        "maxResults=0",
        "maxResults=51",
        "nextToken=invalid",
        "maxResults=1&maxResults=2",
    ] {
        let path = format!("/detector?{invalid}");
        assert_eq!(
            handler
                .handle(request(Method::GET, &path, Value::Null))
                .await
                .status(),
            400
        );
    }
    let first = request(Method::POST, "/detector", json!({"enable": true}));
    let second = request(Method::POST, "/detector", json!({"enable": false}));
    let (first, second) = tokio::join!(handler.handle(first), handler.handle(second));
    let mut statuses = [first.status().as_u16(), second.status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 400]);
}

struct ReadDetectorOnly;

impl AuthorizationEvaluator for ReadDetectorOnly {
    fn strict_sigv4_required(&self) -> bool {
        true
    }

    fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
        if request.action == "guardduty:GetDetector"
            && request.request_identity.account_id == ACCOUNT
            && request
                .resource
                .starts_with(&format!("arn:aws:guardduty:{REGION}:{ACCOUNT}:detector/"))
            && request
                .context
                .get("aws:resourcetag/team")
                .is_some_and(|values| values == &["support"])
        {
            Ok(())
        } else {
            Err(AuthorizationError::Denied)
        }
    }
}

#[tokio::test]
async fn iam_authorizes_attested_requests_and_applies_resource_tags() {
    let fixture = Fixture::new();
    let registry = ServiceRegistry::with_known_services();
    let handler = fixture.handler(&registry);
    let create = request(
        Method::POST,
        "/detector",
        json!({"enable": true, "tags": {"team": "support"}}),
    );
    let id = read(handler.handle(create).await).await["detectorId"]
        .as_str()
        .unwrap()
        .to_owned();
    registry.register_native_with_authorization_evaluator(
        ServiceName::new("iam"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        Arc::new(fixture.handler(&registry)),
        Arc::new(ReadDetectorOnly),
    );
    let path = format!("/detector/{id}");
    let mut get = request(Method::GET, &path, Value::Null);
    assert_eq!(handler.handle(get.clone()).await.status(), 403);
    get.headers.insert(
        "x-locallycloud-verified-external-sigv4",
        "1".parse().unwrap(),
    );
    get.headers.insert(http::header::AUTHORIZATION, "AWS4-HMAC-SHA256 Credential=TEST/20261221/us-east-1/guardduty/aws4_request, SignedHeaders=host, Signature=fixture".parse().unwrap());
    assert_eq!(handler.handle(get.clone()).await.status(), 200);
    let mut update = request(Method::POST, &path, json!({"enable": false}));
    update.headers = get.headers.clone();
    assert_eq!(handler.handle(update).await.status(), 403);
    assert_eq!(read(handler.handle(get).await).await["status"], "ENABLED");
}
