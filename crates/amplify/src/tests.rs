use super::*;
use axum::body::to_bytes;
use http::StatusCode;
use locallycloud_core::integration::authorization::{
    AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
};

const ACCOUNT: &str = "111111111111";
const REGION: &str = "us-east-1";
const STATE_KEY: [u8; 32] = [42; 32];

fn handler(state: &Arc<StateDb>, registry: &Arc<ServiceRegistry>) -> Handler {
    Handler {
        store: Arc::new(Store::open(state.clone(), StateCipher::with_key(&STATE_KEY)).unwrap()),
        registry: Arc::downgrade(registry),
    }
}

fn request(method: Method, path: &str, body: Option<Value>) -> ServiceRequest {
    ServiceRequest {
        method,
        uri: path.parse().unwrap(),
        headers: Default::default(),
        body: body
            .map(|v| serde_json::to_vec(&v).unwrap())
            .unwrap_or_default()
            .into(),
        region: REGION.into(),
        account_id: ACCOUNT.into(),
        request_id: "test-request".into(),
    }
}

async fn call(
    handler: &Handler,
    method: Method,
    path: &str,
    body: Option<Value>,
    status: StatusCode,
) -> Value {
    let response = handler.handle(request(method, path, body)).await;
    let actual = response.status();
    let json: Value = serde_json::from_slice(
        &to_bytes(response.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(actual, status, "{json}");
    json
}

async fn create_app(handler: &Handler, name: &str) -> String {
    let created = call(
        handler,
        Method::POST,
        "/apps",
        Some(json!({"name":name,"platform":"WEB"})),
        StatusCode::OK,
    )
    .await;
    let app = created["app"]["appId"].as_str().unwrap();
    assert!(valid_app_id(app));
    assert_eq!(
        created["app"]["appArn"],
        format!("arn:aws:amplify:{REGION}:{ACCOUNT}:apps/{app}")
    );
    app.to_owned()
}

// AWS SDK Hosting model 2017-07-25, plus the AWS Emulator branch and deployment fixtures
// linked in docs/AMPLIFY_PLAN.md.
#[tokio::test]
async fn app_and_branch_crud_is_durable_and_cascades() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private").join("state.db");
    let registry = ServiceRegistry::with_known_services();
    let service = handler(&Arc::new(StateDb::open(path.clone()).unwrap()), &registry);
    let id = create_app(&service, "first").await;
    let app = format!("/apps/{id}");
    let branches = format!("{app}/branches");
    let branch = format!("{branches}/feature%2Fabc");
    call(
        &service,
        Method::POST,
        &branches,
        Some(json!({"branchName":"feature/abc","stage":"DEVELOPMENT"})),
        StatusCode::OK,
    )
    .await;
    call(
        &service,
        Method::POST,
        &branches,
        Some(json!({"branchName":"feature/abc"})),
        StatusCode::BAD_REQUEST,
    )
    .await;
    call(
        &service,
        Method::POST,
        &branch,
        Some(json!({"description":"updated"})),
        StatusCode::OK,
    )
    .await;
    call(
        &service,
        Method::POST,
        &app,
        Some(json!({"name":"renamed","environmentVariables":{"KEY":"secret-fixture"}})),
        StatusCode::OK,
    )
    .await;
    drop(service);
    let state = Arc::new(StateDb::open(path).unwrap());
    let service = handler(&state, &registry);
    let info = call(&service, Method::GET, &app, None, StatusCode::OK).await;
    assert_eq!(info["app"]["name"], "renamed");
    assert_eq!(info["app"]["environmentVariables"]["KEY"], "secret-fixture");
    let info = call(&service, Method::GET, &branch, None, StatusCode::OK).await;
    assert_eq!(info["branch"]["branchName"], "feature/abc");
    assert_eq!(info["branch"]["stage"], "DEVELOPMENT");
    assert_eq!(info["branch"]["description"], "updated");
    call(&service, Method::GET, &branches, None, StatusCode::OK).await;
    call(&service, Method::DELETE, &branch, None, StatusCode::OK).await;
    call(&service, Method::GET, &branch, None, StatusCode::NOT_FOUND).await;
    call(
        &service,
        Method::POST,
        &branches,
        Some(json!({"branchName":"main"})),
        StatusCode::OK,
    )
    .await;
    call(&service, Method::DELETE, &app, None, StatusCode::OK).await;
    let connection = state.connection().unwrap();
    let count: u32 = connection
        .query_row("SELECT count(*) FROM amplify_resources", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn page_tokens_are_authenticated_and_bound_to_scope() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(StateDb::open(dir.path().join("private").join("state.db")).unwrap());
    let registry = ServiceRegistry::with_known_services();
    let service = handler(&state, &registry);
    create_app(&service, "first").await;
    create_app(&service, "second").await;
    let first = call(
        &service,
        Method::GET,
        "/apps?maxResults=1",
        None,
        StatusCode::OK,
    )
    .await;
    let token = first["nextToken"].as_str().unwrap();
    let path = format!("/apps?maxResults=1&nextToken={token}");
    let second = call(&service, Method::GET, &path, None, StatusCode::OK).await;
    assert_ne!(first["apps"][0]["appId"], second["apps"][0]["appId"]);
    assert!(second.get("nextToken").is_none());
    for (account, region) in [("222222222222", REGION), (ACCOUNT, "us-west-2")] {
        let mut foreign = request(Method::GET, &path, None);
        foreign.account_id = account.into();
        foreign.region = region.into();
        assert_eq!(
            service.handle(foreign).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    call(
        &service,
        Method::GET,
        "/apps?nextToken=forged",
        None,
        StatusCode::BAD_REQUEST,
    )
    .await;
    call(
        &service,
        Method::POST,
        "/apps",
        Some(json!({"name":"unsupported","repository":"https://example.com/repo"})),
        StatusCode::NOT_IMPLEMENTED,
    )
    .await;
    assert_eq!(
        call(&service, Method::GET, "/apps", None, StatusCode::OK).await["apps"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

struct Deny;
impl AuthorizationEvaluator for Deny {
    fn strict_sigv4_required(&self) -> bool {
        true
    }
    fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Denied)
    }
}

#[tokio::test]
async fn strict_iam_prevents_unverified_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(StateDb::open(dir.path().join("private").join("state.db")).unwrap());
    let registry = ServiceRegistry::with_known_services();
    let service = Arc::new(handler(&state, &registry));
    registry.register_native_with_authorization_evaluator(
        ServiceName::new("iam"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        service.clone(),
        Arc::new(Deny),
    );
    let response = service
        .handle(request(
            Method::POST,
            "/apps",
            Some(json!({"name":"denied"})),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let count: u32 = state
        .connection()
        .unwrap()
        .query_row("SELECT count(*) FROM amplify_resources", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
}
