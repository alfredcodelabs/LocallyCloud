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
        hosting: deployment::Hosting::new(std::num::NonZeroU16::new(4566)),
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
    assert_eq!(service.resource_regions(ACCOUNT).await.unwrap(), [REGION]);
    assert!(service
        .resource_regions("222222222222")
        .await
        .unwrap()
        .is_empty());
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
    assert!(service.resource_regions(ACCOUNT).await.unwrap().is_empty());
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

fn zip_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::{Cursor, Write};
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in entries {
        zip.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(content).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

async fn put_asset_upload(handler: &Handler, url: &str, body: Vec<u8>) -> StatusCode {
    let uri: http::Uri = url.parse().unwrap();
    handler
        .serve_public(
            public_origin(uri.host().unwrap()).unwrap(),
            http::Request::put(uri.path_and_query().unwrap().as_str())
                .body(axum::body::Body::from(body))
                .unwrap(),
        )
        .await
        .status()
}

async fn retrieve_site(handler: &Handler, url: &str, method: Method, path: &str) -> Response {
    let uri: http::Uri = url.parse().unwrap();
    handler
        .serve_public(
            public_origin(uri.host().unwrap()).unwrap(),
            http::Request::builder()
                .method(method)
                .uri(path)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
}

#[tokio::test]
async fn manual_zip_is_resumable_and_bad_replacement_preserves_the_site() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("private").join("state.db");
    let db = Arc::new(StateDb::open(db_path.clone()).unwrap());
    let registry = ServiceRegistry::with_known_services();
    let service = handler(&db, &registry);
    let id = create_app(&service, "static-sites").await;
    let branch = format!("/apps/{id}/branches/main");
    let deployments = format!("{branch}/deployments");
    let start = format!("{deployments}/start");
    let jobs = format!("{branch}/jobs");
    call(
        &service,
        Method::POST,
        &format!("/apps/{id}/branches"),
        Some(json!({"branchName":"main"})),
        StatusCode::OK,
    )
    .await;

    let launch = call(&service, Method::POST, &deployments, None, StatusCode::OK).await;
    let job = launch["jobId"].as_str().unwrap();
    let zip_url = launch["zipUploadUrl"].as_str().unwrap();
    let start_body = json!({"jobId":job});
    call(
        &service,
        Method::POST,
        &start,
        Some(start_body.clone()),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let html = b"<!doctype html><h1>locally hosted</h1>";
    let zip = zip_with(&[("index.html", html), ("site.css", b"h1 { color: navy }")]);
    assert_eq!(
        put_asset_upload(&service, zip_url, zip.clone()).await,
        StatusCode::OK
    );
    assert_eq!(
        put_asset_upload(&service, zip_url, zip).await,
        StatusCode::FORBIDDEN
    );

    drop(service);
    drop(db);
    let db = Arc::new(StateDb::open(db_path).unwrap());
    let service = handler(&db, &registry);
    let started = call(
        &service,
        Method::POST,
        &start,
        Some(start_body.clone()),
        StatusCode::OK,
    )
    .await;
    assert_eq!(started["jobSummary"]["status"], "SUCCEED");
    let details = call(
        &service,
        Method::GET,
        &format!("{jobs}/{job}"),
        None,
        StatusCode::OK,
    )
    .await;
    let site = details["job"]["steps"][0]["context"].as_str().unwrap();
    let response = retrieve_site(&service, site, Method::GET, "/").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        &to_bytes(response.into_body(), 1024).await.unwrap()[..],
        html
    );
    assert_eq!(
        retrieve_site(&service, site, Method::HEAD, "/site.css")
            .await
            .headers()["content-type"],
        "text/css; charset=utf-8"
    );
    assert_eq!(
        retrieve_site(&service, site, Method::GET, "/missing.css")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    let bad = call(&service, Method::POST, &deployments, None, StatusCode::OK).await;
    let corrupt = zip_with(&[("index.html", b"replacement"), ("../escape", b"invalid")]);
    assert_eq!(
        put_asset_upload(&service, bad["zipUploadUrl"].as_str().unwrap(), corrupt).await,
        StatusCode::OK
    );
    let started = call(
        &service,
        Method::POST,
        &start,
        Some(json!({"jobId":bad["jobId"]})),
        StatusCode::OK,
    )
    .await;
    assert_eq!(started["jobSummary"]["status"], "FAILED");
    let response = retrieve_site(&service, site, Method::GET, "/").await;
    assert_eq!(
        &to_bytes(response.into_body(), 1024).await.unwrap()[..],
        html
    );
    let page = call(
        &service,
        Method::GET,
        &format!("{jobs}?maxResults=1"),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(page["jobSummaries"][0]["jobId"], bad["jobId"]);
    let token = page["nextToken"].as_str().unwrap();
    let page = call(
        &service,
        Method::GET,
        &format!("{jobs}?nextToken={token}"),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(page["jobSummaries"][0]["jobId"], job);

    let fail_commit = call(&service, Method::POST, &deployments, None, StatusCode::OK).await;
    let replacement = zip_with(&[("index.html", b"new release"), ("site.css", b"new CSS")]);
    assert_eq!(
        put_asset_upload(
            &service,
            fail_commit["zipUploadUrl"].as_str().unwrap(),
            replacement
        )
        .await,
        StatusCode::OK
    );
    db.connection()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER interrupt_amplify_test
         BEFORE INSERT ON amplify_assets WHEN NEW.path='site.css'
         BEGIN SELECT RAISE(ABORT,'simulated write failure'); END;",
        )
        .unwrap();
    let replacement = json!({"jobId": fail_commit["jobId"]});
    call(
        &service,
        Method::POST,
        &start,
        Some(replacement.clone()),
        StatusCode::INTERNAL_SERVER_ERROR,
    )
    .await;
    let response = retrieve_site(&service, site, Method::GET, "/").await;
    assert_eq!(
        &to_bytes(response.into_body(), 1024).await.unwrap()[..],
        html
    );
    db.connection()
        .unwrap()
        .execute_batch("DROP TRIGGER interrupt_amplify_test;")
        .unwrap();
    call(
        &service,
        Method::POST,
        &start,
        Some(replacement),
        StatusCode::OK,
    )
    .await;
    let response = retrieve_site(&service, site, Method::GET, "/").await;
    assert_eq!(
        &to_bytes(response.into_body(), 1024).await.unwrap()[..],
        b"new release"
    );

    let expired = call(&service, Method::POST, &deployments, None, StatusCode::OK).await;
    db.connection()
        .unwrap()
        .execute(
            "UPDATE amplify_jobs SET expires=0 WHERE status='PENDING'",
            [],
        )
        .unwrap();
    assert_eq!(
        put_asset_upload(&service, expired["zipUploadUrl"].as_str().unwrap(), vec![1]).await,
        StatusCode::FORBIDDEN
    );
    call(
        &service,
        Method::POST,
        &start,
        Some(json!({"jobId":expired["jobId"]})),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let details = call(
        &service,
        Method::GET,
        &format!("{jobs}/{}", expired["jobId"].as_str().unwrap()),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(details["job"]["summary"]["status"], "FAILED");
    call(&service, Method::DELETE, &branch, None, StatusCode::OK).await;
    assert_eq!(
        retrieve_site(&service, site, Method::GET, "/")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

// https://docs.aws.amazon.com/amplify/hosting/APIReference/API_CreateDeployment.html
#[tokio::test]
async fn file_map_uploads_are_bound_to_paths_and_checksums() {
    use md5::{Digest, Md5};
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("private").join("state.db");
    let registry = ServiceRegistry::with_known_services();
    let db = Arc::new(StateDb::open(db_path.clone()).unwrap());
    let service = handler(&db, &registry);
    let app = create_app(&service, "file-map").await;
    let branches = format!("/apps/{app}/branches");
    let branch = format!("{branches}/main");
    let deployments = format!("{branch}/deployments");
    let start = format!("{deployments}/start");
    call(
        &service,
        Method::POST,
        &branches,
        Some(json!({"branchName":"main"})),
        StatusCode::OK,
    )
    .await;

    let html = b"<h1>Published by file</h1>";
    let css = b"h1 { color: navy }";
    let html_md5 = format!("{:X}", Md5::digest(html));
    let css_md5 = format!("{:x}", Md5::digest(css));
    let empty_md5 = format!("{:x}", Md5::digest([]));
    for bad in [
        json!({"fileMap":{"index.html":"bad checksum"}}),
        json!({"fileMap":{"../index.html":html_md5}}),
        json!({"fileMap":{"nested%2findex.html":html_md5}}),
        json!({"fileMap":["index.html"]}),
    ] {
        call(
            &service,
            Method::POST,
            &deployments,
            Some(bad),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    let reserved = call(&service, Method::POST, &deployments,
        Some(json!({"fileMap":{"index.html":html_md5,"assets/site.css":css_md5,"empty.txt":empty_md5,"optional.txt":empty_md5}})),
        StatusCode::OK).await;
    let id = reserved["jobId"].as_str().unwrap();
    assert_eq!(id, "1", "invalid maps must not consume a job");
    assert!(reserved.get("zipUploadUrl").is_none());
    let urls = &reserved["fileUploadUrls"];
    let html_url = urls["index.html"].as_str().unwrap();
    let css_url = urls["assets/site.css"].as_str().unwrap();
    assert_ne!(html_url, css_url);
    assert_eq!(
        put_asset_upload(&service, css_url, html.to_vec()).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put_asset_upload(&service, css_url, css.to_vec()).await,
        StatusCode::OK
    );
    assert_eq!(
        put_asset_upload(&service, css_url, css.to_vec()).await,
        StatusCode::FORBIDDEN
    );
    let forged_zip_url = html_url.replace("/file?", "/zip?");
    assert_eq!(
        put_asset_upload(&service, &forged_zip_url, html.to_vec()).await,
        StatusCode::FORBIDDEN
    );
    // Reopen after the first upload to prove reservations and staged bytes are durable.
    drop(service);
    drop(db);
    let db = Arc::new(StateDb::open(db_path).unwrap());
    let service = handler(&db, &registry);
    assert_eq!(
        put_asset_upload(&service, html_url, html.to_vec()).await,
        StatusCode::OK
    );
    assert_eq!(
        put_asset_upload(&service, urls["empty.txt"].as_str().unwrap(), Vec::new()).await,
        StatusCode::OK
    );
    let job = call(
        &service,
        Method::POST,
        &start,
        Some(json!({"jobId":id})),
        StatusCode::OK,
    )
    .await;
    assert_eq!(job["jobSummary"]["status"], "SUCCEED");
    let details = call(
        &service,
        Method::GET,
        &format!("{branch}/jobs/{id}"),
        None,
        StatusCode::OK,
    )
    .await;
    let site = details["job"]["steps"][0]["context"].as_str().unwrap();
    for (path, expected) in [
        ("/", html.as_slice()),
        ("/assets/site.css", css.as_slice()),
        ("/empty.txt", b"".as_slice()),
    ] {
        let response = retrieve_site(&service, site, Method::GET, path).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            &to_bytes(response.into_body(), 1024).await.unwrap()[..],
            expected
        );
    }
    assert_eq!(
        retrieve_site(&service, site, Method::GET, "/optional.txt")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        put_asset_upload(&service, urls["optional.txt"].as_str().unwrap(), Vec::new()).await,
        StatusCode::FORBIDDEN
    );

    let replacement = call(
        &service,
        Method::POST,
        &deployments,
        Some(json!({"fileMap":{"index.html":html_md5,"assets/site.css":css_md5}})),
        StatusCode::OK,
    )
    .await;
    call(
        &service,
        Method::POST,
        &start,
        Some(json!({"jobId":replacement["jobId"]})),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(
        put_asset_upload(
            &service,
            replacement["fileUploadUrls"]["assets/site.css"]
                .as_str()
                .unwrap(),
            css.to_vec()
        )
        .await,
        StatusCode::OK
    );
    let job = call(
        &service,
        Method::POST,
        &start,
        Some(json!({"jobId":replacement["jobId"]})),
        StatusCode::OK,
    )
    .await;
    assert_eq!(job["jobSummary"]["status"], "FAILED");
    let response = retrieve_site(&service, site, Method::GET, "/").await;
    assert_eq!(
        &to_bytes(response.into_body(), 1024).await.unwrap()[..],
        html
    );

    let count: u32 = db
        .connection()
        .unwrap()
        .query_row("SELECT count(*) FROM amplify_file_uploads", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0, "terminal jobs release staging");
}
