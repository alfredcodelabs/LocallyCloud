use super::*;
use axum::body::to_bytes;
use http::StatusCode;

const ACCOUNT: &str = "111111111111";
const REGION: &str = "us-east-1";
const ROLE: &str = "arn:aws:iam::111111111111:role/AmplifyGen3";
const STATE_KEY: [u8; 32] = [21; 32];

fn app(name: &str) -> Value {
    json!({
        "AppName": name,
        "DefaultEnvironmentsConfiguration": [
            {"EnvironmentType": "PRODUCTION", "EnvironmentPermissionsConfig": {"ExecutionRoleArn": ROLE}},
            {"EnvironmentType": "PREVIEW", "EnvironmentPermissionsConfig": {"ExecutionRoleArn": ROLE}}
        ]
    })
}

fn handler(db: Arc<StateDb>) -> Handler {
    Handler {
        store: Arc::new(Store::open(db, StateCipher::with_key(&STATE_KEY)).unwrap()),
        registry: Weak::new(),
        hosting: Hosting::new(NonZeroU16::new(4566)),
        ssr: None,
        gen3_backend: None,
        backend_recovery: OnceCell::new(),
        backend_provisioning: Arc::new(Semaphore::new(backend::MAX_PROVISION_JOBS)),
    }
}

async fn call(
    handler: &Handler,
    method: Method,
    path: &str,
    body: Option<Value>,
    region: &str,
) -> (StatusCode, Value) {
    let response = handler
        .handle(ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers: Default::default(),
            body: body
                .map(|value| serde_json::to_vec(&value).unwrap())
                .unwrap_or_default()
                .into(),
            account_id: ACCOUNT.into(),
            region: region.into(),
            request_id: "gen3-test".into(),
        })
        .await;
    let status = response.status();
    let body = to_bytes(response.into_body(), MAX_BODY_BYTES)
        .await
        .unwrap();
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    (status, value)
}

#[tokio::test]
async fn backend_requests_require_a_real_runtime_and_do_not_publish_resources() {
    let root = tempfile::tempdir().unwrap();
    let service = handler(Arc::new(
        StateDb::open(root.path().join("private/amplifygen3.sqlite")).unwrap(),
    ));
    let mut request = app("backend-test");
    request["Backend"] = json!({});
    let (status, _) = call(&service, Method::POST, "/apps", Some(request), REGION).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(
        call(&service, Method::GET, "/apps/backend-test", None, REGION)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &service,
            Method::POST,
            "/apps",
            Some(app("backend-test")),
            REGION
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &service,
            Method::PATCH,
            "/apps/backend-test",
            Some(json!({"Backend": {}})),
            REGION,
        )
        .await
        .0,
        StatusCode::NOT_IMPLEMENTED
    );
    let (status, app) = call(&service, Method::GET, "/apps/backend-test", None, REGION).await;
    assert_eq!(status, StatusCode::OK);
    assert!(app.get("Backend").is_none());
}

#[tokio::test]
async fn removing_a_backend_invalidates_its_generation_and_queues_cleanup() {
    let root = tempfile::tempdir().unwrap();
    let service = handler(Arc::new(
        StateDb::open(root.path().join("private/amplifygen3.sqlite")).unwrap(),
    ));
    let production = uuid::Uuid::new_v4();
    let preview = uuid::Uuid::new_v4();
    let target = Target {
        account: ACCOUNT.into(),
        region: REGION.into(),
        app: "with-backend".into(),
        environment: String::new(),
    };
    let seeded = target.clone();
    service
        .store
        .run(true, move |store, db| {
            let mut request = app(&seeded.app).as_object().unwrap().clone();
            let defaults =
                model::defaults(request.remove("DefaultEnvironmentsConfiguration").unwrap())?;
            create_app_rows(
                store,
                db,
                &seeded,
                &defaults,
                Document::new(),
                Some(json!({
                    "MigrationsDirectory": "migrations", "Status": "READY"
                })),
            )?;
            for (environment, id) in [("production", production), ("preview", preview)] {
                let scope = seeded.environment(environment);
                let mut environment = store.get(db, &scope)?;
                environment["Backend"] = json!({});
                store.update(db, &scope, &environment)?;
                store.stage_backends(db, &[id])?;
                store.publish_backend(db, &scope, id, crate::timestamp())?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let source = "/apps/with-backend/environments/preview/branches/source-upload";
    let (status, branch) = call(&service, Method::GET, source, None, REGION).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(branch["Backend"]["Status"], "READY");
    let encoded = form_urlencoded::Serializer::new(String::new())
        .append_pair("branchArn", branch["BranchArn"].as_str().unwrap())
        .finish();
    let (status, key) = call(
        &service,
        Method::GET,
        &format!("/branches/api-keys/{}?{encoded}", preview.simple()),
        None,
        REGION,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(key["ApiKey"], backend::publishable_key(preview));
    assert_eq!(
        call(
            &service,
            Method::GET,
            &format!("/branches/api-keys/{}?{encoded}", production.simple()),
            None,
            REGION
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &service,
            Method::GET,
            &format!("/branches/api-keys/{}?{encoded}", preview.simple()),
            None,
            "us-west-2"
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &service,
            Method::DELETE,
            "/apps/with-backend/backend",
            None,
            REGION
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&service, Method::GET, source, None, REGION).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, retained) = call(&service, Method::GET, "/apps/with-backend", None, REGION).await;
    assert_eq!(status, StatusCode::OK);
    assert!(retained.get("Backend").is_none());
    let result = service
        .store
        .run(false, move |store, db| {
            assert!(!store.backend_exists(db, production)? && !store.backend_exists(db, preview)?);
            store.pending_backend_cleanup(db, "", 10)
        })
        .await
        .unwrap();
    assert_eq!(result.len(), 2);
    assert!(result.contains(&production) && result.contains(&preview));
}

#[tokio::test]
async fn app_and_default_environments_are_atomic_and_survive_restart() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("private").join("amplifygen3.sqlite");
    let service = handler(Arc::new(StateDb::open(state.clone()).unwrap()));
    let mut invalid = app("site");
    invalid["DefaultEnvironmentsConfiguration"][1]["EnvironmentType"] = json!("PRODUCTION");
    assert_eq!(
        call(&service, Method::POST, "/apps", Some(invalid), REGION)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&service, Method::GET, "/apps/site", None, REGION)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    let (status, made) = call(&service, Method::POST, "/apps", Some(app("site")), REGION).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        made,
        json!({"AppArn":"arn:aws:amplifygen3:us-east-1:111111111111:app/site"})
    );
    assert_eq!(
        call(&service, Method::POST, "/apps", Some(app("site")), REGION)
            .await
            .0,
        StatusCode::CONFLICT
    );
    drop(service);

    let service = handler(Arc::new(StateDb::open(state).unwrap()));
    assert_eq!(service.resource_regions(ACCOUNT).await.unwrap(), [REGION]);
    assert!(service
        .resource_regions("222222222222")
        .await
        .unwrap()
        .is_empty());
    let (_, page) = call(
        &service,
        Method::GET,
        "/apps/site/environments?maxResults=1",
        None,
        REGION,
    )
    .await;
    assert_eq!(page["Environments"][0]["Type"], "PREVIEW");
    let token = page["NextToken"].as_str().unwrap();
    let query = format!("/apps/site/environments?maxResults=1&nextToken={token}");
    let (_, next) = call(&service, Method::GET, &query, None, REGION).await;
    assert_eq!(next["Environments"][0]["Type"], "PRODUCTION");
    assert!(next.get("NextToken").is_none());
    let query = format!("/apps?nextToken={token}");
    assert_eq!(
        call(&service, Method::GET, &query, None, REGION).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&service, Method::GET, "/apps/site", None, "us-west-2")
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    let route = "/apps/site/environments/preview";
    assert_eq!(
        call(&service, Method::DELETE, route, None, REGION).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&service, Method::DELETE, "/apps/site", None, REGION)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&service, Method::GET, route, None, REGION).await.0,
        StatusCode::NOT_FOUND
    );
    assert!(service.resource_regions(ACCOUNT).await.unwrap().is_empty());
}

#[tokio::test]
async fn local_frontend_metadata_updates_and_rejects_unsupported_settings() {
    let root = tempfile::tempdir().unwrap();
    let service = handler(Arc::new(
        StateDb::open(root.path().join("private").join("state.sqlite")).unwrap(),
    ));
    assert_eq!(
        call(&service, Method::POST, "/apps", Some(app("site")), REGION)
            .await
            .0,
        StatusCode::OK
    );
    let envs = "/apps/site/environments";
    let body = json!({"EnvironmentName":"staging", "EnvironmentRoleArn": ROLE});
    assert_eq!(
        call(&service, Method::POST, envs, Some(body), REGION)
            .await
            .0,
        StatusCode::OK
    );
    let staging = "/apps/site/environments/staging";
    let (_, value) = call(&service, Method::GET, staging, None, REGION).await;
    assert_eq!(value["EnvironmentRolePermissionMode"], "SCOPED");
    assert_eq!(value["Type"], "CUSTOM");
    let body = json!({"EnvironmentRolePermissionMode":"FULL", "Web":{"SkewProtectionConfig":{"Status":"ENABLED"}}});
    assert_eq!(
        call(&service, Method::PATCH, staging, Some(body), REGION)
            .await
            .0,
        StatusCode::NOT_IMPLEMENTED
    );
    assert_eq!(
        call(&service, Method::GET, staging, None, REGION).await.1,
        value
    );
    let body = json!({"EnvironmentRolePermissionMode":"FULL"});
    assert_eq!(
        call(&service, Method::PATCH, staging, Some(body), REGION)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&service, Method::GET, staging, None, REGION).await.1["EnvironmentRolePermissionMode"],
        "FULL"
    );
    let build = json!({"Web":{"BuildConfig":{"OutputDirectory":"dist"}}});
    assert_eq!(
        call(&service, Method::PATCH, "/apps/site", Some(build), REGION)
            .await
            .0,
        StatusCode::OK
    );
    let (_, app) = call(&service, Method::GET, "/apps/site", None, REGION).await;
    assert_eq!(app["Web"]["BuildConfig"]["OutputDirectory"], "dist");
    assert_eq!(app["Web"]["BuildConfig"]["BuildCommand"], "npm run build");
    assert_eq!(
        call(&service, Method::DELETE, staging, None, REGION)
            .await
            .0,
        StatusCode::OK
    );
}

pub(super) fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (path, bytes) in files {
        archive
            .start_file(*path, zip::write::SimpleFileOptions::default())
            .unwrap();
        archive.write_all(bytes).unwrap();
    }
    archive.finish().unwrap().into_inner()
}

async fn reserve(service: &Handler, bytes: &[u8]) -> (String, String) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};
    let body = json!({"ZipUpload":{"Digest":STANDARD.encode(Sha256::digest(bytes))}});
    let (status, source) = call(service, Method::POST, "/source-uploads", Some(body), REGION).await;
    assert_eq!(status, StatusCode::OK, "{source}");
    (
        source["SourceUploadId"].as_str().unwrap().into(),
        source["ZipUpload"]["UploadUrl"].as_str().unwrap().into(),
    )
}

async fn put(service: &Handler, url: &str, bytes: Vec<u8>) -> StatusCode {
    service
        .serve_public(
            crate::PublicOrigin::Gen3Upload,
            http::Request::put(url)
                .body(axum::body::Body::from(bytes))
                .unwrap(),
        )
        .await
        .status()
}

async fn deploy(service: &Handler, environment: &str, upload: &str) -> (StatusCode, Value) {
    call(
        service, Method::POST, &format!("/apps/site/environments/{environment}/deployments"),
        Some(json!({"SourceConfig":{"ManualUploadSource":{"SourceType":"PREBUILT_ARTIFACT","SourceUploadId":upload}}})),
        REGION,
    ).await
}

async fn asset(service: &Handler, domain: &str, path: &str) -> (StatusCode, Vec<u8>) {
    let authority: http::uri::Authority = domain.parse().unwrap();
    let origin = crate::public_origin(authority.host()).unwrap();
    let request = http::Request::get(path)
        .body(axum::body::Body::empty())
        .unwrap();
    let response = service.serve_public(origin, request).await;
    (
        response.status(),
        to_bytes(response.into_body(), MAX_BODY_BYTES)
            .await
            .unwrap()
            .to_vec(),
    )
}

// Wire fields follow the AWS CLI 2.44.0 amplifygen3-api model (2025-09-18).
#[tokio::test]
async fn gen3_prebuilt_deployments_bind_uploads_and_keep_successful_sites_after_failure() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("private").join("state.sqlite");
    let service = handler(Arc::new(StateDb::open(state.clone()).unwrap()));
    assert_eq!(
        call(&service, Method::POST, "/apps", Some(app("site")), REGION)
            .await
            .0,
        StatusCode::OK
    );

    let preview = zip(&[
        ("index.html", b"preview"),
        ("amplify.jsonc", b"configuration"),
    ]);
    let (preview_upload, url) = reserve(&service, &preview).await;
    assert_eq!(
        deploy(&service, "preview", &preview_upload).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put(&service, &url, b"bad checksum".to_vec()).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(put(&service, &url, preview.clone()).await, StatusCode::OK);
    assert_eq!(
        put(&service, &url, preview.clone()).await,
        StatusCode::FORBIDDEN
    );
    let source = format!("/source-uploads/{preview_upload}");
    assert_eq!(
        call(&service, Method::GET, &source, None, REGION).await.1["SizeInBytes"],
        preview.len()
    );
    assert_eq!(
        call(&service, Method::GET, &source, None, "us-west-2")
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    drop(service);

    let service = handler(Arc::new(StateDb::open(state.clone()).unwrap()));
    let (_, created) = deploy(&service, "preview", &preview_upload).await;
    assert_eq!(created["Status"], "SUCCEEDED", "{created}");
    let id = created["DeploymentId"].as_str().unwrap();
    let preview_path = format!("/apps/site/environments/preview/deployments/{id}");
    let (_, details) = call(&service, Method::GET, &preview_path, None, REGION).await;
    let preview_domain = details["DomainName"].as_str().unwrap();
    assert_eq!(
        asset(&service, preview_domain, "/").await,
        (StatusCode::OK, b"preview".to_vec())
    );
    assert_eq!(
        asset(&service, preview_domain, "/amplify.jsonc").await.0,
        StatusCode::NOT_FOUND
    );

    let production = zip(&[
        (
            "deploy-manifest.json",
            br#"{"version":1,"routes":[{"path":"/*","target":{"kind":"Static"}}]}"#,
        ),
        ("static/index.html", b"production"),
    ]);
    let (upload, url) = reserve(&service, &production).await;
    assert_eq!(put(&service, &url, production).await, StatusCode::OK);
    let (_, created) = deploy(&service, "production", &upload).await;
    assert_eq!(created["Status"], "SUCCEEDED", "{created}");
    let path = format!(
        "/apps/site/environments/production/deployments/{}",
        created["DeploymentId"].as_str().unwrap()
    );
    let (_, details) = call(&service, Method::GET, &path, None, REGION).await;
    let production_domain = details["DomainName"].as_str().unwrap();
    assert_ne!(production_domain, preview_domain);
    assert_eq!(
        asset(&service, production_domain, "/").await.1,
        b"production"
    );

    let (bad_upload, url) = reserve(&service, b"broken zip").await;
    assert_eq!(
        put(&service, &url, b"broken zip".to_vec()).await,
        StatusCode::OK
    );
    let (_, failed) = deploy(&service, "preview", &bad_upload).await;
    assert_eq!(failed["Status"], "FAILED");
    let source = format!("/source-uploads/{bad_upload}");
    assert_eq!(
        call(&service, Method::DELETE, &source, None, REGION)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&service, Method::GET, &source, None, REGION).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, page) = call(
        &service,
        Method::GET,
        "/apps/site/environments/preview/deployments?maxResults=1",
        None,
        REGION,
    )
    .await;
    assert_eq!(page["Deployments"][0]["Status"], "FAILED");
    assert!(page["Deployments"][0].get("DomainName").is_none());
    let token = page["NextToken"].as_str().unwrap();
    let path = format!("/apps/site/environments/preview/deployments?nextToken={token}");
    assert_eq!(
        call(&service, Method::GET, &path, None, REGION).await.1["Deployments"][0]["DomainName"],
        preview_domain
    );
    let path = format!("/apps/site/environments/production/deployments?nextToken={token}");
    assert_eq!(
        call(&service, Method::GET, &path, None, REGION).await.0,
        StatusCode::BAD_REQUEST
    );
    drop(service);

    let service = handler(Arc::new(StateDb::open(state).unwrap()));
    assert_eq!(asset(&service, preview_domain, "/").await.1, b"preview");
    assert_eq!(
        asset(&service, production_domain, "/").await.1,
        b"production"
    );
    assert_eq!(
        call(&service, Method::DELETE, &preview_path, None, REGION)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        asset(&service, preview_domain, "/").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&service, Method::DELETE, "/apps/site", None, REGION)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        asset(&service, production_domain, "/").await.0,
        StatusCode::NOT_FOUND
    );
}
