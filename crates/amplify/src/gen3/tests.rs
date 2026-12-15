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
    (status, serde_json::from_slice(&body).unwrap())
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
