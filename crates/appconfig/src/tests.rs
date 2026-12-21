use super::*;
use axum::body::to_bytes;

const REGION: &str = "us-east-1";
const ACCOUNT: &str = "111122223333";
const OTHER_ACCOUNT: &str = "333322221111";
const TEST_KEY: [u8; 32] = [11; 32];

fn handler(registry: &Arc<ServiceRegistry>, database: Arc<StateDb>) -> Handler {
    Handler {
        registry: Arc::downgrade(registry),
        store: Arc::new(Store::open(database, StateCipher::with_key(&TEST_KEY)).unwrap()),
    }
}

async fn call(
    handler: &Handler,
    method: Method,
    uri: &str,
    account: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = handler
        .handle(ServiceRequest {
            method,
            uri: uri.parse().unwrap(),
            headers: http::HeaderMap::new(),
            body: if body.is_null() {
                Default::default()
            } else {
                serde_json::to_vec(&body).unwrap().into()
            },
            region: REGION.into(),
            account_id: account.into(),
            request_id: "appconfig-acceptance".into(),
        })
        .await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), REQUEST_LIMIT).await.unwrap();
    let value = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, value)
}

#[tokio::test]
async fn application_catalog_paginates_persists_and_isolates_accounts() {
    let temp = tempfile::tempdir().unwrap();
    let state_file = temp.path().join("private").join("state.sqlite3");
    let registry = ServiceRegistry::with_known_services();
    let service = handler(
        &registry,
        Arc::new(StateDb::open(state_file.clone()).unwrap()),
    );

    let list = call(&service, Method::GET, "/applications", ACCOUNT, json!(null)).await;
    assert_eq!(list, (StatusCode::OK, json!({"Items": []})));
    let input = json!({"Name":"fixture","Description":"initial","Tags":{"team":"infra"}});
    let (status, app) = call(
        &service,
        Method::POST,
        "/applications",
        ACCOUNT,
        input.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = app["Id"].as_str().unwrap();
    let by_id = format!("/applications/{id}");
    let arn_path =
        format!("/tags/arn%3Aaws%3Aappconfig%3A{REGION}%3A{ACCOUNT}%3Aapplication%2F{id}");
    assert_eq!(
        call(&service, Method::POST, "/applications", ACCOUNT, input)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&service, Method::GET, &by_id, OTHER_ACCOUNT, json!(null))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&service, Method::GET, &arn_path, ACCOUNT, json!(null))
            .await
            .1,
        json!({"Tags":{"team":"infra"}})
    );
    assert_eq!(
        call(
            &service,
            Method::POST,
            &arn_path,
            ACCOUNT,
            json!({"Tags":{"team":"platform"}})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(
            &service,
            Method::PATCH,
            "/applications/fixture",
            ACCOUNT,
            json!({"Name":"renamed"})
        )
        .await
        .1["Name"],
        "renamed"
    );
    let other = call(
        &service,
        Method::POST,
        "/applications",
        ACCOUNT,
        json!({"Name":"other"}),
    )
    .await
    .1;
    let first = call(
        &service,
        Method::GET,
        "/applications?max_results=1",
        ACCOUNT,
        json!(null),
    )
    .await
    .1;
    let next = format!(
        "/applications?max_results=1&next_token={}",
        first["NextToken"].as_str().unwrap()
    );
    let second = call(&service, Method::GET, &next, ACCOUNT, json!(null))
        .await
        .1;
    let page_ids = [
        first["Items"][0]["Id"].as_str().unwrap(),
        second["Items"][0]["Id"].as_str().unwrap(),
    ];
    assert!(page_ids.contains(&id));
    assert!(page_ids.contains(&other["Id"].as_str().unwrap()));
    assert!(second.get("NextToken").is_none());
    assert_eq!(
        call(&service, Method::GET, &next, OTHER_ACCOUNT, json!(null))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    drop(service);
    let database = Arc::new(StateDb::open(state_file).unwrap());
    assert!(Store::open(database.clone(), StateCipher::with_key(&[99; 32])).is_err());
    let service = handler(&registry, database);
    assert_eq!(
        call(&service, Method::GET, &by_id, ACCOUNT, json!(null))
            .await
            .1,
        json!({"Id":id,"Name":"renamed","Description":"initial"})
    );
    assert_eq!(
        call(&service, Method::GET, &arn_path, ACCOUNT, json!(null))
            .await
            .1,
        json!({"Tags":{"team":"platform"}})
    );
    assert_eq!(
        call(&service, Method::DELETE, &by_id, ACCOUNT, json!(null))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&service, Method::GET, &by_id, ACCOUNT, json!(null))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}
