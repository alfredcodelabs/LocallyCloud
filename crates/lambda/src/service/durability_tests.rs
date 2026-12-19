use super::*;
use locallycloud_state::{StateCipher, StateDb};
use std::io::{Cursor, Write};

fn package(text: &str) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file("index.js", zip::write::SimpleFileOptions::default())
        .unwrap();
    writer.write_all(text.as_bytes()).unwrap();
    writer.finish().unwrap().into_inner()
}
fn restore_handler(db: Arc<StateDb>, key: u8) -> Result<LambdaHandler, LambdaError> {
    let handler = LambdaHandler::new();
    let persistence = Arc::new(crate::persistence::LambdaPersistence::with_cipher(
        db.clone(),
        StateCipher::with_key(&[key; 32]),
    )?);
    handler.initialize_state(db, persistence)?;
    Ok(handler)
}
fn request(method: Method, path: &str, body: Value) -> ServiceRequest {
    ServiceRequest {
        method,
        uri: path.parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::from(body.to_string()),
        account_id: "000000000000".into(),
        region: "us-east-1".into(),
        request_id: "durability-test".into(),
    }
}
async fn call(handler: &LambdaHandler, method: Method, path: &str, body: Value) -> (u16, Value) {
    let response = handler.handle(request(method, path, body)).await;
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
fn create(name: &str, bytes: &[u8]) -> Value {
    json!({"FunctionName":name,"Runtime":"nodejs22.x","Role":"arn:aws:iam::000000000000:role/executor","Handler":"index.handler","Code":{"ZipFile":base64::engine::general_purpose::STANDARD.encode(bytes)},"Environment":{"Variables":{"SECRET":"durable-test-secret-never-plaintext"}}})
}
#[tokio::test]
async fn scoped_code_versions_aliases_layers_configuration_survive_restart() {
    let root = std::env::temp_dir().join(format!(
        "locallycloud-lambda-state-{}",
        uuid::Uuid::new_v4()
    ));
    let db = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
    let handler = restore_handler(db.clone(), 0x51).unwrap();
    let zip = package("exports.handler=async()=>({version:1})");
    let (status, body) = call(
        &handler,
        Method::POST,
        "/2018-10-31/layers/libs/versions",
        json!({"Content":{"ZipFile":base64::engine::general_purpose::STANDARD.encode(&zip)}}),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let mut input = create("orders", &zip);
    input["Layers"] = json!([body["LayerVersionArn"]]);
    assert_eq!(
        call(&handler, Method::POST, "/2015-03-31/functions", input)
            .await
            .0,
        201
    );
    assert_eq!(
        call(
            &handler,
            Method::POST,
            "/2015-03-31/functions/orders/versions",
            json!({})
        )
        .await
        .0,
        201
    );
    assert_eq!(
        call(
            &handler,
            Method::POST,
            "/2015-03-31/functions/orders/aliases",
            json!({"Name":"live","FunctionVersion":"1"})
        )
        .await
        .0,
        201
    );
    assert_eq!(
        call(
            &handler,
            Method::PUT,
            "/2017-10-31/functions/orders/concurrency",
            json!({"ReservedConcurrentExecutions":2})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &handler,
            Method::POST,
            "/2021-10-31/functions/orders/url",
            json!({"AuthType":"NONE"})
        )
        .await
        .0,
        201
    );
    let newer = package("exports.handler=async()=>({version:2})");
    assert_eq!(
        call(
            &handler,
            Method::PUT,
            "/2015-03-31/functions/orders/code",
            json!({"ZipFile":base64::engine::general_purpose::STANDARD.encode(&newer)})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &handler,
            Method::DELETE,
            "/2018-10-31/layers/libs/versions/1",
            json!({})
        )
        .await
        .0,
        204
    );
    drop(handler);
    let restored = restore_handler(db.clone(), 0x51).unwrap();
    let latest = restored
        .store
        .get("000000000000", "us-east-1", "orders")
        .unwrap();
    assert_eq!(latest.code_zip.as_deref(), Some(newer.as_slice()));
    assert_eq!(
        latest.environment.get("SECRET").unwrap(),
        "durable-test-secret-never-plaintext"
    );
    assert_eq!(
        restored
            .store
            .get_version("000000000000", "us-east-1", "orders", 1)
            .unwrap()
            .code_zip
            .as_deref(),
        Some(zip.as_slice())
    );
    assert_eq!(
        restored
            .store
            .get_alias("000000000000", "us-east-1", "orders", "live")
            .unwrap()
            .function_version,
        "1"
    );
    assert!(restored
        .store
        .get_url_config("000000000000", "us-east-1", "orders")
        .is_some());
    assert_eq!(
        restored
            .store
            .get_reserved_concurrency("000000000000", "us-east-1", "orders"),
        Some(Some(2))
    );
    assert!(restored
        .layers
        .get_version("000000000000", "us-east-1", "libs", 1)
        .is_none());
    assert_eq!(
        restored
            .layers
            .get_version_for_execution("000000000000", "us-east-1", "libs", 1)
            .unwrap()
            .code_zip,
        zip
    );
    assert!(restored
        .store
        .get("000000000000", "us-west-2", "orders")
        .is_none());
    assert!(restored
        .store
        .get("111111111111", "us-east-1", "orders")
        .is_none());
    let connection = db.connection().unwrap();
    let mut stmt = connection
        .prepare("SELECT payload FROM lambda_entities")
        .unwrap();
    for payload in stmt.query_map([], |row| row.get::<_, Vec<u8>>(0)).unwrap() {
        let payload = payload.unwrap();
        let secret = b"durable-test-secret-never-plaintext";
        assert!(!payload.windows(secret.len()).any(|part| part == secret));
    }
    assert!(restore_handler(db.clone(), 0x52).is_err());
    assert_eq!(
        call(
            &restored,
            Method::DELETE,
            "/2015-03-31/functions/orders",
            json!({})
        )
        .await
        .0,
        204
    );
    assert!(restore_handler(db, 0x51)
        .unwrap()
        .store
        .get("000000000000", "us-east-1", "orders")
        .is_none());
    std::fs::remove_dir_all(root).unwrap();
}
#[tokio::test]
async fn failed_commit_preserves_metadata_and_version_numbers() {
    let root = std::env::temp_dir().join(format!(
        "locallycloud-lambda-rollback-{}",
        uuid::Uuid::new_v4()
    ));
    let db = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
    let handler = restore_handler(db.clone(), 0x61).unwrap();
    let zip = package("exports.handler=async()=>true");
    assert_eq!(
        call(
            &handler,
            Method::POST,
            "/2015-03-31/functions",
            create("orders", &zip)
        )
        .await
        .0,
        201
    );
    db.connection().unwrap().execute_batch("CREATE TRIGGER reject_lambda BEFORE INSERT ON lambda_entities BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
    assert_eq!(
        call(
            &handler,
            Method::POST,
            "/2015-03-31/functions",
            create("tentative", &zip)
        )
        .await
        .0,
        500
    );
    assert!(handler
        .store
        .get("000000000000", "us-east-1", "tentative")
        .is_none());
    assert_eq!(
        call(
            &handler,
            Method::PUT,
            "/2015-03-31/functions/orders/configuration",
            json!({"Description":"tentative"})
        )
        .await
        .0,
        500
    );
    assert_eq!(
        handler
            .store
            .get("000000000000", "us-east-1", "orders")
            .unwrap()
            .description,
        ""
    );
    assert_eq!(
        call(
            &handler,
            Method::POST,
            "/2015-03-31/functions/orders/versions",
            json!({})
        )
        .await
        .0,
        500
    );
    db.connection().unwrap().execute_batch("DROP TRIGGER reject_lambda; CREATE TRIGGER reject_delete BEFORE DELETE ON lambda_entities BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
    assert_eq!(
        call(
            &handler,
            Method::DELETE,
            "/2015-03-31/functions/orders",
            json!({})
        )
        .await
        .0,
        500
    );
    assert!(handler
        .store
        .get("000000000000", "us-east-1", "orders")
        .is_some());
    db.connection()
        .unwrap()
        .execute_batch("DROP TRIGGER reject_delete;")
        .unwrap();
    let (status, version) = call(
        &handler,
        Method::POST,
        "/2015-03-31/functions/orders/versions",
        json!({}),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(version["Version"], "1");
    drop(handler);
    let restored = restore_handler(db.clone(), 0x61).unwrap();
    assert!(restored
        .store
        .get("000000000000", "us-east-1", "tentative")
        .is_none());
    assert_eq!(
        restored
            .store
            .get("000000000000", "us-east-1", "orders")
            .unwrap()
            .description,
        ""
    );
    assert!(restored
        .store
        .get_version("000000000000", "us-east-1", "orders", 1)
        .is_some());
    std::fs::remove_dir_all(root).unwrap();
}

/// Contract: API_UpdateFunctionCode (DryRun, RevisionId) and API_UpdateFunctionConfiguration
/// (RevisionId); a mismatch is PreconditionFailedException (412) and changes nothing.
#[tokio::test]
async fn dry_run_and_revision_preconditions_leave_persisted_function_unchanged() {
    let root = std::env::temp_dir().join(format!(
        "locallycloud-lambda-preconditions-{}",
        uuid::Uuid::new_v4()
    ));
    let db = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
    let handler = restore_handler(db.clone(), 0x71).unwrap();
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let (status, created) = call(
        &handler,
        Method::POST,
        "/2015-03-31/functions",
        create("orders", &package("exports.handler=async()=>1")),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let (sha, revision) = (created["CodeSha256"].clone(), created["RevisionId"].clone());
    let newer = encode(&package("exports.handler=async()=>2"));
    let code = "/2015-03-31/functions/orders/code";
    let configuration = "/2015-03-31/functions/orders/configuration";

    // A dry run never writes: it succeeds even while every metadata write is rejected.
    db.connection().unwrap().execute_batch("CREATE TRIGGER reject_lambda BEFORE INSERT ON lambda_entities BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
    let (status, body) = call(
        &handler,
        Method::PUT,
        code,
        json!({"ZipFile": newer, "DryRun": true}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        (&body["CodeSha256"], &body["RevisionId"]),
        (&sha, &revision)
    );
    db.connection()
        .unwrap()
        .execute_batch("DROP TRIGGER reject_lambda;")
        .unwrap();

    for (path, input) in [
        (code, json!({"ZipFile": newer, "RevisionId": "stale"})),
        (
            configuration,
            json!({"Description": "changed", "RevisionId": "stale"}),
        ),
    ] {
        let response = handler.handle(request(Method::PUT, path, input)).await;
        assert_eq!(response.status(), 412, "{path}");
        assert_eq!(
            response.headers()["x-amzn-errortype"],
            "PreconditionFailedException"
        );
    }
    let (status, _) = call(&handler, Method::PUT, code, json!({"DryRun": "yes"})).await;
    assert_eq!(status, 400);

    drop(handler);
    let restored = restore_handler(db.clone(), 0x71).unwrap();
    let function = restored
        .store
        .get("000000000000", "us-east-1", "orders")
        .unwrap();
    assert_eq!(
        (json!(function.code_sha256), json!(function.revision_id)),
        (sha.clone(), revision.clone())
    );
    assert_eq!(function.description, "");

    let (status, updated) = call(
        &restored,
        Method::PUT,
        code,
        json!({"ZipFile": newer, "RevisionId": revision}),
    )
    .await;
    assert_eq!(status, 200, "{updated}");
    assert_ne!(updated["CodeSha256"], sha);
    assert_ne!(updated["RevisionId"], revision);
    let (status, _) = call(
        &restored,
        Method::PUT,
        configuration,
        json!({"Description": "changed", "RevisionId": revision}),
    )
    .await;
    assert_eq!(status, 412, "the code update produced a new revision");
    let (status, _) = call(
        &restored,
        Method::PUT,
        configuration,
        json!({"Description": "changed", "RevisionId": updated["RevisionId"]}),
    )
    .await;
    assert_eq!(status, 200);

    drop(restored);
    let restored = restore_handler(db.clone(), 0x71).unwrap();
    let function = restored
        .store
        .get("000000000000", "us-east-1", "orders")
        .unwrap();
    assert_eq!(json!(function.code_sha256), updated["CodeSha256"]);
    assert_eq!(function.description, "changed");
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn reserved_concurrency_get_function_restart_failure_and_delete() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::current_dir()
        .unwrap()
        .join(".kiro/localcloud-tmp")
        .join(format!("lambda-reservation-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
    let handler = restore_handler(db.clone(), 0x63).unwrap();
    assert_eq!(
        call(
            &handler,
            Method::POST,
            "/2015-03-31/functions",
            create("reserved", &package("exports.handler=async()=>true"))
        )
        .await
        .0,
        201
    );
    assert_eq!(
        call(
            &handler,
            Method::PUT,
            "/2017-10-31/functions/reserved/concurrency",
            json!({"ReservedConcurrentExecutions":4})
        )
        .await
        .0,
        200
    );
    drop(handler);
    let restored = restore_handler(db.clone(), 0x63).unwrap();
    assert_eq!(
        call(
            &restored,
            Method::GET,
            "/2016-08-19/account-settings",
            Value::Null
        )
        .await
        .1["AccountLimit"]["UnreservedConcurrentExecutions"],
        996
    );
    let smaller =
        LambdaHandler::with_concurrency_config(LambdaConcurrencyConfig::new(5, 2).unwrap());
    let persistence = Arc::new(
        crate::persistence::LambdaPersistence::with_cipher(
            db.clone(),
            StateCipher::with_key(&[0x63; 32]),
        )
        .unwrap(),
    );
    let error = smaller
        .initialize_state(db.clone(), persistence)
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("LOCALLYCLOUD_LAMBDA_ACCOUNT_CONCURRENCY"));
    let compatible =
        LambdaHandler::with_concurrency_config(LambdaConcurrencyConfig::new(6, 2).unwrap());
    let persistence = Arc::new(
        crate::persistence::LambdaPersistence::with_cipher(
            db.clone(),
            StateCipher::with_key(&[0x63; 32]),
        )
        .unwrap(),
    );
    compatible
        .initialize_state(db.clone(), persistence)
        .unwrap();
    assert_eq!(
        call(
            &compatible,
            Method::GET,
            "/2016-08-19/account-settings",
            Value::Null
        )
        .await
        .1["AccountLimit"]["UnreservedConcurrentExecutions"],
        2
    );
    assert_eq!(
        call(
            &compatible,
            Method::PUT,
            "/2017-10-31/functions/reserved/concurrency",
            json!({"ReservedConcurrentExecutions":5})
        )
        .await
        .0,
        400
    );
    assert_eq!(
        compatible
            .store
            .get_reserved_concurrency("000000000000", "us-east-1", "reserved"),
        Some(Some(4))
    );
    drop((smaller, compatible));
    let (status, body) = call(
        &restored,
        Method::GET,
        "/2015-03-31/functions/reserved",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["Concurrency"]["ReservedConcurrentExecutions"], 4);
    assert_eq!(
        call(
            &restored,
            Method::GET,
            "/2019-09-30/functions/reserved/concurrency",
            Value::Null
        )
        .await
        .1["ReservedConcurrentExecutions"],
        4
    );
    assert_eq!(
        call(
            &restored,
            Method::GET,
            "/2016-08-19/account-settings",
            Value::Null
        )
        .await
        .1["AccountLimit"]["UnreservedConcurrentExecutions"],
        996
    );
    let arn = "arn:aws:lambda:us-east-1:000000000000:function:reserved";
    let slots = (0..4)
        .map(|_| restored.concurrency.acquire(arn).unwrap())
        .collect::<Vec<_>>();
    assert!(restored.concurrency.acquire(arn).is_none());
    drop(slots);
    db.connection().unwrap().execute_batch("CREATE TRIGGER reject_reservation BEFORE INSERT ON lambda_entities BEGIN SELECT RAISE(ABORT,'injected reservation failure'); END;").unwrap();
    assert_eq!(
        call(
            &restored,
            Method::PUT,
            "/2017-10-31/functions/reserved/concurrency",
            json!({"ReservedConcurrentExecutions":1})
        )
        .await
        .0,
        500
    );
    assert_eq!(
        call(
            &restored,
            Method::GET,
            "/2015-03-31/functions/reserved",
            Value::Null
        )
        .await
        .1["Concurrency"]["ReservedConcurrentExecutions"],
        4
    );
    let slots = (0..4)
        .map(|_| restored.concurrency.acquire(arn).unwrap())
        .collect::<Vec<_>>();
    assert!(restored.concurrency.acquire(arn).is_none());
    drop(slots);
    db.connection()
        .unwrap()
        .execute_batch("DROP TRIGGER reject_reservation")
        .unwrap();
    assert_eq!(
        call(
            &restored,
            Method::DELETE,
            "/2017-10-31/functions/reserved/concurrency",
            Value::Null
        )
        .await
        .0,
        204
    );
    drop(restored);
    let cleared = restore_handler(db.clone(), 0x63).unwrap();
    assert!(call(
        &cleared,
        Method::GET,
        "/2015-03-31/functions/reserved",
        Value::Null
    )
    .await
    .1
    .get("Concurrency")
    .is_none());
    let slots = (0..5)
        .map(|_| cleared.concurrency.acquire(arn).unwrap())
        .collect::<Vec<_>>();
    drop(slots);
    assert_eq!(
        call(
            &cleared,
            Method::DELETE,
            "/2015-03-31/functions/reserved",
            Value::Null
        )
        .await
        .0,
        204
    );
    drop(cleared);
    let deleted = restore_handler(db.clone(), 0x63).unwrap();
    assert_eq!(
        call(
            &deleted,
            Method::GET,
            "/2015-03-31/functions/reserved",
            Value::Null
        )
        .await
        .0,
        404
    );
    drop(deleted);
    drop(db);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn tracing_config_is_validated_persisted_versioned_and_listed() {
    let root = std::env::temp_dir().join(format!(
        "locallycloud-lambda-tracing-{}",
        uuid::Uuid::new_v4()
    ));
    let db = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
    let handler = restore_handler(db.clone(), 0x71).unwrap();
    let zip = package("exports.handler=async()=>1");

    for config in [
        json!({"Mode": "Disabled"}),
        json!({"Mode": "active"}),
        json!({"Mode": 1}),
        json!("Active"),
    ] {
        let mut input = create("bad", &zip);
        input["TracingConfig"] = config.clone();
        let (status, body) = call(&handler, Method::POST, "/2015-03-31/functions", input).await;
        assert_eq!(status, 400, "{config}: {body}");
    }
    let (status, _) = call(
        &handler,
        Method::GET,
        "/2015-03-31/functions/bad",
        Value::Null,
    )
    .await;
    assert_eq!(status, 404);

    let (status, body) = call(
        &handler,
        Method::POST,
        "/2015-03-31/functions",
        create("plain", &zip),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(body["TracingConfig"], json!({"Mode": "PassThrough"}));
    let mut input = create("traced", &zip);
    input["TracingConfig"] = json!({"Mode": "Active"});
    let (status, body) = call(&handler, Method::POST, "/2015-03-31/functions", input).await;
    assert_eq!(status, 201);
    assert_eq!(body["TracingConfig"], json!({"Mode": "Active"}));
    let (status, _) = call(
        &handler,
        Method::POST,
        "/2015-03-31/functions/traced/versions",
        json!({}),
    )
    .await;
    assert_eq!(status, 201);

    // An empty TracingConfig or one without Mode changes nothing; invalid modes change nothing.
    for config in [json!({}), json!({"Mode": "Off"})] {
        call(
            &handler,
            Method::PUT,
            "/2015-03-31/functions/traced/configuration",
            json!({"TracingConfig": config}),
        )
        .await;
    }
    let (status, body) = call(
        &handler,
        Method::PUT,
        "/2015-03-31/functions/plain/configuration",
        json!({"TracingConfig": {"Mode": "Active"}}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["TracingConfig"]["Mode"], "Active");
    let (status, body) = call(
        &handler,
        Method::PUT,
        "/2015-03-31/functions/plain/configuration",
        json!({"TracingConfig": {"Mode": "Bogus"}}),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    drop(handler);

    let restored = restore_handler(db.clone(), 0x71).unwrap();
    let (_, function) = call(
        &restored,
        Method::GET,
        "/2015-03-31/functions/traced",
        Value::Null,
    )
    .await;
    assert_eq!(function["Configuration"]["TracingConfig"]["Mode"], "Active");
    let (_, configuration) = call(
        &restored,
        Method::GET,
        "/2015-03-31/functions/plain/configuration",
        Value::Null,
    )
    .await;
    assert_eq!(configuration["TracingConfig"]["Mode"], "Active");
    let (_, versions) = call(
        &restored,
        Method::GET,
        "/2015-03-31/functions/traced/versions",
        Value::Null,
    )
    .await;
    let versions = versions["Versions"].as_array().unwrap();
    assert_eq!(versions.len(), 2);
    assert!(versions
        .iter()
        .all(|version| version["TracingConfig"]["Mode"] == "Active"));
    let (_, listed) = call(&restored, Method::GET, "/2015-03-31/functions", Value::Null).await;
    let modes = listed["Functions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["FunctionName"].clone(),
                f["TracingConfig"]["Mode"].clone(),
            )
        })
        .collect::<Vec<_>>();
    assert!(
        modes.contains(&(json!("plain"), json!("Active"))),
        "{modes:?}"
    );
    assert!(
        modes.contains(&(json!("traced"), json!("Active"))),
        "{modes:?}"
    );
    drop(restored);
    drop(db);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn image_functions_survive_restart_with_their_resolved_image() {
    let root = std::env::temp_dir().join(format!(
        "locallycloud-lambda-image-state-{}",
        uuid::Uuid::new_v4()
    ));
    let db = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
    let handler = restore_handler(db.clone(), 0x52).unwrap();
    let uri = "000000000000.dkr.ecr.us-east-1.amazonaws.com/app:v1";
    let input = json!({"FunctionName":"img","Role":"arn:aws:iam::000000000000:role/executor","PackageType":"Image","Code":{"ImageUri":uri},"ImageConfig":{"Command":["app.handler"]}});
    let image = crate::image::FunctionImage::from_ecr(
        uri,
        &crate::image::ImageUri::parse(uri).unwrap(),
        locallycloud_core::integration::ecr::EcrImage {
            manifest_digest: format!("sha256:{}", "c".repeat(64)),
            config: json!({"architecture":"arm64","config":{"Entrypoint":["/lambda-entrypoint.sh"],"Env":["A=1"]}}).to_string().into(),
            layers: vec![locallycloud_core::integration::ecr::EcrImageLayer {
                digest: format!("sha256:{}", "d".repeat(64)),
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
                size: 42,
            }],
        },
        crate::image::ImageConfig::from_input(&input).unwrap().unwrap(),
    )
    .unwrap();
    crate::control_plane::create_function_with_image(
        &handler.store,
        "us-east-1",
        "000000000000",
        &input,
        None,
        Some(image.clone()),
    )
    .unwrap();
    // Requests commit through route_durable; this test stores the resolved image directly.
    let persistence = handler.persistence.lock().unwrap().clone().unwrap();
    let staged = handler.store.stage_one("000000000000", "us-east-1", "img");
    persistence
        .commit_function(&handler.store, &staged, "000000000000", "us-east-1", "img")
        .unwrap();
    drop(handler);

    let restored = restore_handler(db, 0x52).unwrap();
    let (status, body) = call(
        &restored,
        Method::GET,
        "/2015-03-31/functions/img",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["Configuration"]["PackageType"], "Image");
    assert_eq!(body["Configuration"]["CodeSha256"], "c".repeat(64));
    assert_eq!(
        body["Configuration"]["ImageConfigResponse"]["ImageConfig"]["Command"][0],
        "app.handler"
    );
    assert_eq!(body["Code"]["ResolvedImageUri"], image.resolved_image_uri);
    let stored = restored
        .store
        .get("000000000000", "us-east-1", "img")
        .unwrap();
    assert_eq!(stored.image, Some(image));
    let _ = std::fs::remove_dir_all(root);
}
