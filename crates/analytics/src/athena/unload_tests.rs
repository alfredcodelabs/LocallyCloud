use super::*;

#[test]
fn unload_parser_bounds_the_statement_and_rejects_unimplemented_options() {
    let query = "UNLOAD (SELECT 'a)''b' AS value) TO 's3://example-data/out/' WITH (format='PARQUET', compression='SNAPPY');";
    assert!(unload::parse(query).unwrap().is_some());
    assert!(unload::parse("SELECT 'UNLOAD' AS value").unwrap().is_none());
    for query in [
        "UNLOAD (SELECT 1) TO 's3://example-data/' WITH (format='CSV')",
        "UNLOAD (SELECT 1) TO 's3://example-data/' WITH (format='PARQUET', compression='other')",
        "UNLOAD (SELECT 1) TO 's3://example-data/' WITH (format='PARQUET', format='PARQUET')",
        "UNLOAD (SELECT 1) TO 's3://example-data/' WITH (format='PARQUET', partitioned_by=ARRAY['id'])",
        "UNLOAD (SELECT 1) TO 's3://example-data/' WITH (format='PARQUET'); SELECT 2",
        "UNLOAD (SELECT 1 TO 's3://example-data/' WITH (format='PARQUET')",
    ] { assert!(unload::parse(query).is_err(), "{query}"); }
}

async fn api(handler: &AthenaHandler, operation: &str, input: Value) -> Value {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static(CONTENT_TYPE));
    headers.insert(
        "x-amz-target",
        format!("AmazonAthena.{operation}").parse().unwrap(),
    );
    let response = handler
        .handle(ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers,
            body: Bytes::from(input.to_string()),
            region: tests::REGION.into(),
            account_id: tests::ACCOUNT_ID.into(),
            request_id: "unload-regression".into(),
        })
        .await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), MAX_RESULT_BYTES)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert!(status.is_success(), "{status}: {body}");
    body
}

async fn completed(handler: &AthenaHandler, id: &str) -> Value {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let response = api(handler, "GetQueryExecution", json!({"QueryExecutionId":id})).await;
            match response["QueryExecution"]["Status"]["State"]
                .as_str()
                .unwrap()
            {
                "SUCCEEDED" | "FAILED" | "CANCELLED" => return response,
                _ => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn unload_writes_snappy_parquet_and_manifest_then_glue_hive_reads_it() {
    let (registry, _) = tests::analytics_registry();
    locallycloud_s3::register(&registry);
    let weak = Arc::downgrade(&registry);
    let scope = Scope::new(tests::ACCOUNT_ID, tests::REGION);
    let response = s3_request(
        &weak,
        &scope,
        None,
        "s3:CreateBucket",
        "arn:aws:s3:::analytics-data".into(),
        Method::PUT,
        "/analytics-data".parse().unwrap(),
        HeaderMap::new(),
        Bytes::new(),
    )
    .await
    .unwrap();
    assert!(response.status().is_success());
    tests::seed_glue_catalog(&registry, &scope).await;
    let handler = AthenaHandler::new(weak.clone());
    let sql = "UNLOAD (SELECT 9007199254740993 AS id, 'value,\"quoted\"' AS payload) TO 's3://analytics-data/unloaded/' WITH (format='PARQUET', compression='SNAPPY')";
    let input = json!({"QueryString":sql,"ClientRequestToken":"unload-regression-request-token-0001","ResultConfiguration":{"OutputLocation":"s3://analytics-data/results/"}});
    let started = api(&handler, "StartQueryExecution", input.clone()).await;
    let id = started["QueryExecutionId"].as_str().unwrap();
    let response = completed(&handler, id).await;
    assert_eq!(
        response["QueryExecution"]["Status"]["State"], "SUCCEEDED",
        "{response}"
    );
    let manifest = api(
        &handler,
        "GetQueryResults",
        json!({"QueryExecutionId":id,"QueryResultType":"DATA_MANIFEST"}),
    )
    .await;
    let uri = manifest["ResultSet"]["Rows"][0]["Data"][0]["VarCharValue"]
        .as_str()
        .unwrap();
    let data = parse_s3_location(uri).unwrap();
    let body = get_object(&weak, &scope, None, &data.bucket, &data.key, 0)
        .await
        .unwrap();
    let reader = SerializedFileReader::new(body.clone()).unwrap();
    assert_eq!(
        reader.metadata().row_group(0).column(0).compression(),
        parquet::basic::Compression::SNAPPY
    );
    assert_eq!(
        parquet_rows(
            body,
            &["id".into(), "payload".into()],
            &["bigint", "varchar"]
        )
        .unwrap(),
        vec![vec![
            Some("9007199254740993".into()),
            Some("value,\"quoted\"".into())
        ]]
    );
    let location = response["QueryExecution"]["Statistics"]["DataManifestLocation"]
        .as_str()
        .unwrap();
    assert!(location.ends_with(&format!("{id}-manifest.csv")));
    let location = parse_s3_location(location).unwrap();
    let manifest_body = get_object(&weak, &scope, None, &location.bucket, &location.key, 0)
        .await
        .unwrap();
    assert_eq!(
        sql::result_csv_rows(&manifest_body, 1).unwrap(),
        vec![vec![Some(uri.to_owned())]]
    );
    assert_eq!(
        api(&handler, "StartQueryExecution", input).await["QueryExecutionId"],
        id
    );
    put_object(
        &weak,
        &scope,
        None,
        "analytics-data",
        "unloaded/_SUCCESS",
        Bytes::new(),
        0,
    )
    .await
    .unwrap();
    let _: Value = glue_json_request(&weak,&scope,None,"CreateTable",json!({"CatalogId":scope.account_id(),"DatabaseName":"analytics_db","TableInput":{
        "Name":"hive_items","StorageDescriptor":{"Columns":[{"Name":"id","Type":"bigint"},{"Name":"payload","Type":"string"}],
        "Location":"s3://analytics-data/unloaded/","InputFormat":flat::PARQUET_INPUT_FORMAT,"SerdeInfo":{"SerializationLibrary":flat::PARQUET_SERDE}}
    }})).await.unwrap();
    let query = api(&handler,"StartQueryExecution",json!({"QueryString":"SELECT id, payload FROM analytics_db.hive_items","ResultConfiguration":{"OutputLocation":"s3://analytics-data/results/"}})).await;
    let query_id = query["QueryExecutionId"].as_str().unwrap();
    let response = completed(&handler, query_id).await;
    assert_eq!(
        response["QueryExecution"]["Status"]["State"], "SUCCEEDED",
        "{response}"
    );
    let rows = api(
        &handler,
        "GetQueryResults",
        json!({"QueryExecutionId":query_id}),
    )
    .await;
    assert_eq!(
        rows["ResultSet"]["Rows"][1]["Data"][0]["VarCharValue"],
        "9007199254740993"
    );
    let before = list_objects(
        &weak,
        &scope,
        None,
        &parse_s3_location("s3://analytics-data/unloaded/").unwrap(),
    )
    .await
    .unwrap();
    let rejected = api(&handler,"StartQueryExecution",json!({"QueryString":sql,"ResultConfiguration":{"OutputLocation":"s3://analytics-data/results/"}})).await;
    let rejected = completed(&handler, rejected["QueryExecutionId"].as_str().unwrap()).await;
    assert_eq!(rejected["QueryExecution"]["Status"]["State"], "FAILED");
    assert!(rejected["QueryExecution"]["Status"]["StateChangeReason"]
        .as_str()
        .unwrap()
        .contains("must be empty"));
    assert_eq!(
        list_objects(
            &weak,
            &scope,
            None,
            &parse_s3_location("s3://analytics-data/unloaded/").unwrap()
        )
        .await
        .unwrap(),
        before
    );
}
