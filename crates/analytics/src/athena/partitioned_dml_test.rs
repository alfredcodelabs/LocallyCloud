use super::*;
use std::path::Path;
use std::time::Duration;

#[tokio::test]
#[ignore = "requires the official DuckDB CLI and matching avro/iceberg extensions"]
async fn date_identity_mutations_move_rows_and_preserve_other_partitions() {
    let executable = std::env::var_os("LOCALLYCLOUD_TEST_DUCKDB_BIN").unwrap();
    let extensions = std::env::var_os("LOCALLYCLOUD_TEST_DUCKDB_EXTENSIONS_DIR").unwrap();
    let work = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("athena-identity-dml-{}", Uuid::new_v4()));
    let (registry, _) = tests::analytics_registry();
    crate::register(&registry);
    locallycloud_s3::register(&registry);
    let scope = Scope::new(tests::ACCOUNT_ID, tests::REGION);
    let weak = Arc::downgrade(&registry);
    assert!(s3_request(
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
    .unwrap()
    .status()
    .is_success());
    tests::seed_glue_catalog(&registry, &scope).await;
    let _: Value = glue_json_request(
        &weak,
        &scope,
        None,
        "CreateTable",
        json!({
            "DatabaseName": "analytics_db",
            "TableInput": {"Name": "by_day"},
            "OpenTableFormatInput": {"IcebergInput": {
                "MetadataOperation": "CREATE",
                "CreateIcebergTableInput": {
                    "Location": "s3://analytics-data/by-day",
                    "Schema": {"Type": "struct", "Fields": [
                        {"Id": 1, "Name": "id", "Type": "long", "Required": true},
                        {"Id": 2, "Name": "day", "Type": "date", "Required": false}
                    ]},
                    "PartitionSpec": {"Fields": [{
                        "SourceId": 2, "Name": "day_key", "Transform": "identity", "FieldId": 1000
                    }]}
                }
            }}
        }),
    )
    .await
    .unwrap();
    let handler = AthenaHandler::with_query_engine(
        weak,
        Some(Arc::new(DuckDbEngine::new(
            executable.into(),
            extensions.into(),
            work.clone(),
        ))),
    );
    let request = ServiceRequest {
        method: Method::POST,
        uri: Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: Bytes::new(),
        region: scope.region().into(),
        account_id: scope.account_id().into(),
        request_id: "partitioned-iceberg-dml".into(),
    };
    let insert = "MERGE INTO analytics_db.by_day t USING (
        VALUES (1::BIGINT, DATE '2026-12-15'), (2::BIGINT, DATE '2026-12-16'),
               (3::BIGINT, CAST(NULL AS DATE))
        ) s (id, day) ON t.id = s.id WHEN NOT MATCHED THEN INSERT (id, day) VALUES (s.id, s.day)";
    let update = "UPDATE analytics_db.by_day SET day = DATE '2026-12-16' WHERE id = 1";
    let old_partition = "DELETE FROM analytics_db.by_day WHERE day = DATE '2026-12-15'";
    let delete = "DELETE FROM analytics_db.by_day WHERE day = DATE '2026-12-16' AND id = 2";
    for (statement, count) in [(insert, 3), (update, 1), (old_partition, 0), (delete, 1)] {
        assert_eq!(
            query(&handler, &request, statement).await["UpdateCount"],
            count
        );
    }
    let result = query(
        &handler,
        &request,
        "SELECT id, day FROM analytics_db.by_day ORDER BY id",
    )
    .await;
    assert_eq!(
        result["ResultSet"]["Rows"],
        json!([
            {"Data": [{"VarCharValue": "id"}, {"VarCharValue": "day"}]},
            {"Data": [{"VarCharValue": "1"}, {"VarCharValue": "2026-12-16"}]},
            {"Data": [{"VarCharValue": "3"}, {}]}
        ])
    );
    tokio::fs::remove_dir_all(work).await.unwrap();
}

async fn query(handler: &AthenaHandler, request: &ServiceRequest, sql: &str) -> Value {
    let start = handler
        .start_query_execution(
            serde_json::from_value(json!({
                "QueryString": sql,
                "ResultConfiguration": {"OutputLocation": "s3://analytics-data/results/"}
            }))
            .unwrap(),
            request,
            None,
        )
        .await
        .unwrap();
    let id = start["QueryExecutionId"].as_str().unwrap();
    let record = handler
        .query(&request.account_id, &request.region, id)
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            {
                let record = record.lock().unwrap();
                match record.state {
                    QueryState::Queued | QueryState::Running => {}
                    QueryState::Succeeded => break,
                    QueryState::Failed | QueryState::Cancelled => {
                        panic!("Iceberg statement failed: {sql}: {:?}", record.reason)
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    handler
        .get_query_results(
            GetQueryResultsRequest {
                query_result_type: None,
                query_execution_id: id.into(),
                max_results: None,
                next_token: None,
            },
            request,
            None,
        )
        .await
        .unwrap()
}
