//! Public HTTP ingestion gates using the real Core front door and native workers.
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::response::Response;
use base64::Engine;
use bytes::Bytes;
use locallycloud::server::LocallyCloudServer;
use locallycloud_core::config::LocallyCloudConfig;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::{
    AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
    ServiceRoleAuthorizationRequest,
};
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use serde_json::{json, Value};
use tokio::sync::{oneshot, Barrier, Notify};

use crate::commit_test::{pointer, read_physical_rows, ConcurrentReads, FailOnce, Fixture, Stage};

struct WireServer {
    base: String,
    client: reqwest::Client,
    shutdown: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), locallycloud::server::ServerError>>,
    firehose: crate::FirehoseHandle,
}

impl WireServer {
    async fn start(registry: Arc<ServiceRegistry>) -> Self {
        let firehose = crate::register(&registry);
        Self::start_registered(registry, firehose).await
    }

    async fn start_registered(
        registry: Arc<ServiceRegistry>,
        firehose: crate::FirehoseHandle,
    ) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let config = LocallyCloudConfig::resolve(&|key| match key {
            "LOCALLYCLOUD_UI" => Some("off".into()),
            "LOCALLYCLOUD_ALLOW_HTTP" => Some("true".into()),
            "LOCALLYCLOUD_LEGACY_BACKEND_URL" => Some("http://127.0.0.1:1".into()),
            _ => None,
        })
        .unwrap();
        let (shutdown, stop) = oneshot::channel();
        let (ready, started) = oneshot::channel();
        let task = tokio::spawn(LocallyCloudServer::new(config, registry).run_on_listener(
            listener,
            async move {
                let _ = stop.await;
            },
            move || {
                ready.send(()).unwrap();
            },
        ));
        tokio::time::timeout(Duration::from_secs(10), started)
            .await
            .unwrap()
            .unwrap();
        Self {
            base: format!("http://{address}"),
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            shutdown,
            task,
            firehose,
        }
    }

    async fn send_response(&self, target: &str, body: Value) -> reqwest::Response {
        let service = match target.split('.').next().unwrap() {
            "Firehose_20150804" => "firehose",
            "AWSGlue" => "glue",
            "AmazonAthena" => "athena",
            "Logs_20140328" => "logs",
            "GraniteServiceVersion20100801" => "monitoring",
            _ => panic!("unknown test service"),
        };
        self.client
            .post(&self.base)
            .header("x-amz-target", target)
            .header(
                "content-type",
                if service == "monitoring" {
                    "application/x-amz-json-1.0"
                } else {
                    "application/x-amz-json-1.1"
                },
            )
            .header(
                "authorization",
                format!(
                    "AWS4-HMAC-SHA256 Credential=test/19700101/us-east-1/{service}/aws4_request"
                ),
            )
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    async fn send(&self, target: &str, body: Value) -> (reqwest::StatusCode, Value) {
        let response = self.send_response(target, body).await;
        let status = response.status();
        let bytes = response.bytes().await.unwrap();
        let value = if bytes.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    async fn call(&self, target: &str, body: Value) -> Value {
        let (status, value) = self.send(target, body).await;
        assert!(status.is_success(), "{target}: {status}: {value}");
        value
    }

    async fn get(&self, uri: &str) -> Bytes {
        let path = uri.strip_prefix("s3:/").unwrap();
        let response = self
            .client
            .get(format!("{}{path}", self.base))
            .header(
                "authorization",
                "AWS4-HMAC-SHA256 Credential=test/19700101/us-east-1/s3/aws4_request",
            )
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success(), "GET {uri}");
        response.bytes().await.unwrap()
    }

    async fn create_stream(&self, name: &str) {
        self.create_stream_with_policy(name, 0, 300).await;
    }

    async fn create_stream_with_policy(&self, name: &str, interval: u32, retry: u32) {
        self.call(
            "Firehose_20150804.CreateDeliveryStream",
            Self::stream_config(name, interval, retry),
        )
        .await;
    }

    fn stream_config(name: &str, interval: u32, retry: u32) -> Value {
        let role = "arn:aws:iam::000000000000:role/firehose";
        json!({"DeliveryStreamName":name,"IcebergDestinationConfiguration":{"AppendOnly":true,
            "BufferingHints":{"SizeInMBs":1,"IntervalInSeconds":interval},"RetryOptions":{"DurationInSeconds":retry},
            "CatalogConfiguration":{"CatalogARN":"arn:aws:glue:us-east-1:000000000000:catalog"},
            "RoleARN":role,"S3Configuration":{"RoleARN":role,"BucketARN":"arn:aws:s3:::ack-loss-lake"},
            "DestinationTableConfigurationList":[{"DestinationDatabaseName":"lake","DestinationTableName":"events"}]}})
    }

    async fn backup_keys(&self) -> Vec<String> {
        self.keys("errors/").await
    }

    async fn keys(&self, prefix: &str) -> Vec<String> {
        let xml = self
            .get(&format!("s3://ack-loss-lake/?prefix={prefix}"))
            .await;
        let xml = std::str::from_utf8(&xml).unwrap();
        xml.split("<Key>")
            .skip(1)
            .map(|s| s.split("</Key>").next().unwrap().to_owned())
            .collect()
    }

    async fn wait_for_keys(&self, prefix: &str, count: usize) -> Vec<String> {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let keys = self.keys(prefix).await;
                if keys.len() >= count {
                    break keys;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap()
    }

    async fn wait_backup(&self, name: &str) -> Value {
        self.wait_backup_count(name, 1).await
    }

    async fn wait_backup_count(&self, name: &str, count: u64) -> Value {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let d = self
                    .call(
                        "Firehose_20150804.DescribeDeliveryStream",
                        json!({"DeliveryStreamName":name}),
                    )
                    .await;
                if d["DeliveryStreamDescription"]["LocallyCloudBackup"]["BackedUpRecordCount"]
                    == count
                {
                    return d;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap()
    }

    async fn put(&self, name: &str, id: i64, batch: bool) {
        let record = json!({"Data":base64::engine::general_purpose::STANDARD.encode(json!({"id":id,"payload":format!("row-{id}")}).to_string())});
        let value = if batch {
            let value = self
                .call(
                    "Firehose_20150804.PutRecordBatch",
                    json!({"DeliveryStreamName":name,"Records":[record]}),
                )
                .await;
            assert_eq!(value["FailedPutCount"], 0);
            value["RequestResponses"][0].clone()
        } else {
            self.call(
                "Firehose_20150804.PutRecord",
                json!({"DeliveryStreamName":name,"Record":record}),
            )
            .await
        };
        assert!(!value["RecordId"].as_str().unwrap().is_empty());
    }

    async fn table(&self) -> Value {
        self.call(
            "AWSGlue.GetTable",
            json!({"DatabaseName":"lake","Name":"events"}),
        )
        .await
    }

    async fn rows(&self) -> Vec<(i64, String)> {
        let id = self.call("AmazonAthena.StartQueryExecution", json!({
            "QueryString":"SELECT id, payload FROM lake.events", "QueryExecutionContext":{"Database":"lake"},
            "ResultConfiguration":{"OutputLocation":"s3://ack-loss-lake/results/"}})).await["QueryExecutionId"].as_str().unwrap().to_owned();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let execution = self
                    .call(
                        "AmazonAthena.GetQueryExecution",
                        json!({"QueryExecutionId":id}),
                    )
                    .await;
                match execution["QueryExecution"]["Status"]["State"]
                    .as_str()
                    .unwrap()
                {
                    "SUCCEEDED" => break,
                    "FAILED" | "CANCELLED" => panic!("query failed: {execution}"),
                    _ => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .unwrap();
        let result = self
            .call(
                "AmazonAthena.GetQueryResults",
                json!({"QueryExecutionId":id}),
            )
            .await;
        let mut rows: Vec<_> = result["ResultSet"]["Rows"]
            .as_array()
            .unwrap()
            .iter()
            .skip(1)
            .map(|r| {
                (
                    r["Data"][0]["VarCharValue"]
                        .as_str()
                        .unwrap()
                        .parse::<i64>()
                        .unwrap(),
                    r["Data"][1]["VarCharValue"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        rows.sort();
        rows
    }

    async fn wait_rows(&self, expected: &[(i64, String)]) {
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if self.rows().await == expected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
    }

    async fn delete_stream(&self, name: &str) {
        self.call(
            "Firehose_20150804.DeleteDeliveryStream",
            json!({"DeliveryStreamName":name}),
        )
        .await;
    }

    async fn stop(self) {
        self.firehose.shutdown().await;
        self.shutdown.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
// https://docs.aws.amazon.com/firehose/latest/dev/s3-prefixes.html
async fn http_extended_s3_timestamp_prefix_works_without_dynamic_partitioning() {
    let fixture = Fixture::new().await;
    let wire = WireServer::start(fixture.registry.clone()).await;
    wire.call(
        "Firehose_20150804.CreateDeliveryStream",
        json!({
            "DeliveryStreamName": "timestamp-events",
            "ExtendedS3DestinationConfiguration": {
                "BucketARN": "arn:aws:s3:::ack-loss-lake",
                "RoleARN": "arn:aws:iam::000000000000:role/firehose",
                "Prefix": "ts/date=!{timestamp:yyyy-MM-dd}/",
                "ErrorOutputPrefix": "ts-errors/!{firehose:error-output-type}/",
                "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60}
            }
        }),
    )
    .await;
    let record = b"{\"id\":1}";
    wire.call(
        "Firehose_20150804.PutRecord",
        json!({"DeliveryStreamName": "timestamp-events", "Record": {
            "Data": base64::engine::general_purpose::STANDARD.encode(record)
        }}),
    )
    .await;
    let keys = wire.wait_for_keys("ts/date=", 1).await;
    assert_eq!(keys.len(), 1);
    let key = &keys[0];
    let (prefix, name) = key.rsplit_once('/').unwrap();
    let suffix = name.strip_prefix("timestamp-events-1-").unwrap();
    assert_eq!(prefix, format!("ts/date={}", &suffix[..10]));
    assert_eq!(
        wire.get(&format!("s3://ack-loss-lake/{key}")).await,
        &record[..]
    );
    wire.stop().await;
}

#[tokio::test]
async fn http_accounting_ledger_schema_delivers_all_33_columns_to_athena() {
    let fixture = Fixture::new().await;
    let wire = WireServer::start(fixture.registry.clone()).await;
    // Accounting's ledger schema, including its original field IDs and partition source.
    let columns = [
        ("phase_id", "string"),
        ("mode", "string"),
        ("phase_type", "string"),
        ("transaction_id", "string"),
        ("transaction_type", "string"),
        ("parent_transaction_id", "string"),
        ("entry_id", "string"),
        ("journal_id", "string"),
        ("order", "int"),
        ("payment_id", "string"),
        ("payment_code", "string"),
        ("company_id", "string"),
        ("card_brand", "string"),
        ("type", "string"),
        ("card_type", "string"),
        ("issuer_tax_id", "string"),
        ("financing_data", "string"),
        ("flow_id", "string"),
        ("flow_version", "string"),
        ("account", "string"),
        ("branch_code", "string"),
        ("side", "string"),
        ("amount_minor", "long"),
        ("operation_date", "date"),
        ("accounting_date", "date"),
        ("installments", "int"),
        ("installment_number", "int"),
        ("created_at", "timestamp"),
        ("date", "string"),
        ("entry_count", "int"),
        ("source_key", "string"),
        ("mapping_version", "int"),
        ("journal_type", "string"),
    ];
    let fields = columns.iter().enumerate().map(|(index, (name, kind))| {
        json!({"Id":index+1,"Name":name,"Type":kind,"Required":matches!(index+1, 1|2|7|8)})
    }).collect::<Vec<_>>();
    wire.call("AWSGlue.CreateTable", json!({"DatabaseName":"lake","Name":"ledger",
        "OpenTableFormatInput":{"IcebergInput":{"MetadataOperation":"CREATE","Version":"2",
        "CreateIcebergTableInput":{"Location":"s3://ack-loss-lake/ledger/",
            "Schema":{"Type":"struct","SchemaId":0,"IdentifierFieldIds":[2,1,8,7],"Fields":fields},
            "PartitionSpec":{"SpecId":0,"Fields":[{"SourceId":29,"Transform":"identity","Name":"date","FieldId":1000}]}
        }}}})).await;
    let mut config = WireServer::stream_config("ledger", 0, 300);
    config["IcebergDestinationConfiguration"]["DestinationTableConfigurationList"][0]
        ["DestinationTableName"] = json!("ledger");
    wire.call("Firehose_20150804.CreateDeliveryStream", config)
        .await;
    let ledger = json!({"DatabaseName":"lake","Name":"ledger"});
    let initial_metadata = wire.call("AWSGlue.GetTable", ledger.clone()).await;
    let record = columns
        .iter()
        .map(|(name, kind)| {
            let value = match *kind {
                "int" | "long" => json!(42),
                "date" => json!("2026-11-26"),
                "timestamp" => json!("2026-11-26T12:34:56Z"),
                "string" => json!(format!("value_{name}")),
                _ => unreachable!(),
            };
            (name.to_string(), value)
        })
        .collect::<serde_json::Map<_, _>>();
    wire.call("Firehose_20150804.PutRecord", json!({"DeliveryStreamName":"ledger","Record":{
        "Data":base64::engine::general_purpose::STANDARD.encode(Value::Object(record).to_string())
    }})).await;
    // Deleting an active stream can discard pending records. Wait for Glue to publish the commit.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let committed = wire.call("AWSGlue.GetTable", ledger.clone()).await;
            if pointer(&committed) != pointer(&initial_metadata) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Firehose did not commit the ledger record");
    wire.delete_stream("ledger").await;
    let id = wire.call("AmazonAthena.StartQueryExecution", json!({
        "QueryString":"SELECT * FROM lake.ledger", "QueryExecutionContext":{"Database":"lake"},
        "ResultConfiguration":{"OutputLocation":"s3://ack-loss-lake/results/"}
    })).await["QueryExecutionId"].as_str().unwrap().to_owned();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let execution = wire
                .call(
                    "AmazonAthena.GetQueryExecution",
                    json!({"QueryExecutionId":id}),
                )
                .await;
            match execution["QueryExecution"]["Status"]["State"]
                .as_str()
                .unwrap()
            {
                "SUCCEEDED" => break,
                "FAILED" | "CANCELLED" => panic!("ledger query failed: {execution}"),
                _ => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .unwrap();
    let result = wire
        .call(
            "AmazonAthena.GetQueryResults",
            json!({"QueryExecutionId":id}),
        )
        .await;
    let info = result["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
        .as_array()
        .unwrap();
    assert_eq!(info.len(), 33);
    for (column, (name, _)) in info.iter().zip(&columns) {
        assert_eq!(column["Name"], *name);
    }
    let rows = result["ResultSet"]["Rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "one header and one committed record");
    let data = rows[1]["Data"].as_array().unwrap();
    assert_eq!(data.len(), 33);
    for (value, (name, kind)) in data.iter().zip(&columns) {
        let expected = match *kind {
            "int" | "long" => "42".to_owned(),
            "date" => "2026-11-26".to_owned(),
            "timestamp" => "2026-11-26T12:34:56Z".to_owned(),
            "string" => format!("value_{name}"),
            _ => unreachable!(),
        };
        assert_eq!(value["VarCharValue"], expected, "column {name}");
    }
    wire.stop().await;
}

#[tokio::test]
async fn http_iceberg_schema_width_bounds_return_specific_errors() {
    let fixture = Fixture::new().await;
    let wire = WireServer::start(fixture.registry.clone()).await;
    let table = wire.table().await;
    let mut metadata: Value = serde_json::from_slice(&wire.get(pointer(&table)).await).unwrap();
    let max = crate::iceberg::MAX_SCHEMA_FIELDS;
    for count in [0, 32, 33, max, max + 1] {
        metadata["schemas"][0]["fields"] = (1..=count)
            .map(|id| json!({"id":id,"name":format!("column_{id}"),"type":"string","required":false}))
            .collect::<Vec<_>>().into();
        metadata["last-column-id"] = json!(count);
        fixture.replace_metadata(&metadata).await;
        let name = format!("width-{count}");
        let (status, result) = wire
            .send(
                "Firehose_20150804.CreateDeliveryStream",
                WireServer::stream_config(&name, 0, 300),
            )
            .await;
        if count == 0 || count > max {
            assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{result}");
            assert_eq!(result["__type"], "InvalidArgumentException");
            assert_eq!(result["message"], format!(
                "Local Iceberg writer supports between 1 and {max} columns; table schema has {count}"
            ));
            let (_, missing) = wire
                .send(
                    "Firehose_20150804.DescribeDeliveryStream",
                    json!({"DeliveryStreamName":name}),
                )
                .await;
            assert_eq!(missing["__type"], "ResourceNotFoundException");
        } else {
            assert!(status.is_success(), "{count}: {result}");
            wire.delete_stream(&name).await;
        }
    }
    wire.stop().await;
}

#[tokio::test]
async fn http_update_destination_preserves_identity_queues_and_omitted_configuration() {
    let fixture = Fixture::new().await;
    let decisions = Arc::new(RoleDecisions::default());
    fixture
        .registry
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            locallycloud_core::registry::ServiceMetadata::new(
                locallycloud_core::registry::AwsProtocol::Query,
                None,
            ),
            decisions.clone(),
            decisions.clone(),
        );
    let wire = WireServer::start(fixture.registry.clone()).await;
    let mut config = WireServer::stream_config("update-buffer", 300, 77);
    config["IcebergDestinationConfiguration"]["BufferingHints"]["SizeInMBs"] = json!(128);
    wire.call("Firehose_20150804.CreateDeliveryStream", config)
        .await;
    wire.put("update-buffer", 1, false).await;
    let describe = json!({"DeliveryStreamName":"update-buffer"});
    let before = wire
        .call("Firehose_20150804.DescribeDeliveryStream", describe.clone())
        .await;
    let description = &before["DeliveryStreamDescription"];
    let update = json!({"DeliveryStreamName":"update-buffer",
        "CurrentDeliveryStreamVersionId":description["VersionId"],
        "DestinationId":description["Destinations"][0]["DestinationId"],
        "IcebergDestinationUpdate":{"BufferingHints":{"IntervalInSeconds":120,"SizeInMBs":128}}});
    let (status, empty) = wire
        .send("Firehose_20150804.UpdateDestination", update.clone())
        .await;
    assert!(status.is_success(), "{empty}");
    assert_eq!(empty, json!({}), "successful update has an empty HTTP body");
    let after = wire
        .call("Firehose_20150804.DescribeDeliveryStream", describe.clone())
        .await;
    let mut expected = before.clone();
    expected["DeliveryStreamDescription"]["VersionId"] = json!("2");
    expected["DeliveryStreamDescription"]["Destinations"][0]["IcebergDestinationDescription"]
        ["BufferingHints"]["IntervalInSeconds"] = json!(120);
    assert_eq!(
        after, expected,
        "only version and requested buffering change"
    );
    let (status, stale) = wire
        .send("Firehose_20150804.UpdateDestination", update.clone())
        .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(stale["__type"], "ConcurrentModificationException");
    assert_eq!(
        wire.call("Firehose_20150804.DescribeDeliveryStream", describe.clone())
            .await,
        after
    );
    for invalid in [
        json!({"DestinationId":"missing"}),
        json!({"IcebergDestinationUpdate":{"BufferingHints":{"IntervalInSeconds":120}}}),
        json!({"IcebergDestinationUpdate":{"BufferingHints":{"IntervalInSeconds":901,"SizeInMBs":128}}}),
        json!({"IcebergDestinationUpdate":{"BufferingHints":{"IntervalInSeconds":120,"SizeInMBs":129}}}),
    ] {
        let mut request = update.clone();
        request["CurrentDeliveryStreamVersionId"] = json!("2");
        for (key, value) in invalid.as_object().unwrap() {
            request[key] = value.clone();
        }
        let (status, error) = wire
            .send("Firehose_20150804.UpdateDestination", request)
            .await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(error["__type"], "InvalidArgumentException");
        assert_eq!(
            wire.call("Firehose_20150804.DescribeDeliveryStream", describe.clone())
                .await,
            after
        );
    }
    decisions.deny_update.store(true, Ordering::Release);
    let mut denied = update.clone();
    denied["CurrentDeliveryStreamVersionId"] = json!("2");
    let (status, error) = wire
        .send("Firehose_20150804.UpdateDestination", denied)
        .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_eq!(error["__type"], "AccessDeniedException");
    assert_eq!(
        wire.call("Firehose_20150804.DescribeDeliveryStream", describe)
            .await,
        after
    );
    decisions.deny_update.store(false, Ordering::Release);
    let mut flush = update;
    flush["CurrentDeliveryStreamVersionId"] = json!("2");
    flush["IcebergDestinationUpdate"]["BufferingHints"]["IntervalInSeconds"] = json!(0);
    wire.call("Firehose_20150804.UpdateDestination", flush)
        .await;
    wire.wait_rows(&[(0, "row-0".into()), (1, "row-1".into())])
        .await;
    wire.delete_stream("update-buffer").await;
    wire.stop().await;
}

struct HoldFailure {
    inner: Arc<dyn NativeHandler>,
    ready: Notify,
    release: Notify,
}

#[async_trait]
impl NativeHandler for HoldFailure {
    async fn handle(&self, request: ServiceRequest) -> Response {
        let response = self.inner.handle(request).await;
        if response.status() == 503 {
            self.ready.notify_one();
            self.release.notified().await;
        }
        response
    }
}

#[tokio::test]
async fn http_firehose_workers_retry_real_catalog_conflict_and_preserve_both_batches() {
    let fixture = Fixture::new().await;
    let second_registry = ServiceRegistry::with_known_services();
    for service in ["s3", "glue", "athena"] {
        let name = ServiceName::new(service);
        let shared = fixture.registry.lookup(&name).unwrap();
        second_registry.register_native(name, shared.metadata, shared.handler.unwrap());
    }
    let first = WireServer::start(fixture.registry.clone()).await;
    let second = WireServer::start(second_registry.clone()).await;
    first.create_stream("writer-a").await;
    second.create_stream("writer-b").await;
    let original = fixture.registry.lookup(&ServiceName::new("glue")).unwrap();
    let gate = Arc::new(ConcurrentReads {
        inner: original.handler.unwrap(),
        barrier: Barrier::new(2),
        reads: AtomicUsize::new(0),
        conflicts: AtomicUsize::new(0),
        versions: Mutex::new(Vec::new()),
    });
    for registry in [&fixture.registry, &second_registry] {
        registry.register_native(
            ServiceName::new("glue"),
            original.metadata.clone(),
            gate.clone(),
        );
    }
    tokio::join!(
        first.put("writer-a", 1, false),
        second.put("writer-b", 2, true)
    );
    // Keep observer queries out of the first two catalog reads used by the gate.
    tokio::time::timeout(Duration::from_secs(8), async {
        while gate.reads.load(Ordering::Acquire) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let expected = [
        (0, "row-0".into()),
        (1, "row-1".into()),
        (2, "row-2".into()),
    ];
    first.wait_rows(&expected).await;
    first.delete_stream("writer-a").await;
    second.delete_stream("writer-b").await;
    assert_eq!(*gate.versions.lock().unwrap(), ["2", "2"]);
    assert_eq!(gate.conflicts.load(Ordering::Acquire), 1);
    let table = first.table().await;
    let (metadata, physical) =
        read_physical_rows(async |uri| first.get(uri).await, pointer(&table)).await;
    assert_eq!(physical, expected);
    assert_eq!(metadata["snapshots"].as_array().unwrap().len(), 3);
    assert_eq!(metadata["last-sequence-number"], 3);
    first.stop().await;
    second.stop().await;
}

#[tokio::test]
async fn http_ingestion_recovers_each_publication_fault_without_partial_snapshots() {
    for stage in [
        Stage::Data,
        Stage::Manifest,
        Stage::ManifestList,
        Stage::Metadata,
        Stage::Catalog,
    ] {
        for after_write in [false, true] {
            let fixture = Fixture::new().await;
            let wire = WireServer::start(fixture.registry.clone()).await;
            wire.create_stream("fault-stream").await;
            let previous = wire.table().await;
            let service = ServiceName::new(if stage == Stage::Catalog {
                "glue"
            } else {
                "s3"
            });
            let original = fixture.registry.lookup(&service).unwrap();
            let fault = Arc::new(FailOnce {
                inner: original.handler.unwrap(),
                stage,
                after_write,
                fired: AtomicBool::new(false),
            });
            let held = Arc::new(HoldFailure {
                inner: fault.clone(),
                ready: Notify::new(),
                release: Notify::new(),
            });
            fixture
                .registry
                .register_native(service, original.metadata, held.clone());
            wire.put("fault-stream", 1, after_write).await;
            tokio::time::timeout(Duration::from_secs(8), held.ready.notified())
                .await
                .unwrap();
            assert!(fault.fired.load(Ordering::Acquire));
            let failed = wire.table().await;
            let expected_before_retry = if stage == Stage::Catalog && after_write {
                assert_ne!(pointer(&failed), pointer(&previous));
                vec![(0, "row-0".into()), (1, "row-1".into())]
            } else {
                assert_eq!(failed, previous);
                vec![(0, "row-0".into())]
            };
            assert_eq!(wire.rows().await, expected_before_retry);
            assert_eq!(
                read_physical_rows(async |uri| wire.get(uri).await, pointer(&previous))
                    .await
                    .1,
                [(0, "row-0".into())]
            );
            held.release.notify_one();
            let expected = [(0, "row-0".into()), (1, "row-1".into())];
            wire.wait_rows(&expected).await;
            wire.delete_stream("fault-stream").await;
            let table = wire.table().await;
            let (metadata, physical) =
                read_physical_rows(async |uri| wire.get(uri).await, pointer(&table)).await;
            assert_eq!(physical, expected);
            assert_eq!(metadata["snapshots"].as_array().unwrap().len(), 2);
            wire.stop().await;
        }
    }
}

#[tokio::test]
async fn http_buffering_is_per_stream_and_timer_flushes_without_more_ingestion() {
    let fixture = Fixture::new().await;
    let wire = WireServer::start(fixture.registry.clone()).await;
    wire.create_stream_with_policy("slow", 900, 300).await;
    wire.create_stream("fast").await;
    wire.put("slow", 1, false).await;
    wire.put("fast", 2, true).await;
    wire.wait_rows(&[(0, "row-0".into()), (2, "row-2".into())])
        .await;
    let description = wire
        .call(
            "Firehose_20150804.DescribeDeliveryStream",
            json!({"DeliveryStreamName":"slow"}),
        )
        .await;
    let destination = &description["DeliveryStreamDescription"]["Destinations"][0]
        ["IcebergDestinationDescription"];
    assert_eq!(destination["BufferingHints"]["IntervalInSeconds"], 900);
    assert_eq!(destination["RetryOptions"]["DurationInSeconds"], 300);
    for force in [false, true] {
        let response = wire
            .send_response(
                "Firehose_20150804.DeleteDeliveryStream",
                json!({"DeliveryStreamName":"slow","AllowForceDelete":force}),
            )
            .await;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert!(response.bytes().await.unwrap().is_empty());
        let (status, value) = wire
            .send(
                "Firehose_20150804.DescribeDeliveryStream",
                json!({"DeliveryStreamName":"slow"}),
            )
            .await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(value["__type"], "ResourceNotFoundException");
        if !force {
            wire.create_stream_with_policy("slow", 900, 300).await;
            wire.put("slow", 4, false).await;
        }
    }
    wire.create_stream_with_policy("timer", 1, 300).await;
    let before = std::time::Instant::now();
    wire.put("timer", 3, false).await;
    wire.wait_rows(&[
        (0, "row-0".into()),
        (2, "row-2".into()),
        (3, "row-3".into()),
    ])
    .await;
    assert!(before.elapsed() >= Duration::from_secs(1));
    wire.delete_stream("fast").await;
    wire.delete_stream("timer").await;
    wire.stop().await;
}

#[tokio::test]
async fn http_zero_retry_duration_retains_failure_and_explicit_retry_preserves_rows() {
    let fixture = Fixture::new().await;
    let wire = WireServer::start(fixture.registry.clone()).await;
    wire.create_stream_with_policy("no-retry", 0, 0).await;
    let original = fixture.registry.lookup(&ServiceName::new("s3")).unwrap();
    let fault = Arc::new(FailOnce {
        inner: original.handler.unwrap(),
        stage: Stage::Metadata,
        after_write: false,
        fired: AtomicBool::new(false),
    });
    fixture
        .registry
        .register_native(ServiceName::new("s3"), original.metadata, fault.clone());
    wire.put("no-retry", 1, false).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let description = wire
                .call(
                    "Firehose_20150804.DescribeDeliveryStream",
                    json!({"DeliveryStreamName":"no-retry"}),
                )
                .await;
            let failure = &description["DeliveryStreamDescription"]["LocallyCloudDeliveryFailure"];
            if failure["State"] == "RETRY_EXHAUSTED" {
                assert_eq!(failure["Attempts"], 1);
                assert_eq!(failure["RetainedRecordCount"], 1);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(fault.fired.load(Ordering::Acquire));
    assert_eq!(wire.rows().await, [(0, "row-0".into())]);
    wire.call(
        "Firehose_20150804.LocallyCloudRetryDeliveryStream",
        json!({"DeliveryStreamName":"no-retry"}),
    )
    .await;
    wire.wait_rows(&[(0, "row-0".into()), (1, "row-1".into())])
        .await;
    wire.delete_stream("no-retry").await;
    let table = wire.table().await;
    let (metadata, rows) =
        read_physical_rows(async |uri| wire.get(uri).await, pointer(&table)).await;
    assert_eq!(rows, [(0, "row-0".into()), (1, "row-1".into())]);
    assert_eq!(metadata["snapshots"].as_array().unwrap().len(), 2);
    wire.stop().await;
}

struct BackupAckLoss {
    inner: Arc<dyn NativeHandler>,
    fired: AtomicBool,
}

#[async_trait]
impl NativeHandler for BackupAckLoss {
    async fn handle(&self, request: ServiceRequest) -> Response {
        let fail = request.method == http::Method::PUT
            && request.uri.path().starts_with("/ack-loss-lake/errors/")
            && !self.fired.swap(true, Ordering::AcqRel);
        let response = self.inner.handle(request).await;
        if fail {
            assert!(response.status().is_success());
            return Response::builder()
                .status(503)
                .body(axum::body::Body::from(
                    "<Error><Code>InternalError</Code></Error>",
                ))
                .unwrap();
        }
        response
    }
}

#[tokio::test]
async fn http_backup_ack_loss_retries_only_backup_and_logs_are_sanitized() {
    let fixture = Fixture::new().await;
    locallycloud_cloudwatch_monitoring::register(&fixture.registry);
    locallycloud_cloudwatch_logs::register(&fixture.registry).unwrap();
    let wire = WireServer::start(fixture.registry.clone()).await;
    wire.call(
        "Logs_20140328.CreateLogGroup",
        json!({"logGroupName":"/test/firehose"}),
    )
    .await;
    for name in ["primary", "backup"] {
        wire.call(
            "Logs_20140328.CreateLogStream",
            json!({"logGroupName":"/test/firehose","logStreamName":name}),
        )
        .await;
    }
    let mut config = WireServer::stream_config("backup", 0, 0);
    let dest = &mut config["IcebergDestinationConfiguration"];
    dest["S3BackupMode"] = json!("FailedDataOnly");
    dest["CloudWatchLoggingOptions"] =
        json!({"Enabled":true,"LogGroupName":"/test/firehose","LogStreamName":"primary"});
    dest["S3Configuration"]["ErrorOutputPrefix"] = json!("unused-global/");
    dest["S3Configuration"]["CloudWatchLoggingOptions"] =
        json!({"Enabled":true,"LogGroupName":"/test/firehose","LogStreamName":"backup"});
    dest["DestinationTableConfigurationList"][0]["S3ErrorOutputPrefix"] = json!("errors/");
    wire.call("Firehose_20150804.CreateDeliveryStream", config)
        .await;
    let description = wire
        .call(
            "Firehose_20150804.DescribeDeliveryStream",
            json!({"DeliveryStreamName":"backup"}),
        )
        .await;
    let destination = &description["DeliveryStreamDescription"]["Destinations"][0]
        ["IcebergDestinationDescription"];
    assert_eq!(
        destination["S3DestinationDescription"]["ErrorOutputPrefix"],
        "unused-global/"
    );
    assert_eq!(
        destination["DestinationTableConfigurationList"][0]["S3ErrorOutputPrefix"],
        "errors/"
    );
    let original = fixture.registry.lookup(&ServiceName::new("s3")).unwrap();
    let primary = Arc::new(FailOnce {
        inner: original.handler.unwrap(),
        stage: Stage::Metadata,
        after_write: false,
        fired: AtomicBool::new(false),
    });
    let backup = Arc::new(BackupAckLoss {
        inner: primary,
        fired: AtomicBool::new(false),
    });
    let held = Arc::new(HoldFailure {
        inner: backup.clone(),
        ready: Notify::new(),
        release: Notify::new(),
    });
    fixture
        .registry
        .register_native(ServiceName::new("s3"), original.metadata, held.clone());
    let raw = [
        br#"{"id":1,"payload":"DO_NOT_LOG_RECORD_OR_CREDENTIALS"}"#.as_slice(),
        br#"{"id":2,"payload":"second row"}"#.as_slice(),
    ];
    let before_put = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    let records =
        raw.map(|record| json!({"Data":base64::engine::general_purpose::STANDARD.encode(record)}));
    wire.call(
        "Firehose_20150804.PutRecordBatch",
        json!({"DeliveryStreamName":"backup","Records":records}),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(5), held.ready.notified())
        .await
        .unwrap();
    held.release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), held.ready.notified())
        .await
        .unwrap();
    assert!(backup.fired.load(Ordering::Acquire));
    assert_eq!(wire.rows().await, [(0, "row-0".into())]);
    let keys = wire.backup_keys().await;
    assert_eq!(keys.len(), 1);
    let bytes = wire.get(&format!("s3://ack-loss-lake/{}", keys[0])).await;
    let after_backup = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    let recovered: Vec<_> = serde_json::Deserializer::from_slice(&bytes)
        .into_iter::<Value>()
        .map(|envelope| {
            let envelope = envelope.unwrap();
            let arrival = i128::from(envelope["arrivalTimestamp"].as_u64().unwrap());
            let ended = i128::from(envelope["attemptEndingTimestamp"].as_u64().unwrap());
            assert!((before_put..=after_backup).contains(&arrival));
            assert!((arrival..=after_backup).contains(&ended));
            assert_eq!(envelope["attemptsMade"], 1);
            base64::engine::general_purpose::STANDARD
                .decode(envelope["rawData"].as_str().unwrap())
                .unwrap()
        })
        .collect();
    assert_eq!(recovered, raw);
    held.release.notify_one();
    let completed = wire.wait_backup_count("backup", 2).await;
    assert_eq!(
        completed["DeliveryStreamDescription"]["LocallyCloudBackup"]["Phase"],
        "Primary"
    );
    assert_eq!(wire.backup_keys().await, keys);
    assert_eq!(
        wire.get(&format!("s3://ack-loss-lake/{}", keys[0])).await,
        bytes
    );
    assert_eq!(wire.rows().await, [(0, "row-0".into())]);
    for name in ["primary", "backup"] {
        let logs = wire
            .call(
                "Logs_20140328.GetLogEvents",
                json!({"logGroupName":"/test/firehose","logStreamName":name}),
            )
            .await;
        let events = logs["events"].as_array().unwrap();
        if name == "backup" {
            assert!(
                events.is_empty(),
                "FailedDataOnly must use the primary log stream"
            );
            continue;
        }
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|e| e["message"]
            .as_str()
            .unwrap()
            .contains("Iceberg delivery failed")));
        assert!(events.iter().any(|e| e["message"]
            .as_str()
            .unwrap()
            .contains("S3 error backup failed")));
        let text = logs.to_string();
        assert!(!text.contains("DO_NOT_LOG_RECORD_OR_CREDENTIALS"));
        assert!(!text.contains("rawData"));
        assert!(!text.contains("Credential="));
        let event: Value =
            serde_json::from_str(logs["events"][0]["message"].as_str().unwrap()).unwrap();
        assert_eq!(event["errorCode"], "InternalError");
    }
    // Firehose counts rows acknowledged by S3 and publishes a stream-level series.
    // https://docs.aws.amazon.com/firehose/latest/dev/apache-iceberg-metric.html
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let statistics = json!({
        "Namespace":"AWS/Firehose","MetricName":"DeliveryToIceberg.FailedRowCount",
        "Dimensions":[{"Name":"DeliveryStreamName","Value":"backup"}],
        "StartTime":now - 60,"EndTime":now + 60,"Period":60,"Statistics":["Sum","SampleCount"]
    });
    let points = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let response = wire
                .call(
                    "GraniteServiceVersion20100801.GetMetricStatistics",
                    statistics.clone(),
                )
                .await;
            let points = response["Datapoints"].as_array().unwrap();
            if !points.is_empty() {
                break points.clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(points.len(), 1, "{points:?}");
    assert_eq!(points[0]["Sum"], 2.0);
    assert_eq!(points[0]["SampleCount"], 1.0);
    assert_eq!(points[0]["Unit"], "Count");
    wire.delete_stream("backup").await;
    wire.stop().await;
}

#[tokio::test]
async fn http_backup_validation_and_log_failure_do_not_fake_delivery() {
    let fixture = Fixture::new().await;
    locallycloud_cloudwatch_logs::register(&fixture.registry).unwrap();
    let wire = WireServer::start(fixture.registry.clone()).await;
    for (field, value) in [
        ("S3BackupMode", json!("AllData")),
        ("CloudWatchLoggingOptions", json!({"Enabled":true})),
    ] {
        let mut config = WireServer::stream_config("invalid", 0, 0);
        config["IcebergDestinationConfiguration"][field] = value;
        let (status, value) = wire
            .send("Firehose_20150804.CreateDeliveryStream", config)
            .await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(value["__type"], "InvalidArgumentException");
    }
    let mut config = WireServer::stream_config("backup-buffer-bounds", 0, 0);
    let iceberg = &mut config["IcebergDestinationConfiguration"];
    iceberg["S3BackupMode"] = json!("FailedDataOnly");
    iceberg["S3Configuration"]["ErrorOutputPrefix"] = json!("errors/");
    // The live Firehose API rejects 30 seconds for S3 backup buffering even with
    // a valid primary buffer, and identifies the backup-specific range.
    for (size, seconds) in [(128, 30), (1, 59), (128, 901), (0, 60), (129, 60)] {
        config["IcebergDestinationConfiguration"]["S3Configuration"]["BufferingHints"] =
            json!({"SizeInMBs":size,"IntervalInSeconds":seconds});
        let (status, value) = wire
            .send("Firehose_20150804.CreateDeliveryStream", config.clone())
            .await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(value["__type"], "InvalidArgumentException");
        assert_eq!(value["message"], "S3 Backup destination configuration only supports BufferingHints.IntervalInSeconds ranging from 60-900 seconds and BufferingHints.SizeInMBs ranging from 1-128 MB");
    }
    let streams = wire
        .call("Firehose_20150804.ListDeliveryStreams", json!({}))
        .await;
    assert!(streams["DeliveryStreamNames"]
        .as_array()
        .unwrap()
        .is_empty());
    for (size, seconds) in [(1, 60), (128, 900)] {
        config["IcebergDestinationConfiguration"]["S3Configuration"]["BufferingHints"] =
            json!({"SizeInMBs":size,"IntervalInSeconds":seconds});
        wire.call("Firehose_20150804.CreateDeliveryStream", config.clone())
            .await;
        wire.delete_stream("backup-buffer-bounds").await;
    }
    let mut config = WireServer::stream_config("missing-logs", 0, 0);
    config["IcebergDestinationConfiguration"]["S3BackupMode"] = json!("FailedDataOnly");
    config["IcebergDestinationConfiguration"]["S3Configuration"]["ErrorOutputPrefix"] =
        json!("errors/!{firehose:error-output-type}/");
    config["IcebergDestinationConfiguration"]["CloudWatchLoggingOptions"] =
        json!({"Enabled":true,"LogGroupName":"/missing","LogStreamName":"missing"});
    wire.call("Firehose_20150804.CreateDeliveryStream", config)
        .await;
    let original = fixture.registry.lookup(&ServiceName::new("s3")).unwrap();
    let fault = Arc::new(BackupAckLoss {
        inner: Arc::new(FailOnce {
            inner: original.handler.unwrap(),
            stage: Stage::Metadata,
            after_write: false,
            fired: AtomicBool::new(false),
        }),
        fired: AtomicBool::new(false),
    });
    fixture
        .registry
        .register_native(ServiceName::new("s3"), original.metadata, fault.clone());
    wire.put("missing-logs", 1, false).await;
    wire.wait_backup("missing-logs").await;
    assert!(fault.fired.load(Ordering::Acquire));
    assert_eq!(wire.rows().await, [(0, "row-0".into())]);
    let keys = wire.backup_keys().await;
    assert_eq!(keys.len(), 1);
    assert!(keys[0].starts_with("errors/processing-failed/"));
    wire.delete_stream("missing-logs").await;
    wire.stop().await;
}

#[tokio::test]
async fn http_disabled_logging_emits_no_events_and_unsafe_prefixes_create_no_stream() {
    let fixture = Fixture::new().await;
    locallycloud_cloudwatch_logs::register(&fixture.registry).unwrap();
    let wire = WireServer::start(fixture.registry.clone()).await;
    wire.call(
        "Logs_20140328.CreateLogGroup",
        json!({"logGroupName":"/test/disabled"}),
    )
    .await;
    wire.call(
        "Logs_20140328.CreateLogStream",
        json!({"logGroupName":"/test/disabled","logStreamName":"delivery"}),
    )
    .await;
    for prefix in [
        "../escape/",
        "/absolute/",
        "!{timestamp:yyyy}/",
        "encoded%2f/",
    ] {
        let mut config = WireServer::stream_config("invalid-prefix", 0, 0);
        config["IcebergDestinationConfiguration"]["S3BackupMode"] = json!("FailedDataOnly");
        config["IcebergDestinationConfiguration"]["S3Configuration"]["ErrorOutputPrefix"] =
            json!(prefix);
        let (status, value) = wire
            .send("Firehose_20150804.CreateDeliveryStream", config)
            .await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(value["__type"], "InvalidArgumentException");
    }
    let mut config = WireServer::stream_config("disabled-logs", 0, 0);
    config["IcebergDestinationConfiguration"]["CloudWatchLoggingOptions"] =
        json!({"Enabled":false,"LogGroupName":"/test/disabled","LogStreamName":"delivery"});
    config["IcebergDestinationConfiguration"]["S3BackupMode"] = json!("FailedDataOnly");
    config["IcebergDestinationConfiguration"]["S3Configuration"]["ErrorOutputPrefix"] =
        json!("errors/");
    config["IcebergDestinationConfiguration"]["S3Configuration"]["CloudWatchLoggingOptions"] =
        json!({"Enabled":true,"LogGroupName":"/test/disabled","LogStreamName":"delivery"});
    wire.call("Firehose_20150804.CreateDeliveryStream", config)
        .await;
    let original = fixture.registry.lookup(&ServiceName::new("s3")).unwrap();
    let fault = Arc::new(BackupAckLoss {
        inner: Arc::new(FailOnce {
            inner: original.handler.unwrap(),
            stage: Stage::Metadata,
            after_write: false,
            fired: AtomicBool::new(false),
        }),
        fired: AtomicBool::new(false),
    });
    fixture
        .registry
        .register_native(ServiceName::new("s3"), original.metadata, fault);
    wire.put("disabled-logs", 1, false).await;
    wire.wait_backup("disabled-logs").await;
    let logs = wire
        .call(
            "Logs_20140328.GetLogEvents",
            json!({"logGroupName":"/test/disabled","logStreamName":"delivery"}),
        )
        .await;
    assert!(logs["events"].as_array().unwrap().is_empty());
    assert_eq!(wire.rows().await, [(0, "row-0".into())]);
    let streams = wire
        .call("Firehose_20150804.ListDeliveryStreams", json!({}))
        .await;
    assert_eq!(streams["DeliveryStreamNames"], json!(["disabled-logs"]));
    wire.delete_stream("disabled-logs").await;
    wire.stop().await;
}

struct DenyBackup {
    inner: Arc<dyn NativeHandler>,
    denied: AtomicBool,
}

#[async_trait]
impl NativeHandler for DenyBackup {
    async fn handle(&self, request: ServiceRequest) -> Response {
        if request.method == http::Method::PUT
            && request.uri.path().starts_with("/ack-loss-lake/errors/")
            && self.denied.load(Ordering::Acquire)
        {
            return Response::builder()
                .status(403)
                .body(axum::body::Body::from(
                    "<Error><Code>AccessDenied</Code></Error>",
                ))
                .unwrap();
        }
        self.inner.handle(request).await
    }
}

#[tokio::test]
async fn http_backup_recovers_automatically_after_restart_and_delivers_the_next_batch() {
    let fixture = Fixture::new().await;
    let state_dir = std::env::temp_dir().join(format!(
        "locallycloud-firehose-unblock-{}",
        uuid::Uuid::new_v4()
    ));
    let state_path = state_dir.join("state.sqlite3");
    let state = Arc::new(
        tokio::task::spawn_blocking(move || locallycloud_state::StateDb::open(state_path))
            .await
            .unwrap()
            .unwrap(),
    );
    let policy = crate::FirehoseConfig {
        max_retry_delay_secs: 1,
        ..crate::FirehoseConfig::default()
    };
    let firehose =
        crate::register_with_state_and_config(&fixture.registry, state.clone(), policy.clone())
            .unwrap();
    let wire = WireServer::start_registered(fixture.registry.clone(), firehose).await;
    let mut config = WireServer::stream_config("blocked-backup", 0, 0);
    config["IcebergDestinationConfiguration"]["S3BackupMode"] = json!("FailedDataOnly");
    config["IcebergDestinationConfiguration"]["S3Configuration"]["ErrorOutputPrefix"] =
        json!("errors/");
    wire.call("Firehose_20150804.CreateDeliveryStream", config)
        .await;
    let original = fixture.registry.lookup(&ServiceName::new("s3")).unwrap();
    let denied = Arc::new(DenyBackup {
        inner: original.handler.unwrap(),
        denied: AtomicBool::new(true),
    });
    fixture
        .registry
        .register_native(ServiceName::new("s3"), original.metadata, denied.clone());
    let rejected = json!({"id":"invalid","payload":"malformed"});
    wire.call(
        "Firehose_20150804.PutRecord",
        json!({"DeliveryStreamName":"blocked-backup","Record":{
            "Data":base64::engine::general_purpose::STANDARD.encode(rejected.to_string())
        }}),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let description = wire
                .call(
                    "Firehose_20150804.DescribeDeliveryStream",
                    json!({"DeliveryStreamName":"blocked-backup"}),
                )
                .await;
            let d = &description["DeliveryStreamDescription"];
            assert_ne!(d["LocallyCloudDeliveryFailure"]["State"], "RETRY_EXHAUSTED");
            if d["LocallyCloudBackup"]["Attempts"]
                .as_u64()
                .is_some_and(|attempts| attempts > 6)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    wire.put("blocked-backup", 2, false).await;
    assert_eq!(wire.rows().await, [(0, "row-0".into())]);
    assert!(wire.backup_keys().await.is_empty());
    wire.stop().await;
    denied.denied.store(false, Ordering::Release);
    let firehose =
        crate::register_with_state_and_config(&fixture.registry, state.clone(), policy).unwrap();
    let wire = WireServer::start_registered(fixture.registry.clone(), firehose).await;
    wire.wait_backup("blocked-backup").await;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let rows = wire.rows().await;
            if rows.len() > 1 {
                assert_eq!(rows, [(0, "row-0".into()), (2, "row-2".into())]);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let keys = wire.backup_keys().await;
    assert_eq!(keys.len(), 1);
    let value: Value =
        serde_json::from_slice(&wire.get(&format!("s3://ack-loss-lake/{}", keys[0])).await)
            .unwrap();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value["rawData"].as_str().unwrap())
        .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), rejected);
    assert_eq!(value["errorCode"], "Iceberg.MalformedFieldWithinRecord");
    assert_eq!(value["attemptsMade"], 1);
    wire.delete_stream("blocked-backup").await;
    wire.stop().await;
    drop(state);
    tokio::fs::remove_dir_all(state_dir).await.unwrap();
}

#[tokio::test]
async fn http_missing_table_code_reaches_backup_without_becoming_backup_failure() {
    let fixture = Fixture::new().await;
    locallycloud_cloudwatch_logs::register(&fixture.registry).unwrap();
    let wire = WireServer::start(fixture.registry.clone()).await;
    wire.call(
        "Logs_20140328.CreateLogGroup",
        json!({"logGroupName":"/test/missing-table"}),
    )
    .await;
    wire.call(
        "Logs_20140328.CreateLogStream",
        json!({"logGroupName":"/test/missing-table","logStreamName":"delivery"}),
    )
    .await;
    let mut config = WireServer::stream_config("missing-table", 0, 0);
    let dest = &mut config["IcebergDestinationConfiguration"];
    dest["S3BackupMode"] = json!("FailedDataOnly");
    dest["S3Configuration"]["ErrorOutputPrefix"] = json!("errors/");
    dest["CloudWatchLoggingOptions"] =
        json!({"Enabled":true,"LogGroupName":"/test/missing-table","LogStreamName":"delivery"});
    wire.call("Firehose_20150804.CreateDeliveryStream", config)
        .await;
    let original = fixture.registry.lookup(&ServiceName::new("s3")).unwrap();
    fixture.registry.register_native(
        ServiceName::new("s3"),
        original.metadata,
        Arc::new(BackupAckLoss {
            inner: original.handler.unwrap(),
            fired: AtomicBool::new(false),
        }),
    );
    wire.call(
        "AWSGlue.DeleteTable",
        json!({"DatabaseName":"lake","Name":"events"}),
    )
    .await;
    let raw = br#"{"id":1,"payload":"DO_NOT_LOG_RECORD_OR_CREDENTIALS"}"#;
    wire.call("Firehose_20150804.PutRecord", json!({"DeliveryStreamName":"missing-table","Record":{"Data":base64::engine::general_purpose::STANDARD.encode(raw)}})).await;
    wire.wait_backup("missing-table").await;
    let keys = wire.backup_keys().await;
    assert_eq!(keys.len(), 1);
    let envelope: Value =
        serde_json::from_slice(&wire.get(&format!("s3://ack-loss-lake/{}", keys[0])).await)
            .unwrap();
    assert_eq!(envelope["errorCode"], "Iceberg.NoSuchTable");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(envelope["rawData"].as_str().unwrap())
            .unwrap(),
        raw
    );
    let logs = wire
        .call(
            "Logs_20140328.GetLogEvents",
            json!({"logGroupName":"/test/missing-table","logStreamName":"delivery"}),
        )
        .await;
    let codes = logs["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            let message: Value = serde_json::from_str(event["message"].as_str().unwrap()).unwrap();
            message["errorCode"].as_str().unwrap().to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(codes, ["Iceberg.NoSuchTable", "InternalError"]);
    assert!(!logs
        .to_string()
        .contains("DO_NOT_LOG_RECORD_OR_CREDENTIALS"));
    wire.delete_stream("missing-table").await;
    wire.stop().await;
}

struct GlueReadFailure {
    status: u16,
    body: Value,
}

#[async_trait]
impl NativeHandler for GlueReadFailure {
    async fn handle(&self, request: ServiceRequest) -> Response {
        assert_eq!(request.headers["x-amz-target"], "AWSGlue.GetTable");
        Response::builder()
            .status(self.status)
            .header("content-type", "application/x-amz-json-1.1")
            .body(axum::body::Body::from(self.body.to_string()))
            .unwrap()
    }
}

#[tokio::test]
async fn http_glue_error_classification_uses_status_and_modeled_type() {
    for (status, body, expected) in [
        (
            403,
            json!({"__type":"AccessDeniedException","message":"DO_NOT_LOG_BACKEND_SECRET"}),
            "Glue.AccessDenied",
        ),
        (
            403,
            json!({"__type":"com.amazonaws.glue#AccessDeniedException"}),
            "Glue.AccessDenied",
        ),
        (
            403,
            json!({"__type":"ExpiredTokenException"}),
            "InternalError",
        ),
        (
            500,
            json!({"__type":"EntityNotFoundException"}),
            "InternalError",
        ),
        (
            400,
            json!({"__type":"AccessDeniedException"}),
            "Glue.AccessDenied",
        ),
        (
            500,
            json!({"__type":"AccessDeniedException"}),
            "InternalError",
        ),
        (
            400,
            json!({"__type":"NotEntityNotFoundException"}),
            "InternalError",
        ),
        (
            400,
            json!({"message":"EntityNotFoundException"}),
            "InternalError",
        ),
        (
            400,
            json!({"__type":"com.amazonaws.glue#EntityNotFoundException"}),
            "Iceberg.NoSuchTable",
        ),
    ] {
        let fixture = Fixture::new().await;
        let wire = WireServer::start(fixture.registry.clone()).await;
        let mut config = WireServer::stream_config("unknown-failure", 0, 0);
        config["IcebergDestinationConfiguration"]["S3BackupMode"] = json!("FailedDataOnly");
        config["IcebergDestinationConfiguration"]["S3Configuration"]["ErrorOutputPrefix"] =
            json!("errors/");
        wire.call("Firehose_20150804.CreateDeliveryStream", config)
            .await;
        let original = fixture.registry.lookup(&ServiceName::new("glue")).unwrap();
        fixture.registry.register_native(
            ServiceName::new("glue"),
            original.metadata,
            Arc::new(GlueReadFailure { status, body }),
        );
        wire.put("unknown-failure", 1, false).await;
        wire.wait_backup("unknown-failure").await;
        let keys = wire.backup_keys().await;
        assert_eq!(keys.len(), 1);
        let envelope: Value =
            serde_json::from_slice(&wire.get(&format!("s3://ack-loss-lake/{}", keys[0])).await)
                .unwrap();
        assert_eq!(envelope["errorCode"], expected);
        wire.delete_stream("unknown-failure").await;
        wire.stop().await;
    }
}

#[derive(Clone, Copy)]
enum DeniedOperation {
    S3Read,
    S3Write,
    S3Backup,
    GlueRead,
    GlueUpdate,
}

struct DenyOnce {
    inner: Arc<dyn NativeHandler>,
    operation: DeniedOperation,
    fired: AtomicBool,
}

#[async_trait]
impl NativeHandler for DenyOnce {
    async fn handle(&self, request: ServiceRequest) -> Response {
        let backup = request.uri.path().starts_with("/ack-loss-lake/errors/");
        let target = request
            .headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok());
        let matches = match self.operation {
            DeniedOperation::S3Read => request.method == http::Method::GET && !backup,
            DeniedOperation::S3Write => request.method == http::Method::PUT && !backup,
            DeniedOperation::S3Backup => request.method == http::Method::PUT && backup,
            DeniedOperation::GlueRead => target == Some("AWSGlue.GetTable"),
            DeniedOperation::GlueUpdate => target == Some("AWSGlue.UpdateTable"),
        };
        if matches && !self.fired.swap(true, Ordering::AcqRel) {
            let (content_type, body) = match self.operation {
                DeniedOperation::GlueRead | DeniedOperation::GlueUpdate => ("application/x-amz-json-1.1", json!({"__type":"AccessDeniedException","message":"DO_NOT_LOG_BACKEND_SECRET"}).to_string()),
                DeniedOperation::S3Read | DeniedOperation::S3Write | DeniedOperation::S3Backup => ("application/xml", "<Error><Code>AccessDenied</Code><Message>DO_NOT_LOG_BACKEND_SECRET</Message></Error>".into()),
            };
            return Response::builder()
                .status(403)
                .header("content-type", content_type)
                .body(axum::body::Body::from(body))
                .unwrap();
        }
        self.inner.handle(request).await
    }
}

#[tokio::test]
async fn http_observed_access_denials_keep_primary_and_backup_causes_separate() {
    for operation in [
        DeniedOperation::GlueRead,
        DeniedOperation::GlueUpdate,
        DeniedOperation::S3Read,
        DeniedOperation::S3Write,
    ] {
        let fixture = Fixture::new().await;
        locallycloud_cloudwatch_logs::register(&fixture.registry).unwrap();
        let wire = WireServer::start(fixture.registry.clone()).await;
        wire.call(
            "Logs_20140328.CreateLogGroup",
            json!({"logGroupName":"/test/access"}),
        )
        .await;
        wire.call(
            "Logs_20140328.CreateLogStream",
            json!({"logGroupName":"/test/access","logStreamName":"delivery"}),
        )
        .await;
        let mut config = WireServer::stream_config("denied", 0, 0);
        let dest = &mut config["IcebergDestinationConfiguration"];
        dest["S3BackupMode"] = json!("FailedDataOnly");
        dest["S3Configuration"]["ErrorOutputPrefix"] = json!("errors/");
        dest["CloudWatchLoggingOptions"] =
            json!({"Enabled":true,"LogGroupName":"/test/access","LogStreamName":"delivery"});
        wire.call("Firehose_20150804.CreateDeliveryStream", config)
            .await;
        let original = fixture.registry.lookup(&ServiceName::new("s3")).unwrap();
        fixture.registry.register_native(
            ServiceName::new("s3"),
            original.metadata,
            Arc::new(DenyOnce {
                inner: original.handler.unwrap(),
                operation: DeniedOperation::S3Backup,
                fired: AtomicBool::new(false),
            }),
        );
        let (service, expected) = match operation {
            DeniedOperation::GlueRead | DeniedOperation::GlueUpdate => {
                ("glue", "Glue.AccessDenied")
            }
            DeniedOperation::S3Read | DeniedOperation::S3Write => ("s3", "S3.AccessDenied"),
            DeniedOperation::S3Backup => unreachable!(),
        };
        let original = fixture.registry.lookup(&ServiceName::new(service)).unwrap();
        fixture.registry.register_native(
            ServiceName::new(service),
            original.metadata,
            Arc::new(DenyOnce {
                inner: original.handler.unwrap(),
                operation,
                fired: AtomicBool::new(false),
            }),
        );
        wire.put("denied", 1, false).await;
        wire.wait_backup("denied").await;
        let keys = wire.backup_keys().await;
        assert_eq!(keys.len(), 1);
        let envelope: Value =
            serde_json::from_slice(&wire.get(&format!("s3://ack-loss-lake/{}", keys[0])).await)
                .unwrap();
        assert_eq!(envelope["errorCode"], expected);
        let raw = base64::engine::general_purpose::STANDARD
            .decode(envelope["rawData"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&raw).unwrap(),
            json!({"id":1,"payload":"row-1"})
        );
        let logs = wire
            .call(
                "Logs_20140328.GetLogEvents",
                json!({"logGroupName":"/test/access","logStreamName":"delivery"}),
            )
            .await;
        let codes = logs["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                let message: Value = serde_json::from_str(e["message"].as_str().unwrap()).unwrap();
                message["errorCode"].as_str().unwrap().to_owned()
            })
            .collect::<Vec<_>>();
        assert_eq!(codes, [expected, "S3.AccessDenied"]);
        assert!(!logs.to_string().contains("DO_NOT_LOG_BACKEND_SECRET"));
        assert!(!envelope.to_string().contains("DO_NOT_LOG_BACKEND_SECRET"));
        assert_eq!(wire.rows().await, [(0, "row-0".into())]);
        wire.delete_stream("denied").await;
        wire.stop().await;
    }
}

#[tokio::test]
async fn http_preflight_denial_does_not_create_a_stream() {
    for operation in [DeniedOperation::GlueRead, DeniedOperation::S3Read] {
        let fixture = Fixture::new().await;
        let wire = WireServer::start(fixture.registry.clone()).await;
        let service = match operation {
            DeniedOperation::GlueRead => "glue",
            DeniedOperation::S3Read => "s3",
            _ => unreachable!(),
        };
        let original = fixture.registry.lookup(&ServiceName::new(service)).unwrap();
        fixture.registry.register_native(
            ServiceName::new(service),
            original.metadata,
            Arc::new(DenyOnce {
                inner: original.handler.unwrap(),
                operation,
                fired: AtomicBool::new(false),
            }),
        );
        let config = WireServer::stream_config("preflight-denied", 0, 0);
        let (status, value) = wire
            .send("Firehose_20150804.CreateDeliveryStream", config.clone())
            .await;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
        assert_eq!(value["__type"], "AccessDeniedException");
        assert_eq!(
            wire.call("Firehose_20150804.ListDeliveryStreams", json!({}))
                .await["DeliveryStreamNames"],
            json!([])
        );
        wire.call("Firehose_20150804.CreateDeliveryStream", config)
            .await;
        wire.delete_stream("preflight-denied").await;
        wire.stop().await;
    }
}

// A typed evaluator double exercises the worker contract, not IAM policy/SigV4 fidelity.
#[derive(Default)]
struct RoleDecisions {
    prefix_only: AtomicBool,
    deny_primary_put: AtomicBool,
    deny_update: AtomicBool,
    resource_requests: Mutex<Vec<AuthorizationRequest>>,
    role_requests: Mutex<Vec<ServiceRoleAuthorizationRequest>>,
    failures: Mutex<std::collections::VecDeque<(&'static str, usize, AuthorizationError)>>,
}

impl AuthorizationEvaluator for RoleDecisions {
    fn strict_sigv4_required(&self) -> bool {
        true
    }

    fn credential_account(&self, _: &str) -> Result<Option<String>, AuthorizationError> {
        Ok(Some("000000000000".into()))
    }

    fn verify_sigv4(
        &self,
        _: &str,
        _: &http::Method,
        _: &http::Uri,
        _: &http::HeaderMap,
        _: &[u8],
        _: &str,
        _: &str,
    ) -> bool {
        true
    }

    fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
        if request.action == "firehose:UpdateDestination"
            && self.deny_update.load(Ordering::Acquire)
        {
            return Err(AuthorizationError::Denied);
        }
        Ok(())
    }

    fn authorize_resource_policy(
        &self,
        request: AuthorizationRequest,
        _: Option<&str>,
        _: &str,
    ) -> Result<(), AuthorizationError> {
        let internal = matches!(
            request.request_identity.access_key_id.as_deref(),
            Some("local" | "locallycloud")
        );
        let missing_role = internal && request.delegated_identity.is_none();
        let outside_prefix = internal
            && self.prefix_only.load(Ordering::Acquire)
            && request.action.starts_with("s3:")
            && !request
                .resource
                .starts_with("arn:aws:s3:::ack-loss-lake/events/")
            && !request
                .resource
                .starts_with("arn:aws:s3:::ack-loss-lake/errors/");
        let deny_put = internal
            && request.action == "s3:PutObject"
            && !request.resource.contains("/errors/")
            && self.deny_primary_put.swap(false, Ordering::AcqRel);
        self.resource_requests.lock().unwrap().push(request);
        if missing_role || outside_prefix || deny_put {
            return Err(AuthorizationError::Denied);
        }
        Ok(())
    }

    fn authorize_service_role(
        &self,
        request: ServiceRoleAuthorizationRequest,
    ) -> Result<(), AuthorizationError> {
        if self.prefix_only.load(Ordering::Acquire)
            && request.resource == "arn:aws:s3:::ack-loss-lake/*"
        {
            return Err(AuthorizationError::Denied);
        }
        self.role_requests.lock().unwrap().push(request);
        Ok(())
    }

    fn authorize_service_role_assignment(
        &self,
        request: ServiceRoleAuthorizationRequest,
    ) -> Result<(), AuthorizationError> {
        assert_eq!(request.resource, "arn:aws:s3:::ack-loss-lake");
        self.authorize_service_role(request)
    }

    fn authorize_service_role_trust(
        &self,
        request: ServiceRoleAuthorizationRequest,
    ) -> Result<(), AuthorizationError> {
        assert_eq!(request.resource, "arn:aws:s3:::ack-loss-lake");
        self.authorize_service_role_execution(request)
    }

    fn authorize_service_role_execution(
        &self,
        request: ServiceRoleAuthorizationRequest,
    ) -> Result<(), AuthorizationError> {
        assert_eq!(request.caller.account_id, "000000000000");
        assert_eq!(request.service_principal, "firehose.amazonaws.com");
        assert!(matches!(
            request.role_arn.as_str(),
            "arn:aws:iam::000000000000:role/firehose" | "arn:aws:iam::000000000000:role/backup"
        ));
        self.role_requests.lock().unwrap().push(request.clone());
        assert!(
            request.resource == "arn:aws:s3:::ack-loss-lake"
                || request.resource == "arn:aws:glue:us-east-1:000000000000:table/lake/events"
        );
        let mut failures = self.failures.lock().unwrap();
        if let Some((action, skip, error)) = failures.front_mut() {
            if request.action == *action {
                if *skip > 0 {
                    *skip -= 1;
                } else {
                    let error = *error;
                    failures.pop_front();
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl NativeHandler for RoleDecisions {
    async fn handle(&self, _: ServiceRequest) -> Response {
        Response::builder()
            .status(501)
            .body(axum::body::Body::empty())
            .unwrap()
    }
}

struct CountDispatches {
    inner: Arc<dyn NativeHandler>,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl NativeHandler for CountDispatches {
    async fn handle(&self, request: ServiceRequest) -> Response {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.inner.handle(request).await
    }
}

#[tokio::test]
async fn http_role_rejections_consume_retry_budget_without_dispatching_denied_work() {
    use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
    for (action, error, expected) in [
        (
            "glue:GetTable",
            AuthorizationError::Denied,
            "Glue.AccessDenied",
        ),
        (
            "glue:UpdateTable",
            AuthorizationError::Denied,
            "Glue.AccessDenied",
        ),
        (
            "glue:GetTable",
            AuthorizationError::Unavailable,
            "InternalError",
        ),
        (
            "glue:GetTable",
            AuthorizationError::InvalidRequest,
            "InternalError",
        ),
        (
            "glue:GetTable",
            AuthorizationError::Internal,
            "InternalError",
        ),
    ] {
        let fixture = Fixture::new().await;
        locallycloud_cloudwatch_logs::register(&fixture.registry).unwrap();
        let decisions = Arc::new(RoleDecisions::default());
        fixture
            .registry
            .register_native_with_authorization_evaluator(
                ServiceName::new("iam"),
                ServiceMetadata::new(AwsProtocol::Query, None),
                decisions.clone(),
                decisions.clone(),
            );
        let wire = WireServer::start(fixture.registry.clone()).await;
        wire.create_stream("control").await;
        wire.put("control", 1, false).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while wire.rows().await.len() != 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        wire.delete_stream("control").await;
        wire.call(
            "Logs_20140328.CreateLogGroup",
            json!({"logGroupName":"/test/roles"}),
        )
        .await;
        wire.call(
            "Logs_20140328.CreateLogStream",
            json!({"logGroupName":"/test/roles","logStreamName":"delivery"}),
        )
        .await;
        let mut config = WireServer::stream_config("revoked", 0, 0);
        let dest = &mut config["IcebergDestinationConfiguration"];
        dest["S3BackupMode"] = json!("FailedDataOnly");
        dest["S3Configuration"]["ErrorOutputPrefix"] = json!("errors/");
        dest["CloudWatchLoggingOptions"] =
            json!({"Enabled":true,"LogGroupName":"/test/roles","LogStreamName":"delivery"});
        wire.call("Firehose_20150804.CreateDeliveryStream", config)
            .await;
        let glue_calls = Arc::new(AtomicUsize::new(0));
        let s3_calls = Arc::new(AtomicUsize::new(0));
        for (service, calls) in [("glue", glue_calls.clone()), ("s3", s3_calls.clone())] {
            let original = fixture.registry.lookup(&ServiceName::new(service)).unwrap();
            fixture.registry.register_native(
                ServiceName::new(service),
                original.metadata,
                Arc::new(CountDispatches {
                    inner: original.handler.unwrap(),
                    calls,
                }),
            );
        }
        // Allow ingress's runtime check, then reject the worker. Reject backup once too.
        *decisions.failures.lock().unwrap() = std::collections::VecDeque::from([
            (action, 1, error),
            ("s3:PutObject", 0, AuthorizationError::Denied),
        ]);
        wire.put("revoked", 2, false).await;
        wire.wait_backup("revoked").await;
        assert!(decisions.failures.lock().unwrap().is_empty());
        assert_eq!(
            glue_calls.load(Ordering::Acquire),
            0,
            "denied primary must not dispatch"
        );
        assert_eq!(
            s3_calls.load(Ordering::Acquire),
            1,
            "only authorized backup may dispatch"
        );
        let keys = wire.backup_keys().await;
        assert_eq!(keys.len(), 1);
        let envelope: Value =
            serde_json::from_slice(&wire.get(&format!("s3://ack-loss-lake/{}", keys[0])).await)
                .unwrap();
        assert_eq!(envelope["errorCode"], expected);
        let raw = base64::engine::general_purpose::STANDARD
            .decode(envelope["rawData"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&raw).unwrap(),
            json!({"id":2,"payload":"row-2"})
        );
        let logs = wire
            .call(
                "Logs_20140328.GetLogEvents",
                json!({"logGroupName":"/test/roles","logStreamName":"delivery"}),
            )
            .await;
        let messages: Vec<Value> = logs["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| serde_json::from_str(e["message"].as_str().unwrap()).unwrap())
            .collect();
        assert_eq!(
            messages
                .iter()
                .map(|v| v["errorCode"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [expected, "S3.AccessDenied"]
        );
        assert!(!logs.to_string().contains("rawData"));
        assert!(!logs.to_string().contains("row-2"));
        assert_eq!(
            wire.rows().await,
            [(0, "row-0".into()), (1, "row-1".into())]
        );
        wire.delete_stream("revoked").await;
        wire.stop().await;
    }
}

#[tokio::test]
async fn http_iceberg_and_backup_propagate_separate_execution_roles() {
    use locallycloud_core::integration::identity::CallerIdentity;
    use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
    let fixture = Fixture::new().await;
    let decisions = Arc::new(RoleDecisions::default());
    decisions.prefix_only.store(true, Ordering::Release);
    fixture
        .registry
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            decisions.clone(),
            decisions.clone(),
        );
    let wire = WireServer::start(fixture.registry.clone()).await;
    let mut config = WireServer::stream_config("delegated", 0, 0);
    let dest = &mut config["IcebergDestinationConfiguration"];
    dest["S3Configuration"]["RoleARN"] = json!("arn:aws:iam::000000000000:role/backup");
    dest["S3BackupMode"] = json!("FailedDataOnly");
    dest["S3Configuration"]["ErrorOutputPrefix"] = json!("errors/");
    wire.call("Firehose_20150804.CreateDeliveryStream", config)
        .await;
    let assignment_checks = decisions.role_requests.lock().unwrap().len();
    wire.put("delegated", 1, false).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while wire.rows().await.len() != 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    // Primary checks and actual S3 resource-policy composition must agree on the role.
    {
        let roles = decisions.role_requests.lock().unwrap();
        assert!(roles[assignment_checks..]
            .iter()
            .all(|r| r.role_arn.ends_with("/firehose")));
        assert!(roles
            .iter()
            .any(|r| r.action == "s3:PutObject" && r.role_arn.ends_with("/backup")));
        assert!(roles
            .iter()
            .any(|r| r.action == "s3:PutObject" && r.role_arn.ends_with("/firehose")));
        assert!(roles
            .iter()
            .filter(|r| r.action == "s3:GetObject")
            .all(|r| r.role_arn.ends_with("/firehose")));
    }
    // The native S3 policy boundary rejects the next primary PUT, after Firehose's checks.
    decisions.deny_primary_put.store(true, Ordering::Release);
    wire.put("delegated", 2, false).await;
    wire.wait_backup("delegated").await;
    let keys = wire.backup_keys().await;
    assert_eq!(keys.len(), 1);
    let envelope: Value =
        serde_json::from_slice(&wire.get(&format!("s3://ack-loss-lake/{}", keys[0])).await)
            .unwrap();
    assert_eq!(envelope["errorCode"], "S3.AccessDenied");
    let raw = base64::engine::general_purpose::STANDARD
        .decode(envelope["rawData"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap(),
        json!({"id":2,"payload":"row-2"})
    );
    {
        let requests = decisions.resource_requests.lock().unwrap();
        let internal: Vec<_> = requests
            .iter()
            .filter(|r| {
                matches!(
                    r.request_identity.access_key_id.as_deref(),
                    Some("local" | "locallycloud")
                )
            })
            .collect();
        assert!(internal.iter().any(|r| r.action == "s3:GetObject"));
        assert!(internal
            .iter()
            .any(|r| r.action == "s3:PutObject" && !r.resource.contains("/errors/")));
        assert!(internal
            .iter()
            .any(|r| r.action == "s3:PutObject" && r.resource.contains("/errors/")));
        for request in internal {
            let role = if request.resource.contains("/errors/") {
                "backup"
            } else {
                "firehose"
            };
            assert!(
                matches!(&request.delegated_identity, Some(CallerIdentity::AssumedRole { role_arn, session_name }) if role_arn == &format!("arn:aws:iam::000000000000:role/{role}") && !session_name.is_empty()),
                "{request:?}"
            );
        }
    }
    assert_eq!(
        wire.rows().await,
        [(0, "row-0".into()), (1, "row-1".into())]
    );
    wire.delete_stream("delegated").await;
    wire.stop().await;
}

#[tokio::test]
// https://docs.aws.amazon.com/firehose/latest/APIReference/API_Processor.html
// https://docs.aws.amazon.com/firehose/latest/dev/s3-object-name.html
async fn http_extended_s3_partitions_using_jq_and_isolates_invalid_records() {
    let fixture = Fixture::new().await;
    let wire = WireServer::start(fixture.registry.clone()).await;
    let config = json!({
        "DeliveryStreamName": "partitioned-events",
        "ExtendedS3DestinationConfiguration": {
            "BucketARN": "arn:aws:s3:::ack-loss-lake",
            "RoleARN": "arn:aws:iam::000000000000:role/firehose",
            "Prefix": "raw/date=!{partitionKeyFromQuery:storage_date}/",
            "ErrorOutputPrefix": "raw-errors/!{firehose:error-output-type}/date=!{timestamp:yyyy-MM-dd}/",
            "BufferingHints": {"SizeInMBs": 64, "IntervalInSeconds": 60},
            "DynamicPartitioningConfiguration": {"Enabled": true},
            "ProcessingConfiguration": {"Enabled": true, "Processors": [{
                "Type": "MetadataExtraction",
                "Parameters": [
                    {"ParameterName": "MetadataExtractionQuery", "ParameterValue": r#"{storage_date: (if .oversize then "x" * 2048 else .date end), unused: ("x" * 1750000)}"#},
                    {"ParameterName": "JsonParsingEngine", "ParameterValue": "JQ-1.6"}
                ]
            }, { "Type": "AppendDelimiterToRecord" }]}
        }
    });
    wire.call("Firehose_20150804.CreateDeliveryStream", config)
        .await;
    let described = wire
        .call(
            "Firehose_20150804.DescribeDeliveryStream",
            json!({"DeliveryStreamName":"partitioned-events"}),
        )
        .await;
    assert_eq!(
        described["DeliveryStreamDescription"]["Destinations"][0]
            ["ExtendedS3DestinationDescription"]["ProcessingConfiguration"]["Processors"][1]
            ["Type"],
        "AppendDelimiterToRecord"
    );
    let records = [
        "{\"date\":\"2026-12-14\",\"index\":1}",
        "{\"date\":\"2026-12-15\",\"index\":2}",
        "{broken",
        "{\"date\":\"2026-12-14\",\"index\":3}",
        "{\"oversize\":true,\"index\":4}",
    ];
    let put = wire.call("Firehose_20150804.PutRecordBatch", json!({
        "DeliveryStreamName": "partitioned-events",
        "Records": records.map(|value| json!({"Data": base64::engine::general_purpose::STANDARD.encode(value)})),
    })).await;
    assert_eq!(put["FailedPutCount"], 0);

    let keys = wire.wait_for_keys("raw", 3).await;
    assert_eq!(keys.len(), 3);
    for (date, expected) in [
        ("2026-12-14", format!("{}\n{}\n", records[0], records[3])),
        ("2026-12-15", format!("{}\n", records[1])),
    ] {
        let key = keys
            .iter()
            .find(|key| key.starts_with(&format!("raw/date={date}/")))
            .unwrap();
        let (prefix, name) = key.rsplit_once('/').unwrap();
        let suffix = name.strip_prefix("partitioned-events-1-").unwrap();
        let (timestamp, token) = suffix.split_at(19);
        assert_eq!(
            timestamp.split('-').map(str::len).collect::<Vec<_>>(),
            [4, 2, 2, 2, 2, 2]
        );
        let arrival_hour = timestamp[..13].replace('-', "/");
        assert_eq!(prefix, format!("raw/date={date}/{arrival_hour}"));
        uuid::Uuid::parse_str(token.strip_prefix('-').unwrap()).unwrap();
        let body = wire.get(&format!("s3://ack-loss-lake/{key}")).await;
        assert_eq!(&body[..], expected.as_bytes());
    }
    let key = keys
        .iter()
        .find(|key| key.starts_with("raw-errors/processing-failed/date="))
        .unwrap();
    let body = wire.get(&format!("s3://ack-loss-lake/{key}")).await;
    let failures: Vec<_> = std::str::from_utf8(&body)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();
    assert_eq!(failures.len(), 2);
    for (failure, record) in failures.iter().zip([records[2], records[4]]) {
        assert_eq!(
            failure["errorCode"],
            "DynamicPartitioning.MetadataExtractionFailed"
        );
        assert_eq!(
            failure["rawData"],
            base64::engine::general_purpose::STANDARD.encode(record)
        );
    }
    wire.stop().await;
}
