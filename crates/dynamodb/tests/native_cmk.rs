//! Native customer-managed encryption exercised through the public dispatcher.
//! https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/encryption.tutorial.html
use std::sync::Arc;

use bytes::Bytes;
use locallycloud_core::{integration::InternalDispatcher, registry::ServiceRegistry};
use locallycloud_state::{StateCipher, StateDb};
use serde_json::{json, Value};

const ACCOUNT: &str = "000000000000";
const REGION: &str = "us-east-1";
const REPLICA_REGION: &str = "us-west-2";

fn initialize_master_key() {
    static MASTER_KEY: std::sync::Once = std::sync::Once::new();
    MASTER_KEY.call_once(|| {
        std::env::set_var(
            "LOCALLYCLOUD_KMS_MASTER_KEY",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        );
    });
}

fn registry(state: Arc<StateDb>) -> Arc<ServiceRegistry> {
    let registry = ServiceRegistry::with_known_services();
    InternalDispatcher::ensure_standalone(&registry);
    let iam = locallycloud_iam_sts::IamConfig::default();
    let credentials =
        locallycloud_iam_sts::IamCredentials::from_lookup(ACCOUNT, iam, |_| None).unwrap();
    locallycloud_iam_sts::register_with_state_and_inputs(
        &registry,
        ACCOUNT,
        state.clone(),
        iam,
        credentials,
    )
    .unwrap();
    locallycloud_kms::register_with_state(&registry, state.clone()).unwrap();
    locallycloud_dynamodb::register_with_state(&registry, state).unwrap();
    registry
}

async fn call(
    registry: &Arc<ServiceRegistry>,
    service: &str,
    op: &str,
    body: Value,
) -> (u16, Value) {
    call_in(registry, REGION, service, op, body).await
}

async fn call_in(
    registry: &Arc<ServiceRegistry>,
    region: &str,
    service: &str,
    op: &str,
    body: Value,
) -> (u16, Value) {
    let prefix = match service {
        "kms" => "TrentService",
        "dynamodb" => "DynamoDB_20120810",
        "streams.dynamodb" => "DynamoDBStreams_20120810",
        _ => unreachable!(),
    };
    let mut headers = http::HeaderMap::new();
    headers.insert("x-amz-target", format!("{prefix}.{op}").parse().unwrap());
    let response = registry
        .internal_dispatcher()
        .unwrap()
        .dispatch_scoped(
            &http::Method::POST,
            &"/".parse().unwrap(),
            &headers,
            Bytes::from(body.to_string()),
            "native-cmk-probe",
            ACCOUNT,
            region,
        )
        .await;
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        if bytes.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&bytes).unwrap()
        },
    )
}

async fn ok(registry: &Arc<ServiceRegistry>, service: &str, op: &str, body: Value) -> Value {
    let (status, result) = call(registry, service, op, body).await;
    assert_eq!(status, 200, "{op}: {result}");
    result
}

fn table(name: &str, key: Option<&str>) -> Value {
    let mut body = json!({"TableName":name,"BillingMode":"PAY_PER_REQUEST", "AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}]});
    if let Some(key) = key {
        body["SSESpecification"] = json!({"Enabled":true,"SSEType":"KMS","KMSMasterKeyId":key});
    }
    body
}

fn policy(deny: bool) -> Value {
    let mut statements = vec![
        json!({"Effect":"Allow","Principal":{"AWS":format!("arn:aws:iam::{ACCOUNT}:root")},"Action":"kms:*","Resource":"*"}),
    ];
    if deny {
        statements.push(json!({"Effect":"Deny","Principal":"*","Action":["kms:Decrypt","kms:GenerateDataKey"],"Resource":"*"}));
    }
    json!({"Version":"2012-10-17","Statement":statements})
}

#[tokio::test]
async fn encrypted_global_table_retains_writes_when_replica_kms_key_is_unavailable() {
    use base64::Engine;
    initialize_master_key();
    let dir =
        std::env::temp_dir().join(format!("locallycloud-replica-cmk-{}", uuid::Uuid::new_v4()));
    let path = dir.join("state.sqlite3");
    let state = Arc::new(
        tokio::task::spawn_blocking(move || StateDb::open(path).unwrap())
            .await
            .unwrap(),
    );
    let region_key;
    let replica_key;
    let table_name = "regional-replica";
    let item = json!({"pk":{"S":"queued"},"value":{"S":"encrypted-replica-outbox-canary"}});
    let get = json!({"TableName":table_name,"Key":{"pk":{"S":"queued"}}});
    {
        let registry = registry(state.clone());
        region_key =
            ok(&registry, "kms", "CreateKey", json!({})).await["KeyMetadata"]["Arn"].clone();
        let (status, key) = call_in(&registry, REPLICA_REGION, "kms", "CreateKey", json!({})).await;
        assert_eq!(status, 200, "{key}");
        replica_key = key["KeyMetadata"]["Arn"].clone();
        ok(
            &registry,
            "dynamodb",
            "CreateTable",
            table(table_name, region_key.as_str()),
        )
        .await;
        ok(&registry, "dynamodb", "UpdateTable", json!({
            "TableName":table_name,"ReplicaUpdates":[{"Create":{"RegionName":REPLICA_REGION,"KMSMasterKeyId":replica_key}}]
        })).await;
        let (status, disabled) = call_in(
            &registry,
            REPLICA_REGION,
            "kms",
            "DisableKey",
            json!({"KeyId":replica_key}),
        )
        .await;
        assert_eq!(status, 200, "{disabled}");
        ok(
            &registry,
            "dynamodb",
            "PutItem",
            json!({"TableName":table_name, "Item":item}),
        )
        .await;
        let (status, denied) = call_in(
            &registry,
            REPLICA_REGION,
            "dynamodb",
            "GetItem",
            get.clone(),
        )
        .await;
        assert_eq!(status, 400, "{denied}");

        let connection = state.connection().unwrap();
        let encoded: String = connection
            .query_row(
                "SELECT metadata FROM dynamodb_tables WHERE region=?1 AND name=?2",
                [REGION, table_name],
                |row| row.get(0),
            )
            .unwrap();
        let decode = |encoded: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(encoded.strip_prefix("dynamodb-sealed-v1:").unwrap())
                .unwrap()
        };
        let master = StateCipher::with_key(&[0; 32]);
        let metadata = master
            .open(
                &["dynamodb-metadata", ACCOUNT, REGION, table_name],
                &decode(&encoded),
            )
            .unwrap();
        let metadata: Value = serde_json::from_slice(&metadata).unwrap();
        assert_eq!(metadata["replica_pending"], json!([]));
        let outbox = decode(metadata["sealed_replica_pending"].as_str().unwrap());
        assert!(master
            .open(
                &["dynamodb-replica-outbox", ACCOUNT, REGION, table_name],
                &outbox
            )
            .is_err());
    }
    {
        let registry = registry(state.clone());
        let (status, enabled) = call_in(
            &registry,
            REPLICA_REGION,
            "kms",
            "EnableKey",
            json!({"KeyId":replica_key}),
        )
        .await;
        assert_eq!(status, 200, "{enabled}");
        let received = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let (status, result) = call_in(
                    &registry,
                    REPLICA_REGION,
                    "dynamodb",
                    "GetItem",
                    get.clone(),
                )
                .await;
                assert_eq!(status, 200, "{result}");
                if let Some(item) = result.get("Item") {
                    break item.clone();
                }
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("persisted replication outbox replayed after KMS recovery");
        assert_eq!(received, item);
        let (status, desc) = call_in(
            &registry,
            REPLICA_REGION,
            "dynamodb",
            "DescribeTable",
            json!({"TableName":table_name}),
        )
        .await;
        assert_eq!(status, 200, "{desc}");
        assert_eq!(
            desc["Table"]["SSEDescription"]["KMSMasterKeyArn"],
            replica_key
        );
        let key_id = replica_key.as_str().unwrap().rsplit('/').next().unwrap();
        let conn = state.connection().unwrap();
        let grant_id: String = conn
            .query_row(
                "SELECT grant_id FROM kms_grants WHERE region=?1 AND key_id=?2",
                [REPLICA_REGION, key_id],
                |row| row.get(0),
            )
            .unwrap();
        drop(conn);
        let (status, revoked) = call_in(
            &registry,
            REPLICA_REGION,
            "kms",
            "RevokeGrant",
            json!({"KeyId":replica_key, "GrantId":grant_id}),
        )
        .await;
        assert_eq!(status, 200, "{revoked}");
        let updated = json!({"pk":{"S":"queued"},"value":{"S":"revoked-grant-canary"}});
        ok(
            &registry,
            "dynamodb",
            "PutItem",
            json!({"TableName":table_name, "Item":updated}),
        )
        .await;
        let description = ok(
            &registry,
            "dynamodb",
            "DescribeTable",
            json!({"TableName":table_name}),
        )
        .await;
        assert!(description["Table"]["Replicas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|replica| {
                replica["RegionName"] == REPLICA_REGION
                    && replica["ReplicaStatus"] == "INACCESSIBLE_ENCRYPTION_CREDENTIALS"
            }));
        let (status, current) =
            call_in(&registry, REPLICA_REGION, "dynamodb", "GetItem", get).await;
        assert_eq!(status, 200, "{current}");
        assert_eq!(current["Item"], item);
    }
    drop(state);
    tokio::fs::remove_dir_all(dir).await.unwrap();
}

#[tokio::test]
async fn native_cmk_encrypts_persists_and_enforces_kms_before_data_effects() {
    // This integration binary owns its environment and always uses a private database.
    initialize_master_key();
    let directory =
        std::env::temp_dir().join(format!("locallycloud-native-cmk-{}", uuid::Uuid::new_v4()));
    let path = directory.join("state.sqlite3");
    let state = Arc::new(
        tokio::task::spawn_blocking(move || StateDb::open(path).unwrap())
            .await
            .unwrap(),
    );
    let mut registry = registry(state.clone());
    let key = ok(&registry, "kms", "CreateKey", json!({})).await;
    let key_id = key["KeyMetadata"]["KeyId"].as_str().unwrap();
    let key_arn = key["KeyMetadata"]["Arn"].as_str().unwrap();
    ok(
        &registry,
        "kms",
        "CreateAlias",
        json!({"AliasName":"alias/native-catalog","TargetKeyId":key_id}),
    )
    .await;
    for (name, selector) in [
        ("by-id", key_id),
        ("by-arn", key_arn),
        ("catalog", "alias/native-catalog"),
    ] {
        let mut definition = table(name, Some(selector));
        if name == "catalog" {
            definition["StreamSpecification"] =
                json!({"StreamEnabled":true,"StreamViewType":"NEW_AND_OLD_IMAGES"});
        }
        let result = ok(&registry, "dynamodb", "CreateTable", definition).await;
        assert_eq!(
            result["TableDescription"]["SSEDescription"]["KMSMasterKeyArn"],
            key_arn
        );
    }
    ok(&registry, "dynamodb", "CreateTable", table("plain", None)).await;
    let put = json!({"TableName":"catalog","Item":{"pk":{"S":"entry"},"value":{"S":"secret-native-cmk-canary"}}});
    ok(&registry, "dynamodb", "PutItem", put.clone()).await;
    let get = json!({"TableName":"catalog","Key":{"pk":{"S":"entry"}},"ConsistentRead":true});
    assert_eq!(
        ok(&registry, "dynamodb", "GetItem", get.clone()).await["Item"],
        put["Item"]
    );
    let stream_arn = ok(
        &registry,
        "dynamodb",
        "DescribeTable",
        json!({"TableName":"catalog"}),
    )
    .await["Table"]["LatestStreamArn"]
        .as_str()
        .unwrap()
        .to_owned();
    let stream = ok(
        &registry,
        "streams.dynamodb",
        "DescribeStream",
        json!({"StreamArn":stream_arn}),
    )
    .await;
    let iterator = ok(
        &registry,
        "streams.dynamodb",
        "GetShardIterator",
        json!({
            "StreamArn":stream_arn,
            "ShardId":stream["StreamDescription"]["Shards"][0]["ShardId"],
            "ShardIteratorType":"TRIM_HORIZON"
        }),
    )
    .await;
    let get_records = json!({"ShardIterator":iterator["ShardIterator"]});
    let records = ok(
        &registry,
        "streams.dynamodb",
        "GetRecords",
        get_records.clone(),
    )
    .await;
    assert_eq!(records["Records"][0]["dynamodb"]["NewImage"], put["Item"]);
    let historical = json!({"pk":{"S":"document"},"value":{"S":"encrypted-previous-revision"}});
    let latest = json!({"pk":{"S":"document"},"value":{"S":"encrypted-current-revision"}});
    ok(
        &registry,
        "dynamodb",
        "PutItem",
        json!({"TableName":"by-id","Item":historical}),
    )
    .await;
    let backup = ok(&registry, "dynamodb", "UpdateContinuousBackups", json!({
        "TableName":"by-id", "PointInTimeRecoverySpecification":{"PointInTimeRecoveryEnabled":true}
    })).await;
    let historical_time = &backup["ContinuousBackupsDescription"]["PointInTimeRecoveryDescription"]
        ["LatestRestorableDateTime"];
    ok(
        &registry,
        "dynamodb",
        "PutItem",
        json!({"TableName":"by-id","Item":latest}),
    )
    .await;
    {
        let connection = state.connection().unwrap();
        let (item_key, item): (String, String) = connection
            .query_row(
                "SELECT item_key,item FROM dynamodb_items WHERE name='catalog'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(!item.contains("secret-native-cmk-canary"));
        use base64::Engine;
        let sealed = base64::engine::general_purpose::STANDARD
            .decode(item.strip_prefix("dynamodb-sealed-v1:").unwrap())
            .unwrap();
        assert!(
            StateCipher::with_key(&[0; 32])
                .open(
                    &["dynamodb-item", ACCOUNT, REGION, "catalog", &item_key],
                    &sealed
                )
                .is_err(),
            "Rows must use the KMS-generated table key, not the emulator master key"
        );
        let (sequence, record): (i64, String) = connection
            .query_row(
                "SELECT sequence,record FROM dynamodb_stream_records WHERE name='catalog'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(!record.contains("secret-native-cmk-canary"));
        let sealed = base64::engine::general_purpose::STANDARD
            .decode(record.strip_prefix("dynamodb-sealed-v1:").unwrap())
            .unwrap();
        assert!(StateCipher::with_key(&[0; 32])
            .open(
                &[
                    "dynamodb-stream",
                    ACCOUNT,
                    REGION,
                    "catalog",
                    &sequence.to_string()
                ],
                &sealed
            )
            .is_err());
        let mut statement = connection
            .prepare(
                "SELECT item_key,item FROM dynamodb_recovery_items WHERE name='by-id' ORDER BY at",
            )
            .unwrap();
        let versions: Vec<(String, String)> = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(versions.len(), 2);
        for (item_key, encoded) in versions {
            let sealed = base64::engine::general_purpose::STANDARD
                .decode(encoded.strip_prefix("dynamodb-sealed-v1:").unwrap())
                .unwrap();
            assert!(StateCipher::with_key(&[0; 32])
                .open(
                    &["dynamodb-item", ACCOUNT, REGION, "by-id", &item_key],
                    &sealed
                )
                .is_err());
        }
    }
    ok(
        &registry,
        "kms",
        "PutKeyPolicy",
        json!({"KeyId":key_id,"PolicyName":"default","Policy":policy(true).to_string()}),
    )
    .await;
    let (status, denied) = call(
        &registry,
        "streams.dynamodb",
        "GetRecords",
        get_records.clone(),
    )
    .await;
    assert_eq!(status, 400, "{denied}");
    assert!(denied["__type"]
        .as_str()
        .unwrap()
        .ends_with("AccessDeniedException"));
    for (op, body) in [
        ("GetItem", get.clone()),
        (
            "PutItem",
            json!({"TableName":"catalog","Item":{"pk":{"S":"forbidden"}}}),
        ),
        (
            "BatchWriteItem",
            json!({"RequestItems":{"plain":[{"PutRequest":{"Item":{"pk":{"S":"forbidden"}}}}],"catalog":[{"PutRequest":{"Item":{"pk":{"S":"forbidden"}}}}]}}),
        ),
    ] {
        let (status, result) = call(&registry, "dynamodb", op, body).await;
        assert_eq!(status, 400, "{op}: {result}");
        assert!(result["__type"]
            .as_str()
            .unwrap()
            .ends_with("AccessDeniedException"));
    }
    let (status, _) = call(
        &registry,
        "dynamodb",
        "CreateTable",
        table("rejected", Some(key_id)),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(
        call(
            &registry,
            "dynamodb",
            "DescribeTable",
            json!({"TableName":"rejected"})
        )
        .await
        .0,
        400
    );
    for name in ["plain", "catalog"] {
        if name == "plain" {
            assert!(ok(
                &registry,
                "dynamodb",
                "GetItem",
                json!({"TableName":name,"Key":{"pk":{"S":"forbidden"}}})
            )
            .await
            .get("Item")
            .is_none());
        }
    }
    drop(registry);
    registry = self::registry(state.clone());
    let restore_history = json!({"SourceTableName":"by-id","TargetTableName":"pitr-history","RestoreDateTime":historical_time});
    let (status, response) = call(
        &registry,
        "dynamodb",
        "RestoreTableToPointInTime",
        restore_history.clone(),
    )
    .await;
    assert_eq!(status, 400);
    assert!(response["__type"]
        .as_str()
        .unwrap()
        .ends_with("AccessDeniedException"));
    assert!(
        !ok(&registry, "dynamodb", "ListTables", json!({})).await["TableNames"]
            .as_array()
            .unwrap()
            .contains(&json!("pitr-history"))
    );
    assert_eq!(
        call(
            &registry,
            "streams.dynamodb",
            "GetRecords",
            get_records.clone()
        )
        .await
        .0,
        400
    );
    assert_eq!(
        ok(
            &registry,
            "dynamodb",
            "DescribeTable",
            json!({"TableName":"catalog"})
        )
        .await["Table"]["SSEDescription"]["KMSMasterKeyArn"],
        key_arn
    );
    assert_eq!(
        call(&registry, "dynamodb", "GetItem", get.clone()).await.0,
        400
    );
    ok(
        &registry,
        "dynamodb",
        "GetItem",
        json!({"TableName":"plain","Key":{"pk":{"S":"entry"}}}),
    )
    .await;
    ok(
        &registry,
        "kms",
        "PutKeyPolicy",
        json!({"KeyId":key_id,"PolicyName":"default","Policy":policy(false).to_string()}),
    )
    .await;
    // Without an override, DynamoDB restores the source table's current encryption settings.
    // https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_RestoreTableToPointInTime.html
    let restore_latest = json!({"SourceTableName":"by-id","TargetTableName":"pitr-latest","UseLatestRestorableTime":true});
    for (restore, expected) in [(restore_history, historical), (restore_latest, latest)] {
        let restored = ok(
            &registry,
            "dynamodb",
            "RestoreTableToPointInTime",
            restore.clone(),
        )
        .await;
        assert_eq!(
            restored["TableDescription"]["SSEDescription"]["KMSMasterKeyArn"],
            key_arn
        );
        assert_eq!(
            ok(
                &registry,
                "dynamodb",
                "GetItem",
                json!({
                    "TableName":restore["TargetTableName"],"Key":{"pk":{"S":"document"}}
                })
            )
            .await["Item"],
            expected
        );
    }
    assert_eq!(
        ok(
            &registry,
            "streams.dynamodb",
            "GetRecords",
            get_records.clone()
        )
        .await["Records"],
        records["Records"]
    );
    assert_eq!(
        ok(&registry, "dynamodb", "GetItem", get.clone()).await["Item"],
        put["Item"]
    );
    assert!(ok(
        &registry,
        "dynamodb",
        "GetItem",
        json!({"TableName":"catalog","Key":{"pk":{"S":"forbidden"}}})
    )
    .await
    .get("Item")
    .is_none());
    ok(&registry, "kms", "DisableKey", json!({"KeyId":key_id})).await;
    assert_eq!(
        call(&registry, "streams.dynamodb", "GetRecords", get_records)
            .await
            .0,
        400
    );
    assert_eq!(
        call(&registry, "dynamodb", "GetItem", get.clone()).await.0,
        400
    );
    ok(&registry, "kms", "EnableKey", json!({"KeyId":key_id})).await;
    assert_eq!(
        ok(&registry, "dynamodb", "GetItem", get).await["Item"],
        put["Item"]
    );
    drop(registry);
    drop(state);
    tokio::task::spawn_blocking(move || std::fs::remove_dir_all(directory).unwrap())
        .await
        .unwrap();
}
