//! Native customer-managed encryption exercised through the public dispatcher.
//! https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/encryption.tutorial.html
use std::sync::Arc;

use bytes::Bytes;
use locallycloud_core::{integration::InternalDispatcher, registry::ServiceRegistry};
use locallycloud_state::{StateCipher, StateDb};
use serde_json::{json, Value};

const ACCOUNT: &str = "000000000000";
const REGION: &str = "us-east-1";

fn registry(state: Arc<StateDb>) -> Arc<ServiceRegistry> {
    let registry = ServiceRegistry::with_known_services();
    InternalDispatcher::ensure_standalone(&registry);
    locallycloud_iam_sts::register(&registry);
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
    let prefix = match service {
        "kms" => "TrentService",
        "dynamodb" => "DynamoDB_20120810",
        _ => unreachable!(),
    };
    let mut headers = http::HeaderMap::new();
    headers.insert("x-amz-target", format!("{prefix}.{op}").parse().unwrap());
    let response = registry
        .internal_dispatcher()
        .unwrap()
        .dispatch(
            &http::Method::POST,
            &"/".parse().unwrap(),
            &headers,
            Bytes::from(body.to_string()),
            "native-cmk-probe",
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
async fn native_cmk_encrypts_persists_and_enforces_kms_before_data_effects() {
    // This integration binary owns its environment and always uses a private database.
    std::env::set_var(
        "LOCALLYCLOUD_KMS_MASTER_KEY",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    );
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
        let result = ok(
            &registry,
            "dynamodb",
            "CreateTable",
            table(name, Some(selector)),
        )
        .await;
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
    }
    ok(
        &registry,
        "kms",
        "PutKeyPolicy",
        json!({"KeyId":key_id,"PolicyName":"default","Policy":policy(true).to_string()}),
    )
    .await;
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
