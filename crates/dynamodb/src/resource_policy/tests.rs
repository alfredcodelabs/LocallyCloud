use super::*;
use std::collections::BTreeMap;

use bytes::Bytes;
use locallycloud_iam_sts::enforcement::EnforcementMode;
use locallycloud_iam_sts::model::{AccessKey, IamUser};
use locallycloud_iam_sts::store::IamStore;
use locallycloud_iam_sts::sts::SessionStore;

const ACCOUNT: &str = "111111111111";
const REGION: &str = "us-east-1";
const ADMIN: &str = "AKIAAAAAAAAAAAAAAAAA";
const READER: &str = "AKIABBBBBBBBBBBBBBBB";
const ARN: &str = "arn:aws:dynamodb:us-east-1:111111111111:table/policies";

fn user(
    store: &IamStore,
    account: &str,
    name: &str,
    key: &str,
    policies: BTreeMap<String, String>,
) {
    assert!(matches!(
        store.create_user(
            account,
            IamUser {
                user_name: name.into(),
                user_id: format!("AIDA{name}"),
                arn: format!("arn:aws:iam::{account}:user/{name}"),
                path: "/".into(),
                create_date: "2026-01-01T00:00:00Z".into(),
                tags: BTreeMap::new(),
                attached_policies: Vec::new(),
                inline_policies: policies,
                groups: Vec::new(),
                permission_boundary: None,
                access_keys: vec![AccessKey {
                    access_key_id: key.into(),
                    secret_access_key: "synthetic-secret".into(),
                    status: "Active".into(),
                    create_date: "2026-01-01T00:00:00Z".into()
                }],
            }
        ),
        locallycloud_iam_sts::store::Created::Inserted(_)
    ));
}

fn registry(
    state: Option<Arc<locallycloud_state::StateDb>>,
) -> (Arc<ServiceRegistry>, Arc<IamStore>) {
    let registry = Arc::new(ServiceRegistry::new());
    let iam = Arc::new(IamStore::new());
    user(
        &iam,
        ACCOUNT,
        "admin",
        ADMIN,
        [(
            "admin".into(),
            json!({"Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]})
                .to_string(),
        )]
        .into(),
    );
    user(&iam, ACCOUNT, "reader", READER, BTreeMap::new());
    locallycloud_iam_sts::register_with_store_and_mode(
        &registry,
        iam.clone(),
        Arc::new(SessionStore::new()),
        EnforcementMode::Strict,
    );
    match state {
        Some(state) => crate::service::register_with_state(&registry, state).unwrap(),
        None => crate::service::register(&registry),
    }
    (registry, iam)
}

fn request(account: &str, key: &str, op: &str, body: Value) -> ServiceRequest {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "x-amz-target",
        format!("DynamoDB_20120810.{op}").parse().unwrap(),
    );
    headers.insert(http::header::AUTHORIZATION,format!("AWS4-HMAC-SHA256 Credential={key}/20260101/{REGION}/dynamodb/aws4_request, SignedHeaders=host, Signature=synthetic").parse().unwrap());
    ServiceRequest {
        method: http::Method::POST,
        uri: "/".parse().unwrap(),
        headers,
        body: Bytes::from(body.to_string()),
        account_id: account.into(),
        region: REGION.into(),
        request_id: "policy-contract".into(),
    }
}

async fn send(registry: &ServiceRegistry, request: ServiceRequest) -> (u16, Value) {
    let response = registry
        .native_handler(&ServiceName::new("dynamodb"))
        .unwrap()
        .handle(request)
        .await;
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 128 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn call(registry: &ServiceRegistry, key: &str, op: &str, body: Value) -> (u16, Value) {
    send(registry, request(ACCOUNT, key, op, body)).await
}

fn create() -> Value {
    json!({"TableName":"policies","BillingMode":"PAY_PER_REQUEST","KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}]})
}

fn reader_policy() -> String {
    json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":format!("arn:aws:iam::{ACCOUNT}:user/reader")},"Action":"dynamodb:GetItem","Resource":ARN}]}).to_string()
}

#[tokio::test]
async fn table_policy_cas_idempotency_concurrency_and_restart_are_observable() {
    // https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_PutResourcePolicy.html
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.locallycloud-tmp/dynamodb-2026")
        .join(format!("policy-{}", uuid::Uuid::new_v4()));
    let state = Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
    let (registry, _) = registry(Some(state.clone()));
    assert_eq!(call(&registry, ADMIN, "CreateTable", create()).await.0, 200);
    let missing = call(
        &registry,
        ADMIN,
        "GetResourcePolicy",
        json!({"ResourceArn":ARN}),
    )
    .await;
    assert_eq!(missing.0, 400);
    assert!(missing.1["__type"]
        .as_str()
        .unwrap()
        .ends_with("#PolicyNotFoundException"));
    let policy = reader_policy();
    let (status, body) = call(
        &registry,
        ADMIN,
        "PutResourcePolicy",
        json!({"ResourceArn":ARN,"Policy":policy,"ExpectedRevisionId":"NO_POLICY"}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let revision = body["RevisionId"].as_str().unwrap().to_string();
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "PutResourcePolicy",
            json!({"ResourceArn":ARN,"Policy":policy,"ExpectedRevisionId":revision})
        )
        .await
        .1["RevisionId"],
        revision
    );
    let (a, b) = tokio::join!(
        call(
            &registry,
            ADMIN,
            "PutResourcePolicy",
            json!({"ResourceArn":ARN,"Policy":format!("{policy} "),"ExpectedRevisionId":revision})
        ),
        call(
            &registry,
            ADMIN,
            "PutResourcePolicy",
            json!({"ResourceArn":ARN,"Policy":format!("{policy}\n"),"ExpectedRevisionId":revision})
        ),
    );
    assert_eq!(
        [a.0, b.0].iter().filter(|&&status| status == 200).count(),
        1
    );
    assert_eq!(
        [a.0, b.0].iter().filter(|&&status| status == 400).count(),
        1
    );
    let before = call(
        &registry,
        ADMIN,
        "GetResourcePolicy",
        json!({"ResourceArn":ARN}),
    )
    .await
    .1;
    drop(registry);
    let (restored, _) = self::registry(Some(state.clone()));
    assert_eq!(
        call(
            &restored,
            ADMIN,
            "GetResourcePolicy",
            json!({"ResourceArn":ARN})
        )
        .await
        .1,
        before
    );
    assert_eq!(
        call(
            &restored,
            ADMIN,
            "DeleteResourcePolicy",
            json!({"ResourceArn":ARN,"ExpectedRevisionId":"stale"})
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            &restored,
            ADMIN,
            "GetResourcePolicy",
            json!({"ResourceArn":ARN})
        )
        .await
        .1,
        before
    );
    assert_eq!(
        call(
            &restored,
            ADMIN,
            "DeleteResourcePolicy",
            json!({"ResourceArn":ARN,"ExpectedRevisionId":before["RevisionId"]})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &restored,
            ADMIN,
            "DeleteResourcePolicy",
            json!({"ResourceArn":ARN})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &restored,
            ADMIN,
            "GetResourcePolicy",
            json!({"ResourceArn":ARN})
        )
        .await
        .0,
        400
    );
    drop((restored, state));
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn resource_grants_compose_with_identity_and_explicit_denies_and_reject_foreign_arns() {
    let (registry, iam) = registry(None);
    let mut table = create();
    table["ResourcePolicy"] = json!(reader_policy());
    assert_eq!(call(&registry, ADMIN, "CreateTable", table).await.0, 200);
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "PutItem",
            json!({"TableName":"policies","Item":{"pk":{"S":"private"}}})
        )
        .await
        .0,
        200
    );
    let get = json!({"TableName":"policies","Key":{"pk":{"S":"private"}}});
    assert_eq!(
        call(&registry, READER, "GetItem", get.clone()).await.1["Item"]["pk"]["S"],
        "private"
    );
    iam.update_user(ACCOUNT, "reader", |user| {
        user.inline_policies.insert(
            "deny".into(),
            json!({"Statement":[{"Effect":"Deny","Action":"dynamodb:GetItem","Resource":"*"}]})
                .to_string(),
        );
    });
    assert_eq!(call(&registry, READER, "GetItem", get.clone()).await.0, 400);
    let denied=json!({"Statement":[{"Effect":"Deny","Principal":"*","Action":"dynamodb:GetItem","Resource":ARN}]}).to_string();
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "PutResourcePolicy",
            json!({"ResourceArn":ARN,"Policy":denied})
        )
        .await
        .0,
        200
    );
    assert_eq!(call(&registry, ADMIN, "GetItem", get).await.0, 400);
    let foreign = ARN.replace(ACCOUNT, "222222222222");
    let denied = call(
        &registry,
        ADMIN,
        "GetItem",
        json!({"TableName":foreign,"Key":{"pk":{"S":"private"}}}),
    )
    .await;
    assert_eq!(denied.0, 400);
    assert!(denied.1["__type"]
        .as_str()
        .unwrap()
        .ends_with("#UnsupportedOperation"));
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "GetResourcePolicy",
            json!({"ResourceArn":foreign})
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "PutResourcePolicy",
            json!({"ResourceArn":format!("{ARN}/stream/2026-01-01"),"Policy":reader_policy()})
        )
        .await
        .0,
        400
    );
}

#[tokio::test]
async fn invalid_policy_and_self_removal_do_not_change_metadata() {
    let (registry, _) = registry(None);
    let mut table = create();
    table["ResourcePolicy"] = json!("not JSON");
    assert_eq!(call(&registry, ADMIN, "CreateTable", table).await.0, 400);
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "DescribeTable",
            json!({"TableName":"policies"})
        )
        .await
        .0,
        400
    );
    assert_eq!(call(&registry, ADMIN, "CreateTable", create()).await.0, 200);
    let policy = reader_policy();
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "PutResourcePolicy",
            json!({"ResourceArn":ARN,"Policy":policy})
        )
        .await
        .0,
        200
    );
    let before = call(
        &registry,
        ADMIN,
        "GetResourcePolicy",
        json!({"ResourceArn":ARN}),
    )
    .await
    .1;
    for invalid in [
        json!("not JSON"),
        json!(format!("{policy}{}", " ".repeat(MAX_POLICY_BYTES))),
        json!({"Statement":[]}),
    ] {
        assert_eq!(
            call(
                &registry,
                ADMIN,
                "PutResourcePolicy",
                json!({"ResourceArn":ARN,"Policy":invalid})
            )
            .await
            .0,
            400
        );
        assert_eq!(
            call(
                &registry,
                ADMIN,
                "GetResourcePolicy",
                json!({"ResourceArn":ARN})
            )
            .await
            .1,
            before
        );
    }
    let deny=json!({"Statement":[{"Effect":"Deny","Principal":"*","Action":"dynamodb:PutResourcePolicy","Resource":ARN}]}).to_string();
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "PutResourcePolicy",
            json!({"ResourceArn":ARN,"Policy":deny})
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "GetResourcePolicy",
            json!({"ResourceArn":ARN})
        )
        .await
        .1,
        before
    );
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "PutResourcePolicy",
            json!({"ResourceArn":ARN,"Policy":deny,"ConfirmRemoveSelfResourceAccess":true})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "PutResourcePolicy",
            json!({"ResourceArn":ARN,"Policy":policy,"ConfirmRemoveSelfResourceAccess":true})
        )
        .await
        .0,
        400
    );
}

#[tokio::test]
async fn only_authenticated_account_root_can_recover_from_policy_deny() {
    let registry = Arc::new(ServiceRegistry::new());
    let config = locallycloud_iam_sts::IamConfig {
        enforcement: EnforcementMode::Strict,
    };
    let credentials =
        locallycloud_iam_sts::IamCredentials::from_lookup(ACCOUNT, config, |key| match key {
            "LOCALLYCLOUD_BOOTSTRAP_ACCESS_KEY_ID" => Some(ADMIN.into()),
            "LOCALLYCLOUD_ROOT_ACCESS_KEY_ID" => Some(READER.into()),
            "LOCALLYCLOUD_BOOTSTRAP_SECRET_ACCESS_KEY" | "LOCALLYCLOUD_ROOT_SECRET_ACCESS_KEY" => {
                Some("s".repeat(40).into())
            }
            _ => None,
        })
        .unwrap();
    locallycloud_iam_sts::register_with_account_and_inputs(&registry, ACCOUNT, config, credentials)
        .unwrap();
    crate::service::register(&registry);
    assert_eq!(call(&registry, ADMIN, "CreateTable", create()).await.0, 200);
    let deny=json!({"Statement":[{"Effect":"Deny","Principal":"*","Action":"dynamodb:*","Resource":ARN}]}).to_string();
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "PutResourcePolicy",
            json!({"ResourceArn":ARN,"Policy":deny,"ConfirmRemoveSelfResourceAccess":true})
        )
        .await
        .0,
        200
    );
    let mut forged = request(
        ACCOUNT,
        ADMIN,
        "DeleteResourcePolicy",
        json!({"ResourceArn":ARN}),
    );
    forged.headers.insert(
        locallycloud_core::integration::identity::PRINCIPAL_HEADER,
        format!("arn:aws:iam::{ACCOUNT}:root").parse().unwrap(),
    );
    assert_eq!(send(&registry, forged).await.0, 400);
    assert_eq!(
        call(
            &registry,
            READER,
            "GetResourcePolicy",
            json!({"ResourceArn":ARN})
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            &registry,
            READER,
            "DeleteResourcePolicy",
            json!({"ResourceArn":ARN})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &registry,
            ADMIN,
            "DescribeTable",
            json!({"TableName":"policies"})
        )
        .await
        .0,
        200
    );
}

#[test]
fn replication_grants_bind_both_peer_account_and_peer_arn_and_honor_denies() {
    // https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/globaltables_MA_security.html
    let (strong_registry, _) = registry(None);
    let registry = Arc::downgrade(&strong_registry);
    let peer = "arn:aws:dynamodb:eu-west-1:222222222222:table/replica";
    let mut document = json!({"Statement":[{"Effect":"Allow","Principal":{"Service":"replication.dynamodb.amazonaws.com"},"Action":["dynamodb:ReadDataForReplication","dynamodb:WriteDataForReplication","dynamodb:ReplicateSettings"],"Resource":ARN,"Condition":{"StringEquals":{"aws:SourceAccount":"222222222222","aws:SourceArn":peer}}}]});
    for action in [
        "ReadDataForReplication",
        "WriteDataForReplication",
        "ReplicateSettings",
    ] {
        assert!(authorize_replication(
            &registry,
            Some(&document.to_string()),
            ARN,
            ACCOUNT,
            peer,
            "222222222222",
            action
        )
        .is_ok());
        assert!(authorize_replication(
            &registry,
            Some(&document.to_string()),
            ARN,
            ACCOUNT,
            peer,
            "333333333333",
            action
        )
        .is_err());
        assert!(authorize_replication(
            &registry,
            Some(&document.to_string()),
            ARN,
            ACCOUNT,
            ARN,
            "222222222222",
            action
        )
        .is_err());
    }
    document["Statement"].as_array_mut().unwrap().push(json!({"Effect":"Deny","Principal":"*","Action":"dynamodb:WriteDataForReplication","Resource":ARN}));
    assert!(authorize_replication(
        &registry,
        Some(&document.to_string()),
        ARN,
        ACCOUNT,
        peer,
        "222222222222",
        "WriteDataForReplication"
    )
    .is_err());
    assert!(authorize_replication(
        &registry,
        None,
        ARN,
        ACCOUNT,
        peer,
        "222222222222",
        "ReadDataForReplication"
    )
    .is_err());
}

#[test]
fn association_requires_both_caller_identity_and_existing_member_resource_grant() {
    let (registry, iam) = registry(None);
    let foreign = "222222222222";
    let key = "AKIACCCCCCCCCCCCCCCC";
    user(&iam, foreign, "joiner", key, BTreeMap::new());
    let request = request(foreign, key, "CreateTable", json!({}));
    let mut policy = json!({"Statement":[{"Effect":"Allow","Principal":{"AWS":foreign},"Action":"dynamodb:AssociateTableReplica","Resource":ARN}]});
    let mut unsigned = request.clone();
    unsigned.headers.remove(http::header::AUTHORIZATION);
    let public = json!({"Statement":[{"Effect":"Allow","Principal":"*","Action":"dynamodb:AssociateTableReplica","Resource":ARN}]}).to_string();
    assert!(authorize_association(
        &Arc::downgrade(&registry),
        &unsigned,
        Some(&public),
        ARN,
        ACCOUNT
    )
    .is_err());

    assert!(authorize_association(
        &Arc::downgrade(&registry),
        &request,
        Some(&policy.to_string()),
        ARN,
        ACCOUNT
    )
    .is_err());
    assert!(iam.update_user(foreign,"joiner",|user| { user.inline_policies.insert("join".into(),json!({"Statement":[{"Effect":"Allow","Action":"dynamodb:AssociateTableReplica","Resource":ARN}]}).to_string()); }));
    assert!(authorize_association(
        &Arc::downgrade(&registry),
        &request,
        Some(&policy.to_string()),
        ARN,
        ACCOUNT
    )
    .is_ok());
    assert!(
        authorize_association(&Arc::downgrade(&registry), &request, None, ARN, ACCOUNT).is_err()
    );
    policy["Statement"].as_array_mut().unwrap().push(json!({"Effect":"Deny","Principal":"*","Action":"dynamodb:AssociateTableReplica","Resource":ARN}));
    assert!(authorize_association(
        &Arc::downgrade(&registry),
        &request,
        Some(&policy.to_string()),
        ARN,
        ACCOUNT
    )
    .is_err());
}
