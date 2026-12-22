//! https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_examples_cross.html
use super::*;

const CONSUMER: &str = "111111111111";
const CONSUMER_KEY: &str = "AKIACONSUMER000000001";

#[tokio::test]
async fn unauthorized_ssm_missing_names_do_not_bypass_identity_authorization() {
    let fixture = tokio::task::spawn_blocking(Fixture::new).await.unwrap();
    fixture
        .ok(
            ADMIN,
            "ssm",
            "PutParameter",
            json!({"Name":"/exists","Value":"private","Type":"String"}),
        )
        .await;
    fixture.actor_policy(json!([]));
    for (operation, body) in [
        ("GetParameter", json!({"Name":"/exists"})),
        ("GetParameter", json!({"Name":"/absent"})),
        ("GetParameters", json!({"Names":["/absent"]})),
    ] {
        let result = fixture.call(ACTOR, "ssm", operation, body).await;
        assert_eq!(result.0, 403, "{operation}: {}", result.1);
        assert_eq!(
            result.1["__type"], "AccessDeniedException",
            "{operation}: {}",
            result.1
        );
        assert!(result.1.get("InvalidParameters").is_none());
        assert!(result.1.get("Parameter").is_none());
    }
    for name in ["exists", "absent"] {
        let resource = format!("arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/{name}");
        for (operation, body) in [
            ("GetResourcePolicies", json!({"ResourceArn":resource})),
            (
                "PutResourcePolicy",
                json!({"ResourceArn":resource,"Policy":json!({
                "Version":"2012-10-17","Statement":{"Effect":"Allow",
                "Principal":{"AWS":format!("arn:aws:iam::{ACCOUNT}:root")},
                "Action":"ssm:GetParameter","Resource":resource}
            }).to_string()}),
            ),
            (
                "DeleteResourcePolicy",
                json!({"ResourceArn":resource,
                "PolicyId":"00000000-0000-0000-0000-000000000001","PolicyHash":"synthetic"}),
            ),
        ] {
            let (status, denied) = fixture.call(ACTOR, "ssm", operation, body.clone()).await;
            assert_eq!(status, 403, "{operation}/{name}: {denied}");
            assert_eq!(
                denied["__type"], "AccessDeniedException",
                "{operation}/{name}: {denied}"
            );
            if name == "absent" {
                let (status, missing) = fixture.call(ADMIN, "ssm", operation, body).await;
                assert_eq!(status, 400, "{operation}: {missing}");
                assert_eq!(
                    missing["__type"], "ResourceNotFoundException",
                    "{operation}: {missing}"
                );
            }
        }
    }
    fixture.actor_policy(json!({"Effect":"Allow","Action":"ssm:GetParameter",
        "Resource":format!("arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/absent")}));
    let (status, missing) = fixture
        .call(ACTOR, "ssm", "GetParameter", json!({"Name":"/absent"}))
        .await;
    assert_eq!(status, 400, "{missing}");
    assert_eq!(missing["__type"], "ParameterNotFound");
    tokio::task::spawn_blocking(move || drop(fixture))
        .await
        .unwrap();
}

fn consumer_policy(fixture: &Fixture, statements: Value) {
    assert!(fixture.iam.update_user(CONSUMER, "actor", |user| {
        user.inline_policies = BTreeMap::from([(
            "consumer".into(),
            json!({"Statement":statements}).to_string(),
        )]);
    }));
}

async fn consumer_call(
    fixture: &Fixture,
    service: &str,
    operation: &str,
    body: Value,
) -> (u16, Value) {
    fixture
        .call_in(
            CONSUMER,
            CONSUMER_KEY,
            service,
            operation,
            body,
            http::HeaderMap::new(),
        )
        .await
}

async fn read(fixture: &Fixture, id: &str, version: Option<&str>) -> (u16, Value) {
    let mut body = json!({"SecretId":id});
    if let Some(version) = version {
        body["VersionId"] = version.into();
    }
    consumer_call(fixture, "secretsmanager", "GetSecretValue", body).await
}

fn denied(result: (u16, Value)) {
    assert_eq!(result.0, 400, "{}", result.1);
    assert_eq!(result.1["__type"], "AccessDeniedException", "{}", result.1);
    assert!(result.1.get("SecretString").is_none());
    assert!(result.1.get("SecretBinary").is_none());
}

fn identity_grant(secret: &str, key: &str) -> Value {
    json!([
        {"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":secret},
        {"Effect":"Allow","Action":"kms:Decrypt","Resource":key}
    ])
}

fn key_policy(secret: &str, share: bool, explicit_deny: bool) -> Value {
    let mut statements = vec![json!({
        "Effect":"Allow","Principal":{"AWS":format!("arn:aws:iam::{ACCOUNT}:user/admin")},
        "Action":"kms:*","Resource":"*"
    })];
    if share {
        statements.push(json!({
            "Effect":"Allow","Principal":{"AWS":format!("arn:aws:iam::{CONSUMER}:root")},
            "Action":"kms:Decrypt","Resource":"*", "Condition":{"StringEquals":{
                "kms:ViaService":"secretsmanager.us-east-1.amazonaws.com",
                "kms:CallerAccount":CONSUMER, "kms:EncryptionContext:SecretARN":secret
            }}
        }));
    }
    if explicit_deny {
        statements.push(json!({"Effect":"Deny",
                "Principal":{"AWS":format!("arn:aws:iam::{CONSUMER}:root")},
                "Action":"kms:Decrypt","Resource":"*"}));
    }
    json!({"Version":"2012-10-17","Statement":statements})
}

async fn set_key_policy(fixture: &Fixture, key: &str, secret: &str, share: bool, deny: bool) {
    fixture
        .ok(
            ADMIN,
            "kms",
            "PutKeyPolicy",
            json!({"KeyId":key,"PolicyName":"default",
        "Policy":key_policy(secret,share,deny).to_string()}),
        )
        .await;
}

async fn set_secret_policy(fixture: &Fixture, secret: &str, explicit_deny: bool) {
    let mut statements = vec![json!({
        "Effect":"Allow","Principal":{"AWS":format!("arn:aws:iam::{CONSUMER}:root")},
        "Action":"secretsmanager:GetSecretValue","Resource":secret
    })];
    if explicit_deny {
        statements.push(json!({"Effect":"Deny","Principal":"*",
            "Action":"secretsmanager:GetSecretValue","Resource":secret}));
    }
    fixture
        .ok(
            ADMIN,
            "secretsmanager",
            "PutResourcePolicy",
            json!({"SecretId":secret,
        "ResourcePolicy":json!({"Version":"2012-10-17","Statement":statements}).to_string()}),
        )
        .await;
}

#[tokio::test]
async fn foreign_secret_reads_require_identity_secret_and_key_grants_after_restart() {
    let fixture = tokio::task::spawn_blocking(Fixture::new).await.unwrap();
    let mut user = fixture.iam.get_user(ACCOUNT, "actor").unwrap();
    user.arn = format!("arn:aws:iam::{CONSUMER}:user/actor");
    user.access_keys[0].access_key_id = CONSUMER_KEY.into();
    user.inline_policies = BTreeMap::from([(
        "setup".into(),
        json!({"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}).to_string(),
    )]);
    fixture.iam.create_user(CONSUMER, user);

    // A local same-name secret must never satisfy a foreign ARN lookup.
    let (status, local) = consumer_call(
        &fixture,
        "secretsmanager",
        "CreateSecret",
        json!({"Name":"shared-config","SecretString":"consumer-local"}),
    )
    .await;
    assert_eq!(status, 200, "{local}");
    let key = fixture
        .ok(
            ADMIN,
            "kms",
            "CreateKey",
            json!({"Policy":key_policy("",false,false).to_string()}),
        )
        .await;
    let key = key["KeyMetadata"]["Arn"].as_str().unwrap();
    let owner = fixture
        .ok(
            ADMIN,
            "secretsmanager",
            "CreateSecret",
            json!({"Name":"shared-config","SecretString":"owner-v1","KmsKeyId":key}),
        )
        .await;
    let secret = owner["ARN"].as_str().unwrap();
    let v1 = owner["VersionId"].as_str().unwrap();
    fixture
        .ok(
            ADMIN,
            "secretsmanager",
            "PutSecretValue",
            json!({"SecretId":secret,"SecretString":"owner-v2"}),
        )
        .await;

    consumer_policy(&fixture, identity_grant(secret, key));
    set_key_policy(&fixture, key, secret, true, false).await;
    denied(read(&fixture, secret, None).await); // No secret resource grant.
    set_secret_policy(&fixture, secret, false).await;
    let (status, value) = read(&fixture, secret, None).await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(value["SecretString"], "owner-v2");
    assert_eq!(value["ARN"], secret);
    let (status, old) = read(&fixture, secret, Some(v1)).await;
    assert_eq!(status, 200, "{old}");
    assert_eq!(old["SecretString"], "owner-v1");

    // Each gate is necessary; success at either other gate cannot rescue denial.
    consumer_policy(
        &fixture,
        json!({"Effect":"Allow","Action":"kms:Decrypt","Resource":key}),
    );
    denied(read(&fixture, secret, None).await);
    let mut identity = identity_grant(secret, key).as_array().unwrap().clone();
    identity
        .push(json!({"Effect":"Deny","Action":"secretsmanager:GetSecretValue","Resource":secret}));
    consumer_policy(&fixture, json!(identity));
    denied(read(&fixture, secret, None).await);
    consumer_policy(
        &fixture,
        json!({"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":secret}),
    );
    denied(read(&fixture, secret, None).await);
    consumer_policy(&fixture, identity_grant(secret, key));
    set_key_policy(&fixture, key, secret, false, false).await;
    denied(read(&fixture, secret, None).await);
    set_key_policy(&fixture, key, secret, true, true).await;
    denied(read(&fixture, secret, None).await);
    set_key_policy(&fixture, key, secret, true, false).await;
    set_secret_policy(&fixture, secret, true).await;
    denied(read(&fixture, secret, None).await);
    set_secret_policy(&fixture, secret, false).await;

    // Batch permission is a separate account-level gate; a secret grant cannot supply it.
    let request = json!({"SecretIdList":[secret]});
    denied(
        consumer_call(
            &fixture,
            "secretsmanager",
            "BatchGetSecretValue",
            request.clone(),
        )
        .await,
    );
    let mut batch_identity = identity_grant(secret, key).as_array().unwrap().clone();
    batch_identity.push(
        json!({"Effect":"Allow","Action":"secretsmanager:BatchGetSecretValue","Resource":"*"}),
    );
    consumer_policy(&fixture, json!(batch_identity));
    let (status, batch) = consumer_call(
        &fixture,
        "secretsmanager",
        "BatchGetSecretValue",
        request.clone(),
    )
    .await;
    assert_eq!(status, 200, "{batch}");
    assert_eq!(batch["SecretValues"][0]["ARN"], secret);
    assert_eq!(batch["SecretValues"][0]["SecretString"], "owner-v2");
    assert!(batch["Errors"].as_array().unwrap().is_empty());

    // Partial failures must not include plaintext, including when KMS refuses a read.
    set_key_policy(&fixture, key, secret, false, false).await;
    let (status, batch) = consumer_call(
        &fixture,
        "secretsmanager",
        "BatchGetSecretValue",
        request.clone(),
    )
    .await;
    assert_eq!(status, 200, "{batch}");
    assert!(batch["SecretValues"].as_array().unwrap().is_empty());
    assert_eq!(batch["Errors"].as_array().unwrap().len(), 1);
    assert_eq!(batch["Errors"][0]["SecretId"], secret);
    assert!(!batch.to_string().contains("owner-v2"));
    set_key_policy(&fixture, key, secret, true, false).await;

    // Reload the native services from disk, retaining only the fixture's IAM principals.
    let registry = fixture.registry.clone();
    let path = fixture._directory.0.join("state.sqlite3");
    tokio::task::spawn_blocking(move || {
        let db = Arc::new(StateDb::open(path).unwrap());
        locallycloud_kms::register_with_state(&registry, db.clone()).unwrap();
        locallycloud_secretsmanager::register_with_state(&registry, db).unwrap();
    })
    .await
    .unwrap();
    let (status, restored) = read(&fixture, secret, None).await;
    assert_eq!(status, 200, "{restored}");
    assert_eq!(restored["SecretString"], "owner-v2");
    let (status, batch) = consumer_call(
        &fixture,
        "secretsmanager",
        "BatchGetSecretValue",
        request.clone(),
    )
    .await;
    assert_eq!(status, 200, "{batch}");
    assert_eq!(batch["SecretValues"][0]["SecretString"], "owner-v2");
    fixture
        .ok(
            ADMIN,
            "secretsmanager",
            "DeleteResourcePolicy",
            json!({"SecretId":secret}),
        )
        .await;
    denied(read(&fixture, secret, None).await);
    let (status, batch) =
        consumer_call(&fixture, "secretsmanager", "BatchGetSecretValue", request).await;
    assert_eq!(status, 200, "{batch}");
    assert!(batch["SecretValues"].as_array().unwrap().is_empty());
    assert_eq!(batch["Errors"][0]["ErrorCode"], "AccessDeniedException");
    assert!(!batch.to_string().contains("owner-v2"));
    let owner_value = fixture
        .ok(
            ADMIN,
            "secretsmanager",
            "GetSecretValue",
            json!({"SecretId":secret}),
        )
        .await;
    assert_eq!(owner_value["SecretString"], "owner-v2");
    consumer_policy(
        &fixture,
        json!({"Effect":"Allow","Action":["secretsmanager:GetSecretValue","kms:Decrypt"],"Resource":"*"}),
    );
    let (status, local) = read(&fixture, "shared-config", None).await;
    assert_eq!(status, 200, "{local}");
    assert_eq!(local["SecretString"], "consumer-local");
    tokio::task::spawn_blocking(move || drop(fixture))
        .await
        .unwrap();
}

// https://docs.aws.amazon.com/systems-manager/latest/userguide/integration-ps-secretsmanager.html
#[tokio::test]
async fn ssm_secret_reference_keeps_both_iam_gates_and_reads_versions_without_storing_them() {
    const REFERENCE: &str = "/aws/reference/secretsmanager/reference-test";
    const VERSION: &str = "00000000-0000-0000-0000-000000000001";
    let fixture = tokio::task::spawn_blocking(Fixture::new).await.unwrap();
    let created = fixture
        .ok(
            ADMIN,
            "secretsmanager",
            "CreateSecret",
            json!({"Name":"reference-test","SecretString":"old","ClientRequestToken":VERSION}),
        )
        .await;
    fixture
        .ok(
            ADMIN,
            "secretsmanager",
            "PutSecretValue",
            json!({
                "SecretId":"reference-test","SecretString":"new",
                "ClientRequestToken":"00000000-0000-0000-0000-000000000002"
            }),
        )
        .await;
    let ssm = json!({"Effect":"Allow",
        "Action":["ssm:GetParameter","ssm:GetParameters"],
        "Resource":format!("arn:aws:ssm:us-east-1:{ACCOUNT}:parameter{}",REFERENCE)});
    let read_secret = json!({"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":created["ARN"]});
    let kms = json!({"Effect":"Allow","Action":"kms:Decrypt","Resource":"*"});
    let call = |name: String| {
        fixture.call(
            ACTOR,
            "ssm",
            "GetParameter",
            json!({"Name":name,"WithDecryption":true}),
        )
    };
    for (grants, error) in [
        (json!([read_secret, kms]), "AccessDeniedException"),
        (json!([ssm, kms]), "ValidationException"),
        (
            json!([ssm,read_secret,kms,{"Effect":"Deny","Action":"kms:Decrypt","Resource":"*"}]),
            "ValidationException",
        ),
    ] {
        fixture.actor_policy(grants);
        let (_, answer) = call(REFERENCE.into()).await;
        assert_eq!(answer["__type"], error, "{answer}");
        assert!(answer.get("Parameter").is_none());
    }

    fixture.actor_policy(json!([ssm, read_secret, kms, {
        "Effect":"Deny","Action":"secretsmanager:GetSecretValue","Resource":created["ARN"],
        "Condition":{"IpAddress":{"aws:SourceIp":"192.0.2.10/32"}}
    }]));
    let mut peer = http::HeaderMap::new();
    peer.insert(
        "x-locallycloud-trusted-peer-ip",
        "192.0.2.10".parse().unwrap(),
    );
    let (_, source_denied) = fixture
        .call_with_headers(
            ACTOR,
            "ssm",
            "GetParameter",
            json!({"Name":REFERENCE,"WithDecryption":true}),
            peer,
        )
        .await;
    assert_eq!(source_denied["__type"], "ValidationException");
    assert!(source_denied.get("Parameter").is_none());

    let mut forwarded_only = read_secret.clone();
    forwarded_only["Condition"] = json!({
        "Bool":{"aws:ViaAWSService":"true"},
        "StringEquals":{"aws:CalledViaLast":"ssm.amazonaws.com"}
    });
    fixture.actor_policy(json!([ssm, forwarded_only, kms]));
    let (_, direct) = fixture
        .call(
            ACTOR,
            "secretsmanager",
            "GetSecretValue",
            json!({"SecretId":"reference-test"}),
        )
        .await;
    assert_eq!(direct["__type"], "AccessDeniedException");
    let (status, answer) = call(REFERENCE.into()).await;
    assert_eq!(status, 200, "{answer}");
    let parameter = &answer["Parameter"];
    assert_eq!(parameter["Name"], REFERENCE);
    assert_eq!(parameter["Type"], "SecureString");
    assert_eq!(parameter["Value"], "new");
    assert_eq!(parameter["Version"], 0);
    assert_eq!(parameter["ARN"], created["ARN"]);
    let source: Value = serde_json::from_str(parameter["SourceResult"].as_str().unwrap()).unwrap();
    assert_eq!(source["SecretString"], "new");
    let (status, prior) = call(format!("{REFERENCE}:{VERSION}")).await;
    assert_eq!(status, 200, "{prior}");
    assert_eq!(prior["Parameter"]["Value"], "old");

    let batch = fixture
        .ok(
            ACTOR,
            "ssm",
            "GetParameters",
            json!({"Names":[format!("{REFERENCE}:AWSPREVIOUS")],"WithDecryption":true}),
        )
        .await;
    assert_eq!(batch["Parameters"][0]["Value"], "old");
    assert_eq!(batch["Parameters"][0]["Selector"], ":AWSPREVIOUS");
    let (_, no_decryption) = fixture
        .call(ACTOR, "ssm", "GetParameter", json!({"Name":REFERENCE}))
        .await;
    assert_eq!(no_decryption["__type"], "ValidationException");
    let described = fixture
        .ok(ADMIN, "ssm", "DescribeParameters", json!({}))
        .await;
    assert_eq!(described["Parameters"], json!([]));
    fixture
        .ok(
            ADMIN,
            "secretsmanager",
            "DeleteSecret",
            json!({"SecretId":"reference-test","RecoveryWindowInDays":7}),
        )
        .await;
    let (_, removed) = call(REFERENCE.into()).await;
    assert_eq!(removed["__type"], "ParameterNotFound");
    tokio::task::spawn_blocking(move || drop(fixture))
        .await
        .unwrap();
}
