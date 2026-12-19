use super::*;
use std::sync::Arc;

fn setup() -> (Arc<ServiceRegistry>, Provisioner, Provisioner) {
    let registry = ServiceRegistry::with_known_services();
    let users = Arc::new(locallycloud_iam_sts::store::IamStore::new());
    for (account, key) in [
        ("111111111111", "AKIAAAAAAAAAAAAAAAAA"),
        ("222222222222", "AKIABBBBBBBBBBBBBBBB"),
    ] {
        let key = locallycloud_iam_sts::model::AccessKey {
            access_key_id: key.into(),
            secret_access_key: "synthetic-secret".into(),
            status: "Active".into(),
            create_date: "2026-12-01T00:00:00Z".into(),
        };
        let administrator = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}).to_string();
        let user = locallycloud_iam_sts::model::IamUser {
            user_name: "deployer".into(),
            user_id: format!("AIDA{account}"),
            arn: format!("arn:aws:iam::{account}:user/deployer"),
            path: "/".into(),
            create_date: "2026-12-01T00:00:00Z".into(),
            tags: Default::default(),
            attached_policies: Vec::new(),
            inline_policies: [("DynamoDBAdmin".into(), administrator)].into(),
            groups: Vec::new(),
            permission_boundary: None,
            access_keys: vec![key],
        };
        assert!(matches!(
            users.create_user(account, user),
            locallycloud_iam_sts::store::Created::Inserted(_)
        ));
    }
    locallycloud_iam_sts::register_with_store_and_mode(
        &registry,
        users,
        Arc::new(locallycloud_iam_sts::sts::SessionStore::new()),
        locallycloud_iam_sts::enforcement::EnforcementMode::Strict,
    );
    locallycloud_dynamodb::register(&registry);
    locallycloud_core::integration::InternalDispatcher::ensure_standalone(&registry);
    let provisioner = |region: &str, account: &str| {
        Provisioner::new(Arc::downgrade(&registry), region.into(), account.into())
            .with_caller_access_key(Some(
                if account == "111111111111" {
                    "AKIAAAAAAAAAAAAAAAAA"
                } else {
                    "AKIABBBBBBBBBBBBBBBB"
                }
                .into(),
            ))
    };
    let source = provisioner("us-east-1", "111111111111");
    let target = provisioner("us-west-2", "222222222222");
    (registry, source, target)
}

fn policy() -> Value {
    let arns = [
        "arn:aws:dynamodb:us-east-1:111111111111:table/orders",
        "arn:aws:dynamodb:us-west-2:222222222222:table/orders",
    ];
    json!({"PolicyDocument":{"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::111111111111:root","arn:aws:iam::222222222222:root"]},"Action":"dynamodb:*","Resource":arns},
        {"Effect":"Allow","Principal":{"Service":"replication.dynamodb.amazonaws.com"},
         "Action":["dynamodb:ReadDataForReplication","dynamodb:WriteDataForReplication","dynamodb:ReplicateSettings"],
         "Resource":arns,"Condition":{"StringEquals":{"aws:SourceAccount":["111111111111","222222222222"],"aws:SourceArn":arns}}}
    ]}})
}

fn source_properties() -> Value {
    json!({"TableName":"orders","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],"BillingMode":"PAY_PER_REQUEST","StreamSpecification":{"StreamViewType":"NEW_AND_OLD_IMAGES"},"Replicas":[{"Region":"us-east-1","GlobalTableSettingsReplicationMode":"ENABLED","ResourcePolicy":policy()}]})
}

fn target_properties() -> Value {
    json!({"TableName":"orders","GlobalTableSourceArn":"arn:aws:dynamodb:us-east-1:111111111111:table/orders","Replicas":[{"Region":"us-west-2","GlobalTableSettingsReplicationMode":"ENABLED","ResourcePolicy":policy()}]})
}

async fn ddb(p: &Provisioner, op: &str, input: Value) -> Value {
    p.call_aws_json(
        "dynamodb",
        &format!("DynamoDB_20120810.{op}"),
        input,
        "NativeCheck",
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn multi_account_stacks_create_inherit_update_and_delete_only_their_local_replica() {
    // Official CloudFormation contract: each account's stack owns only its local replica.
    // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-globaltable.html
    let (_registry, source, target) = setup();
    let source_props = source_properties();
    let source_resource = source
        .dynamodb_global_table("Orders", "shared", &source_props)
        .await
        .unwrap();
    let target_props = target_properties();
    let target_resource = target
        .dynamodb_global_table("Orders", "product", &target_props)
        .await
        .unwrap();
    assert_eq!(target_resource.ref_value, "orders");
    assert_eq!(
        target_resource.attributes["Arn"],
        "arn:aws:dynamodb:us-west-2:222222222222:table/orders"
    );
    let local = ddb(&target, "DescribeTable", json!({"TableName":"orders"})).await;
    assert_eq!(local["Table"]["KeySchema"], source_props["KeySchema"]);
    ddb(
        &source,
        "PutItem",
        json!({"TableName":"orders","Item":{"pk":{"S":"payment-1"}}}),
    )
    .await;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let item = ddb(
                &target,
                "GetItem",
                json!({"TableName":"orders","Key":{"pk":{"S":"payment-1"}}}),
            )
            .await;
            if item
                .get("Item")
                .and_then(|item| item.get("pk"))
                .and_then(|key| key.get("S"))
                .and_then(Value::as_str)
                == Some("payment-1")
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("MREC delivery did not reach the local target replica");
    let mut updated = target_props.clone();
    updated["Replicas"][0]["Tags"] = json!([{"Key":"team","Value":"payments"}]);
    target
        .update(
            "Orders",
            "AWS::DynamoDB::GlobalTable",
            &target_resource,
            &target_props,
            &updated,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .unwrap();
    let tags = ddb(
        &target,
        "ListTagsOfResource",
        json!({"ResourceArn":target_resource.attributes["Arn"]}),
    )
    .await;
    assert_eq!(tags["Tags"], updated["Replicas"][0]["Tags"]);
    assert_eq!(
        ddb(
            &source,
            "ListTagsOfResource",
            json!({"ResourceArn":source_resource.attributes["Arn"]})
        )
        .await["Tags"],
        json!([])
    );
    let mut invalid = updated.clone();
    invalid["Replicas"][0]["Tags"][0]["Value"] = json!("must-not-apply");
    invalid["BillingMode"] = json!("PAY_PER_REQUEST");
    assert!(target
        .update(
            "Orders",
            "AWS::DynamoDB::GlobalTable",
            &target_resource,
            &updated,
            &invalid,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .is_err());
    assert_eq!(
        ddb(
            &target,
            "ListTagsOfResource",
            json!({"ResourceArn":target_resource.attributes["Arn"]})
        )
        .await["Tags"],
        tags["Tags"]
    );
    target
        .delete_dynamodb_global_table("orders", &updated)
        .await
        .unwrap();
    assert!(target
        .call_aws_json(
            "dynamodb",
            "DynamoDB_20120810.DescribeTable",
            json!({"TableName":"orders"}),
            "MissingTarget"
        )
        .await
        .is_err());
    assert_eq!(
        ddb(
            &source,
            "GetItem",
            json!({"TableName":"orders","Key":{"pk":{"S":"payment-1"}}})
        )
        .await["Item"]["pk"]["S"],
        "payment-1"
    );
    source
        .delete_dynamodb_global_table("orders", &source_props)
        .await
        .unwrap();
}

#[tokio::test]
async fn ordinary_table_policy_create_update_remove_and_invalid_policy_preflight() {
    let (_registry, source, _target) = setup();
    let mut props = source_properties();
    props.as_object_mut().unwrap().remove("Replicas");
    props["ResourcePolicy"] = policy();
    let resource = source
        .dynamodb_table("Orders", "stack", &props)
        .await
        .unwrap();
    let arn = resource.attributes["Arn"].clone();
    let current = ddb(&source, "GetResourcePolicy", json!({"ResourceArn":arn})).await;
    assert_eq!(
        current["Policy"],
        props["ResourcePolicy"]["PolicyDocument"].to_string()
    );
    let mut invalid = props.clone();
    invalid["Tags"] = json!([{"Key":"should","Value":"not-apply"}]);
    invalid["ResourcePolicy"]["PolicyDocument"]["Statement"][0]["Effect"] = json!("Maybe");
    assert!(source
        .update_dynamodb_table("Orders", &resource, &props, &invalid)
        .await
        .is_err());
    assert_eq!(
        ddb(&source, "ListTagsOfResource", json!({"ResourceArn":arn})).await["Tags"],
        json!([])
    );
    let mut changed = props.clone();
    changed["ResourcePolicy"]["PolicyDocument"]["Statement"][0]["Sid"] = json!("Updated");
    source
        .update_dynamodb_table("Orders", &resource, &props, &changed)
        .await
        .unwrap();
    let changed_policy = ddb(&source, "GetResourcePolicy", json!({"ResourceArn":arn})).await;
    assert_eq!(
        changed_policy["Policy"],
        changed["ResourcePolicy"]["PolicyDocument"].to_string()
    );
    assert_ne!(changed_policy["RevisionId"], current["RevisionId"]);
    let mut removed = changed.clone();
    removed.as_object_mut().unwrap().remove("ResourcePolicy");
    source
        .update_dynamodb_table("Orders", &resource, &changed, &removed)
        .await
        .unwrap();
    assert!(source
        .call_aws_json(
            "dynamodb",
            "DynamoDB_20120810.GetResourcePolicy",
            json!({"ResourceArn":arn}),
            "NoPolicy"
        )
        .await
        .is_err());
    invalid["TableName"] = json!("invalid-policy");
    assert!(source
        .dynamodb_table("Invalid", "stack", &invalid)
        .await
        .is_err());
    assert!(source
        .call_aws_json(
            "dynamodb",
            "DynamoDB_20120810.DescribeTable",
            json!({"TableName":"invalid-policy"}),
            "NotCreated"
        )
        .await
        .is_err());
}

#[test]
fn multi_account_validation_keeps_ordinary_schema_requirements_and_rejects_remote_ownership() {
    let (_registry, source, target) = setup();
    assert!(source
        .multi_account_properties("Source", &source_properties())
        .is_ok());
    let inherited = target_properties();
    assert!(target
        .multi_account_properties("Target", &inherited)
        .is_ok());
    assert!(validate_dynamodb_table_properties(
        "Ordinary",
        &json!({"TableName":"ordinary","BillingMode":"PAY_PER_REQUEST"})
    )
    .is_err());
    for (field, value) in [
        ("GlobalTableSettingsReplicationMode", json!("DISABLED")),
        ("Region", json!("us-east-1")),
        ("DisassociationProtectionEnabled", json!(false)),
    ] {
        let mut invalid = inherited.clone();
        invalid["Replicas"][0][field] = value;
        assert!(target
            .multi_account_properties("Invalid", &invalid)
            .is_err());
    }
    let mut remote = inherited.clone();
    remote["Replicas"]
        .as_array_mut()
        .unwrap()
        .push(json!({"Region":"eu-west-1","GlobalTableSettingsReplicationMode":"ENABLED"}));
    assert!(target.multi_account_properties("Remote", &remote).is_err());
    let mut invalid_schema = inherited;
    invalid_schema["KeySchema"] = json!([]);
    assert!(target
        .multi_account_properties("InvalidSchema", &invalid_schema)
        .is_err());
}
