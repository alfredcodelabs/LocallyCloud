use super::*;
use bytes::Bytes;
use http::{HeaderMap, Method};
use locallycloud_iam_sts::enforcement::EnforcementMode;
use locallycloud_iam_sts::model::{AccessKey, IamUser};
use locallycloud_iam_sts::store::IamStore;
use locallycloud_iam_sts::sts::SessionStore;
use std::collections::BTreeMap;

fn identities() -> Vec<ReplicaIdentity> {
    [
        ("111111111111", "us-east-1", "shared"),
        ("222222222222", "us-west-2", "product"),
        ("333333333333", "eu-west-1", "payments"),
    ]
    .into_iter()
    .map(|(account, region, name)| ReplicaIdentity {
        account: account.into(),
        region: region.into(),
        name: name.into(),
    })
    .collect()
}
fn registry() -> Arc<ServiceRegistry> {
    let registry = ServiceRegistry::with_known_services();
    let users = Arc::new(IamStore::new());
    for member in identities() {
        users.create_user(&member.account,IamUser{user_name:"owner".into(),user_id:format!("AIDA{}",member.account),arn:format!("arn:aws:iam::{}:user/owner",member.account),path:"/".into(),create_date:"2026-01-01T00:00:00Z".into(),tags:BTreeMap::new(),attached_policies:vec![],inline_policies:BTreeMap::from([("owner".into(),json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}).to_string())]),groups:vec![],permission_boundary:None,access_keys:vec![AccessKey{access_key_id:format!("AKIA{}",member.account),secret_access_key:"secret".into(),status:"Active".into(),create_date:"2026-01-01T00:00:00Z".into()}]});
    }
    locallycloud_iam_sts::register_with_store_and_mode(
        &registry,
        users,
        Arc::new(SessionStore::new()),
        EnforcementMode::Strict,
    );
    registry
}
fn policy(owner: &ReplicaIdentity) -> String {
    let members = identities();
    json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"replication.dynamodb.amazonaws.com"},"Action":["dynamodb:ReadDataForReplication","dynamodb:WriteDataForReplication","dynamodb:ReplicateSettings"],"Resource":owner.arn(),"Condition":{"StringEquals":{"aws:SourceAccount":members.iter().map(|member|member.account.clone()).collect::<Vec<_>>(),"aws:SourceArn":members.iter().map(ReplicaIdentity::arn).collect::<Vec<_>>()}}},{"Effect":"Allow","Principal":{"AWS":members.iter().map(|member|member.account.clone()).collect::<Vec<_>>()},"Action":"dynamodb:AssociateTableReplica","Resource":owner.arn()}]}).to_string()
}
fn request(member: &ReplicaIdentity) -> ServiceRequest {
    let mut headers = HeaderMap::new();
    headers.insert(http::header::AUTHORIZATION,format!("AWS4-HMAC-SHA256 Credential=AKIA{}/20260101/{}/dynamodb/aws4_request, SignedHeaders=host, Signature=0",member.account,member.region).parse().unwrap());
    ServiceRequest {
        method: Method::POST,
        uri: "/".parse().unwrap(),
        headers,
        body: Bytes::new(),
        region: member.region.clone(),
        account_id: member.account.clone(),
        request_id: "multi-account".into(),
    }
}
fn ctx<'a>(store: &'a TableStore, member: &'a ReplicaIdentity) -> Ctx<'a> {
    Ctx {
        store,
        account: &member.account,
        region: &member.region,
    }
}
async fn source(store: &TableStore, member: &ReplicaIdentity) {
    crate::ops::create_table(&ctx(store,member),&json!({"TableName":member.name,"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST","GlobalTableSettingsReplicationMode":"ENABLED","ResourcePolicy":policy(member)})).await.unwrap();
}
async fn join(
    store: &TableStore,
    registry: &Arc<ServiceRegistry>,
    source: &ReplicaIdentity,
    target: &ReplicaIdentity,
) -> Result<Value, DdbError> {
    create_replica(&ctx(store,target),&Arc::downgrade(registry),&request(target),&json!({"TableName":target.name,"GlobalTableSourceArn":source.arn(),"GlobalTableSettingsReplicationMode":"ENABLED","ResourcePolicy":policy(target)})).await
}
async fn put(store: &TableStore, member: &ReplicaIdentity, key: &str, value: &str) {
    crate::ops::put_item(
        &ctx(store, member),
        &json!({"TableName":member.name,"Item":{"pk":{"S":key},"value":{"S":value}}}),
    )
    .await
    .unwrap();
}
async fn value(store: &TableStore, member: &ReplicaIdentity, key: &str) -> Value {
    crate::ops::get_item(
        &ctx(store, member),
        &json!({"TableName":member.name,"Key":{"pk":{"S":key}}}),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn three_accounts_bootstrap_bidirectional_writes_tombstones_and_no_foreign_scope_leak() {
    let store = TableStore::new();
    let registry = registry();
    let members = identities();
    let [a, b, c] = members.as_slice() else {
        panic!("fixture");
    };
    source(&store, a).await;
    crate::ops::update_table(
        &ctx(&store, a),
        &json!({"TableName":a.name,"DeletionProtectionEnabled":true}),
    )
    .await
    .unwrap();
    put(&store, a, "before", "bootstrap").await;
    join(&store, &registry, a, b).await.unwrap();
    join(&store, &registry, a, c).await.unwrap();
    for member in &members {
        assert_eq!(
            get(&store, member)
                .unwrap()
                .read()
                .await
                .def
                .deletion_protection_enabled,
            member == a
        );
        assert_eq!(
            value(&store, member, "before").await["Item"]["value"]["S"],
            "bootstrap"
        );
    }
    put(&store, b, "product", "v1").await;
    put(&store, c, "payment", "v2").await;
    assert!(replicate_pending(&store, &Arc::downgrade(&registry)).await);
    for member in &members {
        assert_eq!(
            value(&store, member, "product").await["Item"]["value"]["S"],
            "v1"
        );
        assert_eq!(
            value(&store, member, "payment").await["Item"]["value"]["S"],
            "v2"
        );
    }
    crate::ops::delete_item(
        &ctx(&store, c),
        &json!({"TableName":c.name,"Key":{"pk":{"S":"before"}}}),
    )
    .await
    .unwrap();
    replicate_pending(&store, &Arc::downgrade(&registry)).await;
    for member in &members {
        assert!(value(&store, member, "before").await.get("Item").is_none());
        assert!(
            get(&store, member)
                .unwrap()
                .read()
                .await
                .replica_versions
                .len()
                >= 3
        );
    }
    assert!(store.get(&b.account, &a.region, &a.name).is_none());
    let guard = get(&store, a).unwrap();
    let guard = guard.read().await;
    assert_eq!(guard.def.replica_members.len(), 3);
    assert!(guard
        .stream_records
        .iter()
        .any(|record| record.event_name == "REMOVE"));
}

#[tokio::test]
async fn rejected_join_does_not_mutate_topology_and_enforces_every_existing_member() {
    let store = TableStore::new();
    let registry = registry();
    let members = identities();
    let [a, b, c] = members.as_slice() else {
        panic!("fixture");
    };
    source(&store, a).await;
    let duplicate = ReplicaIdentity {
        account: b.account.clone(),
        region: a.region.clone(),
        name: b.name.clone(),
    };
    assert!(join(&store, &registry, a, &duplicate).await.is_err());
    assert!(get(&store, a)
        .unwrap()
        .read()
        .await
        .def
        .replica_members
        .is_empty());
    join(&store, &registry, a, b).await.unwrap();
    let table = get(&store, b).unwrap();
    table.write().await.resource_policy=Some(json!({"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"dynamodb:AssociateTableReplica","Resource":"*"}]}).to_string());
    assert!(matches!(
        join(&store, &registry, a, c).await,
        Err(DdbError::AccessDenied(_))
    ));
    assert!(store.get(&c.account, &c.region, &c.name).is_none());
    assert_eq!(
        get(&store, a)
            .unwrap()
            .read()
            .await
            .def
            .replica_members
            .len(),
        2
    );
}

#[tokio::test]
async fn revoked_policy_retains_persisted_journal_and_restored_grant_resumes_after_restart() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.locallycloud-tmp/dynamodb-2026")
        .join(format!("multi-{}", uuid::Uuid::new_v4()));
    let state = Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
    let store = Arc::new(TableStore::with_state_and_cipher(state.clone(), None).unwrap());
    let registry = registry();
    let members = identities();
    let [a, b, c] = members.as_slice() else {
        panic!("fixture");
    };
    source(&store, a).await;
    join(&store, &registry, a, b).await.unwrap();
    join(&store, &registry, a, c).await.unwrap();
    put(&store, a, "queued", "durable").await;
    get(&store, b).unwrap().write().await.resource_policy = None;
    replicate_pending(&store, &Arc::downgrade(&registry)).await;
    assert!(value(&store, b, "queued").await.get("Item").is_none());
    assert_eq!(
        value(&store, c, "queued").await["Item"]["value"]["S"],
        "durable"
    );
    assert_eq!(
        get(&store, a).unwrap().read().await.replica_pending.len(),
        1
    );
    for member in &members {
        let table = get(&store, member).unwrap();
        let table = table.read().await;
        let description = crate::ops::describe(&table.def, table.items.len());
        let blocked = description["Replicas"]
            .as_array()
            .unwrap()
            .iter()
            .find(|replica| replica["ReplicaArn"] == b.arn())
            .unwrap();
        assert_eq!(blocked["ReplicaStatus"], "REPLICATION_NOT_AUTHORIZED");
    }
    store.persist().await.unwrap();
    drop(store);
    let restored = Arc::new(TableStore::with_state_and_cipher(state.clone(), None).unwrap());
    assert_eq!(
        get(&restored, a)
            .unwrap()
            .read()
            .await
            .replica_pending
            .len(),
        1
    );
    assert_eq!(
        get(&restored, a)
            .unwrap()
            .read()
            .await
            .def
            .replica_members
            .len(),
        3
    );
    assert_eq!(
        get(&restored, a).unwrap().read().await.resource_policy,
        Some(policy(a))
    );
    get(&restored, b).unwrap().write().await.resource_policy = Some(policy(b));
    assert!(replicate_pending(&restored, &Arc::downgrade(&registry)).await);
    assert_eq!(
        value(&restored, b, "queued").await["Item"]["value"]["S"],
        "durable"
    );
    assert!(get(&restored, a)
        .unwrap()
        .read()
        .await
        .replica_pending
        .is_empty());
    for member in &members {
        assert!(get(&restored, member)
            .unwrap()
            .read()
            .await
            .def
            .replication_unauthorized
            .is_empty());
    }
    restored.persist().await.unwrap();
    drop((restored, state));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn local_detach_and_delete_preserve_remote_tables_and_enforce_stop_boundary() {
    let store = TableStore::new();
    let registry = registry();
    let members = identities();
    let [a, b, c] = members.as_slice() else {
        panic!("fixture");
    };
    source(&store, a).await;
    put(&store, a, "kept", "yes").await;
    join(&store, &registry, a, b).await.unwrap();
    join(&store, &registry, a, c).await.unwrap();
    let detach = |member: &ReplicaIdentity| json!({"TableName":member.name,"ReplicaUpdates":[{"Disassociate":{"RegionName":member.region,"DisassociationMode":"WAIT_FOR_REPLICATION"}}]});
    assert!(update(
        &ctx(&store, c),
        &Arc::downgrade(&registry),
        &request(c),
        &detach(c)
    )
    .await
    .is_err());
    update(
        &ctx(&store, c),
        &Arc::downgrade(&registry),
        &request(c),
        &json!({"TableName":c.name,"DisassociationProtectionEnabled":false}),
    )
    .await
    .unwrap();
    put(&store, c, "pending", "yes").await;
    assert!(update(
        &ctx(&store, c),
        &Arc::downgrade(&registry),
        &request(c),
        &detach(c)
    )
    .await
    .is_err());
    replicate_pending(&store, &Arc::downgrade(&registry)).await;
    update(
        &ctx(&store, c),
        &Arc::downgrade(&registry),
        &request(c),
        &detach(c),
    )
    .await
    .unwrap();
    assert!(get(&store, c)
        .unwrap()
        .read()
        .await
        .def
        .replica_members
        .is_empty());
    assert_eq!(value(&store, c, "kept").await["Item"]["value"]["S"], "yes");
    update(
        &ctx(&store, a),
        &Arc::downgrade(&registry),
        &request(a),
        &json!({"TableName":a.name,"DisassociationProtectionEnabled":false}),
    )
    .await
    .unwrap();
    assert!(update(
        &ctx(&store, a),
        &Arc::downgrade(&registry),
        &request(a),
        &detach(a)
    )
    .await
    .is_err());
    assert!(
        crate::ops::delete_table(&ctx(&store, a), &json!({"TableName":a.name}))
            .await
            .is_err()
    );
    assert_eq!(
        get(&store, a)
            .unwrap()
            .read()
            .await
            .def
            .replica_members
            .len(),
        2
    );
    assert_eq!(
        get(&store, b)
            .unwrap()
            .read()
            .await
            .def
            .replica_members
            .len(),
        2
    );
    get(&store, a)
        .unwrap()
        .write()
        .await
        .def
        .last_replica_source_time = now() - REPLICA_SOURCE_HOLD_SECONDS;
    crate::ops::delete_table(&ctx(&store, b), &json!({"TableName":b.name}))
        .await
        .unwrap();
    assert!(store.get(&b.account, &b.region, &b.name).is_none());
    assert!(get(&store, a)
        .unwrap()
        .read()
        .await
        .def
        .replica_members
        .is_empty());
    assert_eq!(value(&store, a, "kept").await["Item"]["value"]["S"], "yes");
}

#[tokio::test]
async fn supported_settings_sync_only_after_all_grants_and_reject_other_changes() {
    let store = TableStore::new();
    let registry = registry();
    let members = identities();
    let [a, b, c] = members.as_slice() else {
        panic!("fixture");
    };
    source(&store, a).await;
    join(&store, &registry, a, b).await.unwrap();
    join(&store, &registry, a, c).await.unwrap();
    let warm = json!({"TableName":b.name,"WarmThroughput":{"ReadUnitsPerSecond":20000,"WriteUnitsPerSecond":5000}});
    update(
        &ctx(&store, b),
        &Arc::downgrade(&registry),
        &request(b),
        &warm,
    )
    .await
    .unwrap();
    for member in &members {
        let table = get(&store, member).unwrap();
        let table = table.read().await;
        assert_eq!(table.def.warm_throughput.unwrap().read, 20000);
        assert_eq!(table.def.warm_throughput.unwrap().write, 5000);
    }
    get(&store, c).unwrap().write().await.resource_policy = None;
    let changed = json!({"TableName":b.name,"WarmThroughput":{"ReadUnitsPerSecond":25000,"WriteUnitsPerSecond":6000}});
    assert!(update(
        &ctx(&store, b),
        &Arc::downgrade(&registry),
        &request(b),
        &changed
    )
    .await
    .is_err());
    assert_eq!(
        get(&store, b)
            .unwrap()
            .read()
            .await
            .def
            .warm_throughput
            .unwrap()
            .read,
        20000
    );
    assert!(update(&ctx(&store,b),&Arc::downgrade(&registry),&request(b),&json!({"TableName":b.name,"BillingMode":"PROVISIONED","ProvisionedThroughput":{"ReadCapacityUnits":1,"WriteCapacityUnits":1}})).await.is_err());
    assert!(matches!(crate::ops::update_time_to_live(&ctx(&store,b),&json!({"TableName":b.name,"TimeToLiveSpecification":{"Enabled":true,"AttributeName":"expires"}})).await,Err(DdbError::UnsupportedOperation(_))));
    assert!(get(&store, b).unwrap().read().await.ttl_attribute.is_none());
    assert!(matches!(
        update(
            &ctx(&store, b),
            &Arc::downgrade(&registry),
            &request(b),
            &json!({"TableName":b.name,"DisassociationProtectionEnabled":false})
        )
        .await,
        Err(DdbError::AccessDenied(_))
    ));
    assert!(
        get(&store, b)
            .unwrap()
            .read()
            .await
            .def
            .disassociation_protection_enabled
    );
    assert!(matches!(
        update(
            &ctx(&store, b),
            &Arc::downgrade(&registry),
            &request(b),
            &json!({"TableName":b.name,"GlobalTableSettingsReplicationMode":"ENABLED"})
        )
        .await,
        Err(DdbError::AccessDenied(_))
    ));
}

#[tokio::test]
async fn an_undelivered_older_write_cannot_resurrect_a_later_replica_tombstone() {
    let store = TableStore::new();
    let registry = registry();
    let members = identities();
    let [a, b, c] = members.as_slice() else {
        panic!("fixture");
    };
    source(&store, a).await;
    join(&store, &registry, a, b).await.unwrap();
    join(&store, &registry, a, c).await.unwrap();
    put(&store, a, "race", "older").await;
    // B has not received A's write. Deleting an absent key must still create a
    // replicated tombstone, rather than allowing the older pending write to revive it.
    assert!(value(&store, b, "race").await.get("Item").is_none());
    crate::ops::delete_item(
        &ctx(&store, b),
        &json!({"TableName":b.name,"Key":{"pk":{"S":"race"}}}),
    )
    .await
    .unwrap();
    replicate_pending(&store, &Arc::downgrade(&registry)).await;
    for member in &members {
        assert!(value(&store, member, "race").await.get("Item").is_none());
        let table = get(&store, member).unwrap();
        let table = table.read().await;
        assert_eq!(table.replica_versions.len(), 1);
        assert!(table.replica_pending.is_empty());
    }
}

#[tokio::test]
async fn regional_pitr_restore_does_not_inherit_global_membership_or_replicate() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.locallycloud-tmp/dynamodb-2026")
        .join(format!("restore-{}", uuid::Uuid::new_v4()));
    let state = Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
    let store = Arc::new(TableStore::with_state_and_cipher(state.clone(), None).unwrap());
    let registry = registry();
    let members = identities();
    let [a, b, c] = members.as_slice() else {
        panic!("fixture");
    };
    source(&store, a).await;
    store.persist().await.unwrap();
    crate::ops::update_continuous_backups(&ctx(&store,a),&json!({"TableName":a.name,"PointInTimeRecoverySpecification":{"PointInTimeRecoveryEnabled":true}})).await.unwrap();
    put(&store, a, "before", "snapshot").await;
    store.persist().await.unwrap();
    join(&store, &registry, a, b).await.unwrap();
    join(&store, &registry, a, c).await.unwrap();
    store.persist().await.unwrap();
    let point = crate::ops::RestorePoint::parse(&json!({"SourceTableName":a.name,"TargetTableName":"regional-restore","UseLatestRestorableTime":true})).unwrap();
    let restored = crate::ops::restore_table_to_point_in_time(&ctx(&store, a), point, None)
        .await
        .unwrap();
    assert!(restored["TableDescription"].get("Replicas").is_none());
    let regional = ReplicaIdentity {
        account: a.account.clone(),
        region: a.region.clone(),
        name: "regional-restore".into(),
    };
    {
        let table = get(&store, &regional).unwrap();
        let table = table.read().await;
        assert!(table.def.replica_members.is_empty());
        assert!(table.def.replication_unauthorized.is_empty());
        assert!(table.def.settings_replication_mode.is_none());
        assert!(table.def.global_table_source_arn.is_none());
        assert_eq!(table.def.last_replica_source_time, 0.0);
        assert!(table.def.disassociation_protection_enabled);
    }
    assert_eq!(
        value(&store, &regional, "before").await["Item"]["value"]["S"],
        "snapshot"
    );
    put(&store, &regional, "after", "regional-only").await;
    replicate_pending(&store, &Arc::downgrade(&registry)).await;
    assert!(get(&store, &regional)
        .unwrap()
        .read()
        .await
        .replica_pending
        .is_empty());
    for member in &members {
        assert!(value(&store, member, "after").await.get("Item").is_none());
    }
    store.persist().await.unwrap();
    drop((store, state));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn denied_outbox_coalesces_large_rewrites_and_rejects_bytes_before_any_effect() {
    // MREC may combine updates in one replicated write; source stream preserves all changes:
    // https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/globaltables-CoreConcepts.html
    let store = TableStore::new();
    let registry = registry();
    let members = identities();
    let [a, b, _] = members.as_slice() else {
        panic!("fixture");
    };
    source(&store, a).await;
    join(&store, &registry, a, b).await.unwrap();
    get(&store, b).unwrap().write().await.resource_policy = None;
    let payload = "x".repeat(crate::value::MAX_ITEM_SIZE - 1024);
    for _ in 0..12 {
        put(&store, a, "same-key", &payload).await;
    }
    {
        let table = get(&store, a).unwrap();
        let table = table.read().await;
        assert_eq!(table.replica_pending.len(), 1);
        assert_eq!(table.stream_records.len(), 12);
    }
    let mut rejected = false;
    for index in 0..100 {
        let key = format!("distinct-{index}");
        let table = get(&store, a).unwrap();
        let (streams, versions, pending) = {
            let guard = table.read().await;
            (
                guard.stream_seq,
                guard.replica_versions.len(),
                guard.replica_pending.len(),
            )
        };
        let result = crate::ops::put_item(
            &ctx(&store, a),
            &json!({"TableName":a.name,"Item":{"pk":{"S":key},"value":{"S":payload}}}),
        )
        .await;
        if matches!(result, Err(DdbError::UnsupportedOperation(_))) {
            assert!(value(&store, a, &key).await.get("Item").is_none());
            let guard = table.read().await;
            assert_eq!(guard.stream_seq, streams);
            assert_eq!(guard.replica_versions.len(), versions);
            assert_eq!(guard.replica_pending.len(), pending);
            rejected = true;
            break;
        }
        result.unwrap();
    }
    assert!(rejected);
    assert!(
        get(&store, a).unwrap().read().await.replica_pending.len()
            < crate::store::MAX_MULTI_ACCOUNT_PENDING_RECORDS
    );
    // Replacing a queued key remains possible at capacity and never discards another key.
    let before = get(&store, a).unwrap().read().await.replica_pending.len();
    put(&store, a, "same-key", "small").await;
    assert_eq!(
        get(&store, a).unwrap().read().await.replica_pending.len(),
        before
    );
}

#[tokio::test]
async fn outbox_record_guard_preserves_batch_transaction_delete_update_and_ttl_state() {
    let store = Arc::new(TableStore::new());
    let registry = registry();
    let members = identities();
    let [a, b, _] = members.as_slice() else {
        panic!("fixture");
    };
    source(&store, a).await;
    join(&store, &registry, a, b).await.unwrap();
    crate::ops::put_item(
        &ctx(&store, a),
        &json!({"TableName":a.name,"Item":{"pk":{"S":"expired"},"expires":{"N":"1"}}}),
    )
    .await
    .unwrap();
    replicate_pending(&store, &Arc::downgrade(&registry)).await;
    get(&store, b).unwrap().write().await.resource_policy = None;
    let table = get(&store, a).unwrap();
    {
        let mut guard = table.write().await;
        guard.ttl_attribute = Some("expires".into());
        let keys = (0..crate::store::MAX_MULTI_ACCOUNT_PENDING_RECORDS)
            .map(|index| crate::store::StoredKey {
                partition: crate::store::KeyScalar::S(format!("pending-{index}")),
                sort: None,
            })
            .collect::<Vec<_>>();
        guard
            .validate_replica_changes(keys.iter().map(|key| (key, None)))
            .unwrap();
        for key in keys {
            guard.record_replica_change(key, None);
        }
    }
    let batch = json!({"RequestItems":{a.name.clone():[{"DeleteRequest":{"Key":{"pk":{"S":"pending-0"}}}},{"PutRequest":{"Item":{"pk":{"S":"new-batch"},"value":{"S":"rejected"}}}}]}});
    assert!(matches!(
        crate::ops::batch_write_item(&ctx(&store, a), &batch).await,
        Err(DdbError::UnsupportedOperation(_))
    ));
    let transaction = json!({"ClientRequestToken":"outbox-retry","TransactItems":[{"Put":{"TableName":a.name,"Item":{"pk":{"S":"pending-0"},"value":{"S":"must-not-commit"}}}},{"Put":{"TableName":a.name,"Item":{"pk":{"S":"new-transaction"},"value":{"S":"rejected"}}}}]});
    assert!(matches!(
        crate::ops::transact_write_items(&ctx(&store, a), &transaction).await,
        Err(DdbError::UnsupportedOperation(_))
    ));
    for key in ["pending-0", "new-batch", "new-transaction"] {
        assert!(value(&store, a, key).await.get("Item").is_none());
    }
    assert!(matches!(
        crate::ops::delete_item(
            &ctx(&store, a),
            &json!({"TableName":a.name,"Key":{"pk":{"S":"new-delete"}}})
        )
        .await,
        Err(DdbError::UnsupportedOperation(_))
    ));
    assert!(matches!(crate::ops::update_item(&ctx(&store,a),&json!({"TableName":a.name,"Key":{"pk":{"S":"new-update"}},"UpdateExpression":"SET #v = :v","ExpressionAttributeNames":{"#v":"value"},"ExpressionAttributeValues":{":v":{"S":"rejected"}}})).await,Err(DdbError::UnsupportedOperation(_))));
    assert!(value(&store, a, "new-update").await.get("Item").is_none());
    store.persist().await.unwrap();
    crate::ops::sweep_expired(&store).await;
    assert!(value(&store, a, "expired").await.get("Item").is_some());
    assert_eq!(
        table.read().await.replica_pending.len(),
        crate::store::MAX_MULTI_ACCOUNT_PENDING_RECORDS
    );
    assert!(
        store.due_ttl_tables(now()).is_empty(),
        "budget-blocked TTL must defer its deadline rather than spin"
    );
    assert!(
        store
            .maintenance_deadline(tokio::time::Instant::now())
            .unwrap()
            > tokio::time::Instant::now()
    );
    // A local guard rejection is retryable with the same transaction token after delivery.
    get(&store, b).unwrap().write().await.resource_policy = Some(policy(b));
    for _ in 0..5 {
        replicate_pending(&store, &Arc::downgrade(&registry)).await;
    }
    crate::ops::transact_write_items(&ctx(&store, a), &transaction)
        .await
        .unwrap();
    assert_eq!(
        value(&store, a, "new-transaction").await["Item"]["value"]["S"],
        "rejected"
    );
}

#[tokio::test]
async fn incomplete_policy_snapshot_cannot_use_stale_authorized_replica_status() {
    let store = TableStore::new();
    let registry = registry();
    let members = identities();
    let [a, b, c] = members.as_slice() else {
        panic!("fixture");
    };
    source(&store, a).await;
    join(&store, &registry, a, b).await.unwrap();
    join(&store, &registry, a, c).await.unwrap();
    put(&store, a, "queued", "must-wait").await;
    let mut document: Value = serde_json::from_str(&policy(a)).unwrap();
    document["Statement"][0]["Condition"]["StringEquals"]["aws:SourceAccount"] =
        json!([b.account, c.account]);
    document["Statement"][0]["Condition"]["StringEquals"]["aws:SourceArn"] =
        json!([b.arn(), c.arn()]);
    get(&store, a).unwrap().write().await.resource_policy = Some(document.to_string());
    let peer = get(&store, c).unwrap();
    let busy = peer.read().await;
    assert!(!replicate_pending(&store, &Arc::downgrade(&registry)).await);
    drop(busy);
    assert!(value(&store, b, "queued").await.get("Item").is_none());
    assert_eq!(
        get(&store, a).unwrap().read().await.replica_pending.len(),
        1
    );
    get(&store, a).unwrap().write().await.resource_policy = Some(policy(a));
    replicate_pending(&store, &Arc::downgrade(&registry)).await;
    assert_eq!(
        value(&store, b, "queued").await["Item"]["value"]["S"],
        "must-wait"
    );
}
