//! Native SSM integration at the RAM capability seam; real RAM/IAM composition is external acceptance.
use super::resource_policy_tests::{call, fixture};
use super::*;
use locallycloud_core::integration::sharing::{
    ParameterInventory, ParameterShareGrant, ResourceSharingApi, SharedResource, SharingError,
};
use locallycloud_core::registry::{ServiceMetadata, ServiceName};
use std::sync::RwLock;

const OWNER: &str = "123456789012";
const CONSUMER: &str = "987654321098";
const OTHER_OWNER: &str = "246802468024";
const REGION: &str = "us-east-1";

#[derive(Default)]
struct Grants {
    entries: RwLock<BTreeMap<(String, String), String>>,
}
impl Grants {
    fn grant(&self, handler: &SsmHandler, owner: &str, name: &str) {
        let parameter = handler.parameter(owner, REGION, name).unwrap().unwrap();
        self.entries
            .write()
            .unwrap()
            .insert((parameter.arn, CONSUMER.into()), parameter.generation);
    }
    fn revoke(&self, owner: &str, name: &str) {
        self.entries.write().unwrap().remove(&(
            Scope::new(owner, REGION).parameter_arn(name),
            CONSUMER.into(),
        ));
    }
}
impl ResourceSharingApi for Grants {
    fn is_shared(&self, _: &str, _: &str, _: &str) -> Result<bool, SharingError> {
        Err(SharingError::Unsupported)
    }
    fn parameter_grant(
        &self,
        arn: &str,
        owner: &str,
        participant: &str,
        generation: &str,
    ) -> Result<Option<ParameterShareGrant>, SharingError> {
        let parsed = locallycloud_core::integration::arn::Arn::parse(arn)
            .map_err(|_| SharingError::InvalidRequest)?;
        Ok((parsed.account_id == owner
            && self
                .entries
                .read()
                .unwrap()
                .get(&(arn.into(), participant.into()))
                .is_some_and(|value| value == generation))
        .then(|| ParameterShareGrant {
            organization_id: "o-sharedcontract".into(),
        }))
    }
    fn shared_resources(
        &self,
        participant: &str,
        region: &str,
        kind: &str,
    ) -> Result<Vec<SharedResource>, SharingError> {
        assert_eq!(kind, "ssm:Parameter");
        Ok(self
            .entries
            .read()
            .unwrap()
            .keys()
            .filter_map(|(arn, account)| {
                let parsed = locallycloud_core::integration::arn::Arn::parse(arn).unwrap();
                (account == participant && parsed.region == region).then(|| SharedResource {
                    arn: arn.clone(),
                    owner_account_id: parsed.account_id,
                })
            })
            .collect())
    }
}
#[async_trait]
impl NativeHandler for Grants {
    async fn handle(&self, _: ServiceRequest) -> Response {
        Response::new(Body::empty())
    }
}
fn install(registry: &Arc<ServiceRegistry>) -> Arc<Grants> {
    let grants = Arc::new(Grants::default());
    registry.register_native_with_resource_sharing_api(
        ServiceName::new("ram"),
        ServiceMetadata::new(AwsProtocol::RestJson, None),
        grants.clone(),
        grants.clone(),
    );
    grants
}
async fn put(handler: &SsmHandler, owner: &str, name: &str, value: &str, overwrite: bool) {
    call(
        handler,
        owner,
        "PutParameter",
        json!({"Name":name,"Value":value,"Tier":"Advanced","Overwrite":overwrite}),
    )
    .await
    .unwrap();
}
fn arn(owner: &str, name: &str) -> String {
    Scope::new(owner, REGION).parameter_arn(name)
}

#[tokio::test]
async fn ram_reads_are_live_scoped_and_bound_to_the_parameter_incarnation() {
    let (registry, handler, evaluator) = fixture();
    let grants = install(&registry);
    for (owner, value) in [
        (OWNER, "owner"),
        (OTHER_OWNER, "other"),
        (CONSUMER, "local"),
    ] {
        put(&handler, owner, "/shared", value, false).await;
    }
    assert!(call(
        &handler,
        CONSUMER,
        "GetParameter",
        json!({"Name":arn(OWNER,"/shared")})
    )
    .await
    .is_err());
    grants.grant(&handler, OWNER, "/shared");
    grants.grant(&handler, OTHER_OWNER, "/shared");
    let listed = call(
        &handler,
        CONSUMER,
        "DescribeParameters",
        json!({"Shared":true}),
    )
    .await
    .unwrap();
    assert_eq!(listed["Parameters"].as_array().unwrap().len(), 2);
    assert!(listed["Parameters"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item.get("Value").is_none()
            && item["ARN"].as_str().unwrap().split(':').nth(4) != Some(CONSUMER)));
    assert_eq!(
        call(
            &handler,
            CONSUMER,
            "GetParameter",
            json!({"Name":"/shared"})
        )
        .await
        .unwrap()["Parameter"]["Value"],
        "local"
    );
    let batch = call(
        &handler,
        CONSUMER,
        "GetParameters",
        json!({"Names":[arn(OWNER,"/shared"),arn(OTHER_OWNER,"/shared")]}),
    )
    .await
    .unwrap();
    assert_eq!(batch["Parameters"].as_array().unwrap().len(), 2);
    let original = handler
        .parameter(OWNER, REGION, "/shared")
        .unwrap()
        .unwrap()
        .generation;
    put(&handler, OWNER, "/shared", "updated", true).await;
    assert_eq!(
        handler
            .parameter(OWNER, REGION, "/shared")
            .unwrap()
            .unwrap()
            .generation,
        original
    );
    assert_eq!(
        call(
            &handler,
            CONSUMER,
            "GetParameter",
            json!({"Name":arn(OWNER,"/shared")})
        )
        .await
        .unwrap()["Parameter"]["Value"],
        "updated"
    );
    *evaluator.attested_organization.lock().unwrap() = Some("o-currentmembership".into());
    assert!(
        call(
            &handler,
            CONSUMER,
            "GetParameter",
            json!({"Name":arn(OWNER,"/shared")})
        )
        .await
        .is_err(),
        "the RAM grant must remain conditional on IAM's later attested membership"
    );
    {
        let calls = evaluator.calls.lock().unwrap();
        let combined: Value =
            serde_json::from_str(calls.last().unwrap().1.as_ref().unwrap()).unwrap();
        assert_eq!(
            combined["Statement"][0]["Condition"]["StringEquals"]["aws:PrincipalOrgID"],
            "o-sharedcontract"
        );
    }
    *evaluator.attested_organization.lock().unwrap() = Some("o-sharedcontract".into());
    assert_eq!(
        call(
            &handler,
            CONSUMER,
            "GetParameter",
            json!({"Name":arn(OWNER,"/shared")})
        )
        .await
        .unwrap()["Parameter"]["Value"],
        "updated"
    );
    let direct=json!({"Statement":{"Effect":"Deny","Principal":"*","Action":"ssm:GetParameter","Resource":arn(OWNER,"/shared")}}).to_string();
    call(
        &handler,
        OWNER,
        "PutResourcePolicy",
        json!({"ResourceArn":arn(OWNER,"/shared"),"Policy":direct}),
    )
    .await
    .unwrap();
    evaluator.deny.store(true, Ordering::SeqCst);
    assert!(call(
        &handler,
        CONSUMER,
        "GetParameter",
        json!({"Name":arn(OWNER,"/shared")})
    )
    .await
    .is_err());
    {
        let calls = evaluator.calls.lock().unwrap();
        let combined: Value =
            serde_json::from_str(calls.last().unwrap().1.as_ref().unwrap()).unwrap();
        assert_eq!(
            combined["Statement"].as_array().unwrap().len(),
            2,
            "manual deny is retained alongside RAM's allow, evaluated by the same downstream gate"
        );
    }
    evaluator.deny.store(false, Ordering::SeqCst);
    call(
        &handler,
        OWNER,
        "DeleteParameter",
        json!({"Name":"/shared"}),
    )
    .await
    .unwrap();
    put(&handler, OWNER, "/shared", "replacement", false).await;
    assert_ne!(
        handler
            .parameter(OWNER, REGION, "/shared")
            .unwrap()
            .unwrap()
            .generation,
        original
    );
    assert!(
        call(
            &handler,
            CONSUMER,
            "GetParameter",
            json!({"Name":arn(OWNER,"/shared")})
        )
        .await
        .is_err(),
        "old share must not authorize a new incarnation"
    );
    assert_eq!(
        call(
            &handler,
            CONSUMER,
            "DescribeParameters",
            json!({"Shared":true})
        )
        .await
        .unwrap()["Parameters"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    grants.grant(&handler, OWNER, "/shared");
    assert_eq!(
        call(
            &handler,
            CONSUMER,
            "GetParameter",
            json!({"Name":arn(OWNER,"/shared")})
        )
        .await
        .unwrap()["Parameter"]["Value"],
        "replacement"
    );
    grants.revoke(OWNER, "/shared");
    assert!(call(
        &handler,
        CONSUMER,
        "GetParameter",
        json!({"Name":arn(OWNER,"/shared")})
    )
    .await
    .is_err());
    evaluator.deny_identity.store(true, Ordering::SeqCst);
    assert!(call(
        &handler,
        CONSUMER,
        "DescribeParameters",
        json!({"Shared":true})
    )
    .await
    .is_err());
}

#[tokio::test]
async fn shared_pages_keep_same_names_from_distinct_owners_and_bind_the_query_scope() {
    let (registry, handler, _) = fixture();
    let grants = install(&registry);
    for owner in [OWNER, OTHER_OWNER] {
        for name in ["/a", "/b"] {
            put(&handler, owner, name, "value", false).await;
            grants.grant(&handler, owner, name);
        }
    }
    for name in ["/a", "/b"] {
        put(&handler, CONSUMER, name, "local", false).await;
    }
    let first = call(
        &handler,
        CONSUMER,
        "DescribeParameters",
        json!({"Shared":true,"MaxResults":1}),
    )
    .await
    .unwrap();
    let token = first["NextToken"].as_str().unwrap().to_owned();
    for body in [
        json!({"Shared":false,"NextToken":token}),
        json!({"Shared":true,"NextToken":token,"ParameterFilters":[{"Key":"Name","Values":["/b"]}]}),
        json!({"Shared":true,"NextToken":"invalid"}),
    ] {
        assert!(matches!(
            call(&handler, CONSUMER, "DescribeParameters", body).await,
            Err(SsmError::InvalidNextToken)
        ));
    }
    assert!(matches!(
        call(
            &handler,
            OTHER_OWNER,
            "DescribeParameters",
            json!({"Shared":true,"NextToken":token})
        )
        .await,
        Err(SsmError::InvalidNextToken)
    ));
    let mut wrong_region = super::resource_policy_tests::request(
        CONSUMER,
        "DescribeParameters",
        json!({"Shared":true,"NextToken":token}),
    );
    wrong_region.region = "us-west-2".into();
    assert!(matches!(
        handler.process(&wrong_region).await,
        Err(SsmError::InvalidNextToken)
    ));
    for size in [0, 51] {
        assert!(matches!(
            call(
                &handler,
                CONSUMER,
                "DescribeParameters",
                json!({"Shared":true,"MaxResults":size})
            )
            .await,
            Err(SsmError::Validation)
        ));
    }
    let mut seen = vec![first["Parameters"][0]["ARN"].as_str().unwrap().to_owned()];
    let mut next = Some(token);
    while let Some(token) = next {
        let page = call(
            &handler,
            CONSUMER,
            "DescribeParameters",
            json!({"Shared":true,"MaxResults":1,"NextToken":token}),
        )
        .await
        .unwrap();
        seen.extend(
            page["Parameters"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| item["ARN"].as_str().unwrap().to_owned()),
        );
        next = page
            .get("NextToken")
            .and_then(Value::as_str)
            .map(str::to_owned);
    }
    assert_eq!(seen.len(), 4);
    assert!(seen.windows(2).all(|pair| pair[0] < pair[1]));
    let owned = call(
        &handler,
        CONSUMER,
        "DescribeParameters",
        json!({"MaxResults":1}),
    )
    .await
    .unwrap();
    assert_eq!(owned["Parameters"][0]["Name"], "/a");
    let final_page = call(
        &handler,
        CONSUMER,
        "DescribeParameters",
        json!({"NextToken":owned["NextToken"],"MaxResults":1}),
    )
    .await
    .unwrap();
    assert_eq!(final_page["Parameters"][0]["Name"], "/b");
    assert!(final_page.get("NextToken").is_none());
    let filtered = call(
        &handler,
        CONSUMER,
        "DescribeParameters",
        json!({"Shared":true,"ParameterFilters":[{"Key":"Name","Values":["/a"]}]}),
    )
    .await
    .unwrap();
    assert_eq!(filtered["Parameters"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn durable_legacy_incarnations_restore_and_replacement_does_not_inherit_old_shares() {
    let (registry, _, _) = fixture();
    let grants = install(&registry);
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("ssm-sharing-{}", uuid::Uuid::new_v4()))
        .join("state.sqlite3");
    let directory = path.parent().unwrap().to_path_buf();
    let registration = Arc::downgrade(&registry);
    let (state, handler) = tokio::task::spawn_blocking(move || {
        let state = Arc::new(StateDb::open(path).unwrap());
        let handler = SsmHandler::with_state(registration, state.clone()).unwrap();
        (state, handler)
    })
    .await
    .unwrap();
    put(&handler, OWNER, "/legacy", "old", false).await;
    assert!(!handler
        .parameter(OWNER, REGION, "/legacy")
        .unwrap()
        .unwrap()
        .generation
        .is_empty());
    drop(handler);
    let database = state.clone();
    tokio::task::spawn_blocking(move || {
        let db = database.connection().unwrap();
        let bytes: Vec<u8> = db
            .query_row(
                "SELECT record FROM ssm_parameters WHERE account_id=?1 AND region=?2 AND name=?3",
                rusqlite::params![OWNER, REGION, "/legacy"],
                |row| row.get(0),
            )
            .unwrap();
        let mut old: Value = serde_json::from_slice(&bytes).unwrap();
        old.as_object_mut().unwrap().remove("generation");
        db.execute(
            "UPDATE ssm_parameters SET record=?1 WHERE account_id=?2 AND region=?3 AND name=?4",
            rusqlite::params![serde_json::to_vec(&old).unwrap(), OWNER, REGION, "/legacy"],
        )
        .unwrap();
    })
    .await
    .unwrap();
    let database = state.clone();
    let registration = Arc::downgrade(&registry);
    let restored = tokio::task::spawn_blocking(move || {
        SsmHandler::with_state(registration, database).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        restored
            .parameter(OWNER, REGION, "/legacy")
            .unwrap()
            .unwrap()
            .generation,
        ""
    );
    grants.grant(&restored, OWNER, "/legacy");
    assert_eq!(
        call(
            &restored,
            CONSUMER,
            "GetParameter",
            json!({"Name":arn(OWNER,"/legacy")})
        )
        .await
        .unwrap()["Parameter"]["Value"],
        "old"
    );
    put(&restored, OWNER, "/legacy", "updated", true).await;
    drop(restored);
    let database = state.clone();
    let registration = Arc::downgrade(&registry);
    let restored = tokio::task::spawn_blocking(move || {
        SsmHandler::with_state(registration, database).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        restored
            .parameter(OWNER, REGION, "/legacy")
            .unwrap()
            .unwrap()
            .generation,
        ""
    );
    assert_eq!(
        call(
            &restored,
            CONSUMER,
            "GetParameter",
            json!({"Name":arn(OWNER,"/legacy")})
        )
        .await
        .unwrap()["Parameter"]["Value"],
        "updated"
    );
    call(
        &restored,
        OWNER,
        "DeleteParameter",
        json!({"Name":"/legacy"}),
    )
    .await
    .unwrap();
    put(&restored, OWNER, "/legacy", "new incarnation", false).await;
    assert!(!restored
        .parameter(OWNER, REGION, "/legacy")
        .unwrap()
        .unwrap()
        .generation
        .is_empty());
    assert!(call(
        &restored,
        CONSUMER,
        "GetParameter",
        json!({"Name":arn(OWNER,"/legacy")})
    )
    .await
    .is_err());
    drop(restored);
    drop(state);
    tokio::task::spawn_blocking(move || std::fs::remove_dir_all(directory).unwrap())
        .await
        .unwrap();
}
