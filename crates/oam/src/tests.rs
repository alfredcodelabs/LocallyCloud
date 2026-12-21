use super::*;
use locallycloud_core::integration::authorization::AuthorizationError;
use locallycloud_core::integration::RequestIdentity;
use locallycloud_state::StateCipher;

const REGION: &str = "us-east-1";
const MONITOR: &str = "111122223333";
const SOURCE: &str = "444455556666";
const OTHER: &str = "777788889999";

struct Fixture {
    db: Arc<StateDb>,
    path: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("locallycloud-oam-{}", Uuid::new_v4()));
        let db = Arc::new(StateDb::open(path.join("state.sqlite3")).unwrap());
        Self { db, path }
    }

    fn store(&self) -> Arc<Store> {
        Arc::new(Store::with_cipher(self.db.clone(), StateCipher::with_key(&[19; 32])).unwrap())
    }

    fn handler(&self) -> Handler {
        Handler {
            store: self.store(),
            registry: Weak::new(),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn request(operation: &str, account: &str, region: &str, body: Value) -> ServiceRequest {
    ServiceRequest {
        method: Method::POST,
        uri: format!("/{operation}").parse().unwrap(),
        headers: Default::default(),
        body: body.to_string().into(),
        region: region.into(),
        account_id: account.into(),
        request_id: "oam-test".into(),
    }
}

#[tokio::test]
async fn sinks_persist_and_list_in_the_owning_account_and_region() {
    let fixture = Fixture::new();
    let handler = fixture.handler();
    let creation = json!({"Name":"monitor","Tags":{"stage":"test"}});
    let sink = handler
        .dispatch(request("CreateSink", MONITOR, REGION, creation.clone()))
        .await
        .unwrap();
    assert_eq!(sink["Name"], "monitor");
    assert_eq!(sink["Tags"]["stage"], "test");
    assert!(matches!(
        handler
            .dispatch(request("CreateSink", MONITOR, REGION, creation))
            .await,
        Err(Error::Quota)
    ));
    drop(handler);

    let handler = fixture.handler();
    for (account, region, len) in [
        (MONITOR, REGION, 1),
        (SOURCE, REGION, 0),
        (MONITOR, "us-east-2", 0),
    ] {
        let sinks = handler
            .dispatch(request(
                "ListSinks",
                account,
                region,
                json!({"MaxResults":1}),
            ))
            .await
            .unwrap();
        assert_eq!(sinks["Items"].as_array().unwrap().len(), len);
        assert!(sinks.get("NextToken").is_none());
    }
    for (operation, body) in [
        ("ListLinks", json!({"MaxResults":LINK_PAGE_LIMIT + 1})),
        ("ListSinks", json!({"NextToken":"malformed"})),
    ] {
        let response = handler
            .handle(request(operation, MONITOR, REGION, body))
            .await;
        assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers()["x-amzn-errortype"],
            "InvalidParameterException"
        );
    }
    let detail = handler
        .dispatch(request(
            "GetSink",
            MONITOR,
            REGION,
            json!({"Identifier":sink["Arn"]}),
        ))
        .await
        .unwrap();
    assert_eq!(detail, sink);
    let without_tags = handler
        .dispatch(request(
            "GetSink",
            MONITOR,
            REGION,
            json!({"Identifier":sink["Arn"],"IncludeTags":false}),
        ))
        .await
        .unwrap();
    assert!(without_tags.get("Tags").is_none());
    let delete = json!({"Identifier":sink["Id"]});
    handler
        .dispatch(request("DeleteSink", MONITOR, REGION, delete.clone()))
        .await
        .unwrap();
    assert!(matches!(
        handler
            .dispatch(request("DeleteSink", MONITOR, REGION, delete))
            .await,
        Err(Error::NotFound)
    ));
}

struct PolicyEvaluator;
impl AuthorizationEvaluator for PolicyEvaluator {
    fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
        if request.request_identity.account_id == SOURCE {
            Ok(())
        } else {
            Err(AuthorizationError::Denied)
        }
    }

    fn authorize_resource_policy(
        &self,
        request: AuthorizationRequest,
        document: Option<&str>,
        owner: &str,
    ) -> Result<(), AuthorizationError> {
        if owner == MONITOR
            && document == Some("stubbed approval")
            && request.action == "oam:CreateLink"
            && request.resource.contains(":sink/")
            && request
                .context
                .get(RESOURCE_TYPES_KEY)
                .is_some_and(|types| types == &["AWS::CloudWatch::Metric"])
        {
            self.authorize(request)
        } else {
            Err(AuthorizationError::Denied)
        }
    }
}

fn link_request(account: &str, sink: &Value) -> Request {
    Request {
        body: json!({"LabelTemplate":"Source","ResourceTypes":["AWS::CloudWatch::Metric"],"SinkIdentifier":sink["Arn"]}),
        account: account.into(),
        region: REGION.into(),
        operation: Operation::CreateLink,
        authorization: Some((
            Arc::new(PolicyEvaluator),
            AuthorizationRequest {
                request_identity: RequestIdentity {
                    account_id: account.into(),
                    access_key_id: None,
                    arn: None,
                },
                delegated_identity: None,
                source_service: SERVICE.into(),
                action: "oam:CreateLink".into(),
                resource: String::new(),
                context: BTreeMap::new(),
            },
        )),
    }
}

#[tokio::test]
async fn links_require_source_and_sink_permissions_and_block_sink_deletion() {
    let fixture = Fixture::new();
    let handler = fixture.handler();
    let sink = handler
        .dispatch(request(
            "CreateSink",
            MONITOR,
            REGION,
            json!({"Name":"monitor"}),
        ))
        .await
        .unwrap();
    let source_request = link_request(SOURCE, &sink);
    assert!(matches!(
        fixture
            .store()
            .execute(true, move |store, db| create_link(
                &source_request,
                store,
                db
            ))
            .await,
        Err(Error::Denied)
    ));

    let sink_id = sink["Id"].as_str().unwrap().to_owned();
    fixture
        .store()
        .execute(true, move |store, db| {
            let key = Key {
                account: MONITOR,
                region: REGION,
                kind: SINK,
                id: &sink_id,
            };
            let mut sink: Sink = store.get(db, key)?;
            sink.policy = Some("stubbed approval".into());
            store.put(db, key, None, &sink)
        })
        .await
        .unwrap();

    let other_request = link_request(OTHER, &sink);
    assert!(matches!(
        fixture
            .store()
            .execute(true, move |store, db| create_link(
                &other_request,
                store,
                db
            ))
            .await,
        Err(Error::Denied)
    ));
    let source_request = link_request(SOURCE, &sink);
    let link = fixture
        .store()
        .execute(true, move |store, db| {
            create_link(&source_request, store, db)
        })
        .await
        .unwrap();
    drop(handler);

    let handler = fixture.handler();
    let source_links = handler
        .dispatch(request("ListLinks", SOURCE, REGION, json!({})))
        .await
        .unwrap();
    assert_eq!(source_links["Items"][0]["Arn"], link["Arn"]);
    let other_links = handler
        .dispatch(request("ListLinks", OTHER, REGION, json!({})))
        .await
        .unwrap();
    assert_eq!(other_links["Items"], json!([]));
    let delete_sink = json!({"Identifier":sink["Arn"]});
    assert!(matches!(
        handler
            .dispatch(request("DeleteSink", MONITOR, REGION, delete_sink.clone()))
            .await,
        Err(Error::Conflict(_))
    ));
    let delete_link = json!({"Identifier":link["Id"]});
    handler
        .dispatch(request("DeleteLink", SOURCE, REGION, delete_link))
        .await
        .unwrap();
    handler
        .dispatch(request("DeleteSink", MONITOR, REGION, delete_sink))
        .await
        .unwrap();
}
