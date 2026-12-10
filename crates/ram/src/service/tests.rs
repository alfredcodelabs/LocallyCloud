//! API contracts: RAM CreateResourceShare, EnableSharingWithAwsOrganization,
//! AssociateResourceSharePermission and DisassociateResourceSharePermission.
use super::*;
use locallycloud_core::integration::authorization::AuthorizationError;
use locallycloud_core::integration::sharing::{SharingError, SubnetInventory};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

const OWNER: &str = "246802468024";
const PARTICIPANT: &str = "135791357913";
const OUTSIDER: &str = "909090909090";
const REGION: &str = "us-east-1";
const SUBNET: &str = "subnet-a1b2c3d4";

fn resource() -> String {
    format!("arn:aws:ec2:{REGION}:{OWNER}:subnet/{SUBNET}")
}
fn membership(org: &str, management: &str) -> OrganizationMembership {
    OrganizationMembership {
        organization_id: org.into(),
        organization_arn: format!("arn:aws:organizations::{management}:organization/{org}"),
        management_account_id: management.into(),
        feature_set: OrganizationFeatureSet::All,
    }
}

struct Directory {
    members: RwLock<BTreeMap<String, OrganizationMembership>>,
    trusted: AtomicBool,
    fail_enable: AtomicBool,
}
impl OrganizationsApi for Directory {
    fn organization_for_account(
        &self,
        account: &str,
    ) -> Result<Option<OrganizationMembership>, SharingError> {
        Ok(self.members.read().unwrap().get(account).cloned())
    }
    fn service_access_enabled(&self, _: &str, service: &str) -> Result<bool, SharingError> {
        assert_eq!(service, SERVICE_PRINCIPAL);
        Ok(self.trusted.load(Ordering::SeqCst))
    }
    fn enable_service_access(
        &self,
        caller: AuthorizationRequest,
        service: &str,
    ) -> Result<(), SharingError> {
        assert_eq!(service, SERVICE_PRINCIPAL);
        assert_eq!(caller.request_identity.account_id, OWNER);
        if self.fail_enable.load(Ordering::SeqCst) {
            return Err(SharingError::Denied);
        }
        self.trusted.store(true, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Default)]
struct Iam {
    roles: Mutex<BTreeSet<String>>,
    denied: Mutex<Option<String>>,
    calls: Mutex<Vec<String>>,
}
impl AuthorizationEvaluator for Iam {
    fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
        if request.action == "organizations:EnableAWSServiceAccess" {
            assert_eq!(
                request.context.get("organizations:serviceprincipal"),
                Some(&vec![SERVICE_PRINCIPAL.into()])
            );
        }
        self.calls.lock().unwrap().push(request.action.clone());
        if self
            .denied
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|action| action == &request.action)
        {
            Err(AuthorizationError::Denied)
        } else {
            Ok(())
        }
    }
    fn ensure_service_linked_role(
        &self,
        request: AuthorizationRequest,
        service: &str,
    ) -> Result<(), AuthorizationError> {
        assert_eq!(service, SERVICE_PRINCIPAL);
        self.authorize(request.clone())?;
        self.roles
            .lock()
            .unwrap()
            .insert(request.request_identity.account_id);
        Ok(())
    }
    fn service_linked_role_exists(
        &self,
        account: &str,
        service: &str,
    ) -> Result<bool, AuthorizationError> {
        assert_eq!(service, SERVICE_PRINCIPAL);
        Ok(self.roles.lock().unwrap().contains(account))
    }
}

struct Inventory {
    calls: AtomicUsize,
    forbid: AtomicBool,
    default_vpc: AtomicBool,
    guard: Arc<()>,
}
impl Default for Inventory {
    fn default() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            forbid: AtomicBool::new(false),
            default_vpc: AtomicBool::new(false),
            guard: Arc::new(()),
        }
    }
}
impl SubnetInventory for Inventory {
    fn subnet(
        &self,
        owner: &str,
        region: &str,
        id: &str,
    ) -> Result<Option<ShareableSubnet>, SharingError> {
        assert!(
            !self.forbid.load(Ordering::SeqCst),
            "sharing capability called the EC2 inventory while topology lock could be held"
        );
        self.calls.fetch_add(1, Ordering::SeqCst);
        if owner != OWNER || region != REGION || id != SUBNET {
            return Ok(None);
        }
        Ok(Some(ShareableSubnet {
            arn: resource(),
            owner_account_id: owner.into(),
            region: region.into(),
            subnet_id: id.into(),
            vpc_id: "vpc-shared".into(),
            is_default_vpc: self.default_vpc.load(Ordering::SeqCst),
            guard: self.guard.clone(),
        }))
    }
}

struct Stub;
#[async_trait]
impl NativeHandler for Stub {
    async fn handle(&self, _: ServiceRequest) -> Response {
        Response::new(Body::empty())
    }
}

struct Fixture {
    handler: Arc<RamHandler>,
    registry: Arc<ServiceRegistry>,
    directory: Arc<Directory>,
    iam: Arc<Iam>,
    inventory: Arc<Inventory>,
}
impl Fixture {
    fn new(store: Option<RamStore>) -> Self {
        let registry = ServiceRegistry::with_known_services();
        let org = membership("o-abcdefghij", OWNER);
        let directory = Arc::new(Directory {
            members: RwLock::new(BTreeMap::from([
                (OWNER.into(), org.clone()),
                (PARTICIPANT.into(), org),
                (OUTSIDER.into(), membership("o-klmnopqrst", OUTSIDER)),
            ])),
            trusted: AtomicBool::new(false),
            fail_enable: AtomicBool::new(false),
        });
        let iam = Arc::new(Iam::default());
        let inventory = Arc::new(Inventory::default());
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(Stub),
            iam.clone(),
        );
        registry.register_native_with_organizations_api(
            ServiceName::new("organizations"),
            ServiceMetadata::new(AwsProtocol::Json11, Some("AWSOrganizationsV20161128")),
            Arc::new(Stub),
            directory.clone(),
        );
        registry.register_native_with_subnet_inventory(
            ServiceName::new("ec2"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(Stub),
            inventory.clone(),
        );
        let handler = Arc::new(RamHandler::new(
            Arc::downgrade(&registry),
            Arc::new(store.unwrap_or_else(|| RamStore::new().unwrap())),
        ));
        registry.register_native_with_resource_sharing_api(
            ServiceName::new("ram"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            handler.clone(),
            handler.clone(),
        );
        Self {
            handler,
            registry,
            directory,
            iam,
            inventory,
        }
    }
    async fn call(&self, account: &str, path: &str, body: Value) -> (u16, Value, Option<String>) {
        call(self.handler.as_ref(), account, path, body).await
    }
    async fn enable(&self) {
        let result = self
            .call(OWNER, "/enablesharingwithawsorganization", json!({}))
            .await;
        assert_eq!(result.0, 200, "{result:?}");
    }
    async fn create(&self, client: &str, principals: Vec<String>) -> Value {
        let result=self.call(OWNER,"/createresourceshare",json!({"name":"network","resourceArns":[resource()],"principals":principals,"clientToken":client,"allowExternalPrincipals":false})).await;
        assert_eq!(result.0, 200, "{result:?}");
        result.1
    }
}

fn request(account: &str, path: &str, body: Value) -> ServiceRequest {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    ServiceRequest {
        method: Method::POST,
        uri: path.parse().unwrap(),
        headers,
        body: bytes::Bytes::from(body.to_string()),
        region: REGION.into(),
        account_id: account.into(),
        request_id: "ram-test".into(),
    }
}
async fn call(
    handler: &RamHandler,
    account: &str,
    path: &str,
    body: Value,
) -> (u16, Value, Option<String>) {
    response(handler.handle(request(account, path, body)).await).await
}
async fn response(response: Response) -> (u16, Value, Option<String>) {
    let status = response.status().as_u16();
    let code = response
        .headers()
        .get("x-amzn-errortype")
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(response.into_body(), MAX_BODY_BYTES * 2)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap(), code)
}

#[tokio::test]
async fn enable_requires_management_and_independent_iam_permissions_before_publication() {
    let fixture = Fixture::new(None);
    let denied = fixture
        .call(PARTICIPANT, "/enablesharingwithawsorganization", json!({}))
        .await;
    assert_eq!(denied.0, 400);
    assert_eq!(denied.2.as_deref(), Some("OperationNotPermittedException"));
    for action in [
        "ram:EnableSharingWithAwsOrganization",
        "organizations:DescribeOrganization",
        "iam:CreateServiceLinkedRole",
        "organizations:EnableAWSServiceAccess",
    ] {
        *fixture.iam.denied.lock().unwrap() = Some(action.into());
        assert_eq!(
            fixture
                .call(OWNER, "/enablesharingwithawsorganization", json!({}))
                .await
                .0,
            403
        );
        assert!(!fixture.directory.trusted.load(Ordering::SeqCst));
        assert!(fixture.iam.roles.lock().unwrap().is_empty());
        assert!(!fixture
            .handler
            .store
            .enabled("o-abcdefghij", OWNER)
            .unwrap());
    }
    *fixture.iam.denied.lock().unwrap() = None;
    fixture.directory.fail_enable.store(true, Ordering::SeqCst);
    assert_eq!(
        fixture
            .call(OWNER, "/enablesharingwithawsorganization", json!({}))
            .await
            .0,
        400
    );
    assert!(!fixture
        .handler
        .store
        .enabled("o-abcdefghij", OWNER)
        .unwrap());
    fixture.directory.fail_enable.store(false, Ordering::SeqCst);
    fixture.enable().await;
    assert!(fixture
        .handler
        .store
        .enabled("o-abcdefghij", OWNER)
        .unwrap());
    assert!(fixture.iam.roles.lock().unwrap().contains(OWNER));
}

#[tokio::test]
async fn grants_are_owner_scoped_fresh_and_never_reenter_the_ec2_inventory() {
    let fixture = Fixture::new(None);
    fixture.enable().await;
    let share = fixture.create("first", vec![PARTICIPANT.into()]).await;
    let arn = share["resourceShare"]["resourceShareArn"].as_str().unwrap();
    assert!(fixture
        .handler
        .is_shared(&resource(), OWNER, PARTICIPANT)
        .unwrap());
    assert!(!fixture
        .handler
        .is_shared(&resource(), PARTICIPANT, PARTICIPANT)
        .unwrap());
    assert!(!fixture
        .handler
        .is_shared(&resource(), OWNER, OUTSIDER)
        .unwrap());
    let resources = fixture
        .call(
            PARTICIPANT,
            "/listresources",
            json!({"resourceOwner":"OTHER-ACCOUNTS"}),
        )
        .await;
    assert_eq!(resources.0, 200, "{resources:?}");
    assert_eq!(resources.1["resources"][0]["arn"], resource());
    let before = fixture.inventory.calls.load(Ordering::SeqCst);
    fixture.inventory.forbid.store(true, Ordering::SeqCst);
    assert!(fixture
        .handler
        .is_shared(&resource(), OWNER, PARTICIPANT)
        .unwrap());
    assert_eq!(
        fixture
            .handler
            .shared_resources(PARTICIPANT, REGION, SUBNET_RESOURCE_TYPE)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(fixture.inventory.calls.load(Ordering::SeqCst), before);
    fixture.directory.trusted.store(false, Ordering::SeqCst);
    assert!(!fixture
        .handler
        .is_shared(&resource(), OWNER, PARTICIPANT)
        .unwrap());
    fixture.directory.trusted.store(true, Ordering::SeqCst);
    fixture.iam.roles.lock().unwrap().remove(OWNER);
    assert!(!fixture
        .handler
        .is_shared(&resource(), OWNER, PARTICIPANT)
        .unwrap());
    fixture.iam.roles.lock().unwrap().insert(OWNER.into());
    let removed = fixture
        .directory
        .members
        .write()
        .unwrap()
        .remove(PARTICIPANT)
        .unwrap();
    assert!(!fixture
        .handler
        .is_shared(&resource(), OWNER, PARTICIPANT)
        .unwrap());
    fixture
        .directory
        .members
        .write()
        .unwrap()
        .insert(PARTICIPANT.into(), removed);
    assert!(fixture
        .handler
        .is_shared(&resource(), OWNER, PARTICIPANT)
        .unwrap());
    assert_eq!(
        fixture
            .call(
                OWNER,
                "/disassociateresourceshare",
                json!({"resourceShareArn":arn,"principals":[PARTICIPANT]})
            )
            .await
            .0,
        200
    );
    assert!(!fixture
        .handler
        .is_shared(&resource(), OWNER, PARTICIPANT)
        .unwrap());
    assert_eq!(
        Arc::strong_count(&fixture.inventory.guard),
        1,
        "RAM must not retain a topology lease after commit"
    );
}

#[tokio::test]
async fn unsupported_wrong_owner_and_invalid_batches_leave_no_share_or_lease() {
    let fixture = Fixture::new(None);
    fixture.enable().await;
    for body in [
        json!({"name":"bad","resourceArns":vec![resource();MAX_RESOURCES_PER_CALL+1],"principals":[PARTICIPANT]}),
        json!({"name":"bad","resourceArns":[resource()],"principals":[OUTSIDER]}),
        json!({"name":"bad","resourceArns":[resource().replace(OWNER,PARTICIPANT)],"principals":[PARTICIPANT]}),
        json!({"name":"bad","resourceArns":[resource()],"principals":["arn:aws:organizations::246802468024:ou/o-abcdefghij/ou-root-example"]}),
        json!({"name":"bad","resourceArns":[resource()],"principals":[PARTICIPANT],"sources":[OWNER]}),
        json!({"name":"bad","resourceArns":[resource()],"principals":[PARTICIPANT],"resourceShareConfiguration":{"retainSharingOnAccountLeaveOrganization":true}}),
    ] {
        assert_eq!(
            fixture.call(OWNER, "/createresourceshare", body).await.0,
            400
        );
    }
    fixture.inventory.default_vpc.store(true, Ordering::SeqCst);
    assert_eq!(
        fixture
            .call(
                OWNER,
                "/createresourceshare",
                json!({"name":"bad","resourceArns":[resource()],"principals":[PARTICIPANT]})
            )
            .await
            .0,
        400
    );
    fixture.inventory.default_vpc.store(false, Ordering::SeqCst);
    *fixture.iam.denied.lock().unwrap() = Some("ec2:DescribeVpcs".into());
    assert_eq!(
        fixture
            .call(
                OWNER,
                "/createresourceshare",
                json!({"name":"bad","resourceArns":[resource()],"principals":[PARTICIPANT]})
            )
            .await
            .0,
        403
    );
    assert!(fixture
        .handler
        .store
        .owner_keys(OWNER, REGION)
        .unwrap()
        .is_empty());
    assert_eq!(Arc::strong_count(&fixture.inventory.guard), 1);
}

#[tokio::test]
async fn create_and_delete_retries_are_atomic_and_bound_to_parameters() {
    let fixture = Fixture::new(None);
    fixture.enable().await;
    let body = json!({"name":"same","resourceArns":[resource()],"principals":[PARTICIPANT],"clientToken":"same-key"});
    let (first, second) = tokio::join!(
        fixture.call(OWNER, "/createresourceshare", body.clone()),
        fixture.call(OWNER, "/createresourceshare", body)
    );
    assert_eq!(first.0, 200, "{first:?}");
    assert_eq!(first, second);
    assert_eq!(
        fixture
            .handler
            .store
            .owner_keys(OWNER, REGION)
            .unwrap()
            .len(),
        1
    );
    let changed=fixture.call(OWNER,"/createresourceshare",json!({"name":"different","resourceArns":[resource()],"principals":[PARTICIPANT],"clientToken":"same-key"})).await;
    assert_eq!(
        changed.2.as_deref(),
        Some("IdempotentParameterMismatchException")
    );
    let arn = first.1["resourceShare"]["resourceShareArn"]
        .as_str()
        .unwrap();
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("resourceShareArn", arn)
        .append_pair("clientToken", "delete-key")
        .finish();
    let mut req = request(OWNER, &format!("/deleteresourceshare?{query}"), json!({}));
    req.method = Method::DELETE;
    req.body = bytes::Bytes::new();
    let first = response(fixture.handler.handle(req.clone()).await).await;
    let second = response(fixture.handler.handle(req).await).await;
    assert_eq!(first.0, 200, "{first:?}");
    assert_eq!(first, second);
    assert!(fixture
        .handler
        .store
        .owner_keys(OWNER, REGION)
        .unwrap()
        .is_empty());
    assert!(!fixture
        .handler
        .is_shared(&resource(), OWNER, PARTICIPANT)
        .unwrap());
}

#[tokio::test]
async fn pagination_is_bounded_and_tokens_bind_owner_region_query_and_operation() {
    let fixture = Fixture::new(None);
    fixture.enable().await;
    for index in 0..5 {
        fixture
            .create(&format!("share-{index}"), vec![PARTICIPANT.into()])
            .await;
    }
    let first = fixture
        .call(
            OWNER,
            "/getresourceshares",
            json!({"resourceOwner":"SELF","maxResults":2}),
        )
        .await;
    assert_eq!(first.0, 200, "{first:?}");
    assert_eq!(first.1["resourceShares"].as_array().unwrap().len(), 2);
    let token = first.1["nextToken"].as_str().unwrap();
    let body = json!({"resourceOwner":"SELF","maxResults":2,"nextToken":token});
    let second = fixture
        .call(OWNER, "/getresourceshares", body.clone())
        .await;
    assert_eq!(second.0, 200);
    let repeated = fixture
        .call(OWNER, "/getresourceshares", body.clone())
        .await;
    assert_eq!(repeated.0, 200);
    assert_eq!(second.1["resourceShares"], repeated.1["resourceShares"]);
    for cursor in [&second.1["nextToken"], &repeated.1["nextToken"]] {
        let last = fixture
            .call(
                OWNER,
                "/getresourceshares",
                json!({"resourceOwner":"SELF","maxResults":2,"nextToken":cursor}),
            )
            .await;
        assert_eq!(last.0, 200, "{last:?}");
        assert_eq!(last.1["resourceShares"].as_array().unwrap().len(), 1);
        assert!(last.1.get("nextToken").is_none());
    }
    let first_arns: BTreeSet<_> = first.1["resourceShares"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["resourceShareArn"].as_str().unwrap())
        .collect();
    assert!(second.1["resourceShares"]
        .as_array()
        .unwrap()
        .iter()
        .all(|v| !first_arns.contains(v["resourceShareArn"].as_str().unwrap())));
    for result in [
        fixture
            .call(PARTICIPANT, "/getresourceshares", body.clone())
            .await,
        fixture.call(OWNER, "/listresources", body.clone()).await,
        fixture
            .call(
                OWNER,
                "/getresourceshares",
                json!({"resourceOwner":"SELF","name":"changed","maxResults":2,"nextToken":token}),
            )
            .await,
    ] {
        assert_eq!(
            result.2.as_deref(),
            Some("InvalidNextTokenException"),
            "{result:?}"
        );
    }
    let mut req = request(OWNER, "/getresourceshares", body);
    req.region = "eu-west-1".into();
    assert_eq!(
        response(fixture.handler.handle(req).await)
            .await
            .2
            .as_deref(),
        Some("InvalidNextTokenException")
    );
    for max in [0, MAX_PAGE_RESULTS + 1] {
        assert_eq!(
            fixture
                .call(
                    OWNER,
                    "/getresourceshares",
                    json!({"resourceOwner":"SELF","maxResults":max})
                )
                .await
                .0,
            400
        );
    }
}

#[tokio::test]
async fn organization_principals_and_managed_permission_lifecycle_use_real_membership() {
    let fixture = Fixture::new(None);
    fixture.enable().await;
    let org = fixture.directory.members.read().unwrap()[OWNER]
        .organization_arn
        .clone();
    let share = fixture.create("org", vec![org]).await;
    let arn = share["resourceShare"]["resourceShareArn"].as_str().unwrap();
    assert!(fixture
        .handler
        .is_shared(&resource(), OWNER, PARTICIPANT)
        .unwrap());
    assert!(!fixture
        .handler
        .is_shared(&resource(), OWNER, OUTSIDER)
        .unwrap());
    let denied = fixture
        .call(
            OWNER,
            "/disassociateresourcesharepermission",
            json!({"resourceShareArn":arn,"permissionArn":SUBNET_PERMISSION_ARN}),
        )
        .await;
    assert_eq!(denied.0, 400);
    assert!(fixture
        .handler
        .is_shared(&resource(), OWNER, PARTICIPANT)
        .unwrap());
    assert_eq!(
        fixture
            .call(
                OWNER,
                "/associateresourcesharepermission",
                json!({"resourceShareArn":arn,"permissionArn":SUBNET_PERMISSION_ARN})
            )
            .await
            .0,
        400
    );
    assert_eq!(
        fixture
            .call(
                OWNER,
                "/associateresourcesharepermission",
                json!({"resourceShareArn":arn,"permissionArn":SUBNET_PERMISSION_ARN,"replace":true})
            )
            .await
            .0,
        200
    );
    assert_eq!(
        fixture
            .call(
                OWNER,
                "/disassociateresourceshare",
                json!({"resourceShareArn":arn,"resourceArns":[resource()]})
            )
            .await
            .0,
        200
    );
    assert_eq!(
        fixture
            .call(
                OWNER,
                "/disassociateresourcesharepermission",
                json!({"resourceShareArn":arn,"permissionArn":SUBNET_PERMISSION_ARN})
            )
            .await
            .0,
        200
    );
    assert_eq!(
        fixture
            .call(
                OWNER,
                "/listresourcesharepermissions",
                json!({"resourceShareArn":arn})
            )
            .await
            .1["permissions"],
        json!([])
    );
    assert_eq!(
        fixture
            .call(
                OWNER,
                "/associateresourceshare",
                json!({"resourceShareArn":arn,"resourceArns":[resource()]})
            )
            .await
            .0,
        200
    );
    assert!(fixture
        .handler
        .is_shared(&resource(), OWNER, PARTICIPANT)
        .unwrap());
}

#[tokio::test]
async fn durable_share_and_idempotency_restore_and_failed_commit_publishes_nothing() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("ram-{}", uuid::Uuid::new_v4()));
    let directory = path.clone();
    let db = tokio::task::spawn_blocking(move || {
        Arc::new(locallycloud_state::StateDb::open(directory.join("state.sqlite3")).unwrap())
    })
    .await
    .unwrap();
    let database = db.clone();
    let store = tokio::task::spawn_blocking(move || {
        RamStore::with_cipher(
            database,
            locallycloud_state::StateCipher::with_key(&[41; 32]),
        )
        .unwrap()
    })
    .await
    .unwrap();
    let fixture = Fixture::new(Some(store));
    fixture.enable().await;
    let share = fixture.create("durable", vec![PARTICIPANT.into()]).await;
    let database = db.clone();
    let restored = tokio::task::spawn_blocking(move || {
        RamStore::with_cipher(
            database,
            locallycloud_state::StateCipher::with_key(&[41; 32]),
        )
        .unwrap()
    })
    .await
    .unwrap();
    let handler = RamHandler::new(Arc::downgrade(&fixture.registry), Arc::new(restored));
    assert!(handler.is_shared(&resource(), OWNER, PARTICIPANT).unwrap());
    let retry=call(&handler,OWNER,"/createresourceshare",json!({"name":"network","resourceArns":[resource()],"principals":[PARTICIPANT],"clientToken":"durable","allowExternalPrincipals":false})).await;
    assert_eq!(retry.0, 200);
    assert_eq!(retry.1, share);
    let database = db.clone();
    tokio::task::spawn_blocking(move||database.connection().unwrap().execute_batch("CREATE TRIGGER reject_ram_share BEFORE INSERT ON ram_entities WHEN NEW.kind='share' BEGIN SELECT RAISE(FAIL,'injected'); END;").unwrap()).await.unwrap();
    let failed=call(&handler,OWNER,"/createresourceshare",json!({"name":"never-published","resourceArns":[resource()],"principals":[PARTICIPANT],"clientToken":"failure"})).await;
    assert_eq!(failed.0, 500, "{failed:?}");
    assert_eq!(handler.store.owner_keys(OWNER, REGION).unwrap().len(), 1);
    assert!(!failed.1.to_string().contains("injected"));
    assert_eq!(Arc::strong_count(&fixture.inventory.guard), 1);
    drop((fixture, handler, db));
    tokio::fs::remove_dir_all(path).await.unwrap();
}
