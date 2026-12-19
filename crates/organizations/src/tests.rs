//! Contracts: https://docs.aws.amazon.com/organizations/latest/APIReference/API_AcceptHandshake.html
//! https://docs.aws.amazon.com/service-authorization/latest/reference/list_organizations.html
use super::*;
use axum::{
    body::{to_bytes, Body},
    response::Response,
};
use http::{HeaderMap, HeaderValue, Method};
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::{
    AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
};
use locallycloud_core::integration::sharing::{OrganizationsApi, SharingError};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const OWNER: &str = "135791357913";
const PARTICIPANT: &str = "246802468024";
const OUTSIDER: &str = "314159265358";
const RAM: &str = "ram.amazonaws.com";

struct Iam {
    allow: AtomicBool,
    role: AtomicBool,
    role_calls: AtomicUsize,
}
impl Default for Iam {
    fn default() -> Self {
        Self {
            allow: AtomicBool::new(true),
            role: AtomicBool::new(true),
            role_calls: AtomicUsize::new(0),
        }
    }
}
impl AuthorizationEvaluator for Iam {
    fn validate_service_control_policy(
        &self,
        document: &str,
    ) -> Result<(), locallycloud_core::integration::authorization::ResourcePolicyError> {
        let parsed: Value = serde_json::from_str(document).map_err(|_| {
            locallycloud_core::integration::authorization::ResourcePolicyError::Malformed(
                "mock parser rejection".into(),
            )
        })?;
        if parsed.get("Statement").is_none() {
            return Err(
                locallycloud_core::integration::authorization::ResourcePolicyError::Malformed(
                    "missing Statement".into(),
                ),
            );
        }
        Ok(())
    }
    fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
        if request.action == "organizations:EnableAWSServiceAccess" {
            assert_eq!(
                request.context.get("organizations:serviceprincipal"),
                Some(&vec![RAM.to_owned()])
            );
        }
        if self.allow.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(AuthorizationError::Denied)
        }
    }
    fn ensure_service_linked_role(
        &self,
        _: AuthorizationRequest,
        service: &str,
    ) -> Result<(), AuthorizationError> {
        assert_eq!(service, "organizations.amazonaws.com");
        self.role_calls.fetch_add(1, Ordering::SeqCst);
        if self.role.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(AuthorizationError::Denied)
        }
    }
}
struct IamHandler;
#[async_trait::async_trait]
impl NativeHandler for IamHandler {
    async fn handle(&self, _: ServiceRequest) -> Response {
        Response::new(Body::empty())
    }
}

struct Fixture {
    registry: Arc<ServiceRegistry>,
    handler: Arc<OrganizationsHandler>,
    iam: Arc<Iam>,
}
impl Fixture {
    fn with_store(store: store::Store) -> Self {
        let registry = ServiceRegistry::with_known_services();
        let iam = Arc::new(Iam::default());
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(IamHandler),
            iam.clone(),
        );
        let handler = install(&registry, store);
        Self {
            registry,
            handler,
            iam,
        }
    }
    fn new() -> Self {
        Self::with_store(store::Store::new().unwrap())
    }
    async fn call(&self, account: &str, operation: &str, value: Value) -> (u16, Value) {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("AWSOrganizationsV20161128.{operation}")).unwrap(),
        );
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-amz-json-1.1"),
        );
        let response = self
            .handler
            .handle(ServiceRequest {
                method: Method::POST,
                uri: "/".parse().unwrap(),
                headers,
                body: value.to_string().into(),
                region: "eu-west-1".into(),
                account_id: account.into(),
                request_id: "organization-test".into(),
            })
            .await;
        let status = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }
    async fn ok(&self, account: &str, operation: &str, value: Value) -> Value {
        let (status, value) = self.call(account, operation, value).await;
        assert_eq!(status, 200, "{operation}: {value}");
        value
    }
    async fn create(&self, account: &str) -> String {
        self.ok(account, "CreateOrganization", json!({})).await["Organization"]["Id"]
            .as_str()
            .unwrap()
            .to_owned()
    }
    async fn invite(&self, owner: &str, recipient: &str) -> String {
        self.ok(
            owner,
            "InviteAccountToOrganization",
            json!({"Target":{"Type":"ACCOUNT","Id":recipient}}),
        )
        .await["Handshake"]["Id"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

#[tokio::test]
async fn only_invited_account_can_join_and_membership_revocation_is_immediate() {
    let f = Fixture::new();
    let org = f.create(OWNER).await;
    let hs = f.invite(OWNER, PARTICIPANT).await;
    assert!(f
        .handler
        .organization_for_account(PARTICIPANT)
        .unwrap()
        .is_none());
    let before = f.iam.role_calls.load(Ordering::SeqCst);
    let (status, value) = f
        .call(OUTSIDER, "AcceptHandshake", json!({"HandshakeId":hs}))
        .await;
    assert_eq!(status, 400);
    assert_eq!(value["__type"], "AccessDeniedException");
    assert_eq!(f.iam.role_calls.load(Ordering::SeqCst), before);
    f.ok(PARTICIPANT, "AcceptHandshake", json!({"HandshakeId":hs}))
        .await;
    assert_eq!(
        f.handler
            .organization_for_account(PARTICIPANT)
            .unwrap()
            .unwrap()
            .organization_id,
        org
    );
    assert!(f
        .handler
        .organization_for_account(OUTSIDER)
        .unwrap()
        .is_none());
    let (status, value) = f.call(PARTICIPANT, "ListAccounts", json!({})).await;
    assert_eq!(status, 400);
    assert_eq!(value["__type"], "AccessDeniedException");
    assert_eq!(
        f.ok(OWNER, "ListAccounts", json!({})).await["Accounts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    f.ok(
        OWNER,
        "EnableAWSServiceAccess",
        json!({"ServicePrincipal":RAM}),
    )
    .await;
    assert!(f.handler.service_access_enabled(&org, RAM).unwrap());
    f.ok(
        OWNER,
        "DisableAWSServiceAccess",
        json!({"ServicePrincipal":RAM}),
    )
    .await;
    assert!(!f.handler.service_access_enabled(&org, RAM).unwrap());
    f.ok(PARTICIPANT, "LeaveOrganization", json!({})).await;
    assert!(f
        .handler
        .organization_for_account(PARTICIPANT)
        .unwrap()
        .is_none());
    let (status, _) = f.call(OWNER, "LeaveOrganization", json!({})).await;
    assert_eq!(status, 400);
    f.ok(OWNER, "DeleteOrganization", json!({})).await;
    assert!(f.handler.organization_for_account(OWNER).unwrap().is_none());
}

#[tokio::test]
async fn invalid_fields_and_dependency_denials_never_publish_membership() {
    let f = Fixture::new();
    f.iam.allow.store(false, Ordering::SeqCst);
    let (status, value) = f.call(OWNER, "CreateOrganization", json!({})).await;
    assert_eq!(status, 400);
    assert_eq!(value["__type"], "AccessDeniedException");
    assert_eq!(f.iam.role_calls.load(Ordering::SeqCst), 0);
    f.iam.allow.store(true, Ordering::SeqCst);
    for body in [
        json!({"FeatureSet":"unknown"}),
        json!({"FeatureSet":"CONSOLIDATED_BILLING"}),
        json!({"FeatureSet":12}),
    ] {
        let (status, _) = f.call(OWNER, "CreateOrganization", body).await;
        assert_eq!(status, 400);
        assert_eq!(f.iam.role_calls.load(Ordering::SeqCst), 0);
    }
    f.iam.role.store(false, Ordering::SeqCst);
    let (status, value) = f.call(OWNER, "CreateOrganization", json!({})).await;
    assert_eq!(status, 400);
    assert_eq!(value["__type"], "AccessDeniedForDependencyException");
    assert!(f.handler.organization_for_account(OWNER).unwrap().is_none());
    f.iam.role.store(true, Ordering::SeqCst);
    f.create(OWNER).await;
    let before = f.iam.role_calls.load(Ordering::SeqCst);
    for body in [
        json!({"Target":{"Type":"ACCOUNT","Id":"123"}}),
        json!({"Target":{"Type":"EMAIL","Id":"someone@example.com"}}),
        json!({"Target":{"Type":"ACCOUNT","Id":PARTICIPANT},"Notes":"x".repeat(model::MAX_NOTES_LENGTH+1)}),
        json!({"Target":{"Type":"ACCOUNT","Id":PARTICIPANT},"Tags":[{"Key":"team","Value":"vpc"}]}),
    ] {
        let (status, _) = f.call(OWNER, "InviteAccountToOrganization", body).await;
        assert_eq!(status, 400);
    }
    assert_eq!(f.iam.role_calls.load(Ordering::SeqCst), before);
    assert!(f
        .ok(OWNER, "ListHandshakesForOrganization", json!({}))
        .await["Handshakes"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(
        f.handler.organization_for_account("forged-org-header"),
        Err(SharingError::InvalidRequest)
    );
}

#[tokio::test]
async fn invitation_cas_duplicate_cancel_and_other_organization_are_enforced() {
    let f = Fixture::new();
    let org = f.create(OWNER).await;
    let other = f.create(OUTSIDER).await;
    let hs = f.invite(OWNER, PARTICIPANT).await;
    let (status, value) = f
        .call(
            OWNER,
            "InviteAccountToOrganization",
            json!({"Target":{"Type":"ACCOUNT","Id":PARTICIPANT}}),
        )
        .await;
    assert_eq!(status, 400);
    assert_eq!(value["__type"], "DuplicateHandshakeException");
    f.ok(OWNER, "CancelHandshake", json!({"HandshakeId":hs}))
        .await;
    let (status, value) = f
        .call(PARTICIPANT, "AcceptHandshake", json!({"HandshakeId":hs}))
        .await;
    assert_eq!(status, 400);
    assert_eq!(value["__type"], "InvalidHandshakeTransitionException");
    let first = f.invite(OWNER, PARTICIPANT).await;
    let second = f.invite(OUTSIDER, PARTICIPANT).await;
    let (a, b) = tokio::join!(
        f.call(PARTICIPANT, "AcceptHandshake", json!({"HandshakeId":first})),
        f.call(PARTICIPANT, "AcceptHandshake", json!({"HandshakeId":first}))
    );
    assert_eq!(
        [a.0, b.0].iter().filter(|status| **status == 200).count(),
        1
    );
    assert_eq!(
        f.handler
            .organization_for_account(PARTICIPANT)
            .unwrap()
            .unwrap()
            .organization_id,
        org
    );
    let (status, value) = f
        .call(
            PARTICIPANT,
            "AcceptHandshake",
            json!({"HandshakeId":second}),
        )
        .await;
    assert_eq!(status, 400);
    assert_eq!(value["__type"], "HandshakeConstraintViolationException");
    assert_eq!(
        f.handler
            .organization_for_account(OUTSIDER)
            .unwrap()
            .unwrap()
            .organization_id,
        other
    );
    f.ok(
        OWNER,
        "RemoveAccountFromOrganization",
        json!({"AccountId":PARTICIPANT}),
    )
    .await;
    assert!(f
        .handler
        .organization_for_account(PARTICIPANT)
        .unwrap()
        .is_none());
    f.ok(
        PARTICIPANT,
        "AcceptHandshake",
        json!({"HandshakeId":second}),
    )
    .await;
    assert_eq!(
        f.handler
            .organization_for_account(PARTICIPANT)
            .unwrap()
            .unwrap()
            .organization_id,
        other
    );
}

#[tokio::test]
async fn pagination_binds_operation_scope_and_page_limit_without_page_cache() {
    let f = Fixture::new();
    f.create(OWNER).await;
    for account in [PARTICIPANT, OUTSIDER] {
        let hs = f.invite(OWNER, account).await;
        f.ok(account, "AcceptHandshake", json!({"HandshakeId":hs}))
            .await;
    }
    let first = f.ok(OWNER, "ListAccounts", json!({"MaxResults":1})).await;
    let token = first["NextToken"].as_str().unwrap();
    let account = first["Accounts"][0]["Id"].as_str().unwrap();
    let next = f
        .ok(
            OWNER,
            "ListAccounts",
            json!({"MaxResults":1,"NextToken":token}),
        )
        .await;
    assert_ne!(next["Accounts"][0]["Id"], account);
    let repeat = f
        .ok(
            OWNER,
            "ListAccounts",
            json!({"MaxResults":1,"NextToken":token}),
        )
        .await;
    assert_eq!(next["Accounts"], repeat["Accounts"]);
    for (caller, op, body) in [
        (
            OWNER,
            "ListAccounts",
            json!({"MaxResults":2,"NextToken":token}),
        ),
        (
            OWNER,
            "ListRoots",
            json!({"MaxResults":1,"NextToken":token}),
        ),
        (
            PARTICIPANT,
            "ListHandshakesForAccount",
            json!({"MaxResults":1,"NextToken":token}),
        ),
        (OWNER, "ListAccounts", json!({"MaxResults":21})),
    ] {
        let (status, _) = f.call(caller, op, body).await;
        assert_eq!(status, 400);
    }
    f.iam.allow.store(false, Ordering::SeqCst);
    let (status, value) = f
        .call(
            OWNER,
            "ListAccounts",
            json!({"MaxResults":1,"NextToken":token}),
        )
        .await;
    assert_eq!(status, 400);
    assert_eq!(value["__type"], "AccessDeniedException");
}

#[test]
fn invitation_expiry_and_retention_do_not_depend_on_background_timers() {
    let hs = model::Handshake {
        id: "h-12345678".into(),
        organization_id: "o-1234567890".into(),
        management_account: OWNER.into(),
        invited_account: PARTICIPANT.into(),
        state: model::HandshakeState::Open,
        requested_at: 100.0,
        expires_at: 200.0,
        completed_at: None,
        notes: None,
    };
    assert_eq!(hs.current_state(199.0), model::HandshakeState::Open);
    assert_eq!(hs.current_state(200.0), model::HandshakeState::Expired);
    assert!(hs.visible(200.0 + model::COMPLETED_HANDSHAKE_RETENTION_SECONDS as f64 - 1.0));
    assert!(!hs.visible(200.0 + model::COMPLETED_HANDSHAKE_RETENTION_SECONDS as f64));
}

#[tokio::test]
async fn durable_membership_fault_is_atomic_and_revocation_survives_restart() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("organizations-{}", uuid::Uuid::new_v4()));
    let path = root.join("state.sqlite3");
    let (db, store) = tokio::task::spawn_blocking(move || {
        let db = Arc::new(locallycloud_state::StateDb::open(path).unwrap());
        let store = store::Store::with_persistence(
            Some(db.clone()),
            locallycloud_state::StateCipher::with_key(&[0x35; 32]),
        )
        .unwrap();
        (db, store)
    })
    .await
    .unwrap();
    let mut f = Fixture::with_store(store);
    let org = f.create(OWNER).await;
    let hs = f.invite(OWNER, PARTICIPANT).await;
    let fault = db.clone();
    tokio::task::spawn_blocking(move||fault.connection().unwrap().execute_batch("CREATE TRIGGER reject_membership BEFORE INSERT ON organizations_entities WHEN NEW.kind='member' AND NEW.id='246802468024' BEGIN SELECT RAISE(FAIL,'injected'); END;").unwrap()).await.unwrap();
    let (status, value) = f
        .call(PARTICIPANT, "AcceptHandshake", json!({"HandshakeId":hs}))
        .await;
    assert_eq!(status, 500);
    assert_eq!(value["__type"], "ServiceException");
    assert!(f
        .handler
        .organization_for_account(PARTICIPANT)
        .unwrap()
        .is_none());
    assert_eq!(
        f.ok(PARTICIPANT, "DescribeHandshake", json!({"HandshakeId":hs}))
            .await["Handshake"]["State"],
        "OPEN"
    );
    let fixed = db.clone();
    tokio::task::spawn_blocking(move || {
        fixed
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_membership;")
            .unwrap()
    })
    .await
    .unwrap();
    f.ok(PARTICIPANT, "AcceptHandshake", json!({"HandshakeId":hs}))
        .await;
    f.ok(
        OWNER,
        "EnableAWSServiceAccess",
        json!({"ServicePrincipal":RAM}),
    )
    .await;
    let reopen = db.clone();
    let store = tokio::task::spawn_blocking(move || {
        store::Store::with_persistence(
            Some(reopen),
            locallycloud_state::StateCipher::with_key(&[0x35; 32]),
        )
        .unwrap()
    })
    .await
    .unwrap();
    f.handler = install(&f.registry, store);
    let api = f
        .registry
        .organizations_api(&ServiceName::new("organizations"))
        .unwrap();
    assert_eq!(
        api.organization_for_account(PARTICIPANT)
            .unwrap()
            .unwrap()
            .organization_id,
        org
    );
    assert!(api.service_access_enabled(&org, RAM).unwrap());
    f.ok(
        OWNER,
        "RemoveAccountFromOrganization",
        json!({"AccountId":PARTICIPANT}),
    )
    .await;
    f.ok(
        OWNER,
        "DisableAWSServiceAccess",
        json!({"ServicePrincipal":RAM}),
    )
    .await;
    let reopen = db.clone();
    let store = tokio::task::spawn_blocking(move || {
        store::Store::with_persistence(
            Some(reopen),
            locallycloud_state::StateCipher::with_key(&[0x35; 32]),
        )
        .unwrap()
    })
    .await
    .unwrap();
    f.handler = install(&f.registry, store);
    assert!(f
        .handler
        .organization_for_account(PARTICIPANT)
        .unwrap()
        .is_none());
    assert!(!f.handler.service_access_enabled(&org, RAM).unwrap());
    let wrong = db.clone();
    assert!(
        tokio::task::spawn_blocking(move || store::Store::with_persistence(
            Some(wrong),
            locallycloud_state::StateCipher::with_key(&[0x36; 32])
        )
        .is_err())
        .await
        .unwrap()
    );
    drop((f, api, db));
    tokio::fs::remove_dir_all(root).await.unwrap();
}

fn retained_out_handshake(id: String) -> model::Handshake {
    model::Handshake {
        id,
        organization_id: "o-expired123456".into(),
        management_account: OWNER.into(),
        invited_account: PARTICIPANT.into(),
        state: model::HandshakeState::Open,
        requested_at: 0.0,
        expires_at: 1.0,
        completed_at: None,
        notes: None,
    }
}

#[tokio::test]
async fn retained_out_handshake_is_removed_before_describe_and_reinvite() {
    let store = store::Store::new().unwrap();
    store
        .update(|_| {
            Ok((
                (),
                vec![
                    store::Change::PutOrganization(model::Organization {
                        id: "o-expired123456".into(),
                        management_account: OWNER.into(),
                        root_id: "r-12345678".into(),
                        created_at: 0.0,
                        scp_enabled: true,
                        trusted_services: Default::default(),
                    }),
                    store::Change::PutMember(model::Member {
                        account_id: OWNER.into(),
                        organization_id: "o-expired123456".into(),
                        joined_method: model::JoinedMethod::Created,
                        joined_at: 0.0,
                        parent_id: String::new(),
                    }),
                    store::Change::PutHandshake(retained_out_handshake(
                        "h-1234567890abcdef".into(),
                    )),
                ],
            ))
        })
        .unwrap();
    // Put the requested ID behind more than a full prune batch at the same deadline.
    store
        .update(|_| {
            Ok((
                (),
                (0..store::HANDSHAKE_PRUNE_BATCH_SIZE + 2)
                    .map(|index| {
                        store::Change::PutHandshake(retained_out_handshake(format!(
                            "h-{index:032x}"
                        )))
                    })
                    .collect(),
            ))
        })
        .unwrap();
    let f = Fixture::with_store(store);
    let (status, value) = f
        .call(
            PARTICIPANT,
            "AcceptHandshake",
            json!({"HandshakeId":"h-1234567890abcdef"}),
        )
        .await;
    assert_eq!(status, 400);
    assert_eq!(value["__type"], "HandshakeNotFoundException");
    let (status, value) = f
        .call(
            PARTICIPANT,
            "DescribeHandshake",
            json!({"HandshakeId":"h-1234567890abcdef"}),
        )
        .await;
    assert_eq!(status, 400);
    assert_eq!(value["__type"], "HandshakeNotFoundException");
    let new = f.invite(OWNER, PARTICIPANT).await;
    assert_ne!(new, "h-1234567890abcdef");
    let listed = f
        .ok(PARTICIPANT, "ListHandshakesForAccount", json!({}))
        .await;
    assert_eq!(listed["Handshakes"].as_array().unwrap().len(), 1);
    assert_eq!(listed["Handshakes"][0]["Id"], new);
}

#[test]
fn retained_out_handshakes_prune_in_bounded_batches_and_on_durable_restore() {
    use model::HandshakeState;
    use store::{Change, HANDSHAKE_PRUNE_BATCH_SIZE};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("organizations-prune-{}", uuid::Uuid::new_v4()));
    let db = Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
    let cipher = || locallycloud_state::StateCipher::with_key(&[0x38; 32]);
    let store = store::Store::with_persistence(Some(db.clone()), cipher()).unwrap();
    let count = HANDSHAKE_PRUNE_BATCH_SIZE + 2;
    let seed = || {
        (0..count)
            .map(|index| {
                let mut handshake = retained_out_handshake(format!("h-{index:032x}"));
                if index % 2 == 0 {
                    handshake.state = HandshakeState::Canceled;
                    handshake.completed_at = Some(2.0);
                }
                Change::PutHandshake(handshake)
            })
            .collect::<Vec<_>>()
    };
    store.update(|_| Ok(((), seed()))).unwrap();
    let prune_at = 3.0 + model::COMPLETED_HANDSHAKE_RETENTION_SECONDS as f64;
    db.connection().unwrap().execute_batch("CREATE TRIGGER reject_handshake_prune BEFORE DELETE ON organizations_entities WHEN OLD.kind='handshake' BEGIN SELECT RAISE(FAIL,'injected'); END;").unwrap();
    assert!(store.prune_handshakes(prune_at).is_err());
    assert_eq!(store.state.read().unwrap().handshakes.len(), count);
    db.connection()
        .unwrap()
        .execute_batch("DROP TRIGGER reject_handshake_prune;")
        .unwrap();
    assert_eq!(
        store.prune_handshakes(prune_at).unwrap(),
        HANDSHAKE_PRUNE_BATCH_SIZE
    );
    assert_eq!(store.state.read().unwrap().handshakes.len(), 2);
    assert_eq!(store.prune_handshakes(prune_at).unwrap(), 2);
    {
        let state = store.state.read().unwrap();
        assert!(state.handshakes.is_empty());
        assert!(state.handshakes_by_org.is_empty());
        assert!(state.handshakes_by_account.is_empty());
    }
    // Restore also streams past more than one page of expired records without retaining them.
    store.update(|_| Ok(((), seed()))).unwrap();
    drop(store);
    let restored = store::Store::with_persistence(Some(db.clone()), cipher()).unwrap();
    assert!(restored.state.read().unwrap().handshakes.is_empty());
    let remaining: i64 = db
        .connection()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM organizations_entities WHERE kind='handshake'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(remaining, 0);
    drop((restored, db));
    std::fs::remove_dir_all(root).unwrap();
}

// Contracts: Organizations hierarchy CRUD and SCP path evaluation.
// https://docs.aws.amazon.com/organizations/latest/APIReference/API_MoveAccount.html
// https://docs.aws.amazon.com/organizations/latest/APIReference/API_DetachPolicy.html
impl Fixture {
    async fn root(&self) -> String {
        self.ok(OWNER, "ListRoots", json!({})).await["Roots"][0]["Id"]
            .as_str()
            .unwrap()
            .to_owned()
    }
    async fn ou(&self, parent: &str, name: &str) -> String {
        self.ok(
            OWNER,
            "CreateOrganizationalUnit",
            json!({"ParentId":parent,"Name":name}),
        )
        .await["OrganizationalUnit"]["Id"]
            .as_str()
            .unwrap()
            .to_owned()
    }
    async fn policy(&self, name: &str, content: &str) -> String {
        self.ok(OWNER,"CreatePolicy",json!({"Name":name,"Description":"test","Type":"SERVICE_CONTROL_POLICY","Content":content})).await["Policy"]["PolicySummary"]["Id"].as_str().unwrap().to_owned()
    }
    async fn move_account(&self, source: &str, target: &str) {
        self.ok(
            OWNER,
            "MoveAccount",
            json!({"AccountId":PARTICIPANT,"SourceParentId":source,"DestinationParentId":target}),
        )
        .await;
    }
    async fn deny(&self, account: &str, operation: &str, input: Value, code: &str) {
        let (status, value) = self.call(account, operation, input).await;
        assert_eq!(status, 400, "{operation}: {value}");
        assert_eq!(value["__type"], code, "{operation}");
    }
}

#[tokio::test]
async fn hierarchy_and_scp_lifecycle_returns_one_coherent_path_and_resets_on_disable() {
    let f = Fixture::new();
    let org = f.create(OWNER).await;
    let root = f.root().await;
    let invite = f.invite(OWNER, PARTICIPANT).await;
    f.ok(
        PARTICIPANT,
        "AcceptHandshake",
        json!({"HandshakeId":invite}),
    )
    .await;
    let outer = f.ou(&root, "production").await;
    let inner = f.ou(&outer, "payments").await;
    f.move_account(&root, &inner).await;
    f.deny(
        OWNER,
        "MoveAccount",
        json!({"AccountId":PARTICIPANT,"SourceParentId":inner,"DestinationParentId":"r-deadbeef"}),
        "DestinationParentNotFoundException",
    )
    .await;
    f.deny(
        OWNER,
        "MoveAccount",
        json!({"AccountId":PARTICIPANT,"SourceParentId":"r-deadbeef","DestinationParentId":root}),
        "SourceParentNotFoundException",
    )
    .await;
    assert_eq!(
        f.ok(OWNER, "ListAccountsForParent", json!({"ParentId":root}))
            .await["Accounts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        f.ok(OWNER, "ListAccountsForParent", json!({"ParentId":inner}))
            .await["Accounts"][0]["Id"],
        PARTICIPANT
    );
    assert_eq!(
        f.ok(OWNER, "ListParents", json!({"ChildId":PARTICIPANT}))
            .await["Parents"][0]["Id"],
        inner
    );
    f.deny(
        PARTICIPANT,
        "CreateOrganizationalUnit",
        json!({"ParentId":root,"Name":"forged"}),
        "AccessDeniedException",
    )
    .await;
    f.deny(
        OWNER,
        "DeleteOrganizationalUnit",
        json!({"OrganizationalUnitId":outer}),
        "OrganizationalUnitNotEmptyException",
    )
    .await;
    f.deny(
        OWNER,
        "DeleteOrganizationalUnit",
        json!({"OrganizationalUnitId":inner}),
        "OrganizationalUnitNotEmptyException",
    )
    .await;
    let document = r#"{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}"#;
    let policy = f.policy("ReadOnly", document).await;
    assert_eq!(
        f.ok(
            OWNER,
            "UpdatePolicy",
            json!({"PolicyId":policy,"Name":"ReadOnlyRenamed"})
        )
        .await["Policy"]["Content"],
        document
    );
    assert_eq!(
        f.ok(OWNER, "DescribePolicy", json!({"PolicyId":policy}))
            .await["Policy"]["PolicySummary"]["Name"],
        "ReadOnlyRenamed"
    );
    assert_eq!(
        f.ok(
            OWNER,
            "UpdateOrganizationalUnit",
            json!({"OrganizationalUnitId":outer})
        )
        .await["OrganizationalUnit"]["Name"],
        "production"
    );
    assert_eq!(
        f.ok(
            OWNER,
            "UpdateOrganizationalUnit",
            json!({"OrganizationalUnitId":outer,"Name":"production-renamed"})
        )
        .await["OrganizationalUnit"]["Id"],
        outer
    );
    f.ok(
        OWNER,
        "AttachPolicy",
        json!({"PolicyId":policy,"TargetId":outer}),
    )
    .await;
    f.ok(
        OWNER,
        "DetachPolicy",
        json!({"PolicyId":"p-FullAWSAccess","TargetId":outer}),
    )
    .await;
    let snapshot = f
        .handler
        .service_control_policies(PARTICIPANT)
        .unwrap()
        .unwrap();
    assert_eq!(
        f.ok(OWNER, "ListTargetsForPolicy", json!({"PolicyId":policy}))
            .await["Targets"][0]["TargetId"],
        outer
    );
    assert_eq!(snapshot.organization_id, org);
    let levels = snapshot.levels.unwrap();
    assert_eq!(levels.len(), 4);
    assert_eq!(levels[1], vec![document]);
    assert!(f
        .handler
        .service_control_policies(OWNER)
        .unwrap()
        .unwrap()
        .levels
        .is_none());
    assert!(f
        .handler
        .service_control_policies(OUTSIDER)
        .unwrap()
        .is_none());
    f.deny(
        OWNER,
        "DetachPolicy",
        json!({"PolicyId":policy,"TargetId":outer}),
        "ConstraintViolationException",
    )
    .await;
    f.deny(
        OWNER,
        "DeletePolicy",
        json!({"PolicyId":policy}),
        "PolicyInUseException",
    )
    .await;
    f.ok(
        OWNER,
        "DisablePolicyType",
        json!({"RootId":root,"PolicyType":"SERVICE_CONTROL_POLICY"}),
    )
    .await;
    assert!(f
        .handler
        .service_control_policies(PARTICIPANT)
        .unwrap()
        .unwrap()
        .levels
        .is_none());
    assert_eq!(
        f.ok(OWNER, "ListRoots", json!({})).await["Roots"][0]["PolicyTypes"],
        json!([])
    );
    f.deny(
        OWNER,
        "AttachPolicy",
        json!({"PolicyId":policy,"TargetId":outer}),
        "PolicyTypeNotEnabledException",
    )
    .await;
    f.ok(
        OWNER,
        "EnablePolicyType",
        json!({"RootId":root,"PolicyType":"SERVICE_CONTROL_POLICY"}),
    )
    .await;
    let levels = f
        .handler
        .service_control_policies(PARTICIPANT)
        .unwrap()
        .unwrap()
        .levels
        .unwrap();
    assert_eq!(levels.len(), 4);
    assert!(levels
        .iter()
        .all(|group| group == &vec![model::FULL_ACCESS_DOCUMENT.to_owned()]));
    f.ok(OWNER, "DeletePolicy", json!({"PolicyId":policy}))
        .await;
    f.move_account(&inner, &root).await;
    f.ok(
        OWNER,
        "DeleteOrganizationalUnit",
        json!({"OrganizationalUnitId":inner}),
    )
    .await;
    f.ok(
        OWNER,
        "DeleteOrganizationalUnit",
        json!({"OrganizationalUnitId":outer}),
    )
    .await;
    assert_eq!(
        f.handler
            .service_control_policies(PARTICIPANT)
            .unwrap()
            .unwrap()
            .levels
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn governance_boundaries_and_pagination_do_not_mutate_on_rejection() {
    let f = Fixture::new();
    f.create(OWNER).await;
    let root = f.root().await;
    f.deny(
        OWNER,
        "EnablePolicyType",
        json!({"RootId":"r-deadbeef","PolicyType":"SERVICE_CONTROL_POLICY"}),
        "RootNotFoundException",
    )
    .await;
    f.deny(
        OWNER,
        "CreateOrganizationalUnit",
        json!({"ParentId":"ou-deadbeef-deadbeef","Name":"absent"}),
        "ParentNotFoundException",
    )
    .await;
    f.deny(
        OWNER,
        "ListParents",
        json!({"ChildId":PARTICIPANT}),
        "ChildNotFoundException",
    )
    .await;
    f.deny(
        OWNER,
        "AttachPolicy",
        json!({"PolicyId":"p-FullAWSAccess","TargetId":PARTICIPANT}),
        "TargetNotFoundException",
    )
    .await;
    let a = f.ou(&root, "a").await;
    let _b = f.ou(&root, "b").await;
    let first = f
        .ok(
            OWNER,
            "ListOrganizationalUnitsForParent",
            json!({"ParentId":root,"MaxResults":1}),
        )
        .await;
    let token = first["NextToken"].as_str().unwrap();
    let second = f
        .ok(
            OWNER,
            "ListOrganizationalUnitsForParent",
            json!({"ParentId":root,"MaxResults":1,"NextToken":token}),
        )
        .await;
    assert_ne!(
        first["OrganizationalUnits"][0]["Id"],
        second["OrganizationalUnits"][0]["Id"]
    );
    f.deny(
        OWNER,
        "ListOrganizationalUnitsForParent",
        json!({"ParentId":a,"MaxResults":1,"NextToken":token}),
        "InvalidInputException",
    )
    .await;
    f.deny(
        OWNER,
        "CreateOrganizationalUnit",
        json!({"ParentId":root,"Name":"a"}),
        "DuplicateOrganizationalUnitException",
    )
    .await;
    f.deny(
        OWNER,
        "CreateOrganizationalUnit",
        json!({"ParentId":root,"Name":"tagged","Tags":[{"Key":"x","Value":"y"}]}),
        "UnsupportedOperation",
    )
    .await;
    f.deny(
        OWNER,
        "CreateOrganizationalUnit",
        json!({"ParentId":root,"Name":"unknown","Extra":true}),
        "SerializationException",
    )
    .await;
    let mut parent = a;
    for n in 1..model::MAX_OU_DEPTH {
        parent = f.ou(&parent, &format!("level-{n}")).await;
    }
    f.deny(
        OWNER,
        "CreateOrganizationalUnit",
        json!({"ParentId":parent,"Name":"too-deep"}),
        "ConstraintViolationException",
    )
    .await;
    f.deny(OWNER,"CreatePolicy",json!({"Name":"invalid","Description":"","Type":"SERVICE_CONTROL_POLICY","Content":"not-json"}),"MalformedPolicyDocumentException").await;
    let document = model::FULL_ACCESS_DOCUMENT;
    let mut ids = Vec::new();
    for n in 0..model::MAX_ATTACHED_SCPS {
        ids.push(f.policy(&format!("policy-{n}"), document).await);
    }
    for id in ids.iter().take(model::MAX_ATTACHED_SCPS - 1) {
        f.ok(
            OWNER,
            "AttachPolicy",
            json!({"PolicyId":id,"TargetId":root}),
        )
        .await;
    }
    f.deny(
        OWNER,
        "AttachPolicy",
        json!({"PolicyId":ids.last().unwrap(),"TargetId":root}),
        "ConstraintViolationException",
    )
    .await;
    assert_eq!(
        f.ok(
            OWNER,
            "ListPoliciesForTarget",
            json!({"TargetId":root,"Filter":"SERVICE_CONTROL_POLICY"})
        )
        .await["Policies"]
            .as_array()
            .unwrap()
            .len(),
        model::MAX_ATTACHED_SCPS
    );
    f.deny(
        OWNER,
        "UpdatePolicy",
        json!({"PolicyId":"p-FullAWSAccess","Name":"changed"}),
        "InvalidInputException",
    )
    .await;
    f.deny(
        OWNER,
        "CreatePolicy",
        json!({"Name":"unsupported","Description":"","Type":"TAG_POLICY","Content":document}),
        "UnsupportedOperation",
    )
    .await;
}

#[tokio::test]
async fn governance_sql_failure_preserves_committed_parent_and_restrictive_policy_across_restart() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("organizations-governance-{}", uuid::Uuid::new_v4()))
        .join("state.sqlite3");
    let (db, store) = tokio::task::spawn_blocking(move || {
        let db = Arc::new(locallycloud_state::StateDb::open(path).unwrap());
        let store = store::Store::with_persistence(
            Some(db.clone()),
            locallycloud_state::StateCipher::with_key(&[0x71; 32]),
        )
        .unwrap();
        (db, store)
    })
    .await
    .unwrap();
    let mut f = Fixture::with_store(store);
    f.create(OWNER).await;
    let root = f.root().await;
    let ou = f.ou(&root, "restricted").await;
    let invite = f.invite(OWNER, PARTICIPANT).await;
    f.ok(
        PARTICIPANT,
        "AcceptHandshake",
        json!({"HandshakeId":invite}),
    )
    .await;
    let policy = f
        .policy(
            "DenyDelete",
            r#"{"Statement":{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*"}}"#,
        )
        .await;
    f.ok(
        OWNER,
        "AttachPolicy",
        json!({"PolicyId":policy,"TargetId":ou}),
    )
    .await;
    let fault = db.clone();
    tokio::task::spawn_blocking(move||fault.connection().unwrap().execute_batch("CREATE TRIGGER reject_move BEFORE INSERT ON organizations_entities WHEN NEW.kind='member' BEGIN SELECT RAISE(FAIL,'injected'); END;").unwrap()).await.unwrap();
    let (status, _) = f
        .call(
            OWNER,
            "MoveAccount",
            json!({"AccountId":PARTICIPANT,"SourceParentId":root,"DestinationParentId":ou}),
        )
        .await;
    assert_eq!(status, 500);
    assert_eq!(
        f.ok(OWNER, "ListParents", json!({"ChildId":PARTICIPANT}))
            .await["Parents"][0]["Id"],
        root
    );
    let fixed = db.clone();
    tokio::task::spawn_blocking(move || {
        fixed
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_move;")
            .unwrap()
    })
    .await
    .unwrap();
    f.move_account(&root, &ou).await;
    let before = f
        .handler
        .service_control_policies(PARTICIPANT)
        .unwrap()
        .unwrap()
        .levels
        .unwrap();
    let fault = db.clone();
    tokio::task::spawn_blocking(move||fault.connection().unwrap().execute_batch("CREATE TRIGGER reject_disable BEFORE DELETE ON organizations_entities WHEN OLD.kind='attachments' BEGIN SELECT RAISE(FAIL,'injected'); END;").unwrap()).await.unwrap();
    assert_eq!(
        f.call(
            OWNER,
            "DisablePolicyType",
            json!({"RootId":root,"PolicyType":"SERVICE_CONTROL_POLICY"})
        )
        .await
        .0,
        500
    );
    assert_eq!(
        f.handler
            .service_control_policies(PARTICIPANT)
            .unwrap()
            .unwrap()
            .levels
            .unwrap(),
        before
    );
    let reopen = db.clone();
    let restored = tokio::task::spawn_blocking(move || {
        store::Store::with_persistence(
            Some(reopen),
            locallycloud_state::StateCipher::with_key(&[0x71; 32]),
        )
        .unwrap()
    })
    .await
    .unwrap();
    f.handler = install(&f.registry, restored);
    assert_eq!(
        f.handler
            .service_control_policies(PARTICIPANT)
            .unwrap()
            .unwrap()
            .levels
            .unwrap(),
        before
    );
    assert_eq!(
        f.ok(OWNER, "ListParents", json!({"ChildId":PARTICIPANT}))
            .await["Parents"][0]["Id"],
        ou
    );
}

#[test]
fn legacy_hierarchy_defaults_restore_and_cyclic_state_is_rejected() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("organizations-legacy-{}", uuid::Uuid::new_v4()));
    let db = Arc::new(locallycloud_state::StateDb::open(directory.join("state.sqlite3")).unwrap());
    let cipher = || locallycloud_state::StateCipher::with_key(&[0x63; 32]);
    drop(store::Store::with_persistence(Some(db.clone()), cipher()).unwrap());
    let org = "o-legacy123456";
    let root = "r-12345678";
    for (kind, id, payload) in [
        (
            "organization",
            org,
            json!({"id":org,"management_account":OWNER,"root_id":root,"created_at":0.0,"trusted_services":{}}),
        ),
        (
            "member",
            OWNER,
            json!({"account_id":OWNER,"organization_id":org,"joined_method":"CREATED","joined_at":0.0}),
        ),
        (
            "member",
            PARTICIPANT,
            json!({"account_id":PARTICIPANT,"organization_id":org,"joined_method":"INVITED","joined_at":0.0}),
        ),
    ] {
        let encrypted = cipher()
            .seal(
                &["organizations-entity-v1", kind, id],
                &serde_json::to_vec(&payload).unwrap(),
            )
            .unwrap();
        db.connection()
            .unwrap()
            .execute(
                "INSERT INTO organizations_entities(kind,id,payload) VALUES (?1,?2,?3)",
                rusqlite::params![kind, id, encrypted],
            )
            .unwrap();
    }
    let store = store::Store::with_persistence(Some(db.clone()), cipher()).unwrap();
    {
        let state = store.state.read().unwrap();
        assert_eq!(state.accounts_by_parent.get(root).unwrap().len(), 2);
        assert_eq!(
            state
                .service_control_policies(PARTICIPANT)
                .unwrap()
                .unwrap()
                .levels
                .unwrap(),
            vec![vec![model::FULL_ACCESS_DOCUMENT.to_owned()]; 2]
        );
    }
    let first = "ou-12345678-aaaaaaaa";
    let second = "ou-12345678-bbbbbbbb";
    store
        .update(|_| {
            Ok((
                (),
                vec![
                    store::Change::PutOu(model::OrganizationalUnit {
                        id: first.into(),
                        organization_id: org.into(),
                        parent_id: second.into(),
                        name: "cycle-a".into(),
                    }),
                    store::Change::PutOu(model::OrganizationalUnit {
                        id: second.into(),
                        organization_id: org.into(),
                        parent_id: first.into(),
                        name: "cycle-b".into(),
                    }),
                ],
            ))
        })
        .unwrap();
    assert!(store::Store::with_persistence(Some(db), cipher()).is_err());
}
