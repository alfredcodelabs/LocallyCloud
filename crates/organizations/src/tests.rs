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
                        trusted_services: Default::default(),
                    }),
                    store::Change::PutMember(model::Member {
                        account_id: OWNER.into(),
                        organization_id: "o-expired123456".into(),
                        joined_method: model::JoinedMethod::Created,
                        joined_at: 0.0,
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
