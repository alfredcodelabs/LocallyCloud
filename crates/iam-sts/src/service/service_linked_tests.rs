//! https://docs.aws.amazon.com/ram/latest/APIReference/API_EnableSharingWithAwsOrganization.html
use super::*;
use crate::service_linked::LinkedService;

const ACCOUNT: &str = "481516234200";
const KEY: &str = "AKIAVPCBOOTSTRAP0001";

fn caller() -> AuthorizationRequest {
    AuthorizationRequest {
        request_identity: RequestIdentity {
            account_id: ACCOUNT.into(),
            access_key_id: Some(KEY.into()),
            arn: None,
        },
        delegated_identity: None,
        source_service: "ram".into(),
        action: "ram:EnableSharingWithAwsOrganization".into(),
        resource: "*".into(),
        context: BTreeMap::new(),
    }
}

fn seed(store: &IamStore) {
    iam::seed_aws_managed_policies(store);
    seed_bootstrap_user(
        store,
        ACCOUNT,
        BootstrapCredentials {
            access_key_id: KEY.into(),
            secret_access_key: "x".repeat(40),
        },
    );
}

#[test]
fn dynamodb_replication_role_requires_the_scoped_permission_and_reuses_the_identity() {
    let store = Arc::new(IamStore::new());
    seed(&store);
    let state = IamStsState::with_mode(
        store.clone(),
        Arc::new(SessionStore::new()),
        EnforcementMode::Strict,
    );
    let service = LinkedService::DynamoDbReplication;
    store.update_user(ACCOUNT, "locallycloud-bootstrap", |user| {
        user.inline_policies.clear()
    });
    assert_eq!(
        state.ensure_service_linked_role(caller(), service.principal()),
        Err(AuthorizationError::Denied)
    );
    assert!(store.get_role(ACCOUNT, service.role_name()).is_none());

    store.update_user(ACCOUNT, "locallycloud-bootstrap", |user| {
        user.inline_policies.insert(
            "replicas".into(),
            serde_json::json!({
                "Statement":{"Effect":"Allow","Action":"iam:CreateServiceLinkedRole",
                    "Resource":service.arn(ACCOUNT),
                    "Condition":{"StringEquals":{"iam:AWSServiceName":service.principal()}}}
            })
            .to_string(),
        );
    });
    state
        .ensure_service_linked_role(caller(), service.principal())
        .unwrap();
    let role = store.get_role(ACCOUNT, service.role_name()).unwrap();
    let policy = service.policy_arn().unwrap();
    assert!(service.valid_role(&role, ACCOUNT));
    assert_eq!(role.attached_policies, [policy]);
    assert!(store
        .get_policy("aws", policy)
        .unwrap()
        .versions
        .iter()
        .any(|version| version.version_id == "v8"
            && version.document.contains("dynamodb:GetRecords")));
    assert!(!crate::service_linked::service_policy_attachment_allowed(
        policy, None
    ));

    store.update_user(ACCOUNT, "locallycloud-bootstrap", |user| {
        user.inline_policies.clear()
    });
    state
        .ensure_service_linked_role(caller(), service.principal())
        .unwrap();
    assert_eq!(
        store
            .get_role(ACCOUNT, service.role_name())
            .unwrap()
            .role_id,
        role.role_id
    );
}

#[test]
fn ecs_service_linked_role_allows_native_target_lifecycle() {
    let store = Arc::new(IamStore::new());
    seed(&store);
    let state = IamStsState::with_mode(
        store.clone(),
        Arc::new(SessionStore::new()),
        EnforcementMode::Strict,
    );
    let service = LinkedService::Ecs;
    state
        .ensure_service_linked_role(caller(), service.principal())
        .unwrap();
    let role = store.get_role(ACCOUNT, service.role_name()).unwrap();
    assert!(service.valid_role(&role, ACCOUNT));
    let request = ServiceRoleAuthorizationRequest {
        execution_region: Some("us-east-1".into()),
        delegated_caller: None,
        caller_context: Default::default(),
        source_arn: None,
        caller: RequestIdentity {
            account_id: ACCOUNT.into(),
            ..Default::default()
        },
        role_arn: role.arn,
        service_principal: service.principal().into(),
        action: "elasticloadbalancing:RegisterTargets".into(),
        resource: format!(
            "arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:targetgroup/example/0123456789abcdef"
        ),
    };
    assert_eq!(
        state.authorize_service_role_execution(request.clone()),
        Ok(())
    );
    assert_eq!(
        state.authorize_service_role_execution(ServiceRoleAuthorizationRequest {
            action: "elasticloadbalancing:DeleteTargetGroup".into(),
            ..request
        }),
        Err(AuthorizationError::Denied)
    );
    assert!(!crate::service_linked::service_policy_attachment_allowed(
        service.policy_arn().unwrap(),
        None
    ));
}

#[test]
fn vpc_linked_roles_require_exact_caller_permission_and_real_managed_policy() {
    let store = Arc::new(IamStore::new());
    seed(&store);
    let state = IamStsState::with_mode(
        store.clone(),
        Arc::new(SessionStore::new()),
        EnforcementMode::Strict,
    );
    store.update_user(ACCOUNT, "locallycloud-bootstrap", |user| {
        user.inline_policies = BTreeMap::from([(
            "ram-only".into(),
            serde_json::json!({
                "Statement":{"Effect":"Allow","Action":"iam:CreateServiceLinkedRole",
                "Resource":LinkedService::Ram.arn(ACCOUNT),
                "Condition":{"StringEquals":{"iam:AWSServiceName":"ram.amazonaws.com"}}}
            })
            .to_string(),
        )]);
    });
    assert_eq!(
        state.ensure_service_linked_role(caller(), "organizations.amazonaws.com"),
        Err(AuthorizationError::Denied)
    );
    assert!(store
        .get_role(ACCOUNT, LinkedService::Organizations.role_name())
        .is_none());
    state
        .ensure_service_linked_role(caller(), "ram.amazonaws.com")
        .unwrap();
    let role = store
        .get_role(ACCOUNT, LinkedService::Ram.role_name())
        .unwrap();
    assert!(LinkedService::Ram.valid_role(&role, ACCOUNT));
    assert_eq!(
        role.attached_policies,
        [LinkedService::Ram.policy_arn().unwrap()]
    );
    let document = store
        .get_policy("aws", LinkedService::Ram.policy_arn().unwrap())
        .unwrap();
    assert!(document.versions.iter().any(|version| version
        .document
        .contains("organizations:DescribeOrganization")));
    // Existing service-owned roles need no replacement or extra creation permission.
    store.update_user(ACCOUNT, "locallycloud-bootstrap", |user| {
        user.inline_policies.clear()
    });
    state
        .ensure_service_linked_role(caller(), "ram.amazonaws.com")
        .unwrap();
    assert_eq!(
        store
            .get_role(ACCOUNT, LinkedService::Ram.role_name())
            .unwrap()
            .role_id,
        role.role_id
    );
    let attach = QueryRequest::parse(
        format!(
            "UserName=locallycloud-bootstrap&PolicyArn={}",
            LinkedService::Ram.policy_arn().unwrap()
        )
        .as_bytes(),
    );
    assert!(matches!(
        iam::attach_policy(&store, ACCOUNT, Entity::User, &attach),
        Err(IamStsError::PolicyNotAttachable(_))
    ));
    assert_eq!(
        state.service_linked_role_exists(ACCOUNT, "ram.amazonaws.com"),
        Ok(true)
    );
    store.update_role(ACCOUNT, LinkedService::Ram.role_name(), |role| {
        role.arn = "arn:aws:iam::481516234200:role/impostor".into()
    });
    assert_eq!(
        state.service_linked_role_exists(ACCOUNT, "ram.amazonaws.com"),
        Err(AuthorizationError::Denied)
    );
    assert_eq!(
        state.ensure_service_linked_role(caller(), "ram.amazonaws.com"),
        Err(AuthorizationError::Denied)
    );
}

#[test]
fn vpc_linked_role_persistence_failure_does_not_publish_and_retry_survives_restore() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("vpc-linked-role-{}", uuid::Uuid::new_v4()));
    let db = Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
    let persistence = Arc::new(
        crate::persistence::IamPersistence::with_cipher(
            db.clone(),
            locallycloud_state::StateCipher::with_key(&[0x61; 32]),
        )
        .unwrap(),
    );
    let store = Arc::new(IamStore::durable(persistence.clone()).unwrap());
    store
        .transact(|staged| {
            seed(staged);
            Ok(())
        })
        .unwrap();
    let state = IamStsState::with_mode(
        store.clone(),
        Arc::new(SessionStore::new()),
        EnforcementMode::Strict,
    );
    db.connection().unwrap().execute_batch("CREATE TRIGGER reject_vpc_linked BEFORE INSERT ON iam_resources WHEN NEW.kind='role' BEGIN SELECT RAISE(FAIL,'injected'); END;").unwrap();
    assert_eq!(
        state.ensure_service_linked_role(caller(), "organizations.amazonaws.com"),
        Err(AuthorizationError::Unavailable)
    );
    assert!(store
        .get_role(ACCOUNT, LinkedService::Organizations.role_name())
        .is_none());
    db.connection()
        .unwrap()
        .execute_batch("DROP TRIGGER reject_vpc_linked")
        .unwrap();
    state
        .ensure_service_linked_role(caller(), "organizations.amazonaws.com")
        .unwrap();
    let restored = IamStore::durable(persistence).unwrap();
    assert!(LinkedService::Organizations.valid_role(
        &restored
            .get_role(ACCOUNT, LinkedService::Organizations.role_name())
            .unwrap(),
        ACCOUNT
    ));
    drop((state, store, restored, db));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn service_linked_policies_cannot_be_user_or_role_permissions_boundaries() {
    let store = IamStore::new();
    seed(&store);
    let trust = serde_json::json!({
        "Version":"2012-10-17",
        "Statement":{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},
                     "Action":"sts:AssumeRole"}
    })
    .to_string();
    const ORDINARY_POLICY: &str =
        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole";
    let user = QueryRequest::parse(
        format!("UserName=boundary-user&PermissionsBoundary={ORDINARY_POLICY}").as_bytes(),
    );
    iam::create_user(&store, ACCOUNT, &user).unwrap();
    let role = QueryRequest::parse(
        format!("RoleName=boundary-role&AssumeRolePolicyDocument={trust}&PermissionsBoundary={ORDINARY_POLICY}")
            .as_bytes(),
    );
    iam::create_role(&store, ACCOUNT, &role).unwrap();

    for service in [LinkedService::Organizations, LinkedService::Ram] {
        let policy = service.policy_arn().unwrap();
        let create_user = QueryRequest::parse(
            format!("UserName=rejected-user&PermissionsBoundary={policy}").as_bytes(),
        );
        assert!(matches!(
            iam::create_user(&store, ACCOUNT, &create_user),
            Err(IamStsError::PolicyNotAttachable(_))
        ));
        assert!(store.get_user(ACCOUNT, "rejected-user").is_none());
        let create_role = QueryRequest::parse(
            format!("RoleName=rejected-role&AssumeRolePolicyDocument={trust}&PermissionsBoundary={policy}")
                .as_bytes(),
        );
        assert!(matches!(
            iam::create_role(&store, ACCOUNT, &create_role),
            Err(IamStsError::PolicyNotAttachable(_))
        ));
        assert!(store.get_role(ACCOUNT, "rejected-role").is_none());
        for (kind, parameter, name) in [
            (Entity::User, "UserName", "boundary-user"),
            (Entity::Role, "RoleName", "boundary-role"),
        ] {
            let query = QueryRequest::parse(
                format!("{parameter}={name}&PermissionsBoundary={policy}").as_bytes(),
            );
            assert!(matches!(
                iam::put_permissions_boundary(&store, ACCOUNT, kind, &query),
                Err(IamStsError::PolicyNotAttachable(_))
            ));
        }
        assert_eq!(
            store
                .get_user(ACCOUNT, "boundary-user")
                .unwrap()
                .permission_boundary
                .as_deref(),
            Some(ORDINARY_POLICY)
        );
        assert_eq!(
            store
                .get_role(ACCOUNT, "boundary-role")
                .unwrap()
                .permission_boundary
                .as_deref(),
            Some(ORDINARY_POLICY)
        );
    }
}
