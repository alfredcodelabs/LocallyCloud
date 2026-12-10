//! https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_evaluation.html
use super::*;
use locallycloud_core::integration::identity::CallerIdentity;
use locallycloud_core::integration::sharing::{
    OrganizationMembership, OrganizationsApi, ServiceControlPolicySet, SharingError,
};
use serde_json::json;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    RwLock,
};

const MANAGEMENT: &str = "135791357913";
const MEMBER: &str = "246802468024";
const OUTSIDE: &str = "314159265358";
const ORGANIZATION: &str = "o-scpcontract";
const FULL: &str = r#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#;
const DENY: &str = r#"{"Statement":{"Effect":"Deny","Action":"*","Resource":"*"}}"#;

type PolicyLevels = Option<Vec<Vec<String>>>;

#[derive(Default)]
struct Organizations {
    scopes: RwLock<BTreeMap<String, PolicyLevels>>,
    reads: AtomicUsize,
}
impl Organizations {
    fn levels(&self, account: &str, levels: Option<Vec<Vec<&str>>>) {
        self.scopes.write().unwrap().insert(
            account.into(),
            levels.map(|levels| {
                levels
                    .into_iter()
                    .map(|level| level.into_iter().map(str::to_owned).collect())
                    .collect()
            }),
        );
    }
}
impl OrganizationsApi for Organizations {
    fn organization_for_account(
        &self,
        _: &str,
    ) -> Result<Option<OrganizationMembership>, SharingError> {
        panic!("IAM must use one coherent membership-and-policy snapshot")
    }
    fn service_control_policies(
        &self,
        account: &str,
    ) -> Result<Option<ServiceControlPolicySet>, SharingError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .scopes
            .read()
            .unwrap()
            .get(account)
            .map(|levels| ServiceControlPolicySet {
                organization_id: ORGANIZATION.into(),
                levels: levels.clone(),
            }))
    }
    fn service_access_enabled(&self, _: &str, _: &str) -> Result<bool, SharingError> {
        Err(SharingError::Unsupported)
    }
    fn enable_service_access(&self, _: AuthorizationRequest, _: &str) -> Result<(), SharingError> {
        Err(SharingError::Unsupported)
    }
}
#[async_trait]
impl NativeHandler for Organizations {
    async fn handle(&self, _: ServiceRequest) -> Response {
        Response::new(Body::empty())
    }
}
struct Fixture {
    registry: Arc<ServiceRegistry>,
    organizations: Arc<Organizations>,
    state: IamStsState,
}
impl Fixture {
    fn new() -> Self {
        let registry = Arc::new(ServiceRegistry::new());
        let organizations = Arc::new(Organizations::default());
        let store = Arc::new(IamStore::new());
        for account in [MANAGEMENT, MEMBER, OUTSIDE] {
            seed_bootstrap_user(
                &store,
                account,
                BootstrapCredentials {
                    access_key_id: format!("user-{account}"),
                    secret_access_key: "synthetic-user".into(),
                },
            );
        }
        store
            .provision_root(AccountRoot {
                account: MEMBER.into(),
                access_key_id: format!("root-{MEMBER}"),
                secret_access_key: "synthetic-root".into(),
            })
            .unwrap();
        iam::seed_aws_managed_policies(&store);
        let state = IamStsState::with_registry(
            store,
            Arc::new(SessionStore::new()),
            EnforcementMode::Strict,
            &registry,
        );
        registry.register_native_with_organizations_api(
            ServiceName::new("organizations"),
            ServiceMetadata::new(AwsProtocol::Json11, None),
            organizations.clone(),
            organizations.clone(),
        );
        organizations.levels(MANAGEMENT, None);
        organizations.levels(MEMBER, Some(vec![vec![FULL], vec![FULL], vec![FULL]]));
        Self {
            registry,
            organizations,
            state,
        }
    }
    fn request(&self, account: &str, root: bool) -> AuthorizationRequest {
        AuthorizationRequest {
            request_identity: RequestIdentity {
                account_id: account.into(),
                access_key_id: Some(format!("{}-{account}", if root { "root" } else { "user" })),
                arn: Some("spoofed".into()),
            },
            delegated_identity: None,
            source_service: "s3".into(),
            action: "s3:GetObject".into(),
            resource: "arn:aws:s3:::contract/Key".into(),
            context: BTreeMap::new(),
        }
    }
    fn role(&self, account: &str) -> String {
        let trust = json!({"Statement":{"Effect":"Allow","Action":["sts:AssumeRole","sts:TagSession","sts:SetSourceIdentity"],"Principal":{"AWS":format!("arn:aws:iam::{MEMBER}:root"),"Service":"lambda.amazonaws.com"}}}).to_string();
        iam::create_role(
            &self.state.store,
            account,
            &QueryRequest::parse(
                format!(
                    "RoleName=worker&AssumeRolePolicyDocument={}",
                    crate::model::urlencode_doc(&trust)
                )
                .as_bytes(),
            ),
        )
        .unwrap();
        self.state.store.update_role(account, "worker", |role| {
            role.inline_policies.insert("all".into(), FULL.into());
        });
        format!("arn:aws:iam::{account}:role/worker")
    }
}

#[test]
fn scp_hierarchy_union_intersection_denies_and_freshness() {
    let fixture = Fixture::new();
    let request = fixture.request(MEMBER, false);
    assert!(fixture.state.authorize(request.clone()).is_ok());
    let read = r#"{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::contract/Key"}}"#;
    let unrelated = r#"{"Statement":{"Effect":"Allow","Action":"s3:PutObject","Resource":"*"}}"#;
    fixture.organizations.levels(
        MEMBER,
        Some(vec![vec![FULL], vec![unrelated, read], vec![read]]),
    );
    assert!(
        fixture.state.authorize(request.clone()).is_ok(),
        "documents at one level form a union"
    );
    fixture
        .organizations
        .levels(MEMBER, Some(vec![vec![FULL], vec![unrelated], vec![read]]));
    assert!(
        fixture.state.authorize(request.clone()).is_err(),
        "a missing parent Allow must restrict account Allow"
    );
    fixture
        .organizations
        .levels(MEMBER, Some(vec![vec![FULL], vec![FULL, DENY], vec![FULL]]));
    assert!(fixture.state.authorize(request.clone()).is_err());
    fixture
        .organizations
        .levels(MEMBER, Some(vec![vec![FULL], vec![], vec![FULL]]));
    assert!(fixture.state.authorize(request.clone()).is_err());
    fixture.organizations.levels(MEMBER, None);
    assert!(
        fixture.state.authorize(request).is_ok(),
        "disabling restrictions affects the next request"
    );
}

#[test]
fn scps_never_grant_and_direct_resource_policies_cannot_bypass_them() {
    let fixture = Fixture::new();
    fixture
        .state
        .store
        .update_user(MEMBER, "locallycloud-bootstrap", |user| {
            user.inline_policies.clear()
        });
    let request = fixture.request(MEMBER, false);
    assert!(
        fixture.state.authorize(request.clone()).is_err(),
        "FullAWSAccess is not an identity grant"
    );
    let grant=json!({"Statement":{"Effect":"Allow","Principal":{"AWS":format!("arn:aws:iam::{MEMBER}:user/locallycloud-bootstrap")},"Action":"s3:GetObject","Resource":"*"}}).to_string();
    assert!(fixture
        .state
        .authorize_resource_policy(request.clone(), Some(&grant), MEMBER)
        .is_ok());
    fixture
        .organizations
        .levels(MEMBER, Some(vec![vec![FULL], vec![FULL, DENY], vec![FULL]]));
    assert!(fixture
        .state
        .authorize_resource_policy(request, Some(&grant), MEMBER)
        .is_err());
    let foreign=json!({"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}}).to_string();
    assert!(
        fixture
            .state
            .authorize_resource_policy(fixture.request(OUTSIDE, false), Some(&foreign), MEMBER)
            .is_ok(),
        "owner SCPs do not restrict external principals"
    );
}

#[test]
fn member_root_is_restricted_and_verified_management_account_is_exempt() {
    let fixture = Fixture::new();
    assert!(fixture
        .state
        .is_account_root(&fixture.request(MEMBER, true).request_identity)
        .unwrap());
    assert!(fixture
        .state
        .authorize(fixture.request(MEMBER, true))
        .is_ok());
    fixture
        .organizations
        .levels(MEMBER, Some(vec![vec![FULL, DENY]]));
    assert!(fixture
        .state
        .authorize(fixture.request(MEMBER, true))
        .is_err());
    fixture
        .state
        .store
        .provision_root(AccountRoot {
            account: MANAGEMENT.into(),
            access_key_id: format!("root-{MANAGEMENT}"),
            secret_access_key: "synthetic-root".into(),
        })
        .unwrap();
    assert!(fixture
        .state
        .authorize(fixture.request(MANAGEMENT, true))
        .is_ok());
    assert!(fixture
        .state
        .authorize(fixture.request(MANAGEMENT, false))
        .is_ok());
    let mut request = fixture.request(MEMBER, false);
    request
        .context
        .insert("aws:PrincipalOrgID".into(), vec!["forged".into()]);
    request.context.insert(
        "aws:PrincipalArn".into(),
        vec![format!("arn:aws:iam::{MANAGEMENT}:root")],
    );
    assert!(fixture.state.authorize(request).is_err());
}

#[test]
fn organization_context_is_attested_and_read_with_policies_in_one_snapshot() {
    let fixture = Fixture::new();
    let conditional=json!({"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":ORGANIZATION}}}}).to_string();
    fixture
        .organizations
        .levels(MEMBER, Some(vec![vec![&conditional]]));
    let mut request = fixture.request(MEMBER, false);
    request
        .context
        .insert("aws:PrincipalOrgID".into(), vec!["forged".into()]);
    assert!(fixture.state.authorize(request.clone()).is_ok());
    assert_eq!(fixture.organizations.reads.load(Ordering::SeqCst), 1);
    let foreign_grant=json!({"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":ORGANIZATION}}}}).to_string();
    assert!(fixture
        .state
        .authorize_resource_policy(request.clone(), Some(&foreign_grant), OUTSIDE)
        .is_ok());
    fixture.organizations.scopes.write().unwrap().remove(MEMBER);
    assert!(
        fixture
            .state
            .authorize_resource_policy(request, Some(&foreign_grant), OUTSIDE)
            .is_err(),
        "leaving cannot retain a stale OrgID grant"
    );
}

#[test]
fn delegated_execution_and_assume_role_apply_source_principal_scps() {
    let fixture = Fixture::new();
    let role = fixture.role(MEMBER);
    let mut delegated = fixture.request(MEMBER, false);
    delegated.request_identity.access_key_id = None;
    delegated.delegated_identity = Some(CallerIdentity::AssumedRole {
        role_arn: role.clone(),
        session_name: "service-session".into(),
    });
    let execution = ServiceRoleAuthorizationRequest {
        execution_region: Some("us-east-1".into()),
        caller: fixture.request(MEMBER, false).request_identity,
        delegated_caller: None,
        caller_context: BTreeMap::new(),
        source_arn: None,
        role_arn: role,
        service_principal: "lambda.amazonaws.com".into(),
        action: "s3:GetObject".into(),
        resource: "arn:aws:s3:::contract/Key".into(),
    };
    assert!(fixture.state.authorize(delegated.clone()).is_ok());
    assert!(fixture
        .state
        .authorize_service_role_execution(execution.clone())
        .is_ok());
    let target = fixture.role(OUTSIDE);
    let query = QueryRequest::parse(
        format!("RoleArn={target}&RoleSessionName=contract-session").as_bytes(),
    );
    let mut request = ServiceRequest {
        method: http::Method::POST,
        uri: "/".parse().unwrap(),
        headers: http::HeaderMap::new(),
        body: bytes::Bytes::new(),
        region: "us-east-1".into(),
        account_id: MEMBER.into(),
        request_id: "scp-contract".into(),
    };
    request.headers.insert(
        http::header::AUTHORIZATION,
        format!("AWS4-HMAC-SHA256 Credential=root-{MEMBER}/20261209/us-east-1/sts/aws4_request")
            .parse()
            .unwrap(),
    );
    assert!(fixture
        .state
        .authorize_assume_role(&request, &query)
        .is_ok());
    fixture
        .organizations
        .levels(MEMBER, Some(vec![vec![FULL, DENY]]));
    assert!(fixture.state.authorize(delegated).is_err());
    assert!(fixture
        .state
        .authorize_service_role_execution(execution)
        .is_err());
    assert!(fixture
        .state
        .authorize_assume_role(&request, &query)
        .is_err());
    assert!(
        fixture
            .state
            .enforce(&request, "sts", "GetCallerIdentity", "*")
            .is_ok(),
        "identity introspection remains permission-free"
    );
}

#[test]
fn only_stored_canonical_service_linked_roles_are_exempt() {
    let fixture = Fixture::new();
    fixture
        .organizations
        .levels(MEMBER, Some(vec![vec![FULL, DENY]]));
    let service = crate::service_linked::LinkedService::Athena;
    let role = service.create(&fixture.state.store, MEMBER, None).unwrap();
    let original_trust = role.assume_role_policy_document.clone();
    fixture
        .state
        .store
        .update_role(MEMBER, &role.role_name, |role| {
            role.inline_policies.insert("all".into(), FULL.into());
        });
    assert!(fixture
        .state
        .enforcement
        .check_role(MEMBER, &role.arn, "s3:GetObject", "*")
        .is_ok());
    fixture.state.store.update_role(MEMBER, &role.role_name, |role| {
        role.assume_role_policy_document = json!({"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":service.principal(),"AWS":format!("arn:aws:iam::{MEMBER}:root")}}}).to_string();
    });
    assert!(
        fixture
            .state
            .enforcement
            .check_role(MEMBER, &role.arn, "s3:GetObject", "*")
            .is_err(),
        "extra caller trust cannot acquire a service-linked exemption"
    );
    fixture
        .state
        .store
        .update_role(MEMBER, &role.role_name, |role| {
            role.assume_role_policy_document = original_trust.clone();
            role.path = "/forged/".into();
        });
    assert!(
        fixture
            .state
            .enforcement
            .check_role(MEMBER, &role.arn, "s3:GetObject", "*")
            .is_err(),
        "an ARN alone does not attest a linked role"
    );
}

#[test]
fn registered_capability_loss_and_malformed_snapshots_fail_closed() {
    let fixture = Fixture::new();
    fixture.organizations.levels(MEMBER, Some(vec![]));
    assert!(fixture
        .state
        .authorize(fixture.request(MEMBER, false))
        .is_err());
    fixture
        .organizations
        .levels(MEMBER, Some(vec![vec!["not JSON"]]));
    assert!(fixture
        .state
        .authorize(fixture.request(MEMBER, false))
        .is_err());
    fixture.registry.register_native(
        ServiceName::new("organizations"),
        ServiceMetadata::new(AwsProtocol::Json11, None),
        fixture.organizations.clone(),
    );
    assert!(fixture
        .state
        .authorize(fixture.request(MEMBER, false))
        .is_err());
}

#[test]
fn reserved_role_creation_checks_the_normalized_path() {
    let fixture = Fixture::new();
    let mut request = ServiceRequest {
        method: http::Method::POST,
        uri: "/".parse().unwrap(),
        headers: http::HeaderMap::new(),
        body: bytes::Bytes::new(),
        region: "us-east-1".into(),
        account_id: MEMBER.into(),
        request_id: "reserved-role".into(),
    };
    request.headers.insert(
        http::header::AUTHORIZATION,
        format!("AWS4-HMAC-SHA256 Credential=root-{MEMBER}/20261209/us-east-1/iam/aws4_request")
            .parse()
            .unwrap(),
    );
    let trust=json!({"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"athena.amazonaws.com","AWS":format!("arn:aws:iam::{MEMBER}:root")}}}).to_string();
    for path in [
        "/aws-service-role/athena.amazonaws.com/",
        "//aws-service-role/athena.amazonaws.com//",
        "aws-service-role/athena.amazonaws.com",
    ] {
        let query = QueryRequest::parse(
            format!(
                "RoleName=AWSServiceRoleForAmazonAthena&Path={path}&AssumeRolePolicyDocument={}",
                crate::model::urlencode_doc(&trust)
            )
            .as_bytes(),
        );
        assert!(
            fixture
                .state
                .authorize_iam(&request, "CreateRole", &query)
                .is_err(),
            "{path}"
        );
        assert!(
            iam::create_role(&fixture.state.store, MEMBER, &query).is_err(),
            "the domain helper also protects {path}"
        );
        assert!(fixture
            .state
            .store
            .get_role(MEMBER, "AWSServiceRoleForAmazonAthena")
            .is_none());
    }
    let ordinary = QueryRequest::parse(
        format!(
            "RoleName=ordinary&Path=/application/&AssumeRolePolicyDocument={}",
            crate::model::urlencode_doc(&trust)
        )
        .as_bytes(),
    );
    assert!(fixture
        .state
        .authorize_iam(&request, "CreateRole", &ordinary)
        .is_ok());
}

#[test]
fn delegated_region_guard_uses_only_explicit_downstream_region() {
    let fixture = Fixture::new();
    let role = fixture.role(MEMBER);
    let guard = json!({"Statement":{"Effect":"Deny","Action":"s3:GetObject","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":"us-east-1"}}}}).to_string();
    fixture
        .organizations
        .levels(MEMBER, Some(vec![vec![FULL, &guard]]));
    let mut request = ServiceRoleAuthorizationRequest {
        execution_region: Some("us-east-1".into()),
        caller: fixture.request(MEMBER, false).request_identity,
        delegated_caller: None,
        caller_context: BTreeMap::from([
            ("aws:requestedregion".into(), vec!["us-west-2".into()]),
            (
                "aws:principalarn".into(),
                vec![format!("arn:aws:iam::{MANAGEMENT}:root")],
            ),
        ]),
        source_arn: None,
        role_arn: role,
        service_principal: "lambda.amazonaws.com".into(),
        action: "s3:GetObject".into(),
        resource: "arn:aws:s3:::regionless-target/Key".into(),
    };
    assert!(fixture
        .state
        .authorize_service_role(request.clone())
        .is_ok());
    assert!(fixture
        .state
        .authorize_service_role_execution(request.clone())
        .is_ok());
    request
        .caller_context
        .insert("aws:requestedregion".into(), vec!["us-east-1".into()]);
    request.execution_region = Some("us-west-2".into());
    assert!(fixture
        .state
        .authorize_service_role(request.clone())
        .is_err());
    assert!(fixture
        .state
        .authorize_service_role_execution(request.clone())
        .is_err());
    for region in [None, Some(String::new()), Some("us east 1".into())] {
        request.execution_region = region;
        assert!(fixture
            .state
            .authorize_service_role(request.clone())
            .is_err());
        assert!(fixture
            .state
            .authorize_service_role_execution(request.clone())
            .is_err());
    }
}
