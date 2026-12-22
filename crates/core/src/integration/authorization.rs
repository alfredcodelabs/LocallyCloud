//! Typed authorization capability shared by native services.

use std::collections::BTreeMap;

use http::{HeaderMap, Method, Uri};

use super::identity::CallerIdentity;
use super::RequestIdentity;

pub const AUTHORIZATION_EVALUATOR_VERSION: u16 = 2;

/// Secret material is returned only to Core's request verifier, never to a service handler.
#[derive(Clone)]
pub struct SigningCredentials {
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

/// Internal signing request. The signer returns a URL, never the underlying secret key.
pub struct S3PutPresignRequest {
    pub account: String,
    pub access_key: String,
    pub endpoint: String,
    pub path: String,
    pub region: String,
    pub expires: u32,
}

/// Short-lived credentials issued to a service for an existing execution role.
#[derive(Clone)]
pub struct ServiceRoleCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    /// RFC 3339 expiration issued by STS for these exact credentials.
    pub expiration: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    pub request_identity: RequestIdentity,
    pub delegated_identity: Option<CallerIdentity>,
    pub source_service: String,
    pub action: String,
    pub resource: String,
    pub context: BTreeMap<String, Vec<String>>,
}

/// Public principal identifiers resolved from authenticated IAM/STS state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerMetadata {
    pub account_id: String,
    pub arn: String,
    pub user_id: String,
}

/// The result of evaluating one resource policy without an identity-policy union.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourcePolicyDecision {
    Allow,
    ExplicitDeny,
    ImplicitDeny,
}

/// Verified request properties for anonymous-only resource-policy evaluation.
/// This request deliberately carries no credentials or delegated identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePolicyEvaluationRequest {
    pub action: String,
    pub resource: String,
    pub context: BTreeMap<String, Vec<String>>,
}

/// A scoped IAM instance profile and the role it currently contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ec2InstanceProfile {
    pub arn: String,
    pub id: String,
    pub role_arn: String,
    pub role_name: String,
    pub role_id: String,
}

/// Authorization for a service to use one IAM role for one concrete operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRoleAuthorizationRequest {
    /// Region of the downstream AWS request, supplied by the native adapter.
    /// None is reserved for trust-only checks without a downstream request.
    /// Never inherit the operator's region from caller_context.
    pub execution_region: Option<String>,
    /// Only Core-attested delegation may identify an operator without signing credentials.
    pub delegated_caller: Option<CallerIdentity>,
    /// Verified operator context used for PassRole, never inherited by service execution.
    pub caller_context: BTreeMap<String, Vec<String>>,
    /// Originating service resource, supplied by native adapters, never external headers.
    /// None when AWS does not supply SourceArn/SourceAccount (Lambda execution roles).
    pub source_arn: Option<String>,
    pub caller: RequestIdentity,
    pub role_arn: String,
    pub service_principal: String,
    pub action: String,
    pub resource: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizationError {
    #[error("authorization evaluator is unavailable")]
    Unavailable,
    #[error("authorization request is invalid")]
    InvalidRequest,
    #[error("request is not authorized")]
    Denied,
    #[error("authorization evaluation failed")]
    Internal,
}

/// The policy that decided an IAM denial, named as AWS access-denied messages name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialReason {
    NoIdentityAllow,
    IdentityExplicitDeny,
    NoBoundaryAllow,
    BoundaryExplicitDeny,
    NoSessionAllow,
    SessionExplicitDeny,
    NoResourceAllow,
    ResourceExplicitDeny,
}

const ANY_RESOURCE: &str = "*";

/// An authenticated, same-account denial that AWS explains to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub principal_arn: String,
    pub action: String,
    pub resource: String,
    pub reason: DenialReason,
}

impl Denial {
    /// The IAM access-denied message most services return.
    pub fn message(&self) -> String {
        self.render(|resource| format!(" on resource: {resource}"))
    }

    /// Amazon S3 quotes the resource in its access-denied message.
    pub fn s3_message(&self) -> String {
        self.render(|resource| format!(" on resource: \"{resource}\""))
    }

    /// AWS names the resource only when the action targets one.
    fn render(&self, on_resource: impl Fn(&str) -> String) -> String {
        let resource = match self.resource.as_str() {
            ANY_RESOURCE => String::new(),
            resource => on_resource(resource),
        };
        format!(
            "User: {} is not authorized to perform: {}{resource} {}",
            self.principal_arn,
            self.action,
            self.clause()
        )
    }

    fn clause(&self) -> String {
        let implicit =
            |policy: &str| format!("because no {policy} allows the {} action", self.action);
        let explicit = |policy: &str| format!("with an explicit deny in {policy}");
        match self.reason {
            DenialReason::NoIdentityAllow => implicit("identity-based policy"),
            DenialReason::IdentityExplicitDeny => explicit("an identity-based policy"),
            DenialReason::NoBoundaryAllow => implicit("permissions boundary"),
            DenialReason::BoundaryExplicitDeny => explicit("a permissions boundary"),
            DenialReason::NoSessionAllow => implicit("session policy"),
            DenialReason::SessionExplicitDeny => explicit("a session policy"),
            DenialReason::NoResourceAllow => implicit("resource-based policy"),
            DenialReason::ResourceExplicitDeny => explicit("a resource-based policy"),
        }
    }
}

/// An authorization failure, with the AWS explanation when the caller may receive one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub error: AuthorizationError,
    pub denial: Option<Box<Denial>>,
}

impl From<AuthorizationError> for Refusal {
    fn from(error: AuthorizationError) -> Self {
        Self {
            error,
            denial: None,
        }
    }
}

impl Refusal {
    /// The AWS access-denied message, or the service's generic text when unexplained.
    pub fn message_or(&self, unexplained: &str) -> String {
        self.denial
            .as_ref()
            .map_or_else(|| unexplained.into(), |denial| denial.message())
    }

    pub fn denied(denial: Denial) -> Self {
        Self {
            error: AuthorizationError::Denied,
            denial: Some(Box::new(denial)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResourcePolicyError {
    #[error("malformed resource policy: {0}")]
    Malformed(String),
    #[error("unsupported resource policy: {0}")]
    Unsupported(String),
}

/// Classify a rejected request without returning any signing material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialFailure {
    UnknownAccessKey,
    InvalidToken,
}

pub trait AuthorizationEvaluator: Send + Sync {
    /// Provision only a supported service's linked role after evaluating the
    /// original caller's IAM permission. May perform blocking state I/O.
    fn ensure_service_linked_role(
        &self,
        _caller: AuthorizationRequest,
        _service_principal: &str,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Unavailable)
    }

    /// Trusted in-process lookup only; it never bypasses caller authorization to create a role.
    fn service_linked_role_exists(
        &self,
        _account: &str,
        _service_principal: &str,
    ) -> Result<bool, AuthorizationError> {
        Err(AuthorizationError::Unavailable)
    }

    /// Filter access through this endpoint document alone, independent of identity grants.
    fn evaluate_endpoint_policy(
        &self,
        _request: ResourcePolicyEvaluationRequest,
        _identity: Option<RequestIdentity>,
        _document: &str,
    ) -> Result<ResourcePolicyDecision, AuthorizationError> {
        Err(AuthorizationError::Denied)
    }

    fn presign_s3_put(&self, _request: S3PutPresignRequest) -> Result<String, AuthorizationError> {
        Err(AuthorizationError::Unavailable)
    }
    fn version(&self) -> u16 {
        AUTHORIZATION_EVALUATOR_VERSION
    }

    /// Require cryptographic verification at the external ingress. Implementations can
    /// enable this only after their signing credentials have been initialized.
    fn strict_sigv4_required(&self) -> bool {
        false
    }

    fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError>;

    /// `authorize`, explaining an IAM denial the way AWS reports it to the caller.
    fn authorize_explained(&self, request: AuthorizationRequest) -> Result<(), Refusal> {
        self.authorize(request).map_err(Refusal::from)
    }

    fn validate_resource_policy(&self, _document: &str) -> Result<(), ResourcePolicyError> {
        Err(ResourcePolicyError::Unsupported(
            "resource policies unavailable".into(),
        ))
    }

    fn validate_oam_sink_policy(&self, _document: &str) -> Result<(), ResourcePolicyError> {
        Err(ResourcePolicyError::Unsupported(
            "OAM sink policies unavailable".into(),
        ))
    }

    /// Parse SCP syntax with the same engine that will enforce the document.
    /// Organizations calls this before committing policy content.
    fn validate_service_control_policy(&self, _document: &str) -> Result<(), ResourcePolicyError> {
        Err(ResourcePolicyError::Unsupported(
            "service control policies unavailable".into(),
        ))
    }

    /// Evaluate only this document for an anonymous caller, regardless of SigV4.
    /// Context must come from verified native-service metadata. Identity policies,
    /// boundaries and session policies never participate in this decision.
    fn evaluate_anonymous_resource_policy(
        &self,
        _request: ResourcePolicyEvaluationRequest,
        _document: &str,
    ) -> Result<ResourcePolicyDecision, ResourcePolicyError> {
        Err(ResourcePolicyError::Unsupported(
            "anonymous resource policy evaluation unavailable".into(),
        ))
    }

    /// Compose identity and resource policies for a resource's owning account.
    /// Delegated identities must originate from Core's attested internal dispatch.
    fn authorize_resource_policy(
        &self,
        _request: AuthorizationRequest,
        _document: Option<&str>,
        _owner_account: &str,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Denied)
    }

    /// `authorize_resource_policy`, explaining a same-account denial as AWS does.
    /// Cross-account denials carry no explanation.
    fn authorize_resource_policy_explained(
        &self,
        request: AuthorizationRequest,
        document: Option<&str>,
        owner_account: &str,
    ) -> Result<(), Refusal> {
        self.authorize_resource_policy(request, document, owner_account)
            .map_err(Refusal::from)
    }

    /// Check caller PassRole, role trust, and the role's action/resource policy.
    /// The default denies so evaluators cannot silently grant a role.
    fn authorize_service_role(
        &self,
        _request: ServiceRoleAuthorizationRequest,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Denied)
    }

    /// Check caller PassRole and service trust when assigning a role, before a target exists.
    fn authorize_service_role_assignment(
        &self,
        _request: ServiceRoleAuthorizationRequest,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Denied)
    }

    /// Recheck runtime role existence and service trust when the target service composes
    /// identity permissions with its own resource policy. This grants no action permission.
    fn authorize_service_role_trust(
        &self,
        _request: ServiceRoleAuthorizationRequest,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Denied)
    }

    /// Recheck a stored service role during execution without requiring the operator to PassRole again.
    /// Implementations must verify role existence, trust and action permissions.
    fn authorize_service_role_execution(
        &self,
        _request: ServiceRoleAuthorizationRequest,
    ) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Denied)
    }

    /// Read the profile and its role from the same IAM account. The caller must
    /// separately authorize passing the role before attaching the profile.
    fn resolve_ec2_instance_profile(
        &self,
        _account: &str,
        _name_or_arn: &str,
    ) -> Result<Ec2InstanceProfile, AuthorizationError> {
        Err(AuthorizationError::Unavailable)
    }

    /// Issue a session for an already-authorized attachment on a live native EC2 guest.
    fn issue_ec2_instance_profile_credentials(
        &self,
        _account: &str,
        _region: &str,
        _instance_id: &str,
        _boot_id: &str,
        _profile: &Ec2InstanceProfile,
    ) -> Result<ServiceRoleCredentials, AuthorizationError> {
        Err(AuthorizationError::Denied)
    }

    /// Check server-issued EC2 boot provenance after authenticating the wire request.
    fn ec2_session_matches_boot(&self, _caller: &RequestIdentity, _boot_id: &str) -> bool {
        false
    }

    /// Issue credentials bound to a role trusted by the named service.
    fn issue_service_role_credentials(
        &self,
        _account: &str,
        _role_arn: &str,
        _service_principal: &str,
    ) -> Result<ServiceRoleCredentials, AuthorizationError> {
        Err(AuthorizationError::Denied)
    }

    /// Resolve a unique credential account from trusted state. This is a verifier
    /// lookup hint, not authenticated identity until the original signature passes.
    fn credential_account(
        &self,
        _access_key_id: &str,
    ) -> Result<Option<String>, AuthorizationError> {
        Ok(None)
    }

    fn credential_failure(
        &self,
        _access_key: &str,
        _session_token: Option<&str>,
    ) -> Option<CredentialFailure> {
        None
    }

    /// Verify a request using an active, account-scoped key without exposing secret material.
    #[allow(clippy::too_many_arguments)]
    fn verify_sigv4(
        &self,
        _account: &str,
        _method: &Method,
        _uri: &Uri,
        _headers: &HeaderMap,
        _body: &[u8],
        _region: &str,
        _service: &str,
    ) -> bool {
        false
    }

    /// Resolve an identity from credentials held by IAM/STS. Implementations must not
    /// trust `request_identity.arn`, which can originate from request metadata.
    fn resolve_caller_arn(
        &self,
        _request_identity: &RequestIdentity,
    ) -> Result<Option<String>, AuthorizationError> {
        Ok(None)
    }

    /// Read public principal identifiers; this lookup does not authenticate a request.
    fn resolve_caller_metadata(
        &self,
        _identity: &RequestIdentity,
    ) -> Result<Option<CallerMetadata>, AuthorizationError> {
        Ok(None)
    }

    /// Look up the immutable IAM identity behind an exact user or role ARN.
    /// This is an identity lookup, independent of caller authentication.
    fn iam_principal_id(&self, _arn: &str) -> Option<String> {
        None
    }

    /// Identify an account root from credential provenance, never a supplied ARN.
    /// Legacy sessions without an authenticated root issuer must return false.
    fn is_account_root(
        &self,
        _request_identity: &RequestIdentity,
    ) -> Result<bool, AuthorizationError> {
        Ok(false)
    }

    /// Explain a denial decided by a service-owned resource policy, such as a KMS key
    /// policy. Delegated and cross-account callers receive no explanation.
    fn explain_resource_policy_denial(&self, _request: &AuthorizationRequest) -> Option<Denial> {
        None
    }

    /// Key-policy direct grants cannot override explicit IAM Deny, boundaries or session limits.
    /// Unknown evaluators fail closed.
    fn identity_policy_denies(&self, _request: AuthorizationRequest) -> bool {
        true
    }

    /// Evaluate genuine identity permission independently of permissive service enforcement.
    /// A KMS account-principal grant can delegate only when this returns true.
    fn identity_policy_allows(&self, _request: AuthorizationRequest) -> bool {
        false
    }
}

/// Recover an operator or execution role only from Core-attested request scope.
/// Internal operators must match their original signing credentials; delegated roles
/// carry their own typed principal and never inherit the operator's credentials.
pub fn verified_caller(
    evaluator: &dyn AuthorizationEvaluator,
    request: &crate::handler::ServiceRequest,
) -> Result<(RequestIdentity, Option<CallerIdentity>), AuthorizationError> {
    let internal = request
        .headers
        .get("x-locallycloud-verified-internal-scope")
        .is_some_and(|v| v == "1");
    let external = request
        .headers
        .get("x-locallycloud-verified-external-sigv4")
        .is_some_and(|v| v == "1");
    if internal == external {
        return Err(AuthorizationError::Denied);
    }
    let access_key_id = request
        .headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(RequestIdentity::access_key_from_authorization)
        .or_else(|| super::sigv4::query_access_key(&request.uri));
    let delegated_identity = super::identity::trusted_role(request);
    let request_identity = RequestIdentity {
        account_id: request.account_id.clone(),
        access_key_id: if delegated_identity.is_some() {
            None
        } else {
            access_key_id
        },
        arn: None,
    };
    if delegated_identity.is_none() {
        if request_identity.access_key_id.is_none() {
            return Err(AuthorizationError::Denied);
        }
        if internal {
            let principal = request
                .headers
                .get(super::identity::PRINCIPAL_HEADER)
                .and_then(|value| value.to_str().ok())
                .ok_or(AuthorizationError::Denied)?;
            if evaluator.resolve_caller_arn(&request_identity)?.as_deref() != Some(principal) {
                return Err(AuthorizationError::Denied);
            }
        }
    }
    Ok((request_identity, delegated_identity))
}

/// Require a signed external request instead of a service-delegated identity.
pub fn verified_external_caller(
    evaluator: &dyn AuthorizationEvaluator,
    request: &crate::handler::ServiceRequest,
) -> Result<RequestIdentity, AuthorizationError> {
    if request
        .headers
        .get("x-locallycloud-verified-external-sigv4")
        .is_none_or(|value| value != "1")
    {
        return Err(AuthorizationError::Denied);
    }
    let (caller, delegated) = verified_caller(evaluator, request)?;
    if delegated.is_some() {
        return Err(AuthorizationError::Denied);
    }
    Ok(caller)
}

/// Authenticate an explicit IAM-protected execute-api route using its original wire request.
/// Permissive services call this only on routes requiring IAM, so other routes keep their mode.
pub fn authenticate_request(
    evaluator: &dyn AuthorizationEvaluator,
    request: &crate::handler::ServiceRequest,
    signing_service: &str,
) -> Result<(RequestIdentity, Option<CallerIdentity>), AuthorizationError> {
    if signing_service != "execute-api" {
        return Err(AuthorizationError::InvalidRequest);
    }
    let external = request
        .headers
        .get("x-locallycloud-verified-external-sigv4")
        .is_some_and(|value| value == "1");
    if external {
        let authorization = request
            .headers
            .get(http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        let query_credential = request
            .uri
            .query()
            .and_then(super::extract_x_amz_credential);
        if crate::router::extract_service_from_credential_scope(
            authorization,
            query_credential.as_deref(),
        )
        .as_ref()
        .map(|service| service.as_str())
            != Some(signing_service)
        {
            return Err(AuthorizationError::Denied);
        }
    }
    if external
        || request
            .headers
            .get("x-locallycloud-verified-internal-scope")
            .is_some_and(|value| value == "1")
    {
        return verified_caller(evaluator, request);
    }
    let key = request
        .headers
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(RequestIdentity::access_key_from_authorization)
        .or_else(|| super::sigv4::query_access_key(&request.uri))
        .ok_or(AuthorizationError::Denied)?;
    let account = evaluator
        .credential_account(&key)?
        .ok_or(AuthorizationError::Denied)?;
    if account != request.account_id
        || !evaluator.verify_sigv4(
            &account,
            &request.method,
            &request.uri,
            &request.headers,
            &request.body,
            &request.region,
            signing_service,
        )
    {
        return Err(AuthorizationError::Denied);
    }
    Ok((
        RequestIdentity {
            account_id: account,
            access_key_id: Some(key),
            arn: None,
        },
        None,
    ))
}

/// Shared identity verification for external native management reads. Internal dispatcher
/// scopes are attested by Core; an external header cannot create that attestation.
pub fn authorize_native_read(
    registry: &std::sync::Weak<crate::registry::ServiceRegistry>,
    request: &crate::handler::ServiceRequest,
    service: &str,
    action: &str,
    resource: &str,
) -> Result<(), AuthorizationError> {
    authorize_native_read_explained(registry, request, service, action, resource)
        .map_err(|refusal| refusal.error)
}

/// `authorize_native_read`, explaining an IAM denial the way AWS reports it.
pub fn authorize_native_read_explained(
    registry: &std::sync::Weak<crate::registry::ServiceRegistry>,
    request: &crate::handler::ServiceRequest,
    service: &str,
    action: &str,
    resource: &str,
) -> Result<(), Refusal> {
    // Standalone native handlers can run without IAM; Core rejects a missing registry
    // before external dispatch, so this does not bypass configured ingress enforcement.
    let Some(registry) = registry.upgrade() else {
        return Ok(());
    };
    let Some(evaluator) =
        registry.authorization_evaluator(&crate::registry::ServiceName::new("iam"))
    else {
        return Ok(());
    };
    if !evaluator.strict_sigv4_required() {
        return Ok(());
    }
    let (request_identity, delegated_identity) = verified_caller(evaluator.as_ref(), request)?;
    evaluator.authorize_explained(AuthorizationRequest {
        request_identity,
        delegated_identity,
        source_service: service.into(),
        action: action.into(),
        resource: resource.into(),
        context: super::request_context::verified_request_context(request),
    })
}

#[cfg(test)]
mod caller_tests {
    use super::super::identity::{CallerIdentity, IdentityPropagator, PRINCIPAL_HEADER};
    use super::*;
    use crate::handler::ServiceRequest;

    struct Evaluator;
    impl AuthorizationEvaluator for Evaluator {
        fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
            Ok(())
        }
        fn resolve_caller_arn(
            &self,
            identity: &RequestIdentity,
        ) -> Result<Option<String>, AuthorizationError> {
            Ok((identity.access_key_id.as_deref() == Some("OPERATOR"))
                .then(|| "arn:aws:iam::000000000000:user/operator".into()))
        }
    }
    #[test]
    fn refusals_use_the_aws_message_only_when_explained() {
        let unexplained = Refusal::from(AuthorizationError::Denied);
        assert_eq!(unexplained.message_or("generic"), "generic");
        let explained = Refusal::denied(Denial {
            principal_arn: "arn:aws:iam::000000000000:user/reader".into(),
            action: "kms:ListKeys".into(),
            resource: "*".into(),
            reason: DenialReason::SessionExplicitDeny,
        });
        assert_eq!(
            explained.message_or("generic"),
            "User: arn:aws:iam::000000000000:user/reader is not authorized to perform: kms:ListKeys with an explicit deny in a session policy"
        );
    }

    #[test]
    fn attested_invocation_still_requires_execute_api_signing_scope() {
        let mut request = ServiceRequest {
            method: Method::GET,
            uri: "/api/prod/resource".parse().unwrap(),
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "test".into(),
        };
        request.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            "1".parse().unwrap(),
        );
        for service in ["apigateway", "execute-api"] {
            request.headers.insert(http::header::AUTHORIZATION, format!("AWS4-HMAC-SHA256 Credential=OPERATOR/20261116/us-east-1/{service}/aws4_request").parse().unwrap());
            assert_eq!(
                authenticate_request(&Evaluator, &request, "execute-api").is_ok(),
                service == "execute-api"
            );
        }
        request
            .headers
            .remove("x-locallycloud-verified-external-sigv4");
        assert_eq!(
            authenticate_request(&Evaluator, &request, "execute-api"),
            Err(AuthorizationError::Denied)
        );
    }

    #[test]
    fn anonymous_resource_policy_default_is_unavailable_even_for_an_allowing_evaluator() {
        let result = Evaluator.evaluate_anonymous_resource_policy(
            ResourcePolicyEvaluationRequest {
                action: "execute-api:Invoke".into(),
                resource: "arn:aws:execute-api:us-east-1:000000000000:api/prod/GET/".into(),
                context: BTreeMap::new(),
            },
            r#"{"Statement":{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}}"#,
        );
        assert!(matches!(result, Err(ResourcePolicyError::Unsupported(_))));
    }

    #[test]
    fn caller_requires_one_attestation_and_distinguishes_operators_from_roles() {
        let mut request = ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "test".into(),
        };
        request.headers.insert(
            http::header::AUTHORIZATION,
            "AWS4-HMAC-SHA256 Credential=OPERATOR/20261116/us-east-1/ssm/aws4_request"
                .parse()
                .unwrap(),
        );
        request.headers.insert(
            PRINCIPAL_HEADER,
            "arn:aws:iam::000000000000:user/operator".parse().unwrap(),
        );
        assert_eq!(
            verified_caller(&Evaluator, &request),
            Err(AuthorizationError::Denied)
        );
        request.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            "1".parse().unwrap(),
        );
        assert_eq!(
            verified_caller(&Evaluator, &request)
                .unwrap()
                .0
                .access_key_id
                .as_deref(),
            Some("OPERATOR")
        );
        request.headers.insert(
            "x-locallycloud-verified-internal-scope",
            "1".parse().unwrap(),
        );
        assert_eq!(
            verified_caller(&Evaluator, &request),
            Err(AuthorizationError::Denied)
        );
        request
            .headers
            .remove("x-locallycloud-verified-external-sigv4");
        assert!(verified_caller(&Evaluator, &request).unwrap().1.is_none());
        request.headers.insert(
            PRINCIPAL_HEADER,
            "arn:aws:iam::000000000000:user/other".parse().unwrap(),
        );
        assert_eq!(
            verified_caller(&Evaluator, &request),
            Err(AuthorizationError::Denied)
        );
        let role = CallerIdentity::AssumedRole {
            role_arn: "arn:aws:iam::000000000000:role/operator".into(),
            session_name: "task".into(),
        };
        IdentityPropagator::attach(&mut request.headers, &role);
        let (identity, delegated) = verified_caller(&Evaluator, &request).unwrap();
        assert_eq!(delegated, Some(role));
        assert!(identity.access_key_id.is_none());
        IdentityPropagator::attach(
            &mut request.headers,
            &CallerIdentity::AssumedRole {
                role_arn: "arn:aws:iam::111111111111:role/operator".into(),
                session_name: "task".into(),
            },
        );
        assert_eq!(
            verified_caller(&Evaluator, &request),
            Err(AuthorizationError::Denied)
        );
        IdentityPropagator::attach(
            &mut request.headers,
            &CallerIdentity::ServicePrincipal {
                service: "events".into(),
            },
        );
        assert_eq!(
            verified_caller(&Evaluator, &request),
            Err(AuthorizationError::Denied)
        );
        request
            .headers
            .remove("x-locallycloud-verified-internal-scope");
        request.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            "1".parse().unwrap(),
        );
        IdentityPropagator::attach(
            &mut request.headers,
            &CallerIdentity::AssumedRole {
                role_arn: "arn:aws:iam::000000000000:role/operator".into(),
                session_name: "task".into(),
            },
        );
        let (identity, delegated) = verified_caller(&Evaluator, &request).unwrap();
        assert!(delegated.is_none());
        assert_eq!(identity.access_key_id.as_deref(), Some("OPERATOR"));
        request.headers.remove(http::header::AUTHORIZATION);
        assert_eq!(
            verified_caller(&Evaluator, &request),
            Err(AuthorizationError::Denied)
        );
    }
}
