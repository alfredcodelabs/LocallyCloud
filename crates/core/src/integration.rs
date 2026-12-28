//! Internal dispatch — the single request-handling path.
//!
//! Both external client requests (from the server) and cross-service calls (one emulated
//! service invoking another, or an in-Guest SDK call) flow through
//! [`InternalDispatcher::dispatch`], so they resolve through the same router and registry
//! and honour the target's disposition identically. See Requirement 23 and the
//! `locallycloud-integration` spec.

use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use axum::extract::ws::WebSocketUpgrade;
use axum::response::Response;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Uri};
use tokio::sync::Semaphore;

use crate::audit::{DispatchOutcome, QueryCompletion};
use crate::error_mapping::{AwsError, RenderedError};
use crate::handler::{PrivateApiIngress, ServiceRequest};
use crate::observability::log_routing_decision;
use crate::proxy::{forward_to_legacy, LegacyHealth, ProxyConfig, ProxyError};
use crate::registry::{AwsProtocol, ServiceName, ServiceRegistry};
use crate::router::{
    cognito_public_region, extract_region_from_credential_scope, resolve_with_endpoint,
    ResolutionSource, RouteDisposition, RouteInput,
};

/// Standalone registrations have no fallback backend; this address refuses connections.
const STANDALONE_BACKEND_URL: &str = "http://127.0.0.1:1";
const STANDALONE_UPSTREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

pub mod alb;
pub mod amplify;
pub mod amplifygen3;
pub mod arn;
pub mod authorization;
pub mod correlation;
pub mod delivery;
pub mod dynamodb;
pub mod ecr;
pub mod ecs;
pub mod email;
pub mod guest;
pub mod iam;
pub mod identity;
pub mod kms;
pub mod lambda;
pub mod logs;
pub mod metrics;
pub mod pattern;
pub mod request_context;
pub mod s3;
pub mod secretsmanager;
pub mod sharing;
pub mod sigv4;
mod ssm;

#[derive(Clone, Copy)]
struct DispatchScope<'a> {
    account: &'a str,
    region: &'a str,
    source_arn: Option<&'a str>,
    forward_access: Option<request_context::ForwardAccess>,
}

pub struct InternalDispatcher {
    registry: Weak<ServiceRegistry>,
    // Standalone dispatchers retain their registry. Registry-installed dispatchers omit this
    // owner so ServiceRegistry -> InternalDispatcher -> ServiceRegistry cannot form an Arc cycle.
    _registry_owner: Option<Arc<ServiceRegistry>>,
    endpoint_host: Option<String>,
    proxy_config: ProxyConfig,
    legacy_health: LegacyHealth,
    default_region: String,
    account_id: String,
    meter: Option<Arc<crate::metering::Meter>>,
    kms_blocking_slots: Arc<Semaphore>,
}

/// The authenticated request principal, resolved from the SigV4 credential scope and
/// propagated along the single dispatch path. Consumed by IAM strict-mode enforcement to
/// resolve the caller's policies (Requirement 22.7). Distinct from the cross-service
/// [`identity::CallerIdentity`], which attributes a *delegated* identity to a hop.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestIdentity {
    pub account_id: String,
    /// SigV4 access-key identifier (`AKIA…` long-term, `ASIA…` session), when present.
    pub access_key_id: Option<String>,
    /// Caller ARN when known (e.g. an assumed-role session); `None` for an unscoped caller.
    pub arn: Option<String>,
}

impl RequestIdentity {
    /// Extract the access-key identifier from an `Authorization: AWS4-HMAC-SHA256
    /// Credential=<access-key>/<date>/<region>/<service>/aws4_request` header.
    pub fn access_key_from_authorization(authorization: &str) -> Option<String> {
        authorization
            .split("Credential=")
            .nth(1)?
            .split('/')
            .next()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }
}

impl InternalDispatcher {
    pub fn new(
        registry: Arc<ServiceRegistry>,
        proxy_config: ProxyConfig,
        legacy_health: LegacyHealth,
        default_region: String,
        account_id: String,
    ) -> Self {
        InternalDispatcher {
            registry: Arc::downgrade(&registry),
            _registry_owner: Some(registry),
            endpoint_host: None,
            proxy_config,
            legacy_health,
            default_region,
            account_id,
            meter: None,
            kms_blocking_slots: Arc::new(Semaphore::new(32)),
        }
    }

    /// Construct a dispatcher owned by the registry itself, without creating an Arc cycle.
    pub fn new_shared(
        registry: &Arc<ServiceRegistry>,
        proxy_config: ProxyConfig,
        legacy_health: LegacyHealth,
        default_region: String,
        account_id: String,
    ) -> Self {
        InternalDispatcher {
            registry: Arc::downgrade(registry),
            _registry_owner: None,
            endpoint_host: None,
            proxy_config,
            legacy_health,
            default_region,
            account_id,
            meter: None,
            kms_blocking_slots: Arc::new(Semaphore::new(32)),
        }
    }

    /// Install a dispatcher with the documented defaults when a service is registered
    /// without the server; the server replaces it with the resolved configuration.
    pub fn ensure_standalone(registry: &Arc<ServiceRegistry>) {
        if registry.internal_dispatcher().is_some() {
            return;
        }
        registry.set_internal_dispatcher(Arc::new(Self::new_shared(
            registry,
            ProxyConfig {
                backend_url: STANDALONE_BACKEND_URL.into(),
                upstream_timeout: STANDALONE_UPSTREAM_TIMEOUT,
            },
            LegacyHealth::new(false),
            crate::config::DEFAULT_REGION.into(),
            crate::config::DEFAULT_ACCOUNT_ID.into(),
        )));
    }

    /// Configure the advertised endpoint host used by native wire-protocol addressing.
    pub fn with_endpoint_host(mut self, hostname: String) -> Self {
        self.endpoint_host = Some(hostname.to_ascii_lowercase());
        self
    }

    /// Attach a usage [`Meter`](crate::metering::Meter); every dispatched request to a resolved
    /// service is recorded. Optional so existing call sites and tests are unaffected.
    pub fn with_meter(mut self, meter: Arc<crate::metering::Meter>) -> Self {
        self.meter = Some(meter);
        self
    }

    /// Evaluate one native-service authorization request through IAM/STS.
    pub fn authorize(
        &self,
        request: authorization::AuthorizationRequest,
    ) -> Result<(), authorization::AuthorizationError> {
        self.authorize_explained(request)
            .map_err(|refusal| refusal.error)
    }

    /// `authorize`, explaining an IAM denial the way AWS reports it.
    pub fn authorize_explained(
        &self,
        request: authorization::AuthorizationRequest,
    ) -> Result<(), authorization::Refusal> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(authorization::AuthorizationError::Unavailable)?;
        let evaluator = registry
            .authorization_evaluator(&ServiceName::new("iam"))
            .ok_or(authorization::AuthorizationError::Unavailable)?;
        evaluator.authorize_explained(self.kms_identity_context(request)?)
    }

    /// Validate a service role through the registered IAM capability.
    pub fn authorize_service_role(
        &self,
        request: authorization::ServiceRoleAuthorizationRequest,
    ) -> Result<(), authorization::AuthorizationError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(authorization::AuthorizationError::Unavailable)?;
        let evaluator = registry
            .authorization_evaluator(&ServiceName::new("iam"))
            .ok_or(authorization::AuthorizationError::Unavailable)?;
        evaluator.authorize_service_role(request)
    }

    /// Whether IAM requires authorization at this service boundary.
    pub fn strict_sigv4_required(&self) -> bool {
        self.registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .is_some_and(|evaluator| evaluator.strict_sigv4_required())
    }

    /// Resolve the caller from IAM/STS credentials for downstream resource policies.
    pub fn resolve_caller_arn(
        &self,
        identity: &RequestIdentity,
    ) -> Result<Option<String>, authorization::AuthorizationError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(authorization::AuthorizationError::Unavailable)?;
        let evaluator = registry
            .authorization_evaluator(&ServiceName::new("iam"))
            .ok_or(authorization::AuthorizationError::Unavailable)?;
        evaluator.resolve_caller_arn(identity)
    }

    /// KMS aliases are resource attributes: resolve current authoritative names, never caller context.
    fn kms_identity_context(
        &self,
        mut request: authorization::AuthorizationRequest,
    ) -> Result<authorization::AuthorizationRequest, authorization::AuthorizationError> {
        if !request.action.starts_with("kms:") {
            return Ok(request);
        }
        request
            .context
            .retain(|key, _| !key.eq_ignore_ascii_case("kms:resourcealiases"));
        let parts: Vec<_> = request.resource.splitn(6, ':').collect();
        if !matches!(parts.as_slice(), ["arn", _, "kms", _, _, resource] if resource.starts_with("key/"))
        {
            return Ok(request);
        }
        let aliases = self
            .registry
            .upgrade()
            .and_then(|registry| registry.kms_api(&ServiceName::new("kms")))
            .ok_or(authorization::AuthorizationError::Unavailable)?
            .resource_aliases(&request.resource)
            .map_err(|_| authorization::AuthorizationError::Unavailable)?;
        if !aliases.is_empty() {
            request
                .context
                .insert("kms:resourcealiases".into(), aliases);
        }
        Ok(request)
    }

    pub fn identity_policy_denies(&self, request: authorization::AuthorizationRequest) -> bool {
        let Ok(request) = self.kms_identity_context(request) else {
            return true;
        };
        self.registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .is_none_or(|evaluator| evaluator.identity_policy_denies(request))
    }

    /// Explain a KMS key-policy denial the way AWS reports it, when the caller may see it.
    pub fn explain_resource_policy_denial(
        &self,
        request: authorization::AuthorizationRequest,
    ) -> Option<authorization::Denial> {
        let request = self.kms_identity_context(request).ok()?;
        self.registry
            .upgrade()?
            .authorization_evaluator(&ServiceName::new("iam"))?
            .explain_resource_policy_denial(&request)
    }

    pub fn identity_policy_allows(&self, request: authorization::AuthorizationRequest) -> bool {
        let Ok(request) = self.kms_identity_context(request) else {
            return false;
        };
        self.registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .is_some_and(|evaluator| evaluator.identity_policy_allows(request))
    }

    /// Encrypt sensitive bytes through the registered native KMS capability.
    pub fn kms_encrypt(
        &self,
        request: kms::KmsEncryptRequest,
    ) -> Result<kms::KmsEncryptOutput, kms::KmsInternalError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let api = registry
            .kms_api(&ServiceName::new("kms"))
            .ok_or(kms::KmsInternalError::Unavailable)?;
        api.encrypt(request)
    }

    /// Decrypt sensitive bytes through the registered native KMS capability.
    pub fn kms_decrypt(
        &self,
        request: kms::KmsDecryptRequest,
    ) -> Result<kms::KmsDecryptOutput, kms::KmsInternalError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let api = registry
            .kms_api(&ServiceName::new("kms"))
            .ok_or(kms::KmsInternalError::Unavailable)?;
        api.decrypt(request)
    }

    /// Bound the caller's wait for synchronous KMS work. A timed-out worker may finish later,
    /// but its result is discarded and the caller must never publish prepared state.
    pub async fn kms_encrypt_bounded(
        &self,
        request: kms::KmsEncryptRequest,
        limit: Duration,
    ) -> Result<kms::KmsEncryptOutput, kms::KmsInternalError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let api = registry
            .kms_api(&ServiceName::new("kms"))
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let permit = self
            .kms_blocking_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| kms::KmsInternalError::Unavailable)?;
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            api.encrypt(request)
        });
        match tokio::time::timeout(limit, worker).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) | Err(_) => Err(kms::KmsInternalError::Internal),
        }
    }

    /// Bound data-key generation before an SQS message can be published.
    pub async fn kms_generate_data_key_bounded(
        &self,
        request: kms::KmsGenerateDataKeyRequest,
        limit: Duration,
    ) -> Result<kms::KmsGenerateDataKeyOutput, kms::KmsInternalError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let api = registry
            .kms_api(&ServiceName::new("kms"))
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let permit = self
            .kms_blocking_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| kms::KmsInternalError::Unavailable)?;
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            api.generate_data_key(request)
        });
        match tokio::time::timeout(limit, worker).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) | Err(_) => Err(kms::KmsInternalError::Internal),
        }
    }

    /// Resolve a key selector with the same concurrency and timeout limits as key operations.
    pub async fn kms_validate_key_bounded(
        &self,
        request: kms::KmsValidateKeyRequest,
        limit: Duration,
    ) -> Result<kms::KmsValidateKeyOutput, kms::KmsInternalError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let api = registry
            .kms_api(&ServiceName::new("kms"))
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let permit = self
            .kms_blocking_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| kms::KmsInternalError::Unavailable)?;
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            api.validate_key(request)
        });
        match tokio::time::timeout(limit, worker).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) | Err(_) => Err(kms::KmsInternalError::Internal),
        }
    }

    pub async fn kms_authorize_cached_key_bounded(
        &self,
        request: kms::KmsAuthorizeCachedKeyRequest,
        limit: Duration,
    ) -> Result<(), kms::KmsInternalError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let api = registry
            .kms_api(&ServiceName::new("kms"))
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let permit = self
            .kms_blocking_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| kms::KmsInternalError::Unavailable)?;
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            api.authorize_cached_key(request)
        });
        match tokio::time::timeout(limit, worker).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) | Err(_) => Err(kms::KmsInternalError::Internal),
        }
    }

    /// Create or reuse a table-scoped grant on a bounded KMS worker.
    pub async fn kms_create_replication_grant_bounded(
        &self,
        request: kms::KmsReplicationGrantRequest,
        limit: Duration,
    ) -> Result<String, kms::KmsInternalError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let api = registry
            .kms_api(&ServiceName::new("kms"))
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let permit = self
            .kms_blocking_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| kms::KmsInternalError::Unavailable)?;
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            api.create_replication_grant(request)
        });
        match tokio::time::timeout(limit, worker).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) | Err(_) => Err(kms::KmsInternalError::Internal),
        }
    }

    /// See [`Self::kms_encrypt_bounded`]; late plaintext is dropped by the detached worker.
    pub async fn kms_decrypt_bounded(
        &self,
        request: kms::KmsDecryptRequest,
        limit: Duration,
    ) -> Result<kms::KmsDecryptOutput, kms::KmsInternalError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let api = registry
            .kms_api(&ServiceName::new("kms"))
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let permit = self
            .kms_blocking_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| kms::KmsInternalError::Unavailable)?;
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            api.decrypt(request)
        });
        match tokio::time::timeout(limit, worker).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) | Err(_) => Err(kms::KmsInternalError::Internal),
        }
    }

    /// Resolve an enabled KMS key through the registered native KMS capability.
    pub fn kms_validate_key(
        &self,
        request: kms::KmsValidateKeyRequest,
    ) -> Result<kms::KmsValidateKeyOutput, kms::KmsInternalError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(kms::KmsInternalError::Unavailable)?;
        let api = registry
            .kms_api(&ServiceName::new("kms"))
            .ok_or(kms::KmsInternalError::Unavailable)?;
        api.validate_key(request)
    }

    /// Invoke a function synchronously through the registered native Lambda capability.
    pub async fn lambda_invoke(
        &self,
        request: lambda::LambdaInvokeRequest,
    ) -> Result<lambda::LambdaInvokeOutput, lambda::LambdaInternalError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(lambda::LambdaInternalError::Unavailable)?;
        let api = registry
            .lambda_api(&ServiceName::new("lambda"))
            .ok_or(lambda::LambdaInternalError::Unavailable)?;
        api.invoke(request).await
    }

    /// Resolve, log, and handle one request. Proxied services are forwarded to the legacy
    /// backend; native services are dispatched in-process (placeholder until handlers land);
    /// an unresolved request returns an AWS-shaped 400.
    pub async fn dispatch(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Bytes,
        request_id: &str,
    ) -> Response {
        self.dispatch_in_scope(
            method,
            uri,
            headers,
            body.into(),
            request_id,
            None,
            false,
            None,
            None,
            None,
        )
        .await
    }

    /// Dashboard region selection is an external request, never a trusted account scope.
    pub async fn dispatch_dashboard(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Bytes,
        region: &str,
        service: &str,
    ) -> Response {
        let regional = Self {
            registry: self.registry.clone(),
            _registry_owner: self._registry_owner.clone(),
            endpoint_host: self.endpoint_host.clone(),
            proxy_config: self.proxy_config.clone(),
            legacy_health: self.legacy_health.clone(),
            default_region: region.to_owned(),
            account_id: self.account_id.clone(),
            // Dashboard reads still go through IAM and audit, but are not workload usage.
            meter: None,
            kms_blocking_slots: self.kms_blocking_slots.clone(),
        };
        regional
            .dispatch_in_scope(
                method,
                uri,
                headers,
                body.into(),
                &crate::observability::new_request_id(),
                None,
                false,
                None,
                Some(service),
                None,
            )
            .await
    }

    /// Dispatch an external plain HTTP request with the peer supplied by Core.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_verified_peer(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Bytes,
        request_id: &str,
        peer_ip: IpAddr,
    ) -> Response {
        self.dispatch_verified_connection(method, uri, headers, body, request_id, peer_ip, false)
            .await
    }

    /// Only the socket listener supplies transport security; forwarded headers cannot attest TLS.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_verified_connection(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Bytes,
        request_id: &str,
        peer_ip: IpAddr,
        secure_transport: bool,
    ) -> Response {
        self.dispatch_in_scope(
            method,
            uri,
            headers,
            body.into(),
            request_id,
            None,
            false,
            Some((peer_ip, secure_transport)),
            None,
            None,
        )
        .await
    }

    /// Only the modeled interface endpoint transport supplies this typed context.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_private_api(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Bytes,
        request_id: &str,
        ingress: PrivateApiIngress,
    ) -> Response {
        self.dispatch_in_scope(
            method,
            uri,
            headers,
            body.into(),
            request_id,
            None,
            false,
            None,
            None,
            Some(ingress),
        )
        .await
    }

    /// Dispatch an in-process request with an explicit trusted account and region scope.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_scoped(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Bytes,
        request_id: &str,
        account_id: &str,
        region: &str,
    ) -> Response {
        self.dispatch_scoped_from(
            method, uri, headers, body, request_id, account_id, region, None,
        )
        .await
    }

    /// The optional caller is local usage metadata only. It never changes authorization.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_scoped_from(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Bytes,
        request_id: &str,
        account_id: &str,
        region: &str,
        source_arn: Option<&str>,
    ) -> Response {
        self.dispatch_in_scope(
            method,
            uri,
            headers,
            body.into(),
            request_id,
            Some(DispatchScope {
                account: account_id,
                region,
                source_arn,
                forward_access: None,
            }),
            false,
            None,
            None,
            None,
        )
        .await
    }

    /// Trusted sink dispatch. Suppression is a function argument, never a client header.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_scoped_suppressed(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Bytes,
        request_id: &str,
        account_id: &str,
        region: &str,
    ) -> Response {
        self.dispatch_in_scope(
            method,
            uri,
            headers,
            body.into(),
            request_id,
            Some(DispatchScope {
                account: account_id,
                region,
                source_arn: None,
                forward_access: None,
            }),
            true,
            None,
            None,
            None,
        )
        .await
    }

    /// Whether the front door streams this request's body instead of buffering it: it claims
    /// no SigV4 identity, so no signature covers the body, and it resolves to a native
    /// handler that accepts it unbuffered ([`NativeHandler::streams_request_body`]).
    ///
    /// [`NativeHandler::streams_request_body`]: crate::handler::NativeHandler::streams_request_body
    pub fn streams_body(&self, method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
        let authorization = header_str(headers, "authorization");
        let x_amz_credential = uri.query().and_then(extract_x_amz_credential);
        if claims_sigv4_identity(authorization.as_deref(), x_amz_credential.as_deref()) {
            return false;
        }
        let Some(registry) = self.registry.upgrade() else {
            return false;
        };
        let x_amz_target = header_str(headers, "x-amz-target");
        let host = header_str(headers, "host");
        let input = RouteInput {
            authorization: authorization.as_deref(),
            x_amz_credential: None,
            x_amz_target: x_amz_target.as_deref(),
            host: host.as_deref(),
            path: uri.path(),
            query: uri.query(),
            body: &[],
        };
        resolve_with_endpoint(&registry, &input, self.endpoint_host.as_deref())
            .ok()
            .filter(|decision| {
                matches!(decision.disposition, RouteDisposition::HandledNatively)
                    && crate::router::permits_method(decision, method)
            })
            .and_then(|decision| registry.native_handler(&decision.service_name))
            .is_some_and(|handler| handler.streams_request_body(method, uri, headers))
    }

    /// Dispatch an external request accepted by [`Self::streams_body`]; the handler reads
    /// the body as it arrives. Routing, audit and metering see an empty body.
    pub async fn dispatch_streaming(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: axum::body::Body,
        request_id: &str,
        connection: Option<(IpAddr, bool)>,
    ) -> Response {
        self.dispatch_in_scope(
            method,
            uri,
            headers,
            RequestBody::Streaming(body),
            request_id,
            None,
            false,
            connection,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_in_scope(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: RequestBody,
        request_id: &str,
        scope: Option<DispatchScope<'_>>,
        suppressed: bool,
        peer_ip: Option<(IpAddr, bool)>,
        dashboard_service: Option<&str>,
        private_ingress: Option<PrivateApiIngress>,
    ) -> Response {
        let source = scope.and_then(|scope| scope.source_arn);
        let request = self.dispatch_in_scope_inner(
            method,
            uri,
            headers,
            body,
            request_id,
            scope,
            suppressed,
            peer_ip,
            dashboard_service,
            private_ingress,
        );
        // Nested service dispatches must not embed another full handler future in every caller.
        let response = crate::metering::scoped_usage(source, Box::pin(request)).await;
        if crate::error_mapping::cloudwatch_cbor_request(uri, headers) {
            crate::error_mapping::cloudwatch_cbor_error(response).await
        } else {
            response
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_in_scope_inner(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: RequestBody,
        request_id: &str,
        scope: Option<DispatchScope<'_>>,
        suppressed: bool,
        peer_ip: Option<(IpAddr, bool)>,
        dashboard_service: Option<&str>,
        private_ingress: Option<PrivateApiIngress>,
    ) -> Response {
        let started_at = SystemTime::now();
        let (body, stream) = match body {
            RequestBody::Buffered(body) => (body, None),
            RequestBody::Streaming(stream) => (Bytes::new(), Some(stream)),
        };
        let authorization = header_str(headers, "authorization");
        let x_amz_target = header_str(headers, "x-amz-target");
        let host = header_str(headers, "host");
        let path = uri.path().to_string();
        let x_amz_credential = uri.query().and_then(extract_x_amz_credential);
        let scope_region = private_ingress
            .as_ref()
            .map(|ingress| ingress.endpoint_region.clone())
            .or_else(|| scope.map(|scope| scope.region.to_owned()))
            .unwrap_or_else(|| {
                extract_region_from_credential_scope(
                    authorization.as_deref(),
                    x_amz_credential.as_deref(),
                )
                .or_else(|| cognito_public_region(&path).map(str::to_string))
                .unwrap_or_else(|| self.default_region.clone())
            });
        let scope_account = private_ingress
            .as_ref()
            .map(|ingress| ingress.endpoint_account.clone())
            .or_else(|| scope.map(|scope| scope.account.to_owned()))
            .unwrap_or_else(|| self.account_id.clone());
        let input = RouteInput {
            authorization: authorization.as_deref(),
            x_amz_credential: x_amz_credential.as_deref(),
            x_amz_target: x_amz_target.as_deref(),
            host: host.as_deref(),
            path: &path,
            query: uri.query(),
            body: &body,
        };
        let Some(registry) = self.registry.upgrade() else {
            let err = AwsError::new("InternalFailure", "service registry is unavailable", 500)
                .with_request_id(request_id.to_string());
            return render(err.render(AwsProtocol::RestJson));
        };
        if private_ingress.is_some()
            && registry
                .native_handler(&ServiceName::new("execute-api"))
                .is_none()
        {
            return render(
                AwsError::new("ForbiddenException", "Forbidden", 403).render(AwsProtocol::RestJson),
            );
        }
        // The read allowlist already selected a service. Unsigned instance reads may
        // lack an AWS routing hint or share paths (ECR/API Gateway). Selecting a
        // destination never supplies an IAM scope or skips signature verification.
        let selected = private_ingress
            .as_ref()
            .map(|_| "execute-api")
            .or(dashboard_service)
            .and_then(|service| {
                let service_name = ServiceName::new(service);
                registry.native_handler(&service_name)?;
                Some(crate::router::RoutingDecision {
                    service_name,
                    resolution_source: crate::router::ResolutionSource::DashboardSelection,
                    disposition: RouteDisposition::HandledNatively,
                })
            });
        let public_invoke_region = if scope.is_none()
            && dashboard_service.is_none()
            && private_ingress.is_none()
            && !claims_sigv4_identity(authorization.as_deref(), x_amz_credential.as_deref())
        {
            match registry.native_handler(&ServiceName::new("execute-api")) {
                Some(handler) => {
                    handler
                        .public_invoke_region(&scope_account, host.as_deref().unwrap_or(""), &path)
                        .await
                }
                None => None,
            }
        } else {
            None
        };
        let Some(decision) = selected
            .or_else(|| {
                public_invoke_region
                    .as_ref()
                    .map(|_| crate::router::RoutingDecision {
                        service_name: ServiceName::new("execute-api"),
                        resolution_source: crate::router::ResolutionSource::HostPath,
                        disposition: RouteDisposition::HandledNatively,
                    })
            })
            .or_else(|| {
                resolve_with_endpoint(&registry, &input, self.endpoint_host.as_deref()).ok()
            })
            .filter(|decision| crate::router::permits_method(decision, method))
        else {
            tracing::warn!(request_id, path = %path, "unresolved request");
            let err = AwsError::new(
                "InvalidRequest",
                "could not resolve a target AWS service for the request",
                400,
            )
            .with_request_id(request_id.to_string());
            return render(err.render(AwsProtocol::RestJson));
        };
        let public_invoke =
            decision.service_name.as_str() == "execute-api" && public_invoke_region.is_some();
        let region = public_invoke_region
            .filter(|_| public_invoke)
            .unwrap_or(scope_region);
        log_routing_decision(&decision, request_id);
        let bytes_in = match stream.as_ref() {
            Some(_) => declared_content_length(headers),
            None => body.len() as u64,
        };
        if let Some(meter) = &self.meter {
            meter.record(decision.service_name.as_str(), bytes_in);
        }
        let (default_protocol, ingress) = registry.lookup(&decision.service_name).map_or(
            (AwsProtocol::RestJson, None),
            |entry| {
                let ingress = entry
                    .handler
                    .as_deref()
                    .and_then(|handler| handler.ingress_metadata(method, uri.path()));
                (entry.metadata.protocol, ingress)
            },
        );
        let (protocol, operation) = match ingress {
            Some(metadata) => (
                metadata.protocol,
                metadata.operation.unwrap_or("Unknown").to_owned(),
            ),
            None => (
                default_protocol,
                safe_operation(
                    decision.service_name.as_str(),
                    method,
                    uri,
                    x_amz_target.as_deref(),
                    &body,
                ),
            ),
        };
        let resource = crate::activity::resource_name(decision.service_name.as_str(), &path, &body);
        // This excludes only dashboard reads from diagnostics, never from the audit observer.
        let dashboard_read = headers
            .get("x-locallycloud-dashboard")
            .is_some_and(|v| v == "1")
            && (*method == Method::GET
                || ["List", "Describe", "Get", "Filter"]
                    .iter()
                    .any(|prefix| operation.starts_with(prefix))
                || (decision.service_name.as_str() == "dynamodb"
                    && matches!(operation.as_str(), "Scan" | "Query")));
        let ecr_token_request = decision.service_name.as_str() == "ecr"
            && x_amz_target.as_deref()
                == Some("AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken");
        let evaluator = registry.authorization_evaluator(&ServiceName::new("iam"));
        let strict_sigv4 = evaluator
            .as_ref()
            .is_some_and(|evaluator| evaluator.strict_sigv4_required());
        let strict_external = scope.is_none() && strict_sigv4;
        // Registry tokens are credentials: strict mode verifies the signature against IAM,
        // permissive mode accepts any SigV4 identity, like every other service.
        let verify_ecr_token = ecr_token_request && strict_sigv4;
        let attest_ecr_token = ecr_token_request
            && (strict_sigv4
                || claims_sigv4_identity(authorization.as_deref(), x_amz_credential.as_deref()));
        // Native ECR owns authentication on registry routes, including the challenge
        // before a client sends a token. ECR's AWS API still uses SigV4.
        let native_registry_request = decision.service_name.as_str() == "ecr"
            && decision.resolution_source == ResolutionSource::HostPath
            && decision.disposition == RouteDisposition::HandledNatively;
        let public_request = (private_ingress.is_some()
            || public_invoke
            || native_registry_request
            || unsigned_public_request(
                decision.service_name.as_str(),
                method,
                uri,
                headers,
                host.as_deref(),
            ))
            && !(decision.service_name.as_str() == "execute-api"
                && host
                    .as_deref()
                    .is_some_and(|host| host.to_ascii_lowercase().contains(".execute-api."))
                && execute_api_management_path(uri.path()));
        // Private ingress authenticates the exact Authorization scheme at its mandatory
        // endpoint-policy gate, including in permissive mode. Bearer tokens stay anonymous.
        let ecs_boot_registration = decision.service_name.as_str() == "ecs"
            && x_amz_target.as_deref() == Some(ecs::REGISTER_CONTAINER_INSTANCE_TARGET);
        let verify_external = scope.is_none()
            && private_ingress.is_none()
            && (ecs_boot_registration
                || (strict_external
                    && (!public_request
                        || claims_sigv4_identity(
                            authorization.as_deref(),
                            x_amz_credential.as_deref(),
                        ))));
        let admitted_account = if verify_ecr_token || verify_external {
            let signing_service = match decision.service_name.as_str() {
                "streams.dynamodb" => "dynamodb",
                service => service,
            };
            evaluator.as_deref().and_then(|evaluator| {
                let candidate = match scope {
                    Some(scope) => scope.account.to_owned(),
                    None => credential_account(evaluator, headers, uri)?,
                };
                evaluator
                    .verify_sigv4(
                        &candidate,
                        method,
                        uri,
                        headers,
                        &body,
                        &region,
                        signing_service,
                    )
                    .then_some(candidate)
            })
        } else {
            Some(scope_account.clone())
        };
        let signature_rejected = admitted_account.is_none();
        // Reached only through `streams_body`; this re-check keeps an unverified body from
        // reaching a handler if routing resolved differently with the full request context.
        let stream_rejected = stream.is_some()
            && (verify_external
                || private_ingress.is_some()
                || !matches!(decision.disposition, RouteDisposition::HandledNatively)
                || !registry
                    .native_handler(&decision.service_name)
                    .is_some_and(|handler| handler.streams_request_body(method, uri, headers)));
        // Rejected requests retain the configured/scoped audit account and never reach a handler.
        let account_id = admitted_account.unwrap_or(scope_account);
        let response = if signature_rejected {
            rejected_credentials(
                evaluator.as_deref(),
                decision.service_name.as_str(),
                headers,
                uri,
                request_id,
                protocol,
            )
        } else if stream_rejected {
            render(
                AwsError::new(
                    "InvalidRequest",
                    "the request body cannot be streamed to the resolved service",
                    400,
                )
                .with_request_id(request_id.to_string())
                .render(protocol),
            )
        } else {
            match decision.disposition {
                RouteDisposition::ProxiedToLegacy => {
                    self.legacy_health.activate();
                    if !self.legacy_health.is_healthy() {
                        tracing::warn!(
                            request_id,
                            service = decision.service_name.as_str(),
                            "legacy backend known unhealthy; fast-failing proxied request"
                        );
                        render(
                            ProxyError::Unhealthy
                                .aws_error()
                                .with_request_id(request_id.to_string())
                                .render(protocol),
                        )
                    } else {
                        match forward_to_legacy(method, uri, headers, body, &self.proxy_config)
                            .await
                        {
                            Ok(response) => response,
                            Err(error) => {
                                tracing::warn!(request_id, service = decision.service_name.as_str(), cause = %error,
                                "legacy backend forwarding failed");
                                render(
                                    error
                                        .aws_error()
                                        .with_request_id(request_id.to_string())
                                        .render(protocol),
                                )
                            }
                        }
                    }
                }
                RouteDisposition::HandledNatively | RouteDisposition::Unavailable => {
                    match registry.local_handler(&decision.service_name) {
                        Some(handler) => {
                            let mut native_headers = headers.clone();
                            native_headers.remove("x-locallycloud-trusted-peer-ip");
                            native_headers.remove("x-locallycloud-verified-secure-transport");
                            // In-process AWS calls redact network context, even with role credentials.
                            if scope.is_none() {
                                if let Some((peer, secure)) = peer_ip {
                                    native_headers.insert(
                                        "x-locallycloud-verified-secure-transport",
                                        HeaderValue::from_static(if secure {
                                            "true"
                                        } else {
                                            "false"
                                        }),
                                    );
                                    if let Ok(value) = HeaderValue::from_str(&peer.to_string()) {
                                        native_headers
                                            .insert("x-locallycloud-trusted-peer-ip", value);
                                    }
                                }
                            }
                            native_headers.remove("x-locallycloud-verified-ecr-sigv4");
                            // Only Core can attest that an external caller passed SigV4.
                            // Strip any client-supplied value before native dispatch.
                            native_headers.remove("x-locallycloud-verified-external-sigv4");
                            native_headers.remove("x-locallycloud-verified-internal-scope");
                            request_context::strip_forward_access(&mut native_headers);
                            if let Some(context) = scope.and_then(|scope| scope.forward_access) {
                                context.attach(&mut native_headers);
                            }
                            if scope.is_none() {
                                native_headers.remove(identity::PRINCIPAL_HEADER);
                                native_headers.remove(identity::ROLE_ARN_HEADER);
                                native_headers.remove(identity::SESSION_NAME_HEADER);
                                native_headers.remove("x-locallycloud-source-arn");
                                native_headers.remove("x-locallycloud-source-account");
                                native_headers.remove("x-locallycloud-eventbridge-forwarding");
                            }
                            if scope.is_some() {
                                native_headers.insert(
                                    "x-locallycloud-verified-internal-scope",
                                    HeaderValue::from_static("1"),
                                );
                            }
                            if verify_external {
                                native_headers.insert(
                                    "x-locallycloud-verified-external-sigv4",
                                    HeaderValue::from_static("1"),
                                );
                                if decision.service_name.as_str() == "s3"
                                    && !native_headers.contains_key(http::header::AUTHORIZATION)
                                {
                                    if let Some(credential) = x_amz_credential.as_deref() {
                                        if let Ok(value) = HeaderValue::from_str(&format!(
                                            "AWS4-HMAC-SHA256 Credential={credential}"
                                        )) {
                                            native_headers
                                                .insert(http::header::AUTHORIZATION, value);
                                        }
                                    }
                                }
                            }
                            if attest_ecr_token {
                                native_headers.insert(
                                    "x-locallycloud-verified-ecr-sigv4",
                                    HeaderValue::from_static("1"),
                                );
                            }
                            let request = ServiceRequest {
                                method: method.clone(),
                                uri: uri.clone(),
                                headers: native_headers,
                                body,
                                region: region.clone(),
                                account_id: account_id.clone(),
                                request_id: request_id.to_string(),
                            };
                            match (private_ingress, stream) {
                                (Some(ingress), _) => {
                                    handler.handle_private(request, ingress).await
                                }
                                (None, Some(stream)) => {
                                    handler.handle_streaming(request, stream).await
                                }
                                (None, None) => handler.handle(request).await,
                            }
                        }
                        None => render(
                            AwsError::new(
                                "NotImplementedException",
                                "native service has no handler registered",
                                501,
                            )
                            .with_request_id(request_id.to_string())
                            .render(protocol),
                        ),
                    }
                }
            }
        };
        if !suppressed {
            let error_code = response
                .headers()
                .get("x-amzn-errortype")
                .or_else(|| response.headers().get("x-amz-function-error"))
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.rsplit('#').next())
                .and_then(|value| value.split(':').next())
                .filter(|value| {
                    value.len() <= 128
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                })
                .map(str::to_string);
            let outcome = DispatchOutcome {
                dispatch_id: uuid::Uuid::new_v4().to_string(),
                request_id: request_id.chars().take(128).collect(),
                account_id,
                region,
                service: decision.service_name.as_str().to_string(),
                operation,
                protocol,
                disposition: match decision.disposition {
                    RouteDisposition::HandledNatively => crate::registry::Disposition::Native,
                    RouteDisposition::ProxiedToLegacy => crate::registry::Disposition::Proxied,
                    RouteDisposition::Unavailable => crate::registry::Disposition::Unavailable,
                },
                started_at,
                completed_at: SystemTime::now(),
                http_status: response.status().as_u16(),
                error_code,
            };
            if dashboard_service.is_none() {
                if let Some(observer) = registry.usage.get() {
                    let resolved = response
                        .extensions()
                        .get::<crate::metering::UsageResource>()
                        .map(|id| id.0.as_str())
                        .or(resource.as_deref());
                    let usage_operation = response
                        .extensions()
                        .get::<crate::metering::UsageOperation>()
                        .map_or(outcome.operation.as_str(), |op| op.0);
                    let billable_units = response
                        .extensions()
                        .get::<crate::metering::BillableUnits>()
                        .copied();
                    observer.record(
                        &outcome,
                        usage_operation,
                        resolved,
                        bytes_in,
                        billable_units,
                    );
                }
            }
            if !dashboard_read {
                registry.activity.record(&outcome, resource);
            }
            if decision.service_name.as_str() != "cloudtrail" {
                let mut audit_outcome = outcome;
                if decision.service_name.as_str() == "iam" {
                    // The native IAM parser owns the action. Routing hints and a refusal
                    // before the handler do not establish which operation ran.
                    audit_outcome.operation = "Unknown".into();
                    if let Some(completion) = response.extensions().get::<QueryCompletion>() {
                        if !completion.action.is_empty()
                            && completion.action.len() <= 80
                            && completion
                                .action
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric())
                        {
                            audit_outcome.operation.clone_from(&completion.action);
                            audit_outcome.error_code = completion.error_code.map(str::to_owned);
                        }
                    }
                }
                registry.emit_completion(audit_outcome);
            }
        }
        response
    }

    /// Resolve and dispatch a WebSocket upgrade without reading its request body.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_websocket(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        upgrade: WebSocketUpgrade,
        request_id: &str,
        connection: Option<crate::tls::ConnectionInfo>,
    ) -> Response {
        let authorization = header_str(headers, "authorization");
        let x_amz_target = header_str(headers, "x-amz-target");
        let host = header_str(headers, "host");
        let path = uri.path().to_string();
        let x_amz_credential = uri.query().and_then(extract_x_amz_credential);
        let body = Bytes::new();

        let input = RouteInput {
            authorization: authorization.as_deref(),
            x_amz_credential: x_amz_credential.as_deref(),
            x_amz_target: x_amz_target.as_deref(),
            host: host.as_deref(),
            path: &path,
            query: uri.query(),
            body: &body,
        };

        let Some(registry) = self.registry.upgrade() else {
            let err = AwsError::new("InternalFailure", "service registry is unavailable", 500)
                .with_request_id(request_id.to_string());
            return render(err.render(AwsProtocol::RestJson));
        };

        let public_invoke_region =
            if !claims_sigv4_identity(authorization.as_deref(), x_amz_credential.as_deref()) {
                match registry.native_handler(&ServiceName::new("execute-api")) {
                    Some(handler) => {
                        handler
                            .public_invoke_region(
                                &self.account_id,
                                host.as_deref().unwrap_or(""),
                                &path,
                            )
                            .await
                    }
                    None => None,
                }
            } else {
                None
            };
        let decision = public_invoke_region
            .as_ref()
            .map(|_| crate::router::RoutingDecision {
                service_name: ServiceName::new("execute-api"),
                resolution_source: crate::router::ResolutionSource::HostPath,
                disposition: RouteDisposition::HandledNatively,
            })
            .map(Ok)
            .unwrap_or_else(|| {
                resolve_with_endpoint(&registry, &input, self.endpoint_host.as_deref())
            });
        match decision {
            Ok(decision) => {
                log_routing_decision(&decision, request_id);
                if let Some(meter) = &self.meter {
                    meter.record(decision.service_name.as_str(), 0);
                }
                let protocol = registry
                    .lookup(&decision.service_name)
                    .map(|e| e.metadata.protocol)
                    .unwrap_or(AwsProtocol::RestJson);
                let region = extract_region_from_credential_scope(
                    authorization.as_deref(),
                    x_amz_credential.as_deref(),
                )
                .or_else(|| {
                    (decision.service_name.as_str() == "execute-api")
                        .then_some(public_invoke_region)
                        .flatten()
                })
                .unwrap_or_else(|| self.default_region.clone());
                let evaluator = registry.authorization_evaluator(&ServiceName::new("iam"));
                let strict = evaluator
                    .as_ref()
                    .is_some_and(|evaluator| evaluator.strict_sigv4_required());
                // Public NONE/CUSTOM upgrades may be unsigned; explicit IAM routes authenticate on demand.
                let verify_upgrade = strict
                    && claims_sigv4_identity(
                        header_str(headers, "authorization").as_deref(),
                        uri.query().and_then(extract_x_amz_credential).as_deref(),
                    );
                let account_id = if verify_upgrade {
                    let signing_service = match decision.service_name.as_str() {
                        "streams.dynamodb" => "dynamodb",
                        service => service,
                    };
                    let verified_account = evaluator.as_deref().and_then(|evaluator| {
                        let candidate = credential_account(evaluator, headers, uri)?;
                        evaluator
                            .verify_sigv4(
                                &candidate,
                                method,
                                uri,
                                headers,
                                &body,
                                &region,
                                signing_service,
                            )
                            .then_some(candidate)
                    });
                    match verified_account {
                        Some(account) => account,
                        None => return invalid_signature(request_id, protocol),
                    }
                } else {
                    self.account_id.clone()
                };
                match decision.disposition {
                    RouteDisposition::ProxiedToLegacy => {
                        let err = AwsError::new(
                            "NotImplementedException",
                            "WebSocket upgrades cannot be proxied to the legacy backend",
                            501,
                        )
                        .with_request_id(request_id.to_string());
                        render(err.render(protocol))
                    }
                    RouteDisposition::Unavailable => render(
                        AwsError::new("ServiceUnavailable", "service is unavailable", 503)
                            .with_request_id(request_id.to_string())
                            .render(protocol),
                    ),
                    RouteDisposition::HandledNatively => {
                        match registry.native_handler(&decision.service_name) {
                            Some(handler) => {
                                let mut native_headers = headers.clone();
                                for header in [
                                    identity::PRINCIPAL_HEADER,
                                    identity::ROLE_ARN_HEADER,
                                    identity::SESSION_NAME_HEADER,
                                    "x-locallycloud-source-arn",
                                    "x-locallycloud-source-account",
                                    "x-locallycloud-eventbridge-forwarding",
                                    "x-locallycloud-verified-internal-scope",
                                    "x-locallycloud-verified-external-sigv4",
                                    "x-locallycloud-verified-secure-transport",
                                    "x-locallycloud-trusted-peer-ip",
                                ] {
                                    native_headers.remove(header);
                                }
                                if verify_upgrade {
                                    native_headers.insert(
                                        "x-locallycloud-verified-external-sigv4",
                                        HeaderValue::from_static("1"),
                                    );
                                }
                                if let Some(connection) = &connection {
                                    native_headers.insert(
                                        "x-locallycloud-verified-secure-transport",
                                        HeaderValue::from_static(if connection.secure_transport {
                                            "true"
                                        } else {
                                            "false"
                                        }),
                                    );
                                    if let Ok(peer) =
                                        HeaderValue::from_str(&connection.peer.ip().to_string())
                                    {
                                        native_headers
                                            .insert("x-locallycloud-trusted-peer-ip", peer);
                                    }
                                }
                                let request = ServiceRequest {
                                    method: method.clone(),
                                    uri: uri.clone(),
                                    headers: native_headers,
                                    body,
                                    region,
                                    account_id,
                                    request_id: request_id.to_string(),
                                };
                                handler.handle_websocket(request, upgrade).await
                            }
                            None => {
                                let err = AwsError::new(
                                    "NotImplementedException",
                                    "native service has no handler registered",
                                    501,
                                )
                                .with_request_id(request_id.to_string());
                                render(err.render(protocol))
                            }
                        }
                    }
                }
            }
            Err(_unresolved) => {
                tracing::warn!(request_id, path = %path, "unresolved WebSocket request");
                let err = AwsError::new(
                    "InvalidRequest",
                    "could not resolve a target AWS service for the request",
                    400,
                )
                .with_request_id(request_id.to_string());
                render(err.render(AwsProtocol::RestJson))
            }
        }
    }
}

fn credential_account(
    evaluator: &dyn authorization::AuthorizationEvaluator,
    headers: &HeaderMap,
    uri: &Uri,
) -> Option<String> {
    let key = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(RequestIdentity::access_key_from_authorization)
        .or_else(|| sigv4::query_access_key(uri))?;
    evaluator
        .credential_account(&key)
        .ok()
        .flatten()
        .filter(|account| account.len() == 12 && account.bytes().all(|byte| byte.is_ascii_digit()))
}

const SIGNATURE_MISMATCH_MESSAGE: &str = "The request signature we calculated does not match the signature you provided. Check your AWS Secret Access Key and signing method. Consult the service documentation for details.";

fn rejected_credentials(
    evaluator: Option<&dyn authorization::AuthorizationEvaluator>,
    service: &str,
    headers: &HeaderMap,
    uri: &Uri,
    request_id: &str,
    protocol: AwsProtocol,
) -> Response {
    use authorization::CredentialFailure;
    let key = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(RequestIdentity::access_key_from_authorization)
        .or_else(|| sigv4::query_access_key(uri));
    let token = headers
        .get("x-amz-security-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .or_else(|| sigv4::query_security_token(uri));
    let failure = evaluator
        .and_then(|evaluator| evaluator.credential_failure(key.as_deref()?, token.as_deref()));
    let (code, message, status) = match (service, failure) {
        ("sts", Some(failure)) => (
            "InvalidClientTokenId",
            match failure {
                CredentialFailure::UnknownAccessKey => {
                    "The security token included in the request is invalid."
                }
                CredentialFailure::InvalidToken => {
                    "The security token included in the request is invalid"
                }
            },
            403,
        ),
        ("dynamodb" | "streams.dynamodb", Some(failure)) => (
            "UnrecognizedClientException",
            match failure {
                CredentialFailure::UnknownAccessKey => {
                    "The security token included in the request is invalid."
                }
                CredentialFailure::InvalidToken => {
                    "The security token included in the request is invalid"
                }
            },
            400,
        ),
        ("s3", Some(CredentialFailure::UnknownAccessKey)) => (
            "InvalidAccessKeyId",
            "The AWS Access Key Id you provided does not exist in our records.",
            403,
        ),
        ("s3", Some(CredentialFailure::InvalidToken)) => (
            "InvalidToken",
            "The provided token is malformed or otherwise invalid.",
            400,
        ),
        ("dynamodb" | "streams.dynamodb",None) if key.is_some() => ("InvalidSignatureException",SIGNATURE_MISMATCH_MESSAGE,400),
        ("sts",None) if key.is_some() => ("SignatureDoesNotMatch",SIGNATURE_MISMATCH_MESSAGE,403),
        ("s3",None) if key.is_some() => ("SignatureDoesNotMatch","The request signature we calculated does not match the signature you provided. Check your key and signing method.",403),
        _ => return invalid_signature(request_id, protocol),
    };
    render(
        AwsError::new(code, message, status)
            .with_request_id(request_id.to_owned())
            .render(protocol),
    )
}

fn invalid_signature(request_id: &str, protocol: AwsProtocol) -> Response {
    render(
        AwsError::new(
            "SignatureDoesNotMatch",
            "The request signature is invalid",
            403,
        )
        .with_request_id(request_id.to_string())
        .render(protocol),
    )
}

pub fn claims_sigv4_identity(authorization: Option<&str>, query_credential: Option<&str>) -> bool {
    authorization
        .is_some_and(|value| value.contains("AWS4-HMAC-SHA256") || value.contains("Credential="))
        || query_credential.is_some()
}

/// Public HTTP surfaces use their own authentication (or are explicitly anonymous).
/// S3 query URLs require IAM-backed signature verification; POST policies remain excluded.
fn unsigned_public_request(
    service: &str,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    host: Option<&str>,
) -> bool {
    match service {
        "lambda" => *method == Method::GET && lambda::is_layer_download_path(uri.path()),
        "s3" => *method == Method::OPTIONS,
        "cognito-idp" => {
            (cognito_public_region(uri.path()).is_some()
                && matches!(*method, Method::GET | Method::HEAD))
                || (*method == Method::POST
                    && uri.path() == "/"
                    && uri.query().is_none()
                    && headers
                        .get("x-amz-target")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|target| {
                            matches!(
                                target,
                                "AWSCognitoIdentityProviderService.SignUp"
                                    | "AWSCognitoIdentityProviderService.InitiateAuth"
                                    | "AWSCognitoIdentityProviderService.RespondToAuthChallenge"
                                    | "AWSCognitoIdentityProviderService.ConfirmSignUp"
                                    | "AWSCognitoIdentityProviderService.GetUser"
                            )
                        }))
        }
        "execute-api" => {
            !execute_api_management_path(uri.path())
                && host.is_some_and(|host| host.to_ascii_lowercase().contains(".execute-api."))
        }
        "cloudfront" => host.is_some_and(|host| {
            host.split(':')
                .next()
                .is_some_and(|name| name.ends_with(".cloudfront.localhost"))
        }),
        _ => false,
    }
}

fn execute_api_management_path(path: &str) -> bool {
    let segments: Vec<_> = path.split('/').filter(|part| !part.is_empty()).collect();
    matches!(
        segments.as_slice(),
        ["@connections", _] | [_, "@connections", _]
    )
}

fn safe_operation(
    service: &str,
    method: &Method,
    uri: &Uri,
    target: Option<&str>,
    body: &[u8],
) -> String {
    if service == "monitoring" && *method == Method::POST {
        if let Some(operation) = uri
            .path()
            .strip_prefix("/service/GraniteServiceVersion20100801/operation/")
            .filter(|operation| {
                !operation.is_empty()
                    && operation.len() <= 80
                    && operation.bytes().all(|byte| byte.is_ascii_alphanumeric())
            })
        {
            return operation.to_owned();
        }
    }
    if service == "lambda" {
        let path: Vec<_> = uri.path().trim_matches('/').split('/').collect();
        return match (method, path.as_slice()) {
            (&Method::GET, ["2015-03-31", "functions"]) => "ListFunctions",
            (&Method::POST, ["2015-03-31", "functions"]) => "CreateFunction",
            (&Method::GET, ["2015-03-31", "functions", _]) => "GetFunction",
            (&Method::DELETE, ["2015-03-31", "functions", _]) => "DeleteFunction",
            (&Method::GET, ["2015-03-31", "functions", _, "configuration"]) => {
                "GetFunctionConfiguration"
            }
            (&Method::PUT, ["2015-03-31", "functions", _, "configuration"]) => {
                "UpdateFunctionConfiguration"
            }
            (&Method::PUT, ["2015-03-31", "functions", _, "code"]) => "UpdateFunctionCode",
            (&Method::POST, ["2015-03-31", "functions", _, "invocations"]) => "Invoke",
            (&Method::GET, ["2015-03-31", "event-source-mappings"]) => "ListEventSourceMappings",
            (&Method::POST, ["2015-03-31", "event-source-mappings"]) => "CreateEventSourceMapping",
            (&Method::GET, ["2015-03-31", "event-source-mappings", _]) => "GetEventSourceMapping",
            (&Method::PUT, ["2015-03-31", "event-source-mappings", _]) => {
                "UpdateEventSourceMapping"
            }
            (&Method::DELETE, ["2015-03-31", "event-source-mappings", _]) => {
                "DeleteEventSourceMapping"
            }
            _ => "Unknown",
        }
        .to_string();
    }
    let accepted_target = match service {
        "sqs" => target.filter(|value| value.starts_with("AmazonSQS.")),
        _ => target,
    };
    if let Some(operation) = accepted_target.and_then(|value| value.rsplit('.').next()) {
        if !operation.is_empty()
            && operation.len() <= 80
            && operation.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return operation.to_string();
        }
    }
    if let Ok(text) = std::str::from_utf8(body) {
        if let Some(operation) = text
            .split('&')
            .find_map(|part| part.strip_prefix("Action="))
        {
            if operation.len() <= 80 && operation.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                return operation.to_string();
            }
        }
    }
    if service == "s3" {
        return match *method {
            Method::GET => "GetObject",
            Method::PUT => "PutObject",
            Method::DELETE => "DeleteObject",
            Method::HEAD => "HeadObject",
            _ => "Unknown",
        }
        .to_string();
    }
    "Unknown".to_string()
}

pub fn render(r: RenderedError) -> Response {
    r.into_response()
}

/// A request body as the dispatcher receives it.
enum RequestBody {
    Buffered(Bytes),
    /// Read by the handler as it arrives; see [`InternalDispatcher::streams_body`].
    Streaming(axum::body::Body),
}

impl From<Bytes> for RequestBody {
    fn from(body: Bytes) -> Self {
        Self::Buffered(body)
    }
}

/// Bytes a streamed request announces, for metering only; never trusted for bounds.
fn declared_content_length(headers: &HeaderMap) -> u64 {
    headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

pub(crate) fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// Extract the `X-Amz-Credential` query parameter value, decoding `%2F` to `/`.
pub fn extract_x_amz_credential(query: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix("X-Amz-Credential=") {
            return Some(value.replace("%2F", "/").replace("%2f", "/"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::NativeHandler;
    use crate::registry::{AwsProtocol, ServiceMetadata, ServiceName};
    use axum::body::Body;
    use axum::routing::any;
    use axum::Router;
    use std::time::Duration;

    #[test]
    fn only_layer_content_get_uses_capability_authorization() {
        let headers = HeaderMap::new();
        let download = "/2018-10-31/layers/shared/versions/1/content?token=opaque"
            .parse()
            .unwrap();
        assert!(unsigned_public_request(
            "lambda",
            &Method::GET,
            &download,
            &headers,
            None
        ));
        for method in [Method::HEAD, Method::POST, Method::DELETE] {
            assert!(!unsigned_public_request(
                "lambda", &method, &download, &headers, None
            ));
        }
        for path in [
            "/2018-10-31/layers/shared/versions/1",
            "/2018-10-31/layers/shared/versions/1/policy",
            "/2015-03-31/functions/shared/code",
        ] {
            assert!(!unsigned_public_request(
                "lambda",
                &Method::GET,
                &path.parse().unwrap(),
                &headers,
                None
            ));
        }
    }

    #[test]
    fn cognito_get_user_uses_token_authentication_only_at_the_public_root() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AWSCognitoIdentityProviderService.GetUser"),
        );
        assert!(unsigned_public_request(
            "cognito-idp",
            &Method::POST,
            &"/".parse().unwrap(),
            &headers,
            None
        ));
        assert!(!unsigned_public_request(
            "cognito-idp",
            &Method::POST,
            &"/other".parse().unwrap(),
            &headers,
            None
        ));
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AWSCognitoIdentityProviderService.AdminGetUser"),
        );
        assert!(!unsigned_public_request(
            "cognito-idp",
            &Method::POST,
            &"/".parse().unwrap(),
            &headers,
            None
        ));
    }

    #[test]
    fn cloudwatch_rpc_operation_is_taken_from_exact_service_path() {
        let uri = "/service/GraniteServiceVersion20100801/operation/PutMetricAlarm"
            .parse()
            .unwrap();
        assert_eq!(
            safe_operation("monitoring", &Method::POST, &uri, None, &[0xa0]),
            "PutMetricAlarm"
        );
        assert_eq!(
            safe_operation("monitoring", &Method::GET, &uri, None, &[0xa0]),
            "Unknown"
        );
        assert_eq!(
            safe_operation("sqs", &Method::POST, &uri, None, &[0xa0]),
            "Unknown"
        );
    }

    struct OkHandler;

    #[async_trait::async_trait]
    impl NativeHandler for OkHandler {
        async fn handle(&self, _request: ServiceRequest) -> Response {
            Response::builder()
                .status(200)
                .body(Body::from("native-ok"))
                .unwrap()
        }
    }

    struct ModeVerifier {
        strict: bool,
        accepts_signature: bool,
    }

    impl authorization::AuthorizationEvaluator for ModeVerifier {
        fn strict_sigv4_required(&self) -> bool {
            self.strict
        }

        fn credential_account(
            &self,
            _: &str,
        ) -> Result<Option<String>, authorization::AuthorizationError> {
            Ok(Some("000000000000".into()))
        }

        fn authorize(
            &self,
            _request: authorization::AuthorizationRequest,
        ) -> Result<(), authorization::AuthorizationError> {
            Ok(())
        }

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
            self.accepts_signature
        }
    }

    #[test]
    fn lambda_operation_matches_resource_path_and_method() {
        for (method, path, expected) in [
            (Method::GET, "/2015-03-31/functions/", "ListFunctions"),
            (
                Method::DELETE,
                "/2015-03-31/functions/orders",
                "DeleteFunction",
            ),
            (
                Method::GET,
                "/2015-03-31/event-source-mappings/",
                "ListEventSourceMappings",
            ),
            (
                Method::DELETE,
                "/2015-03-31/event-source-mappings/mapping",
                "DeleteEventSourceMapping",
            ),
            (
                Method::GET,
                "/2015-03-31/functions/orders/policy",
                "Unknown",
            ),
            (Method::DELETE, "/unmapped", "Unknown"),
        ] {
            assert_eq!(
                safe_operation(
                    "lambda",
                    &method,
                    &path.parse().unwrap(),
                    Some("forged.DeleteFunction"),
                    b"Action=DeleteFunction"
                ),
                expected
            );
        }
    }

    fn strict_dispatcher(accepts_signature: bool) -> InternalDispatcher {
        let registry = ServiceRegistry::with_known_services();
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(OkHandler),
            Arc::new(ModeVerifier {
                strict: true,
                accepts_signature,
            }),
        );
        registry.register_native(
            ServiceName::new("sqs"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("AmazonSQS")),
            Arc::new(OkHandler),
        );
        InternalDispatcher::new(
            registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        )
    }

    #[tokio::test]
    async fn public_invoke_routes_region_without_attesting_identity_or_bypassing_signatures() {
        struct RegionalInvoke;
        #[async_trait::async_trait]
        impl NativeHandler for RegionalInvoke {
            async fn public_invoke_region(
                &self,
                account: &str,
                _: &str,
                path: &str,
            ) -> Option<String> {
                assert_eq!(account, "000000000000");
                (path == "/execute-api/west/dev/orders").then(|| "us-west-2".into())
            }
            async fn handle(&self, request: ServiceRequest) -> Response {
                assert!(!request.headers.contains_key(identity::PRINCIPAL_HEADER));
                assert!(!request.headers.contains_key("x-locallycloud-source-arn"));
                assert!(!request
                    .headers
                    .contains_key("x-locallycloud-eventbridge-forwarding"));
                assert!(!request
                    .headers
                    .contains_key("x-locallycloud-source-account"));
                assert!(!request
                    .headers
                    .contains_key("x-locallycloud-verified-internal-scope"));
                Response::new(Body::from(request.region))
            }
        }
        let dispatcher = strict_dispatcher(false);
        dispatcher.registry.upgrade().unwrap().register_native(
            ServiceName::new("execute-api"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            Arc::new(RegionalInvoke),
        );
        let path = "/execute-api/west/dev/orders".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(identity::PRINCIPAL_HEADER, "forged".parse().unwrap());
        headers.insert(
            "x-locallycloud-eventbridge-forwarding",
            HeaderValue::from_static("1"),
        );
        headers.insert(
            "x-locallycloud-source-arn",
            "arn:aws:sns:us-east-1:000000000000:forged".parse().unwrap(),
        );
        headers.insert(
            "x-locallycloud-source-account",
            "000000000000".parse().unwrap(),
        );
        headers.insert("x-amz-target", "AmazonSQS.ListQueues".parse().unwrap());
        let response = dispatcher
            .dispatch(&Method::GET, &path, &headers, Bytes::new(), "rid")
            .await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap(),
            "us-west-2"
        );
        headers.insert("authorization", auth("execute-api").parse().unwrap());
        let response = dispatcher
            .dispatch(&Method::GET, &path, &headers, Bytes::new(), "rid")
            .await;
        assert_eq!(
            response.status(),
            403,
            "public routing must not bypass a claimed signature"
        );
        headers.remove("authorization");
        let response = dispatcher
            .dispatch_dashboard(
                &Method::GET,
                &path,
                &headers,
                Bytes::new(),
                "us-west-2",
                "execute-api",
            )
            .await;
        assert_eq!(
            response.status(),
            403,
            "public routes must not open the dashboard proxy"
        );
        headers.clear();
        headers.insert(
            "host",
            "west.execute-api.us-west-2.amazonaws.com".parse().unwrap(),
        );
        let response = dispatcher
            .dispatch(
                &Method::POST,
                &"/dev/@connections/connection".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
            )
            .await;
        assert_eq!(
            response.status(),
            403,
            "WebSocket management requires a verified caller"
        );
    }

    #[tokio::test]
    async fn credential_failures_use_the_measured_aws_service_codes_and_statuses() {
        use authorization::{
            AuthorizationError, AuthorizationEvaluator, AuthorizationRequest, CredentialFailure,
        };
        struct Reject(Option<CredentialFailure>);
        impl AuthorizationEvaluator for Reject {
            fn authorize(&self, _request: AuthorizationRequest) -> Result<(), AuthorizationError> {
                Err(AuthorizationError::Denied)
            }
            fn credential_failure(
                &self,
                _key: &str,
                _token: Option<&str>,
            ) -> Option<CredentialFailure> {
                self.0
            }
        }
        for (service, protocol, expected) in [
            (
                "sts",
                AwsProtocol::Query,
                [
                    (
                        Some(CredentialFailure::UnknownAccessKey),
                        "InvalidClientTokenId",
                        403,
                    ),
                    (
                        Some(CredentialFailure::InvalidToken),
                        "InvalidClientTokenId",
                        403,
                    ),
                    (None, "SignatureDoesNotMatch", 403),
                ],
            ),
            (
                "dynamodb",
                AwsProtocol::Json10,
                [
                    (
                        Some(CredentialFailure::UnknownAccessKey),
                        "UnrecognizedClientException",
                        400,
                    ),
                    (
                        Some(CredentialFailure::InvalidToken),
                        "UnrecognizedClientException",
                        400,
                    ),
                    (None, "InvalidSignatureException", 400),
                ],
            ),
            (
                "s3",
                AwsProtocol::RestXml,
                [
                    (
                        Some(CredentialFailure::UnknownAccessKey),
                        "InvalidAccessKeyId",
                        403,
                    ),
                    (Some(CredentialFailure::InvalidToken), "InvalidToken", 400),
                    (None, "SignatureDoesNotMatch", 403),
                ],
            ),
        ] {
            for (failure, code, status) in expected {
                let headers = [(http::header::AUTHORIZATION, auth(service).parse().unwrap())]
                    .into_iter()
                    .collect();
                let response = rejected_credentials(
                    Some(&Reject(failure)),
                    service,
                    &headers,
                    &"/".parse().unwrap(),
                    "contract",
                    protocol,
                );
                assert_eq!(response.status(), status);
                let bytes = axum::body::to_bytes(response.into_body(), 65536)
                    .await
                    .unwrap();
                let body = String::from_utf8(bytes.to_vec()).unwrap();
                assert!(body.contains(code), "{body}");
            }
        }
    }

    #[tokio::test]
    async fn cloudwatch_cbor_ingress_signature_errors_keep_rpc_wire_contract() {
        let dispatcher = strict_dispatcher(false);
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/cbor".parse().unwrap());
        headers.insert("smithy-protocol", "rpc-v2-cbor".parse().unwrap());
        headers.insert("authorization", auth("monitoring").parse().unwrap());
        let response = dispatcher
            .dispatch(
                &Method::POST,
                &"/service/GraniteServiceVersion20100801/operation/PutMetricAlarm"
                    .parse()
                    .unwrap(),
                &headers,
                Bytes::from_static(&[0xa0]),
                "cbor-signature",
            )
            .await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.headers()["smithy-protocol"], "rpc-v2-cbor");
        assert_eq!(response.headers()["content-type"], "application/cbor");
        assert_eq!(response.headers()["x-amzn-requestid"], "cbor-signature");
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let body: serde_json::Value = ciborium::de::from_reader(bytes.as_ref()).unwrap();
        assert_eq!(body["__type"], "SignatureDoesNotMatch");
        assert!(body["message"].as_str().unwrap().contains("signature"));
    }

    #[tokio::test]
    async fn strict_ingress_rejects_unsigned_and_forged_before_native_handler() {
        let dispatcher = strict_dispatcher(false);
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-target", "AmazonSQS.SendMessage".parse().unwrap());
        let response = dispatcher
            .dispatch(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
            )
            .await;
        assert_eq!(response.status(), 403);

        headers.insert("authorization", auth("sqs").parse().unwrap());
        let response = dispatcher
            .dispatch(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
            )
            .await;
        assert_eq!(response.status(), 403);

        let dispatcher = strict_dispatcher(true);
        let response = dispatcher
            .dispatch(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
            )
            .await;
        assert_eq!(response.status(), 200);
    }

    #[tokio::test]
    async fn dashboard_region_keeps_strict_external_verification() {
        let meter = Arc::new(crate::metering::Meter::new());
        let dispatcher = strict_dispatcher(false).with_meter(meter.clone());
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-target", "AmazonSQS.ListQueues".parse().unwrap());
        headers.insert("x-locallycloud-dashboard", "1".parse().unwrap());
        let response = dispatcher
            .dispatch_dashboard(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::from_static(b"{}"),
                "us-west-2",
                "sqs",
            )
            .await;
        assert_eq!(response.status(), 403);
        assert!(meter.snapshot().is_empty());
        dispatcher
            .dispatch(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::from_static(b"{}"),
                "external",
            )
            .await;
        assert_eq!(meter.snapshot()[0].requests, 1);
        headers.remove("x-amz-target");
        let response = dispatcher
            .dispatch_dashboard(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::from_static(b"{}"),
                "us-west-2",
                "sqs",
            )
            .await;
        assert_eq!(
            response.status(),
            403,
            "explicit service selection must still verify external identity"
        );
    }

    struct MarkerHandler;

    #[async_trait::async_trait]
    impl NativeHandler for MarkerHandler {
        async fn handle(&self, request: ServiceRequest) -> Response {
            if request
                .headers
                .contains_key("x-locallycloud-verified-internal-scope")
            {
                assert_eq!(
                    request.headers.get(identity::PRINCIPAL_HEADER).unwrap(),
                    "arn:aws:iam::000000000000:role/test"
                );
            } else {
                assert!(!request.headers.contains_key(identity::PRINCIPAL_HEADER));
                assert!(!request.headers.contains_key("x-locallycloud-source-arn"));
                assert!(!request
                    .headers
                    .contains_key("x-locallycloud-source-account"));
            }
            let marker = request
                .headers
                .get("x-locallycloud-verified-external-sigv4")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("absent")
                .to_string();
            Response::builder()
                .status(200)
                .body(Body::from(marker))
                .unwrap()
        }
    }

    #[tokio::test]
    async fn strict_attestation_cannot_be_forged_by_client() {
        let registry = ServiceRegistry::with_known_services();
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(OkHandler),
            Arc::new(ModeVerifier {
                strict: true,
                accepts_signature: true,
            }),
        );
        registry.register_native(
            ServiceName::new("sqs"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("AmazonSQS")),
            Arc::new(MarkerHandler),
        );
        let dispatcher = InternalDispatcher::new(
            registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-locallycloud-source-arn",
            "arn:aws:sns:us-east-1:000000000000:forged".parse().unwrap(),
        );
        headers.insert(
            "x-locallycloud-source-account",
            "000000000000".parse().unwrap(),
        );
        headers.insert("x-amz-target", "AmazonSQS.SendMessage".parse().unwrap());
        headers.insert(
            "x-locallycloud-verified-external-sigv4",
            "forged".parse().unwrap(),
        );
        headers.insert(
            identity::PRINCIPAL_HEADER,
            "arn:aws:iam::000000000000:role/test".parse().unwrap(),
        );
        let internal = dispatcher
            .dispatch_scoped(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
                "000000000000",
                "us-east-1",
            )
            .await;
        assert_eq!(
            axum::body::to_bytes(internal.into_body(), 128)
                .await
                .unwrap(),
            "absent"
        );
        headers.insert("authorization", auth("sqs").parse().unwrap());
        let external = dispatcher
            .dispatch(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
            )
            .await;
        assert_eq!(
            axum::body::to_bytes(external.into_body(), 128)
                .await
                .unwrap(),
            "1"
        );
    }

    #[test]
    fn unsigned_public_surfaces_are_explicit() {
        let empty = HeaderMap::new();
        assert!(!unsigned_public_request(
            "s3",
            &Method::GET,
            &"/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=a&X-Amz-Date=d&X-Amz-Expires=1&X-Amz-SignedHeaders=host&X-Amz-Signature=s"
                .parse().unwrap(),
            &empty,
            Some("s3.localhost"),
        ));
        let mut multipart = HeaderMap::new();
        multipart.insert(
            "content-type",
            "multipart/form-data; boundary=x".parse().unwrap(),
        );
        assert!(!unsigned_public_request(
            "s3",
            &Method::POST,
            &"/bucket".parse().unwrap(),
            &multipart,
            Some("s3.localhost"),
        ));
        assert!(unsigned_public_request(
            "execute-api",
            &Method::GET,
            &"/prod".parse().unwrap(),
            &empty,
            Some("abc.execute-api.us-east-1.amazonaws.com"),
        ));
        assert!(!unsigned_public_request(
            "apigateway",
            &Method::GET,
            &"/restapis".parse().unwrap(),
            &empty,
            Some("localhost"),
        ));
    }

    /// Echoes the request body back, to prove payload bytes pass through unaltered.
    struct EchoHandler;

    #[async_trait::async_trait]
    impl NativeHandler for EchoHandler {
        async fn handle(&self, request: ServiceRequest) -> Response {
            Response::builder()
                .status(200)
                .body(Body::from(request.body))
                .unwrap()
        }
    }

    fn dispatcher(backend: &str) -> InternalDispatcher {
        dispatcher_with_health(backend, true)
    }

    fn dispatcher_with_health(backend: &str, healthy: bool) -> InternalDispatcher {
        InternalDispatcher::new(
            ServiceRegistry::with_known_services(),
            ProxyConfig {
                backend_url: backend.to_string(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(healthy),
            "us-east-1".to_string(),
            "000000000000".to_string(),
        )
    }

    /// A live backend that always answers 200, used to prove fast-fail does NOT forward.
    async fn spawn_ok_backend() -> String {
        let app = Router::new().fallback(any(|| async {
            axum::response::Response::builder()
                .status(200)
                .body(axum::body::Body::from("ok"))
                .unwrap()
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn auth(service: &str) -> String {
        format!("AWS4-HMAC-SHA256 Credential=AKID/20240101/us-east-1/{service}/aws4_request")
    }

    #[tokio::test]
    async fn native_service_invokes_registered_handler() {
        let d = dispatcher("http://127.0.0.1:1");
        d.registry_register_test_handler("s3");
        let mut headers = HeaderMap::new();
        headers.insert("authorization", auth("s3").parse().unwrap());
        let resp = d
            .dispatch(
                &Method::GET,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
            )
            .await;
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn proxied_service_to_dead_backend_returns_aws_unsupported_operation() {
        let d = dispatcher("http://127.0.0.1:1");
        let mut headers = HeaderMap::new();
        headers.insert("authorization", auth("sns").parse().unwrap());
        let resp = d
            .dispatch(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
            )
            .await;
        assert_eq!(resp.status(), 400);
    }

    #[tokio::test]
    async fn unresolved_returns_400() {
        let d = dispatcher("http://127.0.0.1:1");
        let resp = d
            .dispatch(
                &Method::GET,
                &"/".parse().unwrap(),
                &HeaderMap::new(),
                Bytes::new(),
                "rid",
            )
            .await;
        assert_eq!(resp.status(), 400);
    }

    #[tokio::test]
    async fn routing_confluence_under_concurrency() {
        let d = Arc::new(dispatcher("http://127.0.0.1:1"));
        d.registry_register_test_handler("lambda");

        let mut handles = Vec::new();
        for i in 0..60u32 {
            let d = d.clone();
            handles.push(tokio::spawn(async move {
                let (headers, expected): (HeaderMap, u16) = match i % 3 {
                    // unavailable optional fallback -> AWS UnsupportedOperation
                    0 => {
                        let mut h = HeaderMap::new();
                        h.insert("authorization", auth("sns").parse().unwrap());
                        (h, 400)
                    }
                    // native handler -> 200
                    1 => {
                        let mut h = HeaderMap::new();
                        h.insert("authorization", auth("lambda").parse().unwrap());
                        (h, 200)
                    }
                    // unresolved -> 400
                    _ => (HeaderMap::new(), 400),
                };
                let resp = d
                    .dispatch(
                        &Method::POST,
                        &"/".parse().unwrap(),
                        &headers,
                        Bytes::new(),
                        "rid",
                    )
                    .await;
                (resp.status().as_u16(), expected)
            }));
        }

        for h in handles {
            let (got, expected) = h.await.unwrap();
            assert_eq!(
                got, expected,
                "concurrent dispatch produced a different decision"
            );
        }
    }

    #[tokio::test]
    async fn unhealthy_backend_fast_fails_without_forwarding() {
        // An unhealthy fallback exposes the native boundary without forwarding.
        let backend = spawn_ok_backend().await;
        let d = dispatcher_with_health(&backend, false);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", auth("sns").parse().unwrap());
        let resp = d
            .dispatch(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
            )
            .await;
        assert_eq!(
            resp.status(),
            400,
            "fast-fail should not forward to the live backend"
        );
    }

    #[tokio::test]
    async fn oam_without_available_fallback_has_an_aws_rest_json_error() {
        let d = dispatcher_with_health("http://127.0.0.1:1", false);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", auth("oam").parse().unwrap());
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        let response = d
            .dispatch(
                &Method::POST,
                &"/ListLinks".parse().unwrap(),
                &headers,
                Bytes::from_static(b"{}"),
                "oam-repro",
            )
            .await;
        assert_eq!(response.status(), 400);
        assert_eq!(
            response.headers()["x-amzn-errortype"],
            "UnsupportedOperation"
        );
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(body["message"]
            .as_str()
            .unwrap()
            .contains("optional fallback backend is unavailable"));
    }

    #[tokio::test]
    async fn healthy_backend_forwards_and_returns_200() {
        let backend = spawn_ok_backend().await;
        let d = dispatcher_with_health(&backend, true);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", auth("sns").parse().unwrap());
        let resp = d
            .dispatch(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
            )
            .await;
        assert_eq!(resp.status(), 200);
    }

    /// Echoes whether Core attested the ECR token request.
    struct EcrAttestationHandler;

    #[async_trait::async_trait]
    impl NativeHandler for EcrAttestationHandler {
        async fn handle(&self, request: ServiceRequest) -> Response {
            let attested = request
                .headers
                .get("x-locallycloud-verified-ecr-sigv4")
                .is_some_and(|value| value == "1");
            Response::new(Body::from(format!("attested={attested}")))
        }
    }

    /// Dispatches `GetAuthorizationToken` with an optional IAM mode and returns status and body.
    async fn dispatch_ecr_token(
        verifier: Option<ModeVerifier>,
        signed: bool,
        forged_attestation: bool,
    ) -> (u16, String) {
        let registry = ServiceRegistry::with_known_services();
        if let Some(verifier) = verifier {
            registry.register_native_with_authorization_evaluator(
                ServiceName::new("iam"),
                ServiceMetadata::new(AwsProtocol::Query, None),
                Arc::new(OkHandler),
                Arc::new(verifier),
            );
        }
        registry.register_native(
            ServiceName::new("ecr"),
            ServiceMetadata::new(
                AwsProtocol::Json11,
                Some("AmazonEC2ContainerRegistry_V20150921"),
            ),
            Arc::new(EcrAttestationHandler),
        );
        let dispatcher = InternalDispatcher::new(
            registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-target",
            "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken"
                .parse()
                .unwrap(),
        );
        if signed {
            headers.insert("authorization", "AWS4-HMAC-SHA256 Credential=AKIAFORGED/20260101/us-east-1/ecr/aws4_request, SignedHeaders=host;x-amz-date;x-amz-target, Signature=0000000000000000000000000000000000000000000000000000000000000000".parse().unwrap());
        }
        if forged_attestation {
            headers.insert("x-locallycloud-verified-ecr-sigv4", "1".parse().unwrap());
        }
        headers.insert("x-amz-date", "20260101T000000Z".parse().unwrap());
        headers.insert("host", "localhost".parse().unwrap());
        let response = dispatcher
            .dispatch(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::from_static(b"{}"),
                "rid",
            )
            .await;
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn strict_mode_rejects_forged_ecr_token_signature() {
        let strict = ModeVerifier {
            strict: true,
            accepts_signature: false,
        };
        let (status, body) = dispatch_ecr_token(Some(strict), true, true).await;
        assert_eq!(status, 403);
        assert!(body.contains("SignatureDoesNotMatch"));
    }

    #[tokio::test]
    async fn strict_mode_attests_verified_ecr_token_request() {
        let strict = ModeVerifier {
            strict: true,
            accepts_signature: true,
        };
        assert_eq!(
            dispatch_ecr_token(Some(strict), true, false).await,
            (200, "attested=true".into())
        );
    }

    #[tokio::test]
    async fn permissive_mode_attests_any_sigv4_ecr_token_request() {
        let permissive = ModeVerifier {
            strict: false,
            accepts_signature: false,
        };
        assert_eq!(
            dispatch_ecr_token(Some(permissive), true, false).await,
            (200, "attested=true".into())
        );
        assert_eq!(
            dispatch_ecr_token(None, true, false).await,
            (200, "attested=true".into())
        );
    }

    #[tokio::test]
    async fn forged_ecr_attestation_is_stripped_from_unsigned_request() {
        let permissive = ModeVerifier {
            strict: false,
            accepts_signature: false,
        };
        assert_eq!(
            dispatch_ecr_token(Some(permissive), false, true).await,
            (200, "attested=false".into())
        );
        assert_eq!(
            dispatch_ecr_token(None, false, true).await,
            (200, "attested=false".into())
        );
    }

    /// Streams `PATCH /v2/...` bodies and reports how many bytes it read.
    struct StreamingHandler;

    #[async_trait::async_trait]
    impl NativeHandler for StreamingHandler {
        async fn handle(&self, request: ServiceRequest) -> Response {
            Response::new(format!("buffered {}", request.body.len()).into())
        }

        fn streams_request_body(&self, method: &Method, uri: &Uri, _: &HeaderMap) -> bool {
            *method == Method::PATCH && uri.path().starts_with("/v2/")
        }

        async fn handle_streaming(
            &self,
            request: ServiceRequest,
            body: axum::body::Body,
        ) -> Response {
            let read = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            Response::new(format!("streamed {} after {}", read.len(), request.body.len()).into())
        }
    }

    #[tokio::test]
    async fn only_opted_in_unsigned_requests_stream_their_body() {
        let registry = ServiceRegistry::with_known_services();
        registry.register_native(
            ServiceName::new("ecr"),
            ServiceMetadata::new(
                AwsProtocol::Json11,
                Some("AmazonEC2ContainerRegistry_V20150921"),
            ),
            Arc::new(StreamingHandler),
        );
        let dispatcher = InternalDispatcher::new(
            registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let upload: Uri = "/v2/team/app/blobs/uploads/id".parse().unwrap();
        let mut basic = HeaderMap::new();
        basic.insert("host", "localhost".parse().unwrap());
        basic.insert("authorization", "Basic QVdTOnRva2Vu".parse().unwrap());
        assert!(dispatcher.streams_body(&Method::PATCH, &upload, &basic));
        // Not opted in by the handler.
        assert!(!dispatcher.streams_body(&Method::PUT, &upload, &basic));
        // A SigV4 claim needs the body for signature verification.
        let mut signed = basic.clone();
        signed.insert(
            "authorization",
            "AWS4-HMAC-SHA256 Credential=AKIA/20260101/us-east-1/ecr/aws4_request"
                .parse()
                .unwrap(),
        );
        assert!(!dispatcher.streams_body(&Method::PATCH, &upload, &signed));
        let presigned: Uri = "/v2/team/app/blobs/uploads/id?X-Amz-Credential=AKIA%2F20260101%2Fus-east-1%2Fecr%2Faws4_request"
            .parse()
            .unwrap();
        assert!(!dispatcher.streams_body(&Method::PATCH, &presigned, &basic));

        let body = |response: Response| async move {
            String::from_utf8(
                axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap()
        };
        let streamed = dispatcher
            .dispatch_streaming(
                &Method::PATCH,
                &upload,
                &basic,
                axum::body::Body::from(vec![7u8; 3000]),
                "rid",
                None,
            )
            .await;
        assert_eq!(body(streamed).await, "streamed 3000 after 0");
        // A stream that the full routing context does not accept never reaches a handler.
        let refused = dispatcher
            .dispatch_streaming(
                &Method::PUT,
                &upload,
                &basic,
                axum::body::Body::from(vec![7u8; 3000]),
                "rid",
                None,
            )
            .await;
        assert_eq!(refused.status(), 400);
    }

    #[tokio::test]
    async fn ecs_ingress_uses_iam_mode_without_accepting_forged_attestation() {
        for strict in [false, true] {
            for accepts_signature in [false, true] {
                let registry = ServiceRegistry::with_known_services();
                registry.register_native_with_authorization_evaluator(
                    ServiceName::new("iam"),
                    ServiceMetadata::new(AwsProtocol::Query, None),
                    Arc::new(OkHandler),
                    Arc::new(ModeVerifier {
                        strict,
                        accepts_signature,
                    }),
                );
                registry.register_native(
                    ServiceName::new("ecs"),
                    ServiceMetadata::new(
                        AwsProtocol::Json11,
                        Some("AmazonEC2ContainerServiceV20141113"),
                    ),
                    Arc::new(OkHandler),
                );
                let dispatcher = InternalDispatcher::new(
                    registry,
                    ProxyConfig {
                        backend_url: "http://127.0.0.1:1".into(),
                        upstream_timeout: Duration::from_secs(2),
                    },
                    LegacyHealth::new(false),
                    "us-east-1".into(),
                    "000000000000".into(),
                );
                let mut headers = HeaderMap::new();
                headers.insert(
                    "x-amz-target",
                    "AmazonEC2ContainerServiceV20141113.ListClusters"
                        .parse()
                        .unwrap(),
                );
                headers.insert("authorization", auth("ecs").parse().unwrap());
                headers.insert(
                    "x-locallycloud-verified-external-sigv4",
                    "1".parse().unwrap(),
                );
                let response = dispatcher
                    .dispatch(
                        &Method::POST,
                        &"/".parse().unwrap(),
                        &headers,
                        Bytes::from_static(b"{}"),
                        "ecs-mode",
                    )
                    .await;
                assert_eq!(
                    response.status(),
                    if strict && !accepts_signature {
                        403
                    } else {
                        200
                    }
                );
                headers.insert(
                    "x-amz-target",
                    HeaderValue::from_static(ecs::REGISTER_CONTAINER_INSTANCE_TARGET),
                );
                let registration = dispatcher
                    .dispatch(
                        &Method::POST,
                        &"/".parse().unwrap(),
                        &headers,
                        Bytes::from_static(b"{}"),
                        "ecs-boot-registration",
                    )
                    .await;
                assert_eq!(
                    registration.status(),
                    if accepts_signature { 200 } else { 403 }
                );
            }
        }
    }

    struct PeerCapture;

    #[async_trait::async_trait]
    impl NativeHandler for PeerCapture {
        async fn handle(&self, request: ServiceRequest) -> Response {
            let peer = request
                .headers
                .get("x-locallycloud-trusted-peer-ip")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("absent");
            Response::builder()
                .status(200)
                .body(Body::from(peer.to_string()))
                .unwrap()
        }
    }

    struct TransportCapture;
    #[async_trait::async_trait]
    impl NativeHandler for TransportCapture {
        async fn handle(&self, request: ServiceRequest) -> Response {
            let transport = request
                .headers
                .get("x-locallycloud-verified-secure-transport")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("absent");
            let peer = request
                .headers
                .get("x-locallycloud-trusted-peer-ip")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("absent");
            Response::builder()
                .status(200)
                .body(Body::from(format!("{transport}/{peer}")))
                .unwrap()
        }
    }

    #[tokio::test]
    async fn socket_attests_transport_and_scoped_calls_redact_network_context() {
        let registry = ServiceRegistry::with_known_services();
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            Arc::new(TransportCapture),
        );
        let dispatcher = InternalDispatcher::new(
            registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(true),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let mut headers = HeaderMap::new();
        headers.insert("authorization", auth("s3").parse().unwrap());
        headers.insert(
            "x-locallycloud-verified-secure-transport",
            HeaderValue::from_static("true"),
        );
        headers.insert(
            "x-locallycloud-trusted-peer-ip",
            HeaderValue::from_static("203.0.113.7"),
        );
        headers.insert(
            "forwarded",
            HeaderValue::from_static("for=203.0.113.7;proto=https"),
        );
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        let uri = "/bucket/key".parse().unwrap();
        let untrusted = dispatcher
            .dispatch(&Method::GET, &uri, &headers, Bytes::new(), "rid")
            .await;
        assert_eq!(
            &axum::body::to_bytes(untrusted.into_body(), usize::MAX)
                .await
                .unwrap()[..],
            b"absent/absent"
        );
        for secure in [false, true] {
            let response = dispatcher
                .dispatch_verified_connection(
                    &Method::GET,
                    &uri,
                    &headers,
                    Bytes::new(),
                    "rid",
                    "127.0.0.1".parse().unwrap(),
                    secure,
                )
                .await;
            assert_eq!(
                &axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap()[..],
                format!("{secure}/127.0.0.1").as_bytes()
            );
        }
        let internal = dispatcher
            .dispatch_scoped(
                &Method::GET,
                &uri,
                &headers,
                Bytes::new(),
                "rid",
                "000000000000",
                "us-east-1",
            )
            .await;
        assert_eq!(
            &axum::body::to_bytes(internal.into_body(), usize::MAX)
                .await
                .unwrap()[..],
            b"absent/absent"
        );
        let suppressed = dispatcher
            .dispatch_scoped_suppressed(
                &Method::GET,
                &uri,
                &headers,
                Bytes::new(),
                "rid",
                "000000000000",
                "us-east-1",
            )
            .await;
        assert_eq!(
            &axum::body::to_bytes(suppressed.into_body(), usize::MAX)
                .await
                .unwrap()[..],
            b"absent/absent"
        );
    }

    #[tokio::test]
    async fn only_verified_peer_reaches_api_gateway() {
        let reg = ServiceRegistry::with_known_services();
        reg.register_native(
            ServiceName::new("execute-api"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            Arc::new(PeerCapture),
        );
        let dispatcher = InternalDispatcher::new(
            reg,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(true),
            "us-east-1".to_string(),
            "000000000000".to_string(),
        );
        let mut headers = HeaderMap::new();
        headers.insert("authorization", auth("execute-api").parse().unwrap());
        headers.insert(
            "x-locallycloud-trusted-peer-ip",
            "203.0.113.7".parse().unwrap(),
        );
        let absent = dispatcher
            .dispatch(
                &Method::GET,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
            )
            .await;
        let absent = axum::body::to_bytes(absent.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&absent[..], b"absent");
        let verified = dispatcher
            .dispatch_verified_peer(
                &Method::GET,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
                "127.0.0.1".parse().unwrap(),
            )
            .await;
        let verified = axum::body::to_bytes(verified.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&verified[..], b"127.0.0.1");
    }

    #[tokio::test]
    async fn native_handler_is_invoked() {
        let reg = ServiceRegistry::with_known_services();
        reg.register_native(
            ServiceName::new("lambda"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            Arc::new(OkHandler),
        );
        let d = InternalDispatcher::new(
            reg,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(true),
            "us-east-1".to_string(),
            "000000000000".to_string(),
        );
        let mut headers = HeaderMap::new();
        headers.insert("authorization", auth("lambda").parse().unwrap());
        let resp = d
            .dispatch(
                &Method::POST,
                &"/2015-03-31/functions".parse().unwrap(),
                &headers,
                Bytes::new(),
                "rid",
            )
            .await;
        assert_eq!(resp.status(), 200);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"native-ok");
    }

    impl InternalDispatcher {
        fn registry_register_test_handler(&self, name: &str) {
            let registry = self
                .registry
                .upgrade()
                .expect("standalone dispatcher retains registry");
            let service_name = ServiceName::new(name);
            let metadata = registry
                .lookup(&service_name)
                .expect("test service is registered")
                .metadata;
            registry.register_native(service_name, metadata, Arc::new(OkHandler));
        }
    }

    #[tokio::test]
    async fn cross_service_payload_passes_through_unchanged() {
        let reg = ServiceRegistry::with_known_services();
        reg.register_native(
            ServiceName::new("lambda"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            Arc::new(EchoHandler),
        );
        let d = InternalDispatcher::new(
            reg,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(true),
            "us-east-1".to_string(),
            "000000000000".to_string(),
        );
        let mut headers = HeaderMap::new();
        headers.insert("authorization", auth("lambda").parse().unwrap());
        // A UTF-8 payload with multibyte characters must round-trip byte-for-byte.
        let payload = "café — 日本語 — 🚀".as_bytes().to_vec();
        let resp = d
            .dispatch(
                &Method::POST,
                &"/2015-03-31/functions/f/invocations".parse().unwrap(),
                &headers,
                Bytes::from(payload.clone()),
                "rid",
            )
            .await;
        assert_eq!(resp.status(), 200);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            &body[..],
            &payload[..],
            "payload must pass through without lossy re-encoding"
        );
    }
    struct CaptureObserver(std::sync::Mutex<Vec<DispatchOutcome>>);

    impl crate::audit::CompletionObserver for CaptureObserver {
        fn observe(&self, outcome: DispatchOutcome) {
            self.0.lock().unwrap().push(outcome);
        }
    }

    struct PanicObserver;

    impl crate::audit::CompletionObserver for PanicObserver {
        fn observe(&self, _outcome: DispatchOutcome) {
            panic!("observer fault");
        }
    }

    #[tokio::test]
    async fn completed_dispatch_is_scoped_once_and_client_cannot_suppress() {
        let reg = ServiceRegistry::with_known_services();
        reg.register_native(
            ServiceName::new("sqs"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("AmazonSQS")),
            Arc::new(OkHandler),
        );
        let capture = Arc::new(CaptureObserver(std::sync::Mutex::new(Vec::new())));
        reg.set_completion_observer(capture.clone());
        let d = InternalDispatcher::new(
            reg,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(true),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let mut headers = HeaderMap::new();
        headers.insert("authorization", auth("sqs").parse().unwrap());
        headers.insert("x-amz-target", "AmazonSQS.CreateQueue".parse().unwrap());
        headers.insert("x-locallycloud-audit-suppress", "true".parse().unwrap());
        let response = d
            .dispatch_scoped(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::from_static(br#"{"QueueName":"test","Password":"never-observe"}"#),
                "request-one",
                "111111111111",
                "eu-west-1",
            )
            .await;
        assert_eq!(response.status(), 200);
        for _ in 0..50 {
            if capture.0.lock().unwrap().len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        {
            let events = capture.0.lock().unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].operation, "CreateQueue");
            assert_eq!(events[0].account_id, "111111111111");
            assert_eq!(events[0].region, "eu-west-1");
            assert_eq!(events[0].http_status, 200);
            assert!(!format!("{:?}", events[0]).contains("never-observe"));
        }
        let response = d
            .dispatch_scoped_suppressed(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "request-two",
                "111111111111",
                "eu-west-1",
            )
            .await;
        assert_eq!(response.status(), 200);
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(capture.0.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn dashboard_reads_skip_activity_but_writes_and_audit_remain_visible() {
        struct FailedHandler;
        #[async_trait::async_trait]
        impl NativeHandler for FailedHandler {
            async fn handle(&self, _: ServiceRequest) -> Response {
                Response::builder()
                    .status(400)
                    .header("x-amzn-errortype", "QueueDoesNotExist")
                    .body(Body::from("private-response"))
                    .unwrap()
            }
        }
        let reg = ServiceRegistry::with_known_services();
        reg.register_native(
            ServiceName::new("sqs"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("AmazonSQS")),
            Arc::new(FailedHandler),
        );
        reg.register_native(
            ServiceName::new("dynamodb"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("DynamoDB_20120810")),
            Arc::new(FailedHandler),
        );
        let observer = Arc::new(CaptureObserver(std::sync::Mutex::new(Vec::new())));
        reg.set_completion_observer(observer.clone());
        let dispatcher = InternalDispatcher::new(
            reg.clone(),
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(true),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let mut headers = HeaderMap::new();
        for (index, operation) in ["GetQueueUrl", "GetQueueUrl", "SendMessage"]
            .iter()
            .enumerate()
        {
            headers.insert(
                "x-amz-target",
                format!("AmazonSQS.{operation}").parse().unwrap(),
            );
            if index > 0 {
                headers.insert("x-locallycloud-dashboard", "1".parse().unwrap());
            }
            let response = dispatcher
                .dispatch(
                    &Method::POST,
                    &"/".parse().unwrap(),
                    &headers,
                    Bytes::from_static(
                        br#"{"QueueUrl":"http://localhost/queue","MessageBody":"private-payload"}"#,
                    ),
                    "request-id",
                )
                .await;
            assert_eq!(response.status(), 400);
        }
        for operation in ["Scan", "Query"] {
            headers.insert(
                "x-amz-target",
                format!("DynamoDB_20120810.{operation}").parse().unwrap(),
            );
            dispatcher
                .dispatch(
                    &Method::POST,
                    &"/".parse().unwrap(),
                    &headers,
                    Bytes::from_static(br#"{"TableName":"orders"}"#),
                    "request-id",
                )
                .await;
        }
        let snapshot = reg.activity.snapshot();
        assert_eq!(snapshot.records.len(), 2);
        let serialized = serde_json::to_string(&snapshot).unwrap();
        assert!(serialized.contains("QueueDoesNotExist"));
        assert!(!serialized.contains("private-payload"));
        assert!(!serialized.contains("private-response"));
        for _ in 0..50 {
            if observer.0.lock().unwrap().len() == 5 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(observer.0.lock().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn observer_panic_does_not_change_response() {
        let reg = ServiceRegistry::with_known_services();
        reg.register_native(
            ServiceName::new("sqs"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("AmazonSQS")),
            Arc::new(OkHandler),
        );
        reg.set_completion_observer(Arc::new(PanicObserver));
        let d = InternalDispatcher::new(
            reg,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(true),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let mut headers = HeaderMap::new();
        headers.insert("authorization", auth("sqs").parse().unwrap());
        let response = d
            .dispatch(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::new(),
                "request-one",
            )
            .await;
        assert_eq!(response.status(), 200);
    }
}

#[cfg(test)]
mod kms_alias_context_tests {
    use super::kms::*;
    use super::*;
    use std::sync::RwLock;

    struct Metadata(RwLock<Option<Vec<String>>>);
    impl KmsInternalApi for Metadata {
        fn resource_aliases(&self, _: &str) -> Result<Vec<String>, KmsInternalError> {
            self.0
                .read()
                .unwrap()
                .clone()
                .ok_or(KmsInternalError::Unavailable)
        }
        fn encrypt(&self, _: KmsEncryptRequest) -> Result<KmsEncryptOutput, KmsInternalError> {
            Err(KmsInternalError::Unavailable)
        }
        fn generate_data_key(
            &self,
            _: KmsGenerateDataKeyRequest,
        ) -> Result<KmsGenerateDataKeyOutput, KmsInternalError> {
            Err(KmsInternalError::Unavailable)
        }
        fn decrypt(&self, _: KmsDecryptRequest) -> Result<KmsDecryptOutput, KmsInternalError> {
            Err(KmsInternalError::Unavailable)
        }
        fn validate_key(
            &self,
            _: KmsValidateKeyRequest,
        ) -> Result<KmsValidateKeyOutput, KmsInternalError> {
            Err(KmsInternalError::Unavailable)
        }
    }
    #[async_trait::async_trait]
    impl crate::handler::NativeHandler for Metadata {
        async fn handle(&self, _: ServiceRequest) -> Response {
            Response::new(axum::body::Body::empty())
        }
    }
    #[test]
    fn aliases_are_authoritative_live_absent_when_empty_and_fail_closed() {
        let registry = Arc::new(ServiceRegistry::new());
        let metadata = Arc::new(Metadata(RwLock::new(Some(vec!["alias/current".into()]))));
        registry.register_native_with_kms_api(
            ServiceName::new("kms"),
            crate::registry::ServiceMetadata::new(AwsProtocol::Json11, None),
            metadata.clone(),
            metadata.clone(),
        );
        let dispatcher = InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:9".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let request = || authorization::AuthorizationRequest {
            request_identity: RequestIdentity {
                account_id: "000000000000".into(),
                access_key_id: None,
                arn: None,
            },
            delegated_identity: None,
            source_service: "s3".into(),
            action: "kms:Decrypt".into(),
            resource: "arn:aws:kms:us-east-1:000000000000:key/example".into(),
            context: std::collections::BTreeMap::from([(
                "kms:ResourceAliases".into(),
                vec!["alias/spoofed".into()],
            )]),
        };
        let context = dispatcher.kms_identity_context(request()).unwrap().context;
        assert_eq!(context.len(), 1);
        assert_eq!(context["kms:resourcealiases"], vec!["alias/current"]);
        *metadata.0.write().unwrap() = Some(vec![]);
        assert!(dispatcher
            .kms_identity_context(request())
            .unwrap()
            .context
            .is_empty());
        *metadata.0.write().unwrap() = None;
        assert!(dispatcher.kms_identity_context(request()).is_err());
        assert!(!dispatcher.identity_policy_allows(request()));
        assert!(dispatcher.identity_policy_denies(request()));
    }
}
