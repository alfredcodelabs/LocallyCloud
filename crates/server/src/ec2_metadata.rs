//! Instance-local IMDS subset for metadata from the native EC2 control plane.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use axum::body::{to_bytes, Bytes};
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use hmac::{Hmac, Mac};
use http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use locallycloud_compute::runtime::RuntimeError;
use locallycloud_compute::youki::{IsolatedGuestSetup, YoukiRuntime};
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::integration::authorization::{
    verified_external_caller, AuthorizationError, AuthorizationEvaluator, Ec2InstanceProfile,
    ServiceRoleAuthorizationRequest, ServiceRoleCredentials, SigningCredentials,
};
use locallycloud_core::integration::{ecs::REGISTER_CONTAINER_INSTANCE_TARGET, RequestIdentity};
use locallycloud_core::registry::{AwsProtocol, ServiceName, ServiceRegistry};
use locallycloud_core::router::{
    extract_region_from_credential_scope, extract_service_from_credential_scope,
};
use locallycloud_core::tls::{normalize_http2_authority, DomainListener, GuestCallbackTls};
use locallycloud_core::{
    handler::ServiceRequest, integration::ecs::ContainerInstanceVerificationError,
    integration::sigv4,
};
use locallycloud_ec2::{
    InstanceLaunchIdentity, InstanceMetadataOptions, InstanceSpec, MetadataHttpEndpoint,
    MetadataHttpTokens, PreparedMetadataUpdate,
};
use sha2::Sha256;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::rustls::{
    self,
    pki_types::{pem::PemObject, CertificateDer, ServerName},
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::ecs_guest::{GuestConnection, LimitedListener};

const METADATA_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
const METADATA_PORT: u16 = 80;
const ECS_REGISTRATION_PORT: u16 = 443;
const ECS_REGISTRATION_METADATA_PATH: &str = "/latest/locallycloud/ecs/registration";
const MAX_REGISTRATION_BODY: usize = 256 * 1024;
const MAX_REGISTRATION_ERROR: usize = 4096;
const REGISTRATION_READ_TIMEOUT: Duration = Duration::from_secs(5);
const TOKEN_TTL_HEADER: &str = "x-aws-ec2-metadata-token-ttl-seconds";
const TOKEN_HEADER: &str = "x-aws-ec2-metadata-token";
const USER_DATA_PATH: &str = "/latest/user-data";
const MAX_TOKEN_TTL_SECS: u64 = 21_600;
const MAX_ACTIVE_SESSIONS: usize = 64;
const MAX_METADATA_CONNECTIONS: usize = 8;
const CREDENTIAL_REFRESH_WINDOW: time::Duration = time::Duration::minutes(5);
const EC2_PRINCIPAL: &str = "ec2.amazonaws.com";
const DOCUMENT_MAC_BYTES: usize = 32;
type DocumentMac = Hmac<Sha256>;

#[derive(Clone)]
struct CachedCredentials {
    credentials: ServiceRoleCredentials,
    issued_at: String,
    expires: OffsetDateTime,
}

enum ProfileCredentialError {
    Metadata(StatusCode),
    Role(AuthorizationError),
}

struct ProfileMetadata {
    binding: Ec2InstanceProfile,
    account: String,
    region: String,
    instance_id: String,
    boot_id: String,
    document_key: Zeroizing<[u8; 16]>,
    attached_at: String,
    registry: Weak<ServiceRegistry>,
    credentials: tokio::sync::Mutex<Option<CachedCredentials>>,
    registration_tls: Option<Arc<GuestCallbackTls>>,
}

impl ProfileMetadata {
    fn document_mac(&self, document: &str) -> DocumentMac {
        let mut mac = DocumentMac::new_from_slice(self.document_key.as_ref())
            .expect("HMAC accepts every key length");
        mac.update(document.as_bytes());
        mac
    }

    fn evaluator(&self) -> Result<Arc<dyn AuthorizationEvaluator>, StatusCode> {
        self.registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)
    }

    fn verify_binding(&self, evaluator: &dyn AuthorizationEvaluator) -> Result<(), StatusCode> {
        let profile = evaluator
            .resolve_ec2_instance_profile(&self.account, &self.binding.arn)
            .map_err(|error| match error {
                AuthorizationError::Unavailable | AuthorizationError::Internal => {
                    StatusCode::SERVICE_UNAVAILABLE
                }
                _ => StatusCode::NOT_FOUND,
            })?;
        if profile != self.binding {
            return Err(StatusCode::NOT_FOUND);
        }
        Ok(())
    }

    fn verify_trust(
        &self,
        evaluator: &dyn AuthorizationEvaluator,
    ) -> Result<(), AuthorizationError> {
        evaluator.authorize_service_role_trust(ServiceRoleAuthorizationRequest {
            caller: RequestIdentity {
                account_id: self.account.clone(),
                access_key_id: None,
                arn: None,
            },
            delegated_caller: None,
            caller_context: Default::default(),
            role_arn: self.binding.role_arn.clone(),
            service_principal: EC2_PRINCIPAL.into(),
            source_arn: Some(format!(
                "arn:aws:ec2:{}:{}:instance/{}",
                self.region, self.account, self.instance_id
            )),
            execution_region: Some(self.region.clone()),
            action: "sts:AssumeRole".into(),
            resource: self.binding.role_arn.clone(),
        })
    }

    async fn live_credentials(
        self: &Arc<Self>,
    ) -> Result<CachedCredentials, ProfileCredentialError> {
        use ProfileCredentialError::{Metadata, Role};
        let mut cached = self.credentials.lock().await;
        let evaluator = self.evaluator().map_err(Metadata)?;
        self.verify_binding(evaluator.as_ref()).map_err(Metadata)?;
        self.verify_trust(evaluator.as_ref()).map_err(Role)?;
        let now = OffsetDateTime::now_utc();
        if cached
            .as_ref()
            .is_none_or(|entry| entry.expires - now <= CREDENTIAL_REFRESH_WINDOW)
        {
            let profile = self.clone();
            let credentials = tokio::task::spawn_blocking(move || {
                evaluator.issue_ec2_instance_profile_credentials(
                    &profile.account,
                    &profile.region,
                    &profile.instance_id,
                    &profile.boot_id,
                    &profile.binding,
                )
            })
            .await
            .map_err(|_| Metadata(StatusCode::SERVICE_UNAVAILABLE))?
            .map_err(Role)?;
            let expires = OffsetDateTime::parse(&credentials.expiration, &Rfc3339)
                .map_err(|_| Metadata(StatusCode::SERVICE_UNAVAILABLE))?;
            if expires <= now {
                return Err(Metadata(StatusCode::SERVICE_UNAVAILABLE));
            }
            *cached = Some(CachedCredentials {
                credentials,
                issued_at: now
                    .format(&Rfc3339)
                    .map_err(|_| Metadata(StatusCode::SERVICE_UNAVAILABLE))?,
                expires,
            });
        }
        cached
            .clone()
            .ok_or(Metadata(StatusCode::SERVICE_UNAVAILABLE))
    }
}

struct MetadataAccess {
    options: InstanceMetadataOptions,
    sessions: HashMap<Uuid, Instant>,
}

impl MetadataAccess {
    fn new(options: InstanceMetadataOptions) -> Self {
        Self {
            options,
            sessions: HashMap::new(),
        }
    }

    fn enabled(&self) -> bool {
        self.options.http_endpoint == MetadataHttpEndpoint::Enabled
    }

    fn apply(&mut self, options: InstanceMetadataOptions) {
        if self.options.http_endpoint != options.http_endpoint {
            self.sessions.clear();
        }
        self.options = options;
    }
}

struct Metadata {
    access: Mutex<MetadataAccess>,
    document: String,
    user_data: Option<Bytes>,
    profile: Option<Arc<ProfileMetadata>>,
}

#[derive(Clone, Copy)]
enum TokenRequirement {
    Configured,
    Required,
}

impl Metadata {
    fn access(&self) -> std::sync::MutexGuard<'_, MetadataAccess> {
        self.access
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/latest/api/token", put(issue_token))
            .route(USER_DATA_PATH, get(user_data))
            .route(ECS_REGISTRATION_METADATA_PATH, get(registration_endpoint))
            .route("/latest/dynamic/instance-identity/document", get(document))
            .route("/latest/dynamic/instance-identity/document/", get(document))
            .route(
                "/latest/dynamic/instance-identity/signature",
                get(signature),
            )
            .route(
                "/latest/dynamic/instance-identity/signature/",
                get(signature),
            )
            .route("/latest/meta-data/iam/info", get(profile_info))
            .route("/latest/meta-data/iam/security-credentials", get(role_name))
            .route(
                "/latest/meta-data/iam/security-credentials/",
                get(role_name),
            )
            .route(
                "/latest/meta-data/iam/security-credentials/{role}",
                get(role_credentials),
            )
            .with_state(self)
    }
}

async fn issue_token(
    State(metadata): State<Arc<Metadata>>,
    version: Version,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    if !matches!(version, Version::HTTP_10 | Version::HTTP_11) {
        return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
    }
    if headers.contains_key("x-forwarded-for") {
        return Err(StatusCode::FORBIDDEN);
    }
    let ttl = headers
        .get(TOKEN_TTL_HEADER)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.parse::<u64>().ok())
        .filter(|ttl| (1..=MAX_TOKEN_TTL_SECS).contains(ttl))
        .ok_or(StatusCode::BAD_REQUEST)?;
    let mut access = metadata.access();
    if !access.enabled() {
        return Err(StatusCode::NOT_FOUND);
    }
    let sessions = &mut access.sessions;
    let now = Instant::now();
    sessions.retain(|_, expires| *expires > now);
    if sessions.len() >= MAX_ACTIVE_SESSIONS {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let token = Uuid::new_v4();
    sessions.insert(token, now + Duration::from_secs(ttl));
    Ok(([(TOKEN_TTL_HEADER, ttl.to_string())], token.to_string()).into_response())
}

fn validate_token(
    metadata: &Metadata,
    requirement: TokenRequirement,
    version: Version,
    headers: &HeaderMap,
) -> Result<(), StatusCode> {
    if !matches!(version, Version::HTTP_10 | Version::HTTP_11) {
        return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
    }
    let access = metadata.access();
    if !access.enabled() {
        return Err(StatusCode::NOT_FOUND);
    }
    let tokens = match requirement {
        TokenRequirement::Configured => access.options.http_tokens,
        TokenRequirement::Required => MetadataHttpTokens::Required,
    };
    let mut supplied_tokens = headers.get_all(TOKEN_HEADER).iter();
    let supplied = match (supplied_tokens.next(), tokens) {
        (None, MetadataHttpTokens::Optional) => return Ok(()),
        (Some(token), _) if supplied_tokens.next().is_none() => token,
        _ => return Err(StatusCode::UNAUTHORIZED),
    };
    let token = Uuid::try_parse_ascii(supplied.as_bytes()).map_err(|_| StatusCode::UNAUTHORIZED)?;
    if access
        .sessions
        .get(&token)
        .is_none_or(|expires| *expires <= Instant::now())
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

async fn document(
    State(metadata): State<Arc<Metadata>>,
    version: Version,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    validate_token(&metadata, TokenRequirement::Configured, version, &headers)?;
    Ok(metadata.document.clone().into_response())
}

async fn user_data(
    State(metadata): State<Arc<Metadata>>,
    version: Version,
    headers: HeaderMap,
    method: Method,
) -> Result<Response, StatusCode> {
    if method != Method::GET {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    validate_token(&metadata, TokenRequirement::Configured, version, &headers)?;
    let data = metadata.user_data.clone().ok_or(StatusCode::NOT_FOUND)?;
    Ok(private_metadata_response(data))
}

fn profile_from_request<'a>(
    metadata: &'a Metadata,
    requirement: TokenRequirement,
    version: Version,
    headers: &HeaderMap,
    method: Method,
    uri: &Uri,
) -> Result<&'a Arc<ProfileMetadata>, StatusCode> {
    validate_token(metadata, requirement, version, headers)?;
    if method != Method::GET || uri.query().is_some() {
        return Err(StatusCode::NOT_FOUND);
    }
    metadata.profile.as_ref().ok_or(StatusCode::NOT_FOUND)
}

fn private_metadata_response(value: impl IntoResponse) -> Response {
    let mut response = value.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn signature(
    State(metadata): State<Arc<Metadata>>,
    version: Version,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Result<Response, StatusCode> {
    let profile = profile_from_request(
        &metadata,
        TokenRequirement::Configured,
        version,
        &headers,
        method,
        &uri,
    )?;
    Ok(private_metadata_response(
        STANDARD.encode(
            profile
                .document_mac(&metadata.document)
                .finalize()
                .into_bytes(),
        ),
    ))
}

async fn registration_endpoint(
    State(metadata): State<Arc<Metadata>>,
    version: Version,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Result<Response, StatusCode> {
    let profile = profile_from_request(
        &metadata,
        TokenRequirement::Required,
        version,
        &headers,
        method,
        &uri,
    )?;
    let tls = profile
        .registration_tls
        .as_ref()
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(private_metadata_response(axum::Json(serde_json::json!({
        "endpointUrl": format!("https://{METADATA_IP}:{ECS_REGISTRATION_PORT}"),
        "caCertificate": tls.ca_pem(),
    }))))
}

async fn register_instance(
    State(profile): State<Arc<ProfileMetadata>>,
    ConnectInfo(GuestConnection(connection)): ConnectInfo<GuestConnection>,
    mut request: Request,
) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let error = |code, status, message| {
        AwsError::new(code, message, status)
            .with_request_id(request_id.clone())
            .render(AwsProtocol::Json11)
            .into_response()
    };
    let denied = || {
        error(
            "AccessDeniedException",
            403,
            "EC2 registration requires this boot's instance profile and HTTPS endpoint",
        )
    };
    let expected_host = METADATA_IP.to_string();
    let explicit_port = format!("{expected_host}:{ECS_REGISTRATION_PORT}");
    if !connection.secure_transport
        || request.uri().query().is_some()
        || request
            .uri()
            .scheme_str()
            .is_some_and(|scheme| scheme != "https")
        || normalize_http2_authority(&mut request).is_err()
        || request
            .headers()
            .keys()
            .any(|name| name.as_str().starts_with("x-locallycloud-"))
    {
        return denied();
    }
    let headers = request.headers();
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    if !matches!(host, Some(host) if host == expected_host || host == explicit_port)
        || headers.get_all(header::HOST).iter().count() != 1
        || request
            .uri()
            .authority()
            .is_some_and(|authority| Some(authority.as_str()) != host)
        || headers.get_all("x-amz-target").iter().count() != 1
        || headers
            .get("x-amz-target")
            .and_then(|value| value.to_str().ok())
            != Some(REGISTER_CONTAINER_INSTANCE_TARGET)
        || headers.get_all(header::AUTHORIZATION).iter().count() != 1
    {
        return denied();
    }
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let service = ServiceName::new("ecs");
    if extract_service_from_credential_scope(authorization, None).as_ref() != Some(&service)
        || extract_region_from_credential_scope(authorization, None).as_deref()
            != Some(&profile.region)
    {
        return denied();
    }
    let caller = RequestIdentity {
        account_id: profile.account.clone(),
        access_key_id: authorization.and_then(RequestIdentity::access_key_from_authorization),
        arn: None,
    };
    let unavailable = || error("ServerException", 500, "ECS registration is unavailable");
    let Ok(evaluator) = profile.evaluator() else {
        return unavailable();
    };
    // This is an ownership filter. The external dispatcher still verifies the signature.
    if !evaluator.ec2_session_matches_boot(&caller, &profile.boot_id) {
        return denied();
    }
    let Some(dispatcher) = profile.registry.upgrade().and_then(|registry| {
        registry.native_handler(&service)?;
        registry.internal_dispatcher()
    }) else {
        return unavailable();
    };
    let (parts, body) = request.into_parts();
    let Ok(Ok(bytes)) = tokio::time::timeout(
        REGISTRATION_READ_TIMEOUT,
        to_bytes(body, MAX_REGISTRATION_BODY),
    )
    .await
    else {
        return error(
            "InvalidParameterException",
            400,
            "Invalid ECS registration request body",
        );
    };
    dispatcher
        .dispatch_verified_connection(
            &parts.method,
            &parts.uri,
            &parts.headers,
            bytes,
            &request_id,
            connection.peer.ip(),
            connection.secure_transport,
        )
        .await
}

async fn profile_info(
    State(metadata): State<Arc<Metadata>>,
    version: Version,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Result<Response, StatusCode> {
    let profile = profile_from_request(
        &metadata,
        TokenRequirement::Configured,
        version,
        &headers,
        method,
        &uri,
    )?;
    profile.verify_binding(profile.evaluator()?.as_ref())?;
    Ok(private_metadata_response(
        serde_json::json!({
            "Code": "Success",
            "LastUpdated": profile.attached_at,
            "InstanceProfileArn": profile.binding.arn,
            "InstanceProfileId": profile.binding.id,
        })
        .to_string(),
    ))
}

async fn role_name(
    State(metadata): State<Arc<Metadata>>,
    version: Version,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Result<Response, StatusCode> {
    let profile = profile_from_request(
        &metadata,
        TokenRequirement::Configured,
        version,
        &headers,
        method,
        &uri,
    )?;
    profile.verify_binding(profile.evaluator()?.as_ref())?;
    Ok(private_metadata_response(profile.binding.role_name.clone()))
}

async fn role_credentials(
    State(metadata): State<Arc<Metadata>>,
    Path(role): Path<String>,
    version: Version,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Result<Response, StatusCode> {
    let profile = profile_from_request(
        &metadata,
        TokenRequirement::Configured,
        version,
        &headers,
        method,
        &uri,
    )?;
    if role != profile.binding.role_name {
        return Err(StatusCode::NOT_FOUND);
    }
    let entry = match profile.live_credentials().await {
        Ok(entry) => entry,
        Err(ProfileCredentialError::Metadata(status)) => return Err(status),
        Err(ProfileCredentialError::Role(error)) => return role_error(error),
    };
    Ok(private_metadata_response(
        serde_json::json!({
            "Code": "Success",
            "LastUpdated": entry.issued_at,
            "Type": "AWS-HMAC",
            "AccessKeyId": entry.credentials.access_key_id,
            "SecretAccessKey": entry.credentials.secret_access_key,
            "Token": entry.credentials.session_token,
            "Expiration": entry.credentials.expiration,
        })
        .to_string(),
    ))
}

fn role_error(error: AuthorizationError) -> Result<Response, StatusCode> {
    match error {
        AuthorizationError::Denied => Ok(private_metadata_response(
            serde_json::json!({
                "Code": "AssumeRoleUnauthorizedAccess",
                "Message": "EC2 cannot assume the role associated with this instance profile."
            })
            .to_string(),
        )),
        _ => Err(StatusCode::SERVICE_UNAVAILABLE),
    }
}

pub(super) struct MetadataSetup {
    metadata: Arc<Metadata>,
    server: Mutex<Option<MetadataServer>>,
}

#[derive(Clone, Copy)]
pub(super) enum EcsBootstrapError {
    MetadataUnavailable,
    AccessDenied,
    ClusterNotFound,
    TransportUnavailable,
    RegistrationRejected,
}

impl EcsBootstrapError {
    pub(super) fn retryable(self) -> bool {
        matches!(self, Self::ClusterNotFound | Self::TransportUnavailable)
    }

    pub(super) fn cause_code(self) -> &'static str {
        match self {
            Self::MetadataUnavailable => "ecs_bootstrap_metadata_unavailable",
            Self::AccessDenied => "ecs_bootstrap_access_denied",
            Self::ClusterNotFound => "ecs_bootstrap_cluster_not_found",
            Self::TransportUnavailable => "ecs_bootstrap_transport_unavailable",
            Self::RegistrationRejected => "ecs_bootstrap_registration_rejected",
        }
    }
}

impl MetadataSetup {
    pub(super) fn new(
        spec: &InstanceSpec,
        identity: InstanceLaunchIdentity<'_>,
        registry: Weak<ServiceRegistry>,
        registration_tls: Option<Arc<GuestCallbackTls>>,
    ) -> Result<Self, String> {
        let pending_time = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(|_| "EC2 launch time is unavailable".to_owned())?;
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            architecture => architecture,
        };
        let document = serde_json::json!({
            "accountId": identity.account_id,
            "architecture": architecture,
            "availabilityZone": identity.availability_zone,
            "imageId": spec.image_id,
            "instanceId": spec.instance_id,
            "instanceType": spec.instance_type,
            "pendingTime": pending_time,
            "privateIp": spec.private_ip,
            "region": identity.region,
            "version": "2017-09-30"
        })
        .to_string();
        let profile = identity.profile.map(|binding| {
            Arc::new(ProfileMetadata {
                binding: binding.clone(),
                account: identity.account_id.to_owned(),
                region: identity.region.to_owned(),
                instance_id: spec.instance_id.clone(),
                boot_id: Uuid::new_v4().to_string(),
                document_key: Zeroizing::new(*Uuid::new_v4().as_bytes()),
                attached_at: pending_time,
                registry,
                credentials: tokio::sync::Mutex::new(None),
                registration_tls,
            })
        });
        Ok(Self {
            metadata: Arc::new(Metadata {
                access: Mutex::new(MetadataAccess::new(spec.metadata_options)),
                document,
                user_data: spec.user_data.clone().map(Bytes::from),
                profile,
            }),
            server: Mutex::new(None),
        })
    }

    pub(super) async fn registration_tls() -> Result<Arc<GuestCallbackTls>, String> {
        GuestCallbackTls::for_hostname(METADATA_IP.to_string())
            .await
            .map(Arc::new)
            .map_err(|_| "EC2 registration TLS is unavailable".to_owned())
    }

    pub(super) async fn register_ecs_boot(
        &self,
        runtime: &YoukiRuntime,
        cluster: &str,
        timeout: Duration,
    ) -> Result<(), EcsBootstrapError> {
        use EcsBootstrapError::*;
        if !self.metadata.access().enabled() {
            return Err(MetadataUnavailable);
        }
        let profile = self.metadata.profile.as_ref().ok_or(MetadataUnavailable)?;
        let identity = profile
            .registration_tls
            .as_ref()
            .ok_or(MetadataUnavailable)?;
        let document = &self.metadata.document;
        let signature = STANDARD.encode(profile.document_mac(document).finalize().into_bytes());
        let payload = serde_json::json!({
            "cluster": cluster,
            "instanceIdentityDocument": document,
            "instanceIdentityDocumentSignature": signature,
        });
        let body = Bytes::from(payload.to_string());
        let uri = Uri::from_static("/");
        let mut request = http::Request::builder()
            .method(Method::POST)
            .uri(uri.clone())
            .header(header::HOST, METADATA_IP.to_string())
            .header(header::CONTENT_TYPE, "application/x-amz-json-1.1")
            .header("x-amz-target", REGISTER_CONTAINER_INSTANCE_TARGET)
            .body(Full::new(body.clone()))
            .map_err(|_| RegistrationRejected)?;

        tokio::time::timeout(timeout, async {
            let credentials = profile
                .live_credentials()
                .await
                .map_err(|error| match error {
                    ProfileCredentialError::Role(AuthorizationError::Denied)
                    | ProfileCredentialError::Metadata(StatusCode::NOT_FOUND) => AccessDenied,
                    ProfileCredentialError::Role(
                        AuthorizationError::Unavailable | AuthorizationError::Internal,
                    )
                    | ProfileCredentialError::Metadata(StatusCode::SERVICE_UNAVAILABLE) => {
                        TransportUnavailable
                    }
                    _ => RegistrationRejected,
                })?
                .credentials;
            sigv4::sign(
                &Method::POST,
                &uri,
                request.headers_mut(),
                &body,
                &profile.region,
                "ecs",
                &credentials.access_key_id,
                &SigningCredentials {
                    secret_access_key: credentials.secret_access_key,
                    session_token: Some(credentials.session_token),
                },
            )
            .ok_or(RegistrationRejected)?;
            request
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            let certificate = CertificateDer::from_pem_slice(identity.ca_pem().as_bytes())
                .map_err(|_| TransportUnavailable)?;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(certificate).map_err(|_| TransportUnavailable)?;
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| TransportUnavailable)?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let socket = runtime
                .connect_isolated_link_local_tcp(
                    &profile.instance_id,
                    METADATA_IP,
                    ECS_REGISTRATION_PORT,
                    timeout,
                )
                .await
                .map_err(|_| TransportUnavailable)?;
            let name = ServerName::IpAddress(std::net::IpAddr::V4(METADATA_IP).into());
            let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, socket)
                .await
                .map_err(|_| TransportUnavailable)?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| TransportUnavailable)?;
            let exchange = async move {
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|_| TransportUnavailable)?;
                match response.status() {
                    status if status.is_success() => Ok(()),
                    StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => Err(AccessDenied),
                    status if status.is_server_error() => Err(TransportUnavailable),
                    _ => {
                        let body = Limited::new(response.into_body(), MAX_REGISTRATION_ERROR)
                            .collect()
                            .await
                            .map_err(|_| RegistrationRejected)?
                            .to_bytes();
                        let error: serde_json::Value =
                            serde_json::from_slice(&body).map_err(|_| RegistrationRejected)?;
                        match error["__type"]
                            .as_str()
                            .and_then(|code| code.rsplit('#').next())
                        {
                            Some("ClusterNotFoundException") => Err(ClusterNotFound),
                            _ => Err(RegistrationRejected),
                        }
                    }
                }
            };
            let (result, _) = tokio::join!(exchange, connection);
            result
        })
        .await
        .unwrap_or(Err(TransportUnavailable))
    }

    pub(super) fn boot_id(&self, account: &str, region: &str) -> Option<&str> {
        if !self.metadata.access().enabled() {
            return None;
        }
        self.metadata.profile.as_ref().and_then(|profile| {
            (profile.account == account && profile.region == region)
                .then_some(profile.boot_id.as_str())
        })
    }

    pub(super) fn verify_registration(
        &self,
        request: &ServiceRequest,
        document: &str,
        signature: &str,
    ) -> Result<(), ContainerInstanceVerificationError> {
        use ContainerInstanceVerificationError::{AccessDenied, InvalidIdentity, Unavailable};

        let profile = self.metadata.profile.as_ref().ok_or(InvalidIdentity)?;
        if self.boot_id(&request.account_id, &request.region).is_none()
            || document != self.metadata.document
        {
            return Err(InvalidIdentity);
        }
        let mut bytes = [0; DOCUMENT_MAC_BYTES];
        let len = STANDARD
            .decode_slice(signature.trim(), &mut bytes)
            .map_err(|_| InvalidIdentity)?;
        if len != bytes.len() {
            return Err(InvalidIdentity);
        }
        profile
            .document_mac(document)
            .verify_slice(&bytes)
            .map_err(|_| InvalidIdentity)?;

        let evaluator = profile.evaluator().map_err(|_| Unavailable)?;
        let caller =
            verified_external_caller(evaluator.as_ref(), request).map_err(|_| AccessDenied)?;
        if !evaluator.ec2_session_matches_boot(&caller, &profile.boot_id) {
            return Err(AccessDenied);
        }
        profile
            .verify_binding(evaluator.as_ref())
            .map_err(|status| match status {
                StatusCode::SERVICE_UNAVAILABLE => Unavailable,
                _ => AccessDenied,
            })?;
        profile
            .verify_trust(evaluator.as_ref())
            .map_err(|error| match error {
                AuthorizationError::Unavailable | AuthorizationError::Internal => Unavailable,
                AuthorizationError::Denied | AuthorizationError::InvalidRequest => AccessDenied,
            })
    }
}

struct MetadataListeners {
    http: tokio::net::TcpListener,
    registration: Option<tokio::net::TcpListener>,
}

struct MetadataServer {
    closed: Arc<AtomicBool>,
    worker: JoinHandle<()>,
}

impl MetadataServer {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.worker.abort();
    }
}

impl MetadataSetup {
    fn server(&self) -> std::sync::MutexGuard<'_, Option<MetadataServer>> {
        self.server
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn bind_listeners(
        &self,
        runtime: &YoukiRuntime,
        task_id: &str,
    ) -> Result<MetadataListeners, RuntimeError> {
        // The compute adapter verifies the owned OCI namespace before binding.
        let http = runtime
            .bind_isolated_private_tcp(task_id, METADATA_IP, METADATA_PORT)
            .await?;
        let registration = if self.metadata.profile.is_some() {
            Some(
                runtime
                    .bind_isolated_private_tcp(task_id, METADATA_IP, ECS_REGISTRATION_PORT)
                    .await?,
            )
        } else {
            None
        };
        Ok(MetadataListeners { http, registration })
    }

    fn serve(&self, addresses: MetadataListeners) {
        let closed = Arc::new(AtomicBool::new(false));
        let http = LimitedListener::new(addresses.http, MAX_METADATA_CONNECTIONS, closed.clone());
        let metadata = self.metadata.clone().router();
        let registration = addresses.registration.and_then(|listener| {
            let profile = self.metadata.profile.as_ref()?;
            let tls = profile.registration_tls.clone()?;
            let listener = DomainListener::new(listener, Some(tls)).with_plain_http(false);
            let listener = LimitedListener::new(listener, MAX_METADATA_CONNECTIONS, closed.clone());
            let router = Router::new()
                .route("/", post(register_instance))
                .with_state(profile.clone());
            Some((listener, router))
        });
        let worker = tokio::spawn(async move {
            let http = axum::serve(http, metadata);
            if let Some((listener, router)) = registration {
                let _ = tokio::join!(
                    http,
                    axum::serve(
                        listener,
                        router.into_make_service_with_connect_info::<GuestConnection>()
                    )
                );
            } else {
                let _ = http.await;
            }
        });
        *self.server() = Some(MetadataServer { closed, worker });
    }

    pub(super) async fn prepare_update(
        self: &Arc<Self>,
        runtime: &YoukiRuntime,
        task_id: &str,
        options: InstanceMetadataOptions,
    ) -> Result<PreparedMetadataUpdate, RuntimeError> {
        let enabled = options.http_endpoint == MetadataHttpEndpoint::Enabled;
        let was_enabled = self.metadata.access().enabled();
        let addresses = if enabled && !was_enabled {
            let previous = self.server().take();
            if let Some(previous) = previous {
                let _ = previous.worker.await;
            }
            Some(self.bind_listeners(runtime, task_id).await?)
        } else {
            None
        };
        let setup = self.clone();
        Ok(Box::new(move || {
            setup.metadata.access().apply(options);
            if let Some(addresses) = addresses {
                setup.serve(addresses);
            } else if !enabled {
                if let Some(server) = setup.server().as_ref() {
                    server.close();
                }
            }
        }))
    }
}

#[async_trait::async_trait]
impl IsolatedGuestSetup for MetadataSetup {
    async fn prepare(&self, runtime: Arc<YoukiRuntime>, task_id: &str) -> Result<(), RuntimeError> {
        if self.metadata.access().enabled() {
            self.serve(self.bind_listeners(&runtime, task_id).await?);
        }
        Ok(())
    }
}

impl Drop for MetadataSetup {
    fn drop(&mut self) {
        if let Some(server) = self.server().as_ref() {
            server.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use locallycloud_core::handler::{NativeHandler, ServiceRequest};
    use locallycloud_core::integration::{
        authorization::{AuthorizationRequest, SigningCredentials},
        sigv4, InternalDispatcher,
    };
    use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn request(
        addr: std::net::SocketAddr,
        method: Method,
        path: &str,
        headers: &str,
    ) -> String {
        String::from_utf8(request_bytes(addr, method, path, headers).await).unwrap()
    }

    async fn request_bytes(
        addr: std::net::SocketAddr,
        method: Method,
        path: &str,
        headers: &str,
    ) -> Vec<u8> {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(format!("{method} {path} HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n{headers}\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        response
    }

    async fn isolated_server(
        profile: Option<Arc<ProfileMetadata>>,
        user_data: Option<Bytes>,
        options: InstanceMetadataOptions,
    ) -> (std::net::SocketAddr, Arc<Metadata>, JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let metadata = Arc::new(Metadata {
            access: Mutex::new(MetadataAccess::new(options)),
            document: r#"{"accountId":"111122223333","region":"us-east-1"}"#.into(),
            user_data,
            profile,
        });
        let router = metadata.clone().router();
        let worker = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (addr, metadata, worker)
    }

    #[tokio::test]
    async fn imdsv2_token_is_required_instance_scoped_and_expires() {
        // https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
        let (first, metadata, first_worker) =
            isolated_server(None, None, InstanceMetadataOptions::default()).await;
        let (other, _, other_worker) =
            isolated_server(None, None, InstanceMetadataOptions::default()).await;
        let document_path = "/latest/dynamic/instance-identity/document";
        let token_path = "/latest/api/token";
        let ttl = "X-aws-ec2-metadata-token-ttl-seconds: 21600\r\n";
        assert!(request(first, Method::GET, document_path, "")
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(request(first, Method::PUT, token_path, "")
            .await
            .starts_with("HTTP/1.1 400"));
        assert!(request(
            first,
            Method::PUT,
            token_path,
            &format!("{ttl}X-Forwarded-For: 127.0.0.1\r\n")
        )
        .await
        .starts_with("HTTP/1.1 403"));
        let issued = request(first, Method::PUT, token_path, ttl).await;
        assert!(issued.starts_with("HTTP/1.1 200"));
        let token = issued.split_once("\r\n\r\n").unwrap().1;
        let auth = format!("X-aws-ec2-metadata-token: {token}\r\n");
        assert!(request(first, Method::GET, document_path, &auth)
            .await
            .ends_with(&metadata.document));
        assert!(request(other, Method::GET, document_path, &auth)
            .await
            .starts_with("HTTP/1.1 401"));
        metadata
            .access()
            .sessions
            .insert(Uuid::parse_str(token).unwrap(), Instant::now());
        assert!(request(first, Method::GET, document_path, &auth)
            .await
            .starts_with("HTTP/1.1 401"));
        first_worker.abort();
        other_worker.abort();
    }

    #[tokio::test]
    async fn optional_and_disabled_metadata_enforce_the_selected_guest_access() {
        let optional = InstanceMetadataOptions {
            http_tokens: MetadataHttpTokens::Optional,
            ..Default::default()
        };
        let disabled = InstanceMetadataOptions {
            http_endpoint: MetadataHttpEndpoint::Disabled,
            ..optional
        };
        let data = Bytes::from_static(b"fixture");
        let (optional_addr, _, optional_worker) =
            isolated_server(None, Some(data.clone()), optional).await;
        let (disabled_addr, _, disabled_worker) = isolated_server(None, Some(data), disabled).await;
        let token_path = "/latest/api/token";
        let ttl = "X-aws-ec2-metadata-token-ttl-seconds: 60\r\n";
        assert!(request(optional_addr, Method::GET, USER_DATA_PATH, "")
            .await
            .starts_with("HTTP/1.1 200"));
        assert!(request(
            optional_addr,
            Method::GET,
            USER_DATA_PATH,
            "X-aws-ec2-metadata-token: invalid\r\n"
        )
        .await
        .starts_with("HTTP/1.1 401"));
        let issued = request(optional_addr, Method::PUT, token_path, ttl).await;
        assert!(issued.starts_with("HTTP/1.1 200"));
        let token = issued.split_once("\r\n\r\n").unwrap().1;
        let header = format!("X-aws-ec2-metadata-token: {token}\r\n");
        assert!(request(optional_addr, Method::GET, USER_DATA_PATH, &header)
            .await
            .ends_with("fixture"));
        assert!(request(
            optional_addr,
            Method::GET,
            ECS_REGISTRATION_METADATA_PATH,
            ""
        )
        .await
        .starts_with("HTTP/1.1 401"));
        assert!(request(disabled_addr, Method::GET, USER_DATA_PATH, &header)
            .await
            .starts_with("HTTP/1.1 404"));
        assert!(request(disabled_addr, Method::PUT, token_path, ttl)
            .await
            .starts_with("HTTP/1.1 404"));
        for worker in [optional_worker, disabled_worker] {
            worker.abort();
            let _ = worker.await;
        }
    }

    #[tokio::test]
    async fn metadata_access_changes_revoke_disabled_sessions_on_the_existing_router() {
        let data = Bytes::from_static(b"local-user-data");
        let optional = InstanceMetadataOptions {
            http_tokens: MetadataHttpTokens::Optional,
            ..Default::default()
        };
        let (addr, metadata, worker) = isolated_server(None, Some(data), optional).await;
        let ttl = "X-aws-ec2-metadata-token-ttl-seconds: 60\r\n";
        let issued = request(addr, Method::PUT, "/latest/api/token", ttl).await;
        let token = issued.split_once("\r\n\r\n").unwrap().1;
        let auth = format!("X-aws-ec2-metadata-token: {token}\r\n");
        metadata.access().apply(InstanceMetadataOptions::default());
        assert!(request(addr, Method::GET, USER_DATA_PATH, "")
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(request(addr, Method::GET, USER_DATA_PATH, &auth)
            .await
            .starts_with("HTTP/1.1 200"));
        metadata.access().apply(InstanceMetadataOptions {
            http_endpoint: MetadataHttpEndpoint::Disabled,
            ..Default::default()
        });
        assert!(request(addr, Method::GET, USER_DATA_PATH, &auth)
            .await
            .starts_with("HTTP/1.1 404"));
        assert!(request(addr, Method::PUT, "/latest/api/token", ttl)
            .await
            .starts_with("HTTP/1.1 404"));
        metadata.access().apply(optional);
        assert!(request(addr, Method::GET, USER_DATA_PATH, &auth)
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(request(addr, Method::GET, USER_DATA_PATH, "")
            .await
            .starts_with("HTTP/1.1 200"));
        worker.abort();
        let _ = worker.await;
    }

    #[tokio::test]
    async fn imdsv2_user_data_preserves_bytes_and_requires_the_instance_token() {
        // https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html
        let data = Bytes::from_static(b"\0ecs\xff\n");
        let (with_data, _, with_worker) =
            isolated_server(None, Some(data.clone()), InstanceMetadataOptions::default()).await;
        let (without_data, _, without_worker) =
            isolated_server(None, None, InstanceMetadataOptions::default()).await;
        let token_path = "/latest/api/token";
        let ttl = "X-aws-ec2-metadata-token-ttl-seconds: 60\r\n";
        let issued = request(with_data, Method::PUT, token_path, ttl).await;
        let token = issued.split_once("\r\n\r\n").unwrap().1;
        let auth = format!("X-aws-ec2-metadata-token: {token}\r\n");

        assert!(request(with_data, Method::GET, USER_DATA_PATH, "")
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(request(without_data, Method::GET, USER_DATA_PATH, &auth)
            .await
            .starts_with("HTTP/1.1 401"));
        let response = request_bytes(with_data, Method::GET, USER_DATA_PATH, &auth).await;
        assert!(response.starts_with(b"HTTP/1.1 200"));
        let header_end = response
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap();
        let response_headers = std::str::from_utf8(&response[..header_end]).unwrap();
        assert!(response_headers.contains("content-type: application/octet-stream"));
        assert!(response_headers.contains("cache-control: no-store"));
        assert_eq!(&response[header_end + 4..], data.as_ref());

        let other_issued = request(without_data, Method::PUT, token_path, ttl).await;
        let other_token = other_issued.split_once("\r\n\r\n").unwrap().1;
        let other_auth = format!("X-aws-ec2-metadata-token: {other_token}\r\n");
        assert!(
            request(without_data, Method::GET, USER_DATA_PATH, &other_auth)
                .await
                .starts_with("HTTP/1.1 404")
        );
        assert!(request(with_data, Method::PUT, USER_DATA_PATH, &auth)
            .await
            .starts_with("HTTP/1.1 405"));
        with_worker.abort();
        without_worker.abort();
    }

    struct Issuer {
        profile: Mutex<Ec2InstanceProfile>,
        issued: AtomicUsize,
    }

    const FIXTURE_KEY: &str = "fixture-key";
    const FIXTURE_BOOT: &str = "fixture-boot";

    fn signing_credentials() -> SigningCredentials {
        SigningCredentials {
            secret_access_key: "fixture-secret".into(),
            session_token: Some("fixture-session".into()),
        }
    }

    #[async_trait::async_trait]
    impl NativeHandler for Issuer {
        async fn handle(&self, _: ServiceRequest) -> Response {
            Response::new(Body::empty())
        }
    }

    impl AuthorizationEvaluator for Issuer {
        fn credential_account(&self, key: &str) -> Result<Option<String>, AuthorizationError> {
            Ok((key == FIXTURE_KEY).then(|| "111122223333".into()))
        }

        fn ec2_session_matches_boot(&self, caller: &RequestIdentity, boot_id: &str) -> bool {
            caller.access_key_id.as_deref() == Some(FIXTURE_KEY) && boot_id == FIXTURE_BOOT
        }

        fn verify_sigv4(
            &self,
            _: &str,
            method: &Method,
            uri: &Uri,
            headers: &HeaderMap,
            body: &[u8],
            region: &str,
            service: &str,
        ) -> bool {
            sigv4::verify(method, uri, headers, body, region, service, |key| {
                (key == FIXTURE_KEY).then(signing_credentials)
            })
        }

        fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
            Err(AuthorizationError::Denied)
        }

        fn authorize_service_role_trust(
            &self,
            _: ServiceRoleAuthorizationRequest,
        ) -> Result<(), AuthorizationError> {
            Ok(())
        }

        fn resolve_ec2_instance_profile(
            &self,
            _: &str,
            _: &str,
        ) -> Result<Ec2InstanceProfile, AuthorizationError> {
            Ok(self.profile.lock().unwrap().clone())
        }

        fn issue_ec2_instance_profile_credentials(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &Ec2InstanceProfile,
        ) -> Result<ServiceRoleCredentials, AuthorizationError> {
            self.issued.fetch_add(1, Ordering::Relaxed);
            Ok(ServiceRoleCredentials {
                access_key_id: FIXTURE_KEY.into(),
                secret_access_key: signing_credentials().secret_access_key,
                session_token: signing_credentials().session_token.unwrap(),
                expiration: (OffsetDateTime::now_utc() + time::Duration::hours(1))
                    .format(&Rfc3339)
                    .unwrap(),
            })
        }
    }

    #[tokio::test]
    async fn imdsv2_profile_reuses_credentials_and_rejects_a_replaced_role() {
        let binding = Ec2InstanceProfile {
            arn: "arn:aws:iam::111122223333:instance-profile/demo".into(),
            id: "profile-id".into(),
            role_arn: "arn:aws:iam::111122223333:role/demo-role".into(),
            role_name: "demo-role".into(),
            role_id: "original-role-id".into(),
        };
        let issuer = Arc::new(Issuer {
            profile: Mutex::new(binding.clone()),
            issued: AtomicUsize::new(0),
        });
        let registry = Arc::new(ServiceRegistry::new());
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            issuer.clone(),
            issuer.clone(),
        );
        let profile = Arc::new(ProfileMetadata {
            binding,
            account: "111122223333".into(),
            region: "us-east-1".into(),
            instance_id: "i-0123456789abcdef0".into(),
            boot_id: FIXTURE_BOOT.into(),
            document_key: Zeroizing::new(*Uuid::new_v4().as_bytes()),
            attached_at: "2026-12-22T00:00:00Z".into(),
            registry: Arc::downgrade(&registry),
            credentials: tokio::sync::Mutex::new(None),
            registration_tls: Some(MetadataSetup::registration_tls().await.unwrap()),
        });
        let (addr, _, worker) = isolated_server(
            Some(profile.clone()),
            None,
            InstanceMetadataOptions::default(),
        )
        .await;
        let issued = request(
            addr,
            Method::PUT,
            "/latest/api/token",
            "X-aws-ec2-metadata-token-ttl-seconds: 60\r\n",
        )
        .await;
        let token = issued.split_once("\r\n\r\n").unwrap().1;
        let auth = format!("X-aws-ec2-metadata-token: {token}\r\n");
        let role = "/latest/meta-data/iam/security-credentials/demo-role";

        let discovery = request(addr, Method::GET, ECS_REGISTRATION_METADATA_PATH, "").await;
        assert!(discovery.starts_with("HTTP/1.1 401"));
        let discovery = request(addr, Method::GET, ECS_REGISTRATION_METADATA_PATH, &auth).await;
        assert!(discovery.starts_with("HTTP/1.1 200"));
        let (_, body) = discovery.split_once("\r\n\r\n").unwrap();
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["endpointUrl"], "https://169.254.169.254:443");
        assert_eq!(
            body["caCertificate"],
            profile.registration_tls.as_ref().unwrap().ca_pem()
        );

        let (one, two) = tokio::join!(
            request(addr, Method::GET, role, &auth),
            request(addr, Method::GET, role, &auth),
        );
        for result in [one, two] {
            assert!(result.starts_with("HTTP/1.1 200"));
            assert!(result.contains("cache-control: no-store"));
            assert!(result.contains("fixture-session"));
        }
        assert_eq!(issuer.issued.load(Ordering::Relaxed), 1);

        assert_registration_gateway(&registry, profile.clone(), issuer.clone()).await;

        profile.credentials.lock().await.as_mut().unwrap().expires = OffsetDateTime::now_utc();
        assert!(request(addr, Method::GET, role, &auth)
            .await
            .starts_with("HTTP/1.1 200"));
        assert_eq!(issuer.issued.load(Ordering::Relaxed), 2);

        issuer.profile.lock().unwrap().role_id = "replacement-role-id".into();
        let result = request(addr, Method::GET, role, &auth).await;
        assert!(result.starts_with("HTTP/1.1 404"));
        assert!(!result.contains("fixture-session"));
        assert_eq!(issuer.issued.load(Ordering::Relaxed), 2);
        worker.abort();
    }

    async fn assert_registration_gateway(
        registry: &Arc<ServiceRegistry>,
        profile: Arc<ProfileMetadata>,
        handler: Arc<Issuer>,
    ) {
        registry.register_native(
            ServiceName::new("ecs"),
            ServiceMetadata::new(AwsProtocol::Json11, Some(locallycloud_ecs::TARGET_PREFIX)),
            handler,
        );
        InternalDispatcher::ensure_standalone(registry);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls = profile.registration_tls.as_ref().unwrap().clone();
        let client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .timeout(Duration::from_secs(2))
            .add_root_certificate(reqwest::Certificate::from_pem(tls.ca_pem().as_bytes()).unwrap())
            .build()
            .unwrap();
        let listener = DomainListener::new(listener, Some(tls)).with_plain_http(false);
        let listener = LimitedListener::new(
            listener,
            MAX_METADATA_CONNECTIONS,
            Arc::new(AtomicBool::new(false)),
        );
        let router = Router::new()
            .route("/", post(register_instance))
            .with_state(profile);
        let worker = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<GuestConnection>(),
            )
            .await
            .unwrap();
        });
        let body = "{}";
        let send = |key, target: &'static str, payload: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, METADATA_IP.to_string().parse().unwrap());
            headers.insert("x-amz-target", HeaderValue::from_static(target));
            sigv4::sign(
                &Method::POST,
                &Uri::from_static("/"),
                &mut headers,
                body.as_bytes(),
                "us-east-1",
                "ecs",
                key,
                &signing_credentials(),
            )
            .unwrap();
            client
                .post(format!("https://{addr}/"))
                .headers(headers)
                .body(payload)
                .send()
        };
        assert_eq!(
            send(FIXTURE_KEY, REGISTER_CONTAINER_INSTANCE_TARGET, body)
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            send(
                FIXTURE_KEY,
                REGISTER_CONTAINER_INSTANCE_TARGET,
                "{\"changed\":true}"
            )
            .await
            .unwrap()
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send("foreign-key", REGISTER_CONTAINER_INSTANCE_TARGET, body)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(
                FIXTURE_KEY,
                "AmazonEC2ContainerServiceV20141113.CreateCluster",
                body
            )
            .await
            .unwrap()
            .status(),
            StatusCode::FORBIDDEN
        );
        worker.abort();
        let _ = worker.await;
    }
}
