//! Instance-local IMDSv2 subset for metadata from the native EC2 control plane.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::Router;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use hmac::{Hmac, Mac};
use http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri, Version};
use locallycloud_compute::runtime::RuntimeError;
use locallycloud_compute::youki::{IsolatedGuestSetup, YoukiRuntime};
use locallycloud_core::integration::authorization::{
    verified_external_caller, AuthorizationError, AuthorizationEvaluator, Ec2InstanceProfile,
    ServiceRoleAuthorizationRequest, ServiceRoleCredentials,
};
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use locallycloud_core::{
    handler::ServiceRequest, integration::ecs::ContainerInstanceVerificationError,
};
use locallycloud_ec2::{InstanceLaunchIdentity, InstanceSpec};
use sha2::Sha256;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::ecs_guest::LimitedListener;

const METADATA_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
const METADATA_PORT: u16 = 80;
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

struct CachedCredentials {
    credentials: ServiceRoleCredentials,
    issued_at: String,
    expires: OffsetDateTime,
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
}

struct Metadata {
    document: String,
    user_data: Option<Bytes>,
    sessions: Mutex<HashMap<Uuid, Instant>>,
    profile: Option<Arc<ProfileMetadata>>,
}

impl Metadata {
    fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/latest/api/token", put(issue_token))
            .route(USER_DATA_PATH, get(user_data))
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
    let mut sessions = metadata
        .sessions
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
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
    version: Version,
    headers: &HeaderMap,
) -> Result<(), StatusCode> {
    if !matches!(version, Version::HTTP_10 | Version::HTTP_11) {
        return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
    }
    let token = headers
        .get(TOKEN_HEADER)
        .and_then(|header| Uuid::try_parse_ascii(header.as_bytes()).ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let sessions = metadata
        .sessions
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if sessions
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
    validate_token(&metadata, version, &headers)?;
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
    validate_token(&metadata, version, &headers)?;
    let data = metadata.user_data.clone().ok_or(StatusCode::NOT_FOUND)?;
    Ok(private_metadata_response(data))
}

fn profile_from_request<'a>(
    metadata: &'a Metadata,
    version: Version,
    headers: &HeaderMap,
    method: Method,
    uri: &Uri,
) -> Result<&'a Arc<ProfileMetadata>, StatusCode> {
    validate_token(metadata, version, headers)?;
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
    let profile = profile_from_request(&metadata, version, &headers, method, &uri)?;
    Ok(private_metadata_response(
        STANDARD.encode(
            profile
                .document_mac(&metadata.document)
                .finalize()
                .into_bytes(),
        ),
    ))
}

async fn profile_info(
    State(metadata): State<Arc<Metadata>>,
    version: Version,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Result<Response, StatusCode> {
    let profile = profile_from_request(&metadata, version, &headers, method, &uri)?;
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
    let profile = profile_from_request(&metadata, version, &headers, method, &uri)?;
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
    let profile = profile_from_request(&metadata, version, &headers, method, &uri)?;
    if role != profile.binding.role_name {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut cached = profile.credentials.lock().await;
    let evaluator = profile.evaluator()?;
    profile.verify_binding(evaluator.as_ref())?;
    if let Err(error) = profile.verify_trust(evaluator.as_ref()) {
        return role_error(error);
    }
    let now = OffsetDateTime::now_utc();
    if cached
        .as_ref()
        .is_none_or(|entry| entry.expires - now <= CREDENTIAL_REFRESH_WINDOW)
    {
        let worker_profile = profile.clone();
        let result = tokio::task::spawn_blocking(move || {
            evaluator.issue_ec2_instance_profile_credentials(
                &worker_profile.account,
                &worker_profile.region,
                &worker_profile.instance_id,
                &worker_profile.boot_id,
                &worker_profile.binding,
            )
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let credentials = match result {
            Ok(credentials) => credentials,
            Err(error) => return role_error(error),
        };
        let expires = OffsetDateTime::parse(&credentials.expiration, &Rfc3339)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if expires <= now {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        *cached = Some(CachedCredentials {
            credentials,
            issued_at: now
                .format(&Rfc3339)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
            expires,
        });
    }
    let entry = cached.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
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
    closed: Arc<AtomicBool>,
    server: Mutex<Option<JoinHandle<()>>>,
}

impl MetadataSetup {
    pub(super) fn new(
        spec: &InstanceSpec,
        identity: InstanceLaunchIdentity<'_>,
        registry: Weak<ServiceRegistry>,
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
            })
        });
        Ok(Self {
            metadata: Arc::new(Metadata {
                document,
                user_data: spec.user_data.clone().map(Bytes::from),
                sessions: Mutex::new(HashMap::new()),
                profile,
            }),
            closed: Arc::new(AtomicBool::new(false)),
            server: Mutex::new(None),
        })
    }

    pub(super) fn boot_id(&self, account: &str, region: &str) -> Option<&str> {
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

#[async_trait::async_trait]
impl IsolatedGuestSetup for MetadataSetup {
    async fn prepare(&self, runtime: Arc<YoukiRuntime>, task_id: &str) -> Result<(), RuntimeError> {
        // The compute adapter verifies the owned OCI namespace before binding.
        let listener = runtime
            .bind_isolated_private_tcp(task_id, METADATA_IP, METADATA_PORT)
            .await?;
        let router = self.metadata.clone().router();
        let listener =
            LimitedListener::new(listener, MAX_METADATA_CONNECTIONS, self.closed.clone());
        let mut server = self
            .server
            .lock()
            .map_err(|_| RuntimeError::ExecutionFailed {
                reason: "EC2 metadata ownership state is unavailable".into(),
            })?;
        *server = Some(tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        }));
        Ok(())
    }
}

impl Drop for MetadataSetup {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(Some(server)) = self.server.get_mut() {
            server.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use locallycloud_core::handler::{NativeHandler, ServiceRequest};
    use locallycloud_core::integration::authorization::AuthorizationRequest;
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
    ) -> (std::net::SocketAddr, Arc<Metadata>, JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let metadata = Arc::new(Metadata {
            document: r#"{"accountId":"111122223333","region":"us-east-1"}"#.into(),
            user_data,
            sessions: Mutex::new(HashMap::new()),
            profile,
        });
        let router = metadata.clone().router();
        let worker = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (addr, metadata, worker)
    }

    #[tokio::test]
    async fn imdsv2_token_is_required_instance_scoped_and_expires() {
        // https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
        let (first, metadata, first_worker) = isolated_server(None, None).await;
        let (other, _, other_worker) = isolated_server(None, None).await;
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
            .sessions
            .lock()
            .unwrap()
            .insert(Uuid::parse_str(token).unwrap(), Instant::now());
        assert!(request(first, Method::GET, document_path, &auth)
            .await
            .starts_with("HTTP/1.1 401"));
        first_worker.abort();
        other_worker.abort();
    }

    #[tokio::test]
    async fn imdsv2_user_data_preserves_bytes_and_requires_the_instance_token() {
        // https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html
        let data = Bytes::from_static(b"\0ecs\xff\n");
        let (with_data, _, with_worker) = isolated_server(None, Some(data.clone())).await;
        let (without_data, _, without_worker) = isolated_server(None, None).await;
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

    #[async_trait::async_trait]
    impl NativeHandler for Issuer {
        async fn handle(&self, _: ServiceRequest) -> Response {
            Response::new(Body::empty())
        }
    }

    impl AuthorizationEvaluator for Issuer {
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
                access_key_id: "fixture-key".into(),
                secret_access_key: "fixture-secret".into(),
                session_token: "fixture-session".into(),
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
            boot_id: Uuid::new_v4().to_string(),
            document_key: Zeroizing::new(*Uuid::new_v4().as_bytes()),
            attached_at: "2026-12-22T00:00:00Z".into(),
            registry: Arc::downgrade(&registry),
            credentials: tokio::sync::Mutex::new(None),
        });
        let (addr, _, worker) = isolated_server(Some(profile.clone()), None).await;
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
}
