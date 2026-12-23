use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use locallycloud_state::StateDb;
#[cfg(test)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::AuthorizationRequest;
use locallycloud_core::integration::kms::{
    KmsDecryptRequest, KmsEncryptRequest, KmsKeySelector, SensitiveBytes as KmsSensitiveBytes,
};
use locallycloud_core::integration::lambda::{
    LambdaCallContext, LambdaInternalError, LambdaInvokeRequest, SensitivePayload,
};
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::{AwsProtocol, ServiceName, ServiceRegistry};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::SecretsError;
use crate::model::{
    serialize_binary, serialize_string, PlainValue, RotationOccurrence, RotationState,
    RotationStep, Scope, SecretRecord, SecretVersion, SensitiveBytes, ValueKind, VersionOperation,
};
use crate::protocol::{
    self, BatchGetSecretValueRequest, CreateSecretRequest, DeleteSecretRequest,
    GetSecretValueRequest, ListSecretVersionIdsRequest, ListSecretsRequest,
    PutResourcePolicyRequest, PutSecretValueRequest, RotateSecretRequest, SecretIdRequest, Tag,
    TagResourceRequest, UntagResourceRequest, UpdateSecretRequest, UpdateSecretVersionStageRequest,
};
use crate::store::SecretStore;

const DEFAULT_MAX_RESULTS: usize = 100;
const MAX_SECRET_BYTES: usize = 65_536;

pub(crate) struct SecretsManagerHandler {
    config: crate::SecretsManagerConfig,
    registry: Weak<ServiceRegistry>,
    store: Arc<SecretStore>,
    persistence_failed: AtomicBool,
}

impl SecretsManagerHandler {
    pub(crate) fn new(registry: Weak<ServiceRegistry>) -> Self {
        Self {
            config: crate::SecretsManagerConfig::default(),
            registry,
            persistence_failed: AtomicBool::new(false),
            store: Arc::new(SecretStore::new()),
        }
    }

    pub(crate) fn with_state(
        registry: Weak<ServiceRegistry>,
        state: Arc<StateDb>,
    ) -> Result<Self, SecretsError> {
        Ok(Self {
            config: crate::SecretsManagerConfig::default(),
            registry,
            persistence_failed: AtomicBool::new(false),
            store: Arc::new(SecretStore::with_state(state)?),
        })
    }

    pub(crate) fn with_config(mut self, config: crate::SecretsManagerConfig) -> Self {
        self.config = config;
        self
    }

    async fn process(&self, request: &ServiceRequest) -> Result<Vec<u8>, SecretsError> {
        if request.method != http::Method::POST
            || request.uri.path() != "/"
            || request.uri.query().is_some()
        {
            return Err(SecretsError::UnknownOperation);
        }
        protocol::validate_content_type(&request.headers)?;
        if request.body.len() > protocol::MAX_REQUEST_BODY {
            return Err(SecretsError::InvalidParameter);
        }
        let operation = protocol::parsed_operation(&request.headers)?;
        let scope = Self::resource_scope(request, operation)?;
        match operation {
            protocol::Operation::CreateSecret => {
                self.create_secret(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::PutSecretValue => {
                self.put_secret_value(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::GetRandomPassword => {
                self.authorize(request, "GetRandomPassword", "*")?;
                password::generate(decode(&request.body)?)
            }
            protocol::Operation::GetSecretValue => {
                self.get_secret_value(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::BatchGetSecretValue => {
                self.batch_get_secret_value(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::UpdateSecret => {
                self.update_secret(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::UpdateSecretVersionStage => {
                self.update_secret_version_stage(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::ListSecretVersionIds => {
                self.list_secret_version_ids(decode(&request.body)?, &scope, request)
            }
            protocol::Operation::DeleteSecret => {
                self.delete_secret(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::RestoreSecret => {
                self.restore_secret(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::DescribeSecret => {
                self.describe_secret(decode(&request.body)?, &scope, request)
            }
            protocol::Operation::ListSecrets => {
                self.list_secrets(decode(&request.body)?, &scope, request)
            }
            protocol::Operation::TagResource => {
                self.tag_resource(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::UntagResource => {
                self.untag_resource(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::GetResourcePolicy => {
                self.get_resource_policy(decode(&request.body)?, &scope, request)
            }
            protocol::Operation::PutResourcePolicy => {
                self.put_resource_policy(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::DeleteResourcePolicy => {
                self.delete_resource_policy(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::RotateSecret => {
                self.rotate_secret(decode(&request.body)?, &scope, request)
                    .await
            }
            protocol::Operation::CancelRotateSecret => {
                self.cancel_rotate_secret(decode(&request.body)?, &scope, request)
                    .await
            }
        }
    }

    fn resource_scope(
        request: &ServiceRequest,
        operation: protocol::Operation,
    ) -> Result<Scope, SecretsError> {
        let scope = Scope::new(&request.account_id, &request.region);
        if matches!(
            operation,
            protocol::Operation::CreateSecret
                | protocol::Operation::GetRandomPassword
                | protocol::Operation::ListSecrets
                | protocol::Operation::BatchGetSecretValue
        ) {
            return Ok(scope);
        }
        let body: serde_json::Value = decode(&request.body)?;
        let Some(id) = body
            .get("SecretId")
            .and_then(serde_json::Value::as_str)
            .filter(|id| id.starts_with("arn:"))
        else {
            return Ok(scope);
        };
        Self::selector_scope(request, id)
    }

    fn selector_scope(request: &ServiceRequest, id: &str) -> Result<Scope, SecretsError> {
        if !id.starts_with("arn:") {
            return Ok(Scope::new(&request.account_id, &request.region));
        }
        let arn = locallycloud_core::integration::arn::Arn::parse(id)
            .map_err(|_| SecretsError::InvalidParameter)?;
        if arn.partition != "aws"
            || arn.service != "secretsmanager"
            || !arn.resource.starts_with("secret:")
        {
            return Err(SecretsError::InvalidParameter);
        }
        if arn.region != request.region || !arn.has_valid_account() {
            return Err(SecretsError::ResourceNotFound);
        }
        Ok(Scope::new(&arn.account_id, &arn.region))
    }

    fn resolve_and_authorize(
        &self,
        scope: &Scope,
        secret_id: &str,
        request: &ServiceRequest,
        operation: &str,
    ) -> Result<Arc<Mutex<Option<SecretRecord>>>, SecretsError> {
        let slot = self.store.resolve(scope, secret_id)?;
        let (arn, policy) = lock(&slot)?
            .as_ref()
            .map(|record| (record.arn.clone(), record.resource_policy.clone()))
            .ok_or(SecretsError::ResourceNotFound)?;
        if policy.is_some() || scope.account_id != request.account_id {
            let evaluator = self
                .registry
                .upgrade()
                .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
                .ok_or(SecretsError::Internal)?;
            evaluator
                .authorize_resource_policy(
                    Self::authorization_request(request, operation, &arn),
                    policy.as_deref(),
                    &scope.account_id,
                )
                .map_err(SecretsError::from_authorization)?;
        } else {
            self.authorize(request, operation, &arn)?;
        }
        Ok(slot)
    }

    fn authorize(
        &self,
        request: &ServiceRequest,
        operation: &str,
        resource: &str,
    ) -> Result<(), SecretsError> {
        self.dispatcher()?
            .authorize_explained(Self::authorization_request(request, operation, resource))
            .map_err(SecretsError::from_refusal)
    }

    fn authorization_request(
        request: &ServiceRequest,
        operation: &str,
        resource: &str,
    ) -> AuthorizationRequest {
        let authorization = request
            .headers
            .get(http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        let mut context =
            locallycloud_core::integration::request_context::verified_request_context(request);
        context.insert(
            "aws:ResourceAccount".to_owned(),
            vec![locallycloud_core::integration::arn::Arn::parse(resource)
                .map(|arn| arn.account_id)
                .unwrap_or_else(|_| request.account_id.clone())],
        );
        AuthorizationRequest {
            request_identity: RequestIdentity {
                account_id: request.account_id.clone(),
                access_key_id: authorization
                    .and_then(RequestIdentity::access_key_from_authorization),
                arn: None,
            },
            delegated_identity: locallycloud_core::integration::identity::trusted_role(request),
            source_service: "secretsmanager".to_owned(),
            action: format!("secretsmanager:{operation}"),
            resource: resource.to_owned(),
            context,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn encrypt_version(
        &self,
        request: &ServiceRequest,
        arn: &str,
        version_id: &str,
        value: PlainValue,
        kms_key_id: Option<&str>,
        operation: VersionOperation,
        stages: BTreeSet<String>,
        created_date: f64,
    ) -> Result<SecretVersion, SecretsError> {
        validate_value(&value)?;
        let PlainValue {
            kind,
            bytes,
            digest,
        } = value;
        let dispatcher = self.dispatcher()?;
        let context = encryption_context(arn, version_id);
        let (call, canonical_key) = dispatcher
            .kms_call_context(
                request,
                "secretsmanager",
                "kms:Encrypt",
                kms_key_id.unwrap_or("alias/aws/secretsmanager"),
                &context,
                self.config.kms_timeout(),
            )
            .await
            .map_err(SecretsError::from_encrypt)?;
        let output = dispatcher
            .kms_encrypt_bounded(
                KmsEncryptRequest {
                    call,
                    key: KmsKeySelector::Explicit(canonical_key),
                    plaintext: KmsSensitiveBytes::new(bytes.into_vec()),
                    encryption_context: context,
                },
                self.config.kms_timeout(),
            )
            .await
            .map_err(SecretsError::from_encrypt)?;
        Ok(SecretVersion {
            id: version_id.to_owned(),
            ciphertext: SensitiveBytes::new(output.ciphertext.into_vec()),
            kind,
            digest,
            operation,
            requested_stages: stages,
            stages: BTreeSet::new(),
            created_date,
            key_arn: output.key_id,
            last_accessed_date: None,
        })
    }

    async fn decrypt_value(
        &self,
        request: &ServiceRequest,
        arn: &str,
        version_id: &str,
        key_arn: &str,
        ciphertext: SensitiveBytes,
    ) -> Result<SensitiveBytes, SecretsError> {
        let dispatcher = self.dispatcher()?;
        let context = encryption_context(arn, version_id);
        let (call, canonical_key) = dispatcher
            .kms_call_context(
                request,
                "secretsmanager",
                "kms:Decrypt",
                key_arn,
                &context,
                self.config.kms_timeout(),
            )
            .await
            .map_err(SecretsError::from_decrypt)?;
        let output = dispatcher
            .kms_decrypt_bounded(
                KmsDecryptRequest {
                    call,
                    key_id: Some(canonical_key),
                    ciphertext: KmsSensitiveBytes::new(ciphertext.into_vec()),
                    encryption_context: context,
                },
                self.config.kms_timeout(),
            )
            .await
            .map_err(SecretsError::from_decrypt)?;
        Ok(SensitiveBytes::new(output.plaintext.into_vec()))
    }

    fn dispatcher(
        &self,
    ) -> Result<Arc<locallycloud_core::integration::InternalDispatcher>, SecretsError> {
        self.registry
            .upgrade()
            .and_then(|registry| registry.internal_dispatcher())
            .ok_or(SecretsError::Internal)
    }
}

#[async_trait]
impl NativeHandler for SecretsManagerHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        self.store.resource_regions(account)
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let result = if self.persistence_failed.load(Ordering::Acquire) {
            Err(SecretsError::Internal)
        } else {
            self.process(&request).await
        };
        if matches!(result, Err(SecretsError::Persistence)) {
            self.persistence_failed.store(true, Ordering::Release);
        }
        match result {
            Ok(body) => {
                let mut response = Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_TYPE, protocol::CONTENT_TYPE)
                    .header("x-amzn-RequestId", &request.request_id)
                    .body(Body::from(body))
                    .expect("Secrets Manager JSON response is valid");
                if matches!(
                    protocol::parsed_operation(&request.headers),
                    Ok(protocol::Operation::CreateSecret
                        | protocol::Operation::GetSecretValue
                        | protocol::Operation::PutSecretValue
                        | protocol::Operation::UpdateSecret
                        | protocol::Operation::DescribeSecret
                        | protocol::Operation::ListSecrets
                        | protocol::Operation::DeleteSecret
                        | protocol::Operation::RestoreSecret)
                ) {
                    response
                        .extensions_mut()
                        .insert(locallycloud_core::metering::BillableUnits(1));
                }
                response
            }
            Err(error) => AwsError::from(error)
                .with_request_id(request.request_id)
                .render(AwsProtocol::Json11)
                .into_response(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct GetSecretValueOutput {
    #[serde(rename = "ARN")]
    arn: String,
    name: String,
    version_id: String,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_optional_string"
    )]
    secret_string: Option<SensitiveBytes>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_optional_binary"
    )]
    secret_binary: Option<SensitiveBytes>,
    version_stages: BTreeSet<String>,
    created_date: f64,
}

fn serialize_optional_string<S>(
    value: &Option<SensitiveBytes>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match value {
        Some(value) => serialize_string(value, serializer),
        None => serializer.serialize_none(),
    }
}

fn serialize_optional_binary<S>(
    value: &Option<SensitiveBytes>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match value {
        Some(value) => serialize_binary(value, serializer),
        None => serializer.serialize_none(),
    }
}

mod batch;
mod helpers;
mod mutations;
mod password;
mod rds;
mod reads;
mod rotation;
use helpers::*;

#[cfg(test)]
mod kms_boundary_tests {
    use super::*;
    use axum::body::Bytes;
    use locallycloud_core::integration::authorization::{
        AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
    };
    use locallycloud_core::integration::kms::{
        KmsDecryptOutput, KmsEncryptOutput, KmsGenerateDataKeyOutput, KmsGenerateDataKeyRequest,
        KmsInternalApi, KmsInternalError, KmsValidateKeyOutput, KmsValidateKeyRequest,
    };
    use locallycloud_core::integration::InternalDispatcher;
    use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
    use locallycloud_core::registry::{ServiceMetadata, ServiceName};
    use std::sync::atomic::AtomicU8;

    struct EmptyHandler;

    #[async_trait]
    impl NativeHandler for EmptyHandler {
        async fn handle(&self, _: ServiceRequest) -> Response {
            Response::new(Body::empty())
        }
    }

    struct PermitAll;

    impl AuthorizationEvaluator for PermitAll {
        fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
            Ok(())
        }

        fn authorize_resource_policy(
            &self,
            _: AuthorizationRequest,
            _: Option<&str>,
            _: &str,
        ) -> Result<(), AuthorizationError> {
            Ok(())
        }
    }

    struct DenyPasswordGeneration;

    impl AuthorizationEvaluator for DenyPasswordGeneration {
        fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
            assert_eq!(request.action, "secretsmanager:GetRandomPassword");
            assert_eq!(request.resource, "*");
            Err(AuthorizationError::Denied)
        }
    }

    #[tokio::test]
    async fn password_generation_requires_an_unscoped_iam_action() {
        let (handler, _, registry) = setup();
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Json11, None),
            Arc::new(EmptyHandler),
            Arc::new(DenyPasswordGeneration),
        );
        assert!(matches!(
            handler
                .process(&request("GetRandomPassword", json!({})))
                .await,
            Err(SecretsError::AccessDenied | SecretsError::AccessDeniedExplained(_))
        ));
    }

    #[tokio::test]
    async fn password_generation_applies_default_classes_and_explicit_exclusions() {
        let (handler, _, _registry) = setup();
        let response = handler
            .process(&request("GetRandomPassword", json!({})))
            .await
            .unwrap();
        let default_result: Value = serde_json::from_slice(&response).unwrap();
        let password = default_result["RandomPassword"].as_str().unwrap();
        assert_eq!(password.len(), 32);
        assert!(password.bytes().any(|byte| byte.is_ascii_lowercase()));
        assert!(password.bytes().any(|byte| byte.is_ascii_uppercase()));
        assert!(password.bytes().any(|byte| byte.is_ascii_digit()));
        assert!(password.bytes().any(|byte| byte.is_ascii_punctuation()));
        assert!(!password.contains(' '));

        let response = handler
            .process(&request(
                "GetRandomPassword",
                json!({
                    "PasswordLength": 16, "ExcludeUppercase": true, "ExcludePunctuation": true,
                    "ExcludeCharacters": "abc123", "IncludeSpace": true
                }),
            ))
            .await
            .unwrap();
        let result: Value = serde_json::from_slice(&response).unwrap();
        let password = result["RandomPassword"].as_str().unwrap();
        assert_eq!(password.len(), 16);
        assert!(password.bytes().any(|byte| byte.is_ascii_lowercase()));
        assert!(password.bytes().any(|byte| byte.is_ascii_digit()));
        assert!(password.bytes().all(|byte| {
            !b"abc123".contains(&byte)
                && (byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b' ')
        }));
    }

    #[tokio::test]
    async fn password_generation_rejects_aws_invalid_combinations() {
        let (handler, _, _registry) = setup();
        let run = |input| async { handler.process(&request("GetRandomPassword", input)).await };
        assert!(matches!(
            run(json!({"PasswordLength": 4097})).await,
            Err(SecretsError::InvalidParameter)
        ));
        assert!(matches!(
            run(json!({"PasswordLength": 1})).await,
            Err(SecretsError::PasswordLengthTooShort)
        ));
        assert!(matches!(
            run(json!({"ExcludeCharacters":"abcdefghijklmnopqrstuvwxyz"})).await,
            Err(SecretsError::PasswordCharacterTypeExcluded)
        ));
        assert!(matches!(
            run(
                json!({"ExcludeLowercase":true, "ExcludeUppercase":true, "ExcludeNumbers":true,
                "ExcludePunctuation":true, "IncludeSpace":true})
            )
            .await,
            Err(SecretsError::PasswordCharactersExcluded)
        ));
        assert!(
            run(json!({"PasswordLength":1,"RequireEachIncludedType":false}))
                .await
                .is_ok()
        );
    }

    struct DenyStoredPolicy {
        expected_arn: String,
        expected_policy: String,
        checked: AtomicBool,
    }

    impl AuthorizationEvaluator for DenyStoredPolicy {
        fn strict_sigv4_required(&self) -> bool {
            true
        }

        fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
            Ok(())
        }

        fn authorize_resource_policy(
            &self,
            request: AuthorizationRequest,
            document: Option<&str>,
            owner: &str,
        ) -> Result<(), AuthorizationError> {
            assert_eq!(request.resource, self.expected_arn);
            assert_eq!(request.action, "secretsmanager:GetSecretValue");
            assert_eq!(request.source_service, "secretsmanager");
            assert_eq!(
                request.request_identity.access_key_id.as_deref(),
                Some("task-key")
            );
            assert_eq!(document, Some(self.expected_policy.as_str()));
            assert_eq!(owner, "000000000000");
            self.checked.store(true, Ordering::SeqCst);
            Err(AuthorizationError::Denied)
        }
    }

    #[tokio::test]
    async fn stored_resource_policy_deny_prevents_secret_decryption_after_identity_allow() {
        let (handler, kms, registry) = setup();
        let created = handler
            .process(&request(
                "CreateSecret",
                json!({"Name":"policy-test","SecretString":"canary"}),
            ))
            .await
            .unwrap();
        let created: Value = serde_json::from_slice(&created).unwrap();
        let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"secretsmanager:GetSecretValue","Resource":"*"}]}"#;
        handler
            .process(&request(
                "PutResourcePolicy",
                json!({"SecretId":"policy-test","ResourcePolicy":policy}),
            ))
            .await
            .unwrap();
        let evaluator = Arc::new(DenyStoredPolicy {
            expected_arn: created["ARN"].as_str().unwrap().to_owned(),
            expected_policy: policy.to_owned(),
            checked: AtomicBool::new(false),
        });
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Json11, None),
            Arc::new(EmptyHandler),
            evaluator.clone(),
        );
        // Decryption would fail differently if authorization allowed it to execute.
        kms.decrypt_mode.store(1, Ordering::SeqCst);
        let mut read = request("GetSecretValue", json!({"SecretId":"policy-test"}));
        read.headers.insert(
            http::header::AUTHORIZATION,
            "AWS4-HMAC-SHA256 Credential=task-key/20261019/us-east-1/secretsmanager/aws4_request, SignedHeaders=host, Signature=00"
                .parse()
                .unwrap(),
        );
        assert!(matches!(
            handler.process(&read).await,
            Err(SecretsError::AccessDenied)
        ));
        assert!(evaluator.checked.load(Ordering::SeqCst));
    }

    // 0 = healthy, 1 = unavailable, 2 = completes only after caller timeout.
    #[derive(Default)]
    pub(super) struct FaultKms {
        encrypt_mode: AtomicU8,
        pub(super) decrypt_mode: AtomicU8,
        pub(super) decrypt_calls: std::sync::atomic::AtomicUsize,
    }

    impl FaultKms {
        fn fail(mode: u8) -> Result<(), KmsInternalError> {
            match mode {
                1 => Err(KmsInternalError::Unavailable),
                2 => {
                    std::thread::sleep(Duration::from_millis(250));
                    Ok(())
                }
                _ => Ok(()),
            }
        }
    }

    impl KmsInternalApi for FaultKms {
        fn resource_aliases(&self, _key_arn: &str) -> Result<Vec<String>, KmsInternalError> {
            Ok(Vec::new())
        }
        fn encrypt(
            &self,
            request: KmsEncryptRequest,
        ) -> Result<KmsEncryptOutput, KmsInternalError> {
            Self::fail(self.encrypt_mode.load(Ordering::SeqCst))?;
            Ok(KmsEncryptOutput {
                ciphertext: KmsSensitiveBytes::new(
                    request
                        .plaintext
                        .as_slice()
                        .iter()
                        .map(|b| b ^ 0xaa)
                        .collect(),
                ),
                key_id: "arn:aws:kms:us-east-1:000000000000:key/test".into(),
            })
        }

        fn decrypt(
            &self,
            request: KmsDecryptRequest,
        ) -> Result<KmsDecryptOutput, KmsInternalError> {
            self.decrypt_calls.fetch_add(1, Ordering::SeqCst);
            Self::fail(self.decrypt_mode.load(Ordering::SeqCst))?;
            Ok(KmsDecryptOutput {
                plaintext: KmsSensitiveBytes::new(
                    request
                        .ciphertext
                        .as_slice()
                        .iter()
                        .map(|b| b ^ 0xaa)
                        .collect(),
                ),
                key_id: "arn:aws:kms:us-east-1:000000000000:key/test".into(),
            })
        }

        fn generate_data_key(
            &self,
            _: KmsGenerateDataKeyRequest,
        ) -> Result<KmsGenerateDataKeyOutput, KmsInternalError> {
            Err(KmsInternalError::Unavailable)
        }

        fn validate_key(
            &self,
            _: KmsValidateKeyRequest,
        ) -> Result<KmsValidateKeyOutput, KmsInternalError> {
            Ok(KmsValidateKeyOutput {
                key_arn: "arn:aws:kms:us-east-1:000000000000:key/test".into(),
            })
        }
    }

    pub(super) fn request(operation: &str, body: serde_json::Value) -> ServiceRequest {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "content-type",
            "application/x-amz-json-1.1".parse().unwrap(),
        );
        headers.insert(
            "x-amz-target",
            format!("secretsmanager.{operation}").parse().unwrap(),
        );
        ServiceRequest {
            method: http::Method::POST,
            uri: "/".parse().unwrap(),
            headers,
            body: Bytes::from(body.to_string()),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "test-request".into(),
        }
    }

    #[tokio::test]
    async fn unknown_operation_precedes_body_and_owner_resolution() {
        let (handler, _, _registry) = setup();
        let mut unknown = request("NotAnOperation", json!({}));
        unknown.body = Bytes::from_static(b"{");
        assert!(matches!(
            handler.process(&unknown).await,
            Err(SecretsError::UnknownOperation)
        ));
        let mut known = request("GetSecretValue", json!({}));
        known.body = unknown.body;
        assert!(matches!(
            handler.process(&known).await,
            Err(SecretsError::InvalidParameter)
        ));
    }

    pub(super) fn setup() -> (SecretsManagerHandler, Arc<FaultKms>, Arc<ServiceRegistry>) {
        let registry = ServiceRegistry::with_known_services();
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Json11, None),
            Arc::new(EmptyHandler),
            Arc::new(PermitAll),
        );
        let kms = Arc::new(FaultKms::default());
        registry.register_native_with_kms_api(
            ServiceName::new("kms"),
            ServiceMetadata::new(AwsProtocol::Json11, None),
            Arc::new(EmptyHandler),
            kms.clone(),
        );
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        )));
        (
            SecretsManagerHandler::new(Arc::downgrade(&registry)).with_config(
                crate::SecretsManagerConfig {
                    kms_timeout_ms: 100,
                },
            ),
            kms,
            registry,
        )
    }

    async fn http_call(
        address: std::net::SocketAddr,
        operation: &str,
        value: serde_json::Value,
    ) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let body = value.to_string();
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let wire = format!(
            "POST / HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Type: application/x-amz-json-1.1\r\nX-Amz-Target: secretsmanager.{operation}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(wire.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap()
    }

    #[tokio::test]
    async fn sqlite_wait_does_not_block_reads_of_committed_secret_metadata() {
        let (_, _, registry) = setup();
        let path = std::env::temp_dir()
            .join(format!("sm-read-{}", Uuid::new_v4()))
            .join("state.sqlite3");
        let state = Arc::new(StateDb::open(path).unwrap());
        let handler =
            SecretsManagerHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        assert_eq!(
            handler
                .handle(request(
                    "CreateSecret",
                    json!({"Name":"edited","Description":"old"})
                ))
                .await
                .status(),
            http::StatusCode::OK
        );
        let scope = Scope::new("000000000000", "us-east-1");
        let slot = handler.store.resolve(&scope, "edited").unwrap();
        let blocker = state.connection().unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let store = handler.store.clone();
        let writing_slot = slot.clone();
        let (prepared, ready) = tokio::sync::oneshot::channel();
        let writer = tokio::spawn(async move {
            store
                .update(scope, writing_slot, move |record| {
                    record.as_mut().unwrap().description = Some("new".into());
                    prepared.send(()).unwrap();
                    Ok(())
                })
                .await
        });
        ready.await.unwrap();
        let reading_slot = slot.clone();
        let reader = tokio::task::spawn_blocking(move || {
            reading_slot
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .description
                .clone()
        });
        let value = tokio::time::timeout(Duration::from_secs(2), reader)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(value.as_deref(), Some("old"));
        blocker.execute_batch("ROLLBACK").unwrap();
        writer.await.unwrap().unwrap();
        assert_eq!(
            slot.lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .description
                .as_deref(),
            Some("new")
        );
    }

    #[tokio::test]
    async fn secret_delta_preserves_other_rows_concurrent_tags_and_failed_commit() {
        let (_, _, registry) = setup();
        let path = std::env::temp_dir()
            .join(format!("sm-delta-{}", Uuid::new_v4()))
            .join("state.sqlite3");
        let state = Arc::new(StateDb::open(path).unwrap());
        let handler =
            SecretsManagerHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        for name in ["edited", "unrelated"] {
            assert_eq!(
                handler
                    .handle(request("CreateSecret", json!({"Name":name})))
                    .await
                    .status(),
                http::StatusCode::OK
            );
        }
        state.connection().unwrap().execute_batch("CREATE TRIGGER protect_other_update BEFORE UPDATE ON sm_secrets WHEN OLD.name='unrelated' BEGIN SELECT RAISE(ABORT,'unrelated update'); END;
            CREATE TRIGGER protect_other_delete BEFORE DELETE ON sm_secrets WHEN OLD.name='unrelated' BEGIN SELECT RAISE(ABORT,'unrelated delete'); END;").unwrap();
        let (a, b) = tokio::join!(
            handler.handle(request(
                "TagResource",
                json!({"SecretId":"edited","Tags":[{"Key":"a","Value":"1"}]})
            )),
            handler.handle(request(
                "TagResource",
                json!({"SecretId":"edited","Tags":[{"Key":"b","Value":"2"}]})
            ))
        );
        assert_eq!(a.status(), http::StatusCode::OK);
        assert_eq!(b.status(), http::StatusCode::OK);
        state.connection().unwrap().execute_batch("CREATE TRIGGER fail_write BEFORE UPDATE ON sm_secrets WHEN OLD.name='edited' BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
        assert_eq!(
            handler
                .handle(request(
                    "UntagResource",
                    json!({"SecretId":"edited","TagKeys":["a"]})
                ))
                .await
                .status(),
            http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let scope = Scope::new("000000000000", "us-east-1");
        assert_eq!(
            lock(&handler.store.resolve(&scope, "edited").unwrap())
                .unwrap()
                .as_ref()
                .unwrap()
                .tags
                .len(),
            2
        );
        drop(handler);
        state
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_write;")
            .unwrap();
        let restarted =
            SecretsManagerHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        assert_eq!(
            lock(&restarted.store.resolve(&scope, "edited").unwrap())
                .unwrap()
                .as_ref()
                .unwrap()
                .tags
                .len(),
            2
        );
        assert_eq!(
            restarted
                .handle(request(
                    "DeleteSecret",
                    json!({"SecretId":"edited","ForceDeleteWithoutRecovery":true})
                ))
                .await
                .status(),
            http::StatusCode::OK
        );
        drop(restarted);
        let restored = SecretsManagerHandler::with_state(Arc::downgrade(&registry), state).unwrap();
        assert!(restored.store.resolve(&scope, "edited").is_err());
        assert!(restored.store.resolve(&scope, "unrelated").is_ok());
    }

    #[tokio::test]
    async fn persisted_secret_survives_handler_restart_with_metadata_and_ciphertext() {
        use locallycloud_state::resource_lifetimes::{self, ResourceKind};
        let (_, _, registry) = setup();
        let path = std::env::temp_dir()
            .join(format!("locallycloud-sm-{}", uuid::Uuid::new_v4()))
            .join("state.sqlite3");
        let state = Arc::new(locallycloud_state::StateDb::open(path.clone()).unwrap());
        let handler =
            SecretsManagerHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        let created = handler.handle(request("CreateSecret", json!({"Name":"durable","SecretString":"secret-canary","Tags":[{"Key":"team","Value":"data"}]}))).await;
        assert_eq!(created.status(), http::StatusCode::OK);
        let policy = handler.handle(request("PutResourcePolicy", json!({"SecretId":"durable","ResourcePolicy":"{\"Version\":\"2012-10-17\",\"Statement\":[]}"}))).await;
        assert_eq!(policy.status(), http::StatusCode::OK);
        let lifetimes = || {
            resource_lifetimes::load(
                &state.connection().unwrap(),
                "000000000000",
                "us-east-1",
                ResourceKind::Secret,
                0,
                10,
            )
            .unwrap()
        };
        assert_eq!(lifetimes().len(), 1);
        drop(handler);
        let restarted =
            SecretsManagerHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        assert_eq!(lifetimes().len(), 1);
        let value = restarted
            .handle(request("GetSecretValue", json!({"SecretId":"durable"})))
            .await;
        assert_eq!(value.status(), http::StatusCode::OK);
        let body = axum::body::to_bytes(value.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["SecretString"],
            "secret-canary"
        );
        let slot = restarted
            .store
            .resolve(&Scope::new("000000000000", "us-east-1"), "durable")
            .unwrap();
        {
            let guard = lock(&slot).unwrap();
            let record = guard.as_ref().unwrap();
            assert_eq!(record.tags.get("team").map(String::as_str), Some("data"));
            assert!(record.resource_policy.is_some());
        }
        let deleted = restarted
            .handle(request(
                "DeleteSecret",
                json!({"SecretId":"durable","RecoveryWindowInDays":7}),
            ))
            .await;
        assert_eq!(deleted.status(), http::StatusCode::OK);
        assert!(lifetimes()[0].ended_ms.is_some());
        let restored = restarted
            .handle(request("RestoreSecret", json!({"SecretId":"durable"})))
            .await;
        assert_eq!(restored.status(), http::StatusCode::OK);
        let intervals = lifetimes();
        assert_eq!(intervals.len(), 2);
        assert_eq!(
            intervals
                .iter()
                .filter(|row| row.ended_ms.is_none())
                .count(),
            1
        );
        drop(restarted);
        drop(path);
    }

    #[tokio::test]
    async fn sqlite_failure_never_acknowledges_secret_write() {
        let (_, _, registry) = setup();
        let path = std::env::temp_dir()
            .join(format!("locallycloud-sm-{}", uuid::Uuid::new_v4()))
            .join("state.sqlite3");
        let state = Arc::new(locallycloud_state::StateDb::open(path).unwrap());
        let handler =
            SecretsManagerHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        state
            .connection()
            .unwrap()
            .execute("DROP TABLE sm_secrets", [])
            .unwrap();
        let created = handler
            .handle(request(
                "CreateSecret",
                json!({"Name":"lost","SecretString":"secret-canary"}),
            ))
            .await;
        assert_eq!(created.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
        let read = handler
            .handle(request("GetSecretValue", json!({"SecretId":"lost"})))
            .await;
        assert_eq!(read.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn http_endpoint_fails_closed_for_unavailable_and_timed_out_kms() {
        use axum::routing::post;
        let (handler, kms, _registry) = setup();
        let handler = Arc::new(handler);
        let endpoint_handler = handler.clone();
        let app = axum::Router::new().route(
            "/",
            post(move |headers: http::HeaderMap, body: Bytes| {
                let endpoint_handler = endpoint_handler.clone();
                async move {
                    endpoint_handler
                        .handle(ServiceRequest {
                            method: http::Method::POST,
                            uri: "/".parse().unwrap(),
                            headers,
                            body,
                            region: "us-east-1".into(),
                            account_id: "000000000000".into(),
                            request_id: "http-test".into(),
                        })
                        .await
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let scope = Scope::new("000000000000", "us-east-1");

        for mode in [1, 2] {
            kms.encrypt_mode.store(mode, Ordering::SeqCst);
            let name = format!("http-failed-create-{mode}");
            let response = http_call(
                address,
                "CreateSecret",
                json!({
                    "Name": name, "SecretString": "http-create-canary"
                }),
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 400"), "{response}");
            assert!(response.contains("EncryptionFailure"), "{response}");
            assert!(!response.contains("http-create-canary"), "{response}");
            assert!(lock(&handler.store.slot_for_name(&scope, &name))
                .unwrap()
                .is_none());
        }
        kms.encrypt_mode.store(0, Ordering::SeqCst);
        let response = http_call(
            address,
            "CreateSecret",
            json!({
                "Name": "http-existing", "SecretString": "http-original-canary"
            }),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let slot = handler.store.slot_for_name(&scope, "http-existing");
        let before = {
            let guard = lock(&slot).unwrap();
            let record = guard.as_ref().unwrap();
            (record.stage_index.clone(), record.versions.len())
        };
        for mode in [1, 2] {
            kms.encrypt_mode.store(mode, Ordering::SeqCst);
            let response = http_call(
                address,
                "PutSecretValue",
                json!({
                    "SecretId": "http-existing", "SecretString": "http-put-canary"
                }),
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 400"), "{response}");
            assert!(response.contains("EncryptionFailure"), "{response}");
            assert!(!response.contains("http-put-canary"), "{response}");
            kms.decrypt_mode.store(mode, Ordering::SeqCst);
            let response = http_call(
                address,
                "GetSecretValue",
                json!({
                    "SecretId": "http-existing"
                }),
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 400"), "{response}");
            assert!(response.contains("DecryptionFailure"), "{response}");
            assert!(!response.contains("http-original-canary"), "{response}");
            kms.decrypt_mode.store(0, Ordering::SeqCst);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let guard = lock(&slot).unwrap();
        let record = guard.as_ref().unwrap();
        assert_eq!(record.stage_index, before.0);
        assert_eq!(record.versions.len(), before.1);
        server.abort();
    }

    #[tokio::test]
    async fn kms_unavailable_and_late_result_do_not_publish_versions_or_plaintext() {
        let (handler, kms, _registry) = setup();
        let scope = Scope::new("000000000000", "us-east-1");
        for mode in [1, 2] {
            kms.encrypt_mode.store(mode, Ordering::SeqCst);
            let name = format!("failed-create-{mode}");
            let result = handler
                .process(&request(
                    "CreateSecret",
                    json!({
                        "Name": name, "SecretString": "canary-create"
                    }),
                ))
                .await;
            assert!(matches!(result, Err(SecretsError::EncryptionFailure)));
            if mode == 2 {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            assert!(lock(&handler.store.slot_for_name(&scope, &name))
                .unwrap()
                .is_none());
        }

        kms.encrypt_mode.store(0, Ordering::SeqCst);
        handler
            .process(&request(
                "CreateSecret",
                json!({
                    "Name": "existing", "SecretString": "canary-original"
                }),
            ))
            .await
            .unwrap();
        let slot = handler.store.slot_for_name(&scope, "existing");
        let before = {
            let guard = lock(&slot).unwrap();
            let record = guard.as_ref().unwrap();
            (record.stage_index.clone(), record.versions.len())
        };
        for mode in [1, 2] {
            kms.encrypt_mode.store(mode, Ordering::SeqCst);
            let result = handler
                .process(&request(
                    "PutSecretValue",
                    json!({
                        "SecretId": "existing", "SecretString": "canary-put"
                    }),
                ))
                .await;
            assert!(matches!(result, Err(SecretsError::EncryptionFailure)));
            let result = handler
                .process(&request(
                    "UpdateSecret",
                    json!({
                        "SecretId": "existing", "SecretString": "canary-update"
                    }),
                ))
                .await;
            assert!(matches!(result, Err(SecretsError::EncryptionFailure)));
            if mode == 2 {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            let guard = lock(&slot).unwrap();
            let record = guard.as_ref().unwrap();
            assert_eq!(record.stage_index, before.0);
            assert_eq!(record.versions.len(), before.1);
        }

        kms.decrypt_mode.store(1, Ordering::SeqCst);
        let result = handler
            .process(&request(
                "GetSecretValue",
                json!({
                    "SecretId": "existing"
                }),
            ))
            .await;
        assert!(matches!(result, Err(SecretsError::DecryptionFailure)));
        kms.decrypt_mode.store(2, Ordering::SeqCst);
        let result = handler
            .process(&request(
                "GetSecretValue",
                json!({
                    "SecretId": "existing"
                }),
            ))
            .await;
        assert!(matches!(result, Err(SecretsError::DecryptionFailure)));
        let response = handler
            .handle(request("GetSecretValue", json!({"SecretId": "existing"})))
            .await;
        assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
        let response_body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let response_text = String::from_utf8(response_body.to_vec()).unwrap();
        assert!(response_text.contains("DecryptionFailure"));
        assert!(!response_text.contains("canary-original"));
        kms.decrypt_mode.store(0, Ordering::SeqCst);
        let result = handler
            .process(&request(
                "GetSecretValue",
                json!({
                    "SecretId": "existing"
                }),
            ))
            .await
            .unwrap();
        assert!(String::from_utf8(result)
            .unwrap()
            .contains("canary-original"));
    }
}
