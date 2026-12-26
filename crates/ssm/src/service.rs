use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use locallycloud_state::StateDb;
#[cfg(test)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::kms::{
    KmsDecryptRequest, KmsEncryptRequest, KmsInternalError, KmsKeySelector, SensitiveBytes,
};
use locallycloud_core::registry::{AwsProtocol, ServiceRegistry};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use crate::error::SsmError;
use crate::model::{ParameterTier, ParameterValue, ParameterValueSnapshot, Scope, SecretString};
use crate::protocol::Operation;
use crate::protocol::{
    self, AddTagsToResourceRequest, DeleteParameterRequest, DescribeParametersRequest,
    DescribeParametersResponse, GetParameterRequest, GetParameterResponse,
    ListTagsForResourceRequest, ListTagsForResourceResponse, ParameterMetadataOutput,
    ParameterOutput, PutParameterRequest, PutParameterResponse, RemoveTagsFromResourceRequest,
    TagInput, TagOutput,
};
use crate::store::ParameterStore;

mod batch;
mod by_path;
mod history;
mod resource_policy;
#[cfg(test)]
mod resource_policy_tests;
mod secret_reference;
mod sharing;
#[cfg(test)]
mod sharing_tests;

#[derive(PartialEq, Eq)]
enum ParameterType {
    String,
    StringList,
    SecureString,
}
impl ParameterType {
    fn parse(value: Option<&str>) -> Result<Self, SsmError> {
        match value {
            None | Some("String") => Ok(Self::String),
            Some("StringList") => Ok(Self::StringList),
            Some("SecureString") => Ok(Self::SecureString),
            Some(_) => Err(SsmError::UnsupportedParameterType),
        }
    }
}

fn request_tag_context(tags: Option<&BTreeMap<String, String>>) -> BTreeMap<String, Vec<String>> {
    let mut context: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(tags) = tags.filter(|tags| !tags.is_empty()) {
        context.insert("aws:tagkeys".into(), tags.keys().cloned().collect());
        for (key, value) in tags {
            context
                .entry(format!("aws:requesttag/{}", key.to_ascii_lowercase()))
                .or_default()
                .push(value.clone());
        }
    }
    context
}

pub(crate) struct SsmHandler {
    config: crate::SsmConfig,
    public_parameter: fn(&str) -> Option<&'static str>,
    registry: Weak<ServiceRegistry>,
    store: Arc<ParameterStore>,
    persistence_failed: AtomicBool,
    path_tokens: locallycloud_state::StateCipher,
}

impl SsmHandler {
    pub(crate) fn new(registry: Weak<ServiceRegistry>) -> Self {
        Self {
            config: crate::SsmConfig::default(),
            public_parameter: |_| None,
            registry,
            persistence_failed: AtomicBool::new(false),
            store: Arc::new(ParameterStore::new()),
            path_tokens: by_path::token_cipher(),
        }
    }

    pub(crate) fn with_state(
        registry: Weak<ServiceRegistry>,
        state: Arc<StateDb>,
    ) -> Result<Self, SsmError> {
        Ok(Self {
            config: crate::SsmConfig::default(),
            public_parameter: |_| None,
            registry,
            persistence_failed: AtomicBool::new(false),
            store: Arc::new(ParameterStore::with_state(state)?),
            path_tokens: by_path::token_cipher(),
        })
    }

    pub(crate) fn with_config(mut self, config: crate::SsmConfig) -> Self {
        self.config = config;
        self
    }

    async fn process(&self, request: &ServiceRequest) -> Result<Value, SsmError> {
        if request.method != http::Method::POST
            || request.uri.path() != "/"
            || request.uri.query().is_some()
        {
            return Err(SsmError::UnknownOperation);
        }
        protocol::validate_content_type(&request.headers)?;
        if request.body.len() > protocol::MAX_REQUEST_BODY {
            return Err(SsmError::Validation);
        }
        let operation = protocol::operation(&request.headers)?;
        let scope = Scope::new(&request.account_id, &request.region);
        match operation {
            Operation::PutResourcePolicy => {
                self.put_resource_policy(decode(&request.body)?, &scope, request)
                    .await
            }
            Operation::GetResourcePolicies => {
                self.get_resource_policies(decode(&request.body)?, &scope, request)
            }
            Operation::DeleteResourcePolicy => {
                self.delete_resource_policy(decode(&request.body)?, &scope, request)
                    .await
            }
            Operation::GetParameters => {
                self.get_parameters(decode(&request.body)?, &scope, request)
                    .await
            }
            Operation::GetParametersByPath => self.get_parameters_by_path(request, &scope).await,
            Operation::PutParameter => {
                self.put_parameter(decode(&request.body)?, &scope, request)
                    .await
            }
            Operation::GetParameter => {
                self.get_parameter(decode(&request.body)?, &scope, request, operation)
                    .await
            }
            Operation::GetParameterHistory => {
                self.get_parameter_history(decode(&request.body)?, &scope, request)
                    .await
            }
            Operation::LabelParameterVersion => {
                self.label_parameter_version(decode(&request.body)?, &scope, request)
                    .await
            }
            Operation::UnlabelParameterVersion => {
                self.unlabel_parameter_version(decode(&request.body)?, &scope, request)
                    .await
            }
            Operation::DescribeParameters => {
                self.describe_parameters(decode(&request.body)?, &scope, request)
            }
            Operation::DeleteParameter => {
                self.delete_parameter(decode(&request.body)?, &scope, request)
                    .await
            }
            Operation::DeleteParameters => {
                self.delete_parameters(decode(&request.body)?, &scope, request)
                    .await
            }
            Operation::AddTagsToResource => {
                self.add_tags(decode(&request.body)?, &scope, request).await
            }
            Operation::RemoveTagsFromResource => {
                self.remove_tags(decode(&request.body)?, &scope, request)
                    .await
            }
            Operation::ListTagsForResource => {
                self.list_tags(decode(&request.body)?, &scope, request)
            }
        }
    }

    pub(crate) fn with_public_parameters(
        mut self,
        public_parameter: fn(&str) -> Option<&'static str>,
    ) -> Self {
        self.public_parameter = public_parameter;
        self
    }

    async fn put_parameter(
        &self,
        request: PutParameterRequest,
        scope: &Scope,
        service_request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        validate_name(&request.name)?;
        let requested_tier = match request.tier.as_deref() {
            None => None,
            Some("Standard") => Some(ParameterTier::Standard),
            Some("Advanced") => Some(ParameterTier::Advanced),
            Some("Intelligent-Tiering") => {
                return Err(SsmError::UnsupportedOperation("Intelligent-Tiering"))
            }
            Some(_) => return Err(SsmError::Validation),
        };
        let tier = requested_tier
            .or_else(|| self.store.tier(scope, &request.name))
            .unwrap_or_default();
        if request.value.len() > tier.value_limit() {
            return Err(SsmError::Validation);
        }
        if request
            .description
            .as_ref()
            .is_some_and(|value| value.len() > 1024)
        {
            return Err(SsmError::Validation);
        }
        let parameter_type = ParameterType::parse(request.parameter_type.as_deref())?;
        if request.key_id.is_some() && parameter_type != ParameterType::SecureString {
            return Err(SsmError::Validation);
        }
        if request.key_id.as_deref().is_some_and(str::is_empty) {
            return Err(SsmError::InvalidKeyId);
        }
        if tier == ParameterTier::Advanced && parameter_type == ParameterType::SecureString {
            return Err(SsmError::UnsupportedOperation(
                "Advanced SecureString encryption",
            ));
        }
        if !matches!(request.data_type.as_deref(), None | Some("") | Some("text")) {
            return Err(SsmError::Validation);
        }
        if request
            .allowed_pattern
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        {
            return Err(SsmError::Validation);
        }
        if request
            .policies
            .as_deref()
            .is_some_and(|value| !value.is_empty() && value != "[]")
        {
            return Err(SsmError::Validation);
        }
        let tags = request.tags.map(validate_tags).transpose()?;
        let mut context = request_tag_context(tags.as_ref());
        context.insert(
            "ssm:overwrite".into(),
            vec![request.overwrite.unwrap_or(false).to_string()],
        );
        self.authorize_with_context(
            service_request,
            "ssm:PutParameter",
            &scope.parameter_arn(&request.name),
            context,
        )?;
        if let Some(existing_tier) = self.store.tier(scope, &request.name) {
            if !request.overwrite.unwrap_or(false) {
                return Err(SsmError::ParameterAlreadyExists);
            }
            if tags.is_some()
                || (existing_tier == ParameterTier::Advanced
                    && requested_tier == Some(ParameterTier::Standard))
            {
                return Err(SsmError::Validation);
            }
        }
        let value = match parameter_type {
            ParameterType::SecureString => {
                let dispatcher = self.dispatcher()?;
                let context = encryption_context(scope, &request.name);
                let (call, canonical_key) = dispatcher
                    .kms_call_context(
                        service_request,
                        "ssm",
                        "kms:Encrypt",
                        request.key_id.as_deref().unwrap_or("alias/aws/ssm"),
                        &context,
                        self.config.kms_timeout(),
                    )
                    .await
                    .map_err(map_kms_error)?;
                let output = dispatcher
                    .kms_encrypt_bounded(
                        KmsEncryptRequest {
                            call,
                            key: KmsKeySelector::Explicit(canonical_key),
                            plaintext: SensitiveBytes::new(request.value.into_bytes()),
                            encryption_context: context,
                        },
                        self.config.kms_timeout(),
                    )
                    .await
                    .map_err(map_kms_error)?;
                ParameterValue::Encrypted {
                    ciphertext: output.ciphertext.into_vec(),
                    key_arn: output.key_id,
                    key_id: request.key_id.unwrap_or_else(|| "alias/aws/ssm".to_owned()),
                }
            }
            ParameterType::StringList => {
                let parts = request.value.split(',').map(str::trim).collect::<Vec<_>>();
                ParameterValue::StringList(SecretString::new(parts.join(",")))
            }
            ParameterType::String => ParameterValue::Plain(SecretString::new(request.value)),
        };
        let store = self.store.clone();
        let scope = scope.clone();
        let (version, tier) = tokio::task::spawn_blocking(move || {
            store.put(
                &scope,
                request.name,
                value,
                request.description,
                request.overwrite.unwrap_or(false),
                tags,
                now_epoch()?,
                requested_tier,
            )
        })
        .await
        .map_err(|_| SsmError::Internal)??;
        serialize(PutParameterResponse {
            version,
            tier: tier.as_str(),
        })
    }

    async fn get_parameter(
        &self,
        request: GetParameterRequest,
        scope: &Scope,
        service_request: &ServiceRequest,
        operation: Operation,
    ) -> Result<Value, SsmError> {
        let action = if operation == Operation::GetParameters {
            "ssm:GetParameters"
        } else {
            "ssm:GetParameter"
        };
        if let Some(reference) = secret_reference::SecretReference::parse(&request.name)? {
            return self
                .get_secret_reference(
                    reference,
                    request.with_decryption,
                    scope,
                    service_request,
                    action,
                )
                .await;
        }
        let (owner, name, selector) = batch::query_name_with_public(&request.name, scope)?;
        if owner.account_id.is_empty() {
            const VERSION: u64 = 1;
            let arn = owner.parameter_arn(&name);
            self.authorize(service_request, action, &arn)?;
            let value = (self.public_parameter)(&name).ok_or(SsmError::ParameterNotFound)?;
            if let Some(selector) = selector.as_deref() {
                let version = selector
                    .strip_prefix(':')
                    .ok_or(SsmError::Validation)?
                    .parse::<u64>()
                    .map_err(|_| SsmError::ParameterNotFound)?;
                if version != VERSION {
                    return Err(SsmError::ParameterVersionNotFound);
                }
            }
            return serialize(GetParameterResponse {
                parameter: ParameterOutput {
                    arn,
                    name,
                    parameter_type: "String",
                    value: value.into(),
                    version: VERSION,
                    last_modified_date: None,
                    data_type: "text",
                    selector,
                },
            });
        }
        let parameter = match self.store.get(&owner, &name).or_else(|error| {
            if request.name.trim().starts_with("arn:") {
                self.store.get(&owner, name.trim_start_matches('/'))
            } else {
                Err(error)
            }
        }) {
            Ok(parameter) => parameter,
            Err(error) => {
                if operation != Operation::GetParametersByPath {
                    self.authorize_parameter_read(service_request, action, &owner, &name, None)?;
                }
                return Err(error);
            }
        };
        if operation != Operation::GetParametersByPath {
            if owner.account_id != scope.account_id && parameter.tier != ParameterTier::Advanced {
                return Err(SsmError::AccessDenied);
            }
            self.authorize_parameter_read(
                service_request,
                action,
                &owner,
                &parameter.name,
                Some(&parameter),
            )?;
        }
        let parameter = self
            .parameter_version(&owner, parameter, selector.as_deref())
            .await?;
        let (parameter_type, value) = self
            .parameter_value(
                &owner,
                &parameter.name,
                parameter.value,
                request.with_decryption.unwrap_or(false),
                service_request,
            )
            .await?;
        serialize(GetParameterResponse {
            parameter: ParameterOutput {
                arn: owner.parameter_arn(&parameter.name),
                name: parameter.name,
                parameter_type,
                value,
                version: parameter.version,
                last_modified_date: Some(parameter.last_modified_date),
                data_type: "text",
                selector,
            },
        })
    }

    async fn delete_parameter(
        &self,
        request: DeleteParameterRequest,
        scope: &Scope,
        service_request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        self.authorize(
            service_request,
            "ssm:DeleteParameter",
            &scope.parameter_arn(&request.name),
        )?;
        validate_name(&request.name)?;
        let store = self.store.clone();
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || store.delete(&scope, &request.name))
            .await
            .map_err(|_| SsmError::Internal)??;
        Ok(json!({}))
    }

    async fn add_tags(
        &self,
        request: AddTagsToResourceRequest,
        scope: &Scope,
        service_request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        validate_resource(&request.resource_type, &request.resource_id)?;
        let tags = validate_tags(request.tags)?;
        if tags.is_empty() {
            return Err(SsmError::Validation);
        }
        self.authorize_with_context(
            service_request,
            "ssm:AddTagsToResource",
            &scope.parameter_arn(&request.resource_id),
            request_tag_context(Some(&tags)),
        )?;
        let store = self.store.clone();
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || store.add_tags(&scope, &request.resource_id, tags))
            .await
            .map_err(|_| SsmError::Internal)??;
        Ok(json!({}))
    }

    async fn remove_tags(
        &self,
        request: RemoveTagsFromResourceRequest,
        scope: &Scope,
        service_request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        self.authorize_with_context(
            service_request,
            "ssm:RemoveTagsFromResource",
            &scope.parameter_arn(&request.resource_id),
            BTreeMap::from([("aws:tagkeys".into(), request.tag_keys.clone())]),
        )?;
        validate_resource(&request.resource_type, &request.resource_id)?;
        if request.tag_keys.is_empty() || request.tag_keys.len() > 50 {
            return Err(SsmError::Validation);
        }
        let mut unique = BTreeSet::new();
        for key in &request.tag_keys {
            validate_tag_key(key)?;
            if !unique.insert(key) {
                return Err(SsmError::Validation);
            }
        }
        let store = self.store.clone();
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || {
            store.remove_tags(&scope, &request.resource_id, &request.tag_keys)
        })
        .await
        .map_err(|_| SsmError::Internal)??;
        Ok(json!({}))
    }

    fn list_tags(
        &self,
        request: ListTagsForResourceRequest,
        scope: &Scope,
        service_request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        self.authorize(
            service_request,
            "ssm:ListTagsForResource",
            &scope.parameter_arn(&request.resource_id),
        )?;
        validate_resource(&request.resource_type, &request.resource_id)?;
        let tag_list = self
            .store
            .list_tags(scope, &request.resource_id)?
            .into_iter()
            .map(|(key, value)| TagOutput { key, value })
            .collect();
        serialize(ListTagsForResourceResponse { tag_list })
    }

    fn authorize(
        &self,
        request: &ServiceRequest,
        action: &str,
        resource: &str,
    ) -> Result<(), SsmError> {
        self.authorize_with_context(request, action, resource, BTreeMap::new())
    }

    fn authorize_with_context(
        &self,
        request: &ServiceRequest,
        action: &str,
        resource: &str,
        context: BTreeMap<String, Vec<String>>,
    ) -> Result<(), SsmError> {
        Self::authorize_with_tags(&self.registry, request, action, resource, context, || {
            let scope = Scope::new(&request.account_id, &request.region);
            resource
                .strip_prefix(&scope.parameter_arn(""))
                .map_or_else(BTreeMap::new, |name| {
                    self.store.authorization_tags(&scope, name)
                })
        })
    }

    fn authorize_with_tags(
        registry: &Weak<ServiceRegistry>,
        request: &ServiceRequest,
        action: &str,
        resource: &str,
        mut context: BTreeMap<String, Vec<String>>,
        tags: impl FnOnce() -> BTreeMap<String, String>,
    ) -> Result<(), SsmError> {
        use locallycloud_core::integration::authorization::{
            verified_caller, AuthorizationRequest,
        };
        use locallycloud_core::registry::ServiceName;
        let Some(evaluator) = registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
        else {
            return Ok(());
        };
        if !evaluator.strict_sigv4_required() {
            return Ok(());
        }
        let (request_identity, delegated_identity) =
            verified_caller(evaluator.as_ref(), request).map_err(|_| SsmError::AccessDenied)?;
        for (key, value) in tags() {
            let key = key.to_ascii_lowercase();
            context
                .entry(format!("aws:resourcetag/{key}"))
                .or_default()
                .push(value.clone());
            context
                .entry(format!("ssm:resourcetag/{key}"))
                .or_default()
                .push(value);
        }
        context.extend(
            locallycloud_core::integration::request_context::verified_request_context(request),
        );
        // Public SSM parameters have accountless ARNs.
        if resource.split(':').nth(4) != Some("") {
            context.insert(
                "aws:resourceaccount".into(),
                vec![request.account_id.clone()],
            );
        }
        evaluator
            .authorize_explained(AuthorizationRequest {
                request_identity,
                delegated_identity,
                source_service: "ssm".into(),
                action: action.into(),
                resource: resource.into(),
                context,
            })
            .map_err(SsmError::from)
    }

    fn dispatcher(
        &self,
    ) -> Result<Arc<locallycloud_core::integration::InternalDispatcher>, SsmError> {
        self.registry
            .upgrade()
            .and_then(|registry| registry.internal_dispatcher())
            .ok_or(SsmError::Internal)
    }
}

fn encryption_context(scope: &Scope, name: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("PARAMETER_ARN".to_owned(), scope.parameter_arn(name))])
}

fn map_kms_error(error: KmsInternalError) -> SsmError {
    match error {
        KmsInternalError::Unavailable | KmsInternalError::Internal => SsmError::Internal,
        KmsInternalError::AccessDenied => SsmError::AccessDenied,
        _ => SsmError::InvalidKeyId,
    }
}

#[async_trait]
impl NativeHandler for SsmHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        self.store.resource_regions(account)
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let result = if self.persistence_failed.load(Ordering::Acquire) {
            Err(SsmError::Internal)
        } else {
            self.process(&request).await
        };
        if matches!(result, Err(SsmError::Persistence)) {
            self.persistence_failed.store(true, Ordering::Release);
        }
        match result {
            Ok(value) => Response::builder()
                .status(200)
                .header(http::header::CONTENT_TYPE, protocol::CONTENT_TYPE)
                .header("x-amzn-RequestId", &request.request_id)
                .body(Body::from(value.to_string()))
                .expect("SSM JSON response is valid"),
            Err(error) => AwsError::from(error)
                .with_request_id(request.request_id)
                .render(AwsProtocol::Json11)
                .into_response(),
        }
    }
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, SsmError> {
    serde_json::from_slice(body).map_err(|_| SsmError::Serialization)
}

fn serialize<T: serde::Serialize>(value: T) -> Result<Value, SsmError> {
    serde_json::to_value(value).map_err(|_| SsmError::Internal)
}

fn now_epoch() -> Result<f64, SsmError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .map_err(|_| SsmError::Internal)
}

fn validate_name(name: &str) -> Result<(), SsmError> {
    let first = validate_parameter_path(name)?.to_ascii_lowercase();
    if first.starts_with("aws") || first.starts_with("ssm") {
        return Err(SsmError::Validation);
    }
    Ok(())
}

fn validate_parameter_path(name: &str) -> Result<&str, SsmError> {
    if name.is_empty()
        || name.len() > 1011
        || name.trim() != name
        || name.ends_with('/')
        || name.contains("//")
        || name.contains(':')
        || !name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "/_.-".contains(character))
    {
        return Err(SsmError::Validation);
    }
    let segments: Vec<&str> = name
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.is_empty() || segments.len() > 15 {
        return Err(SsmError::Validation);
    }
    Ok(segments[0])
}

fn validate_resource(resource_type: &str, resource_id: &str) -> Result<(), SsmError> {
    if resource_type != "Parameter" {
        return Err(SsmError::InvalidResourceType);
    }
    validate_name(resource_id)
}

fn validate_tags(tags: Vec<TagInput>) -> Result<BTreeMap<String, String>, SsmError> {
    if tags.len() > 50 {
        return Err(SsmError::Validation);
    }
    let mut result = BTreeMap::new();
    for tag in tags {
        validate_tag_key(&tag.key)?;
        if tag.value.len() > 256 || result.insert(tag.key, tag.value).is_some() {
            return Err(SsmError::Validation);
        }
    }
    Ok(result)
}

fn validate_tag_key(key: &str) -> Result<(), SsmError> {
    if key.is_empty() || key.len() > 128 || key.to_ascii_lowercase().starts_with("aws:") {
        Err(SsmError::Validation)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod persistence_tests {
    use super::*;
    use axum::body::{to_bytes, Bytes};

    fn request(operation: &str, body: Value) -> ServiceRequest {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            protocol::CONTENT_TYPE.parse().unwrap(),
        );
        headers.insert(
            "x-amz-target",
            format!("AmazonSSM.{operation}").parse().unwrap(),
        );
        ServiceRequest {
            method: http::Method::POST,
            uri: "/".parse().unwrap(),
            headers,
            body: Bytes::from(body.to_string()),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "test".into(),
        }
    }

    #[tokio::test]
    async fn delete_parameters_validates_first_and_rolls_back_the_batch_on_storage_failure() {
        let registry = ServiceRegistry::with_known_services();
        let directory = std::env::temp_dir().join(format!("ssm-delete-{}", uuid::Uuid::new_v4()));
        let state = Arc::new(StateDb::open(directory.join("state.sqlite3")).unwrap());
        let handler = SsmHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        for name in ["/batch/a", "/batch/b"] {
            for value in ["old", "current"] {
                let result = handler
                    .handle(request(
                        "PutParameter",
                        json!({"Name":name,"Value":value,"Overwrite":true}),
                    ))
                    .await;
                assert_eq!(result.status(), 200);
            }
        }
        let invalid = handler
            .handle(request(
                "DeleteParameters",
                json!({"Names":["/batch/a","arn:invalid"]}),
            ))
            .await;
        assert_eq!(invalid.status(), 400);
        state
            .connection()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER block_delete BEFORE DELETE ON ssm_parameters
             WHEN OLD.name = '/batch/b' BEGIN SELECT RAISE(ABORT, 'test failure'); END;",
            )
            .unwrap();
        let body = json!({"Names":["/batch/b","/batch/missing","/batch/a"]});
        let response = handler
            .handle(request("DeleteParameters", body.clone()))
            .await;
        assert_eq!(response.status(), 500);
        drop(handler);
        let handler = SsmHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        assert_eq!(
            handler
                .handle(request("GetParameter", json!({"Name":"/batch/a:1"})))
                .await
                .status(),
            200
        );
        state
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER block_delete")
            .unwrap();
        let response = handler.handle(request("DeleteParameters", body)).await;
        assert_eq!(response.status(), 200);
        let result: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(
            result,
            json!({"DeletedParameters":["/batch/a","/batch/b"],"InvalidParameters":["/batch/missing"]})
        );
        drop(handler);
        let restarted = SsmHandler::with_state(Arc::downgrade(&registry), state).unwrap();
        assert_eq!(
            restarted
                .handle(request("GetParameter", json!({"Name":"/batch/a"})))
                .await
                .status(),
            400
        );
        assert_eq!(
            restarted
                .handle(request("GetParameter", json!({"Name":"/batch/a:1"})))
                .await
                .status(),
            400
        );
        drop(restarted);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn string_list_type_value_and_metadata_survive_restart() {
        let registry = ServiceRegistry::with_known_services();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state/state.sqlite3");
        let state = Arc::new(StateDb::open(path).unwrap());
        let handler = SsmHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        let response = handler
            .handle(request(
                "PutParameter",
                json!({"Name":"/lists/config","Type":"StringList","Value":"first, second"}),
            ))
            .await;
        assert_eq!(response.status(), http::StatusCode::OK);
        drop(handler);
        let restarted = SsmHandler::with_state(Arc::downgrade(&registry), state).unwrap();
        for (operation, body) in [
            ("GetParameter", json!({"Name":"/lists/config"})),
            ("GetParameters", json!({"Names":["/lists/config"]})),
            ("DescribeParameters", json!({})),
        ] {
            let response = restarted.handle(request(operation, body)).await;
            assert_eq!(response.status(), http::StatusCode::OK);
            let value: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap())
                    .unwrap();
            let item = if operation == "GetParameter" {
                &value["Parameter"]
            } else {
                &value["Parameters"][0]
            };
            assert_eq!(item["Type"], "StringList");
            if operation != "DescribeParameters" {
                assert_eq!(item["Value"], "first,second");
            }
        }
    }

    #[tokio::test]
    async fn parameter_and_tags_survive_restart() {
        let registry = ServiceRegistry::with_known_services();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state/state.sqlite3");
        let state = Arc::new(StateDb::open(path).unwrap());
        let handler = SsmHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        let put = handler.handle(request("PutParameter", json!({"Name":"/etl/config","Value":"v1","Type":"String","Tags":[{"Key":"team","Value":"data"}]}))).await;
        assert_eq!(put.status(), http::StatusCode::OK);
        drop(handler);
        let restarted = SsmHandler::with_state(Arc::downgrade(&registry), state).unwrap();
        let get = restarted
            .handle(request("GetParameter", json!({"Name":"/etl/config"})))
            .await;
        assert_eq!(get.status(), http::StatusCode::OK);
        let body = to_bytes(get.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["Parameter"]["Value"],
            "v1"
        );
        assert_eq!(
            restarted
                .store
                .list_tags(&Scope::new("000000000000", "us-east-1"), "/etl/config")
                .unwrap(),
            vec![("team".to_owned(), "data".to_owned())]
        );
    }

    #[tokio::test]
    async fn sqlite_failure_never_acknowledges_parameter_write() {
        let registry = ServiceRegistry::with_known_services();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state/state.sqlite3");
        let state = Arc::new(StateDb::open(path).unwrap());
        let handler = SsmHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        state
            .connection()
            .unwrap()
            .execute("DROP TABLE ssm_parameters", [])
            .unwrap();
        let put = handler
            .handle(request(
                "PutParameter",
                json!({"Name":"/etl/config","Value":"v1","Type":"String"}),
            ))
            .await;
        assert_eq!(put.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
        let get = handler
            .handle(request("GetParameter", json!({"Name":"/etl/config"})))
            .await;
        assert_eq!(get.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
    }
}
