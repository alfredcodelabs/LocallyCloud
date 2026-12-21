use locallycloud_state::StateDb;
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use locallycloud_core::integration::kms::{
    KmsCallContext, KmsDecryptOutput, KmsDecryptRequest, KmsEncryptOutput, KmsEncryptRequest,
    KmsGenerateDataKeyOutput, KmsGenerateDataKeyRequest, KmsKeySelector, KmsValidateKeyOutput,
    KmsValidateKeyRequest, SensitiveBytes,
};
use locallycloud_core::registry::ServiceRegistry;
use serde_json::{json, Map, Value};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self};
use crate::error::KmsError;
use crate::model::{AliasRecord, KeyManager, KeyRecord, KeyState, Scope};
use crate::policy::KeyPolicy;
use crate::store::KmsStore;

mod aliases;
mod grants;
mod keys;
mod rotation;

pub(crate) struct KmsService {
    store: KmsStore,
    pub(crate) registry: Weak<ServiceRegistry>,
    clock: Arc<dyn Fn() -> Result<f64, KmsError> + Send + Sync>,
}

impl KmsService {
    fn internal_key_scope(&self, selector: &str, call: &KmsCallContext) -> Result<Scope, KmsError> {
        let scope = Scope::for_key(selector, &call.account_id, &call.region)?;
        if scope.account_id != call.account_id
            && self.is_own_managed_alias(selector, &scope, &call.source_service)
        {
            return Err(KmsError::AccessDenied);
        }
        Ok(scope)
    }

    fn authorize_internal_key(
        &self,
        scope: &Scope,
        key_id: &str,
        call: &KmsCallContext,
        action: &str,
        encryption: &BTreeMap<String, String>,
    ) -> Result<(), KmsError> {
        self.store
            .with_key(scope, key_id, |key| {
                if !key.is_enabled() {
                    return Err(inactive_key_error(key));
                }
                if key
                    .owner_service
                    .as_deref()
                    .is_some_and(|owner| owner != call.source_service)
                    || !self.internal_policy_allows(key, scope, call, action, encryption)
                {
                    return Err(KmsError::AccessDenied);
                }
                Ok(())
            })
            .ok_or(KmsError::NotFound)?
    }

    fn internal_key_id(
        &self,
        selector: &str,
        scope: &Scope,
        call: &KmsCallContext,
        action: &str,
        encryption: &BTreeMap<String, String>,
    ) -> Result<String, KmsError> {
        let id = self.resolve_key_selector(selector, scope)?;
        self.authorize_internal_key(scope, &id, call, action, encryption)?;
        self.rotate_if_due(scope, &id)?;
        Ok(id)
    }

    pub(crate) fn authorize_cached_key_internal(
        &self,
        request: locallycloud_core::integration::kms::KmsAuthorizeCachedKeyRequest,
    ) -> Result<(), KmsError> {
        validate_internal_call(&request.call)?;
        validate_internal_context(&request.encryption_context)?;
        let scope = self.internal_key_scope(&request.key_id, &request.call)?;
        let key_id = self.internal_key_id(
            &request.key_id,
            &scope,
            &request.call,
            request.action.as_str(),
            &request.encryption_context,
        )?;
        let envelope = crypto::parse_envelope(request.ciphertext.as_slice())?;
        if envelope.scope != scope || envelope.key_id != key_id {
            return Err(KmsError::InvalidCiphertext);
        }
        self.store
            .with_key(&scope, &key_id, |key| {
                if !key.is_enabled() {
                    return Err(inactive_key_error(key));
                }
                if key
                    .owner_service
                    .as_deref()
                    .is_some_and(|owner| owner != request.call.source_service)
                    || !self.internal_policy_allows(
                        key,
                        &scope,
                        &request.call,
                        request.action.as_str(),
                        &request.encryption_context,
                    )
                {
                    return Err(KmsError::AccessDenied);
                }
                if key.material_for(envelope.material_version).is_none()
                    || (matches!(
                        request.action,
                        locallycloud_core::integration::kms::KmsDataKeyAction::Generate
                    ) && key.material_version != envelope.material_version)
                {
                    return Err(KmsError::InvalidCiphertext);
                }
                Ok(())
            })
            .ok_or(KmsError::NotFound)?
    }
    pub(crate) fn resource_aliases(&self, arn: &str) -> Result<Vec<String>, KmsError> {
        let parts: Vec<_> = arn.splitn(6, ':').collect();
        let ["arn", "aws", "kms", region, account, resource] = parts.as_slice() else {
            return Err(KmsError::Validation);
        };
        let key_id = resource
            .strip_prefix("key/")
            .filter(|id| !id.is_empty() && !id.contains('/'))
            .ok_or(KmsError::Validation)?;
        if region.is_empty() || account.len() != 12 || !account.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(KmsError::Validation);
        }
        let aliases = self
            .store
            .resource_aliases(&Scope::new(account, region), key_id);
        if aliases.len() > 50 {
            // Do not authorize from a truncated alias set when the default AWS quota is exceeded.
            return Err(KmsError::AccessDenied);
        }
        Ok(aliases)
    }

    pub(crate) fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        self.store.resource_regions(account)
    }

    pub(crate) fn new(db: Arc<StateDb>) -> Result<Self, KmsError> {
        Self::with_clock(db, Arc::new(now_epoch))
    }
    fn with_clock(
        db: Arc<StateDb>,
        clock: Arc<dyn Fn() -> Result<f64, KmsError> + Send + Sync>,
    ) -> Result<Self, KmsError> {
        Ok(Self {
            store: KmsStore::new(db)?,
            clock,
            registry: Weak::new(),
        })
    }

    pub(crate) fn request_key_id(
        &self,
        operation: &str,
        body: &Map<String, Value>,
        region: &str,
    ) -> Result<String, KmsError> {
        if operation != "Decrypt" || body.contains_key("KeyId") {
            return required_string(body, "KeyId").map(str::to_owned);
        }
        let envelope =
            crypto::parse_envelope(&decode_blob(body, "CiphertextBlob", crypto::MAX_ENVELOPE)?)?;
        if envelope.scope.region != region {
            return Err(KmsError::InvalidCiphertext);
        }
        Ok(envelope.scope.key_arn(&envelope.key_id))
    }

    pub(crate) fn request_alias_name<'a>(
        &self,
        body: &'a Map<String, Value>,
    ) -> Result<&'a str, KmsError> {
        required_alias_name(body, "AliasName")
    }

    pub(crate) fn request_alias_target<'a>(
        &self,
        body: &'a Map<String, Value>,
    ) -> Result<&'a str, KmsError> {
        required_string(body, "TargetKeyId")
    }

    pub(crate) fn public_encryption_context(
        &self,
        body: &Map<String, Value>,
    ) -> Result<BTreeMap<String, Vec<String>>, KmsError> {
        let encryption = encryption_context(body)?;
        let mut context = BTreeMap::from([(
            "kms:encryptioncontextkeys".into(),
            encryption.keys().cloned().collect(),
        )]);
        for (key, value) in encryption {
            context
                .entry(format!(
                    "kms:encryptioncontext:{}",
                    key.to_ascii_lowercase()
                ))
                .or_insert_with(Vec::new)
                .push(value);
        }
        Ok(context)
    }

    pub(crate) fn dispatch(
        &self,
        operation: &str,
        body: &Map<String, Value>,
        account_id: &str,
        region: &str,
    ) -> Result<Value, KmsError> {
        let scope = Scope::new(account_id, region);
        match operation {
            "CreateKey" => self.create_key(body, &scope, None),
            "CreateAlias" => self.create_alias(body, &scope),
            "UpdateAlias" => self.update_alias(body, &scope),
            "DeleteAlias" => self.delete_alias(body, &scope),
            "ListAliases" => self.list_aliases(body, &scope),
            "DescribeKey" => self.describe_key(body, &scope),
            "DisableKey" => self.set_enabled(body, &scope, false),
            "EnableKey" => self.set_enabled(body, &scope, true),
            "ListKeys" => self.list_keys(body, &scope),
            "ListResourceTags" => self.list_resource_tags(body, &scope),
            "TagResource" => self.tag_resource(body, &scope),
            "UntagResource" => self.untag_resource(body, &scope),
            "Encrypt" => self.encrypt(body, &scope),
            "Decrypt" => self.decrypt(body, &scope),
            "GenerateDataKey" => self.generate_data_key(body, &scope),
            "GetKeyPolicy" => self.get_key_policy(body, &scope),
            "GetKeyRotationStatus" => self.get_key_rotation_status(body, &scope),
            "EnableKeyRotation" => self.set_key_rotation(body, &scope, true),
            "DisableKeyRotation" => self.set_key_rotation(body, &scope, false),
            "RotateKeyOnDemand" => self.rotate_on_demand(body, &scope),
            "PutKeyPolicy" => self.put_key_policy(body, &scope),
            "RevokeGrant" => self.revoke_grant(body, &scope),
            "ScheduleKeyDeletion" => self.schedule_key_deletion(body, &scope),
            _ => Err(KmsError::Unsupported),
        }
    }

    pub(crate) fn generate_data_key_internal(
        &self,
        request: KmsGenerateDataKeyRequest,
    ) -> Result<KmsGenerateDataKeyOutput, KmsError> {
        let KmsGenerateDataKeyRequest {
            call,
            key_id,
            number_of_bytes,
            encryption_context,
        } = request;
        validate_internal_call(&call)?;
        if !(1..=1024).contains(&number_of_bytes) {
            return Err(KmsError::Validation);
        }
        validate_internal_context(&encryption_context)?;
        let scope = self.internal_key_scope(&key_id, &call)?;
        let key_id = if self.is_own_managed_alias(&key_id, &scope, &call.source_service) {
            self.service_default_key(&scope, &call.source_service)?
        } else {
            self.internal_key_id(
                &key_id,
                &scope,
                &call,
                "kms:GenerateDataKey",
                &encryption_context,
            )?
        };
        let context = crypto::canonical_context(&encryption_context)?;
        let mut plaintext = Zeroizing::new(crypto::generate_data_key(number_of_bytes)?);
        let result = self
            .store
            .with_key(&scope, &key_id, |key| {
                if !key.is_enabled() {
                    return Err(inactive_key_error(key));
                }
                if key
                    .owner_service
                    .as_deref()
                    .is_some_and(|owner| owner != call.source_service)
                    || !self.internal_policy_allows(
                        key,
                        &scope,
                        &call,
                        "kms:GenerateDataKey",
                        &encryption_context,
                    )
                {
                    return Err(KmsError::AccessDenied);
                }
                crypto::seal(
                    &key.material,
                    &scope,
                    &key.key_id,
                    key.material_version,
                    &context,
                    plaintext.to_vec(),
                )
                .map(|ciphertext| (ciphertext, scope.key_arn(&key.key_id)))
            })
            .ok_or(KmsError::NotFound)??;
        Ok(KmsGenerateDataKeyOutput {
            plaintext: SensitiveBytes::new(std::mem::take(&mut *plaintext)),
            ciphertext: SensitiveBytes::new(result.0),
            key_id: result.1,
        })
    }

    pub(crate) fn encrypt_internal(
        &self,
        request: KmsEncryptRequest,
    ) -> Result<KmsEncryptOutput, KmsError> {
        let KmsEncryptRequest {
            call,
            key,
            plaintext,
            encryption_context,
        } = request;
        validate_internal_call(&call)?;
        validate_internal_context(&encryption_context)?;
        let scope = match &key {
            KmsKeySelector::Explicit(key) => self.internal_key_scope(key, &call)?,
            KmsKeySelector::ServiceDefault(_) => Scope::new(&call.account_id, &call.region),
        };
        let key_id = match key {
            KmsKeySelector::Explicit(key_id) => {
                if self.is_own_managed_alias(&key_id, &scope, &call.source_service) {
                    self.service_default_key(&scope, &call.source_service)?
                } else {
                    self.internal_key_id(
                        &key_id,
                        &scope,
                        &call,
                        "kms:Encrypt",
                        &encryption_context,
                    )?
                }
            }
            KmsKeySelector::ServiceDefault(service) => {
                if call.source_service != service.service_name() {
                    return Err(KmsError::AccessDenied);
                }
                self.service_default_key(&scope, service.service_name())?
            }
        };
        let context = crypto::canonical_context(&encryption_context)?;
        let ciphertext = self
            .store
            .with_key(&scope, &key_id, |key| {
                if key
                    .owner_service
                    .as_deref()
                    .is_some_and(|owner| owner != call.source_service)
                {
                    return Err(KmsError::AccessDenied);
                }
                if !key.is_enabled() {
                    return Err(inactive_key_error(key));
                }
                if !self.internal_policy_allows(
                    key,
                    &scope,
                    &call,
                    "kms:Encrypt",
                    &encryption_context,
                ) {
                    return Err(KmsError::AccessDenied);
                }
                crypto::seal(
                    &key.material,
                    &scope,
                    &key.key_id,
                    key.material_version,
                    &context,
                    plaintext.into_vec(),
                )
            })
            .ok_or(KmsError::NotFound)??;
        Ok(KmsEncryptOutput {
            ciphertext: SensitiveBytes::new(ciphertext),
            key_id: scope.key_arn(&key_id),
        })
    }

    pub(crate) fn decrypt_internal(
        &self,
        request: KmsDecryptRequest,
    ) -> Result<KmsDecryptOutput, KmsError> {
        let KmsDecryptRequest {
            call,
            key_id: requested_key_id,
            ciphertext,
            encryption_context,
        } = request;
        validate_internal_call(&call)?;
        validate_internal_context(&encryption_context)?;
        let ciphertext = Zeroizing::new(ciphertext.into_vec());
        let envelope = crypto::parse_envelope(&ciphertext)?;
        let scope = envelope.scope.clone();
        if scope.region != call.region {
            return Err(KmsError::InvalidCiphertext);
        }
        if let Some(requested) = requested_key_id {
            if self.resolve_key_selector(&requested, &scope)? != envelope.key_id {
                return Err(KmsError::InvalidCiphertext);
            }
        }
        let context = crypto::canonical_context(&encryption_context)?;
        let key_id = envelope.key_id.clone();
        self.authorize_internal_key(&scope, &key_id, &call, "kms:Decrypt", &encryption_context)?;
        self.rotate_if_due(&scope, &key_id)?;
        let plaintext = self
            .store
            .with_key(&scope, &key_id, |key| {
                if key
                    .owner_service
                    .as_deref()
                    .is_some_and(|owner| owner != call.source_service)
                {
                    return Err(KmsError::AccessDenied);
                }
                if !key.is_enabled() {
                    return Err(inactive_key_error(key));
                }
                if !self.internal_policy_allows(
                    key,
                    &scope,
                    &call,
                    "kms:Decrypt",
                    &encryption_context,
                ) {
                    return Err(KmsError::AccessDenied);
                }
                let material = key
                    .material_for(envelope.material_version)
                    .ok_or(KmsError::InvalidCiphertext)?;
                crypto::open(material, envelope, &context)
            })
            .ok_or(KmsError::InvalidCiphertext)??;
        Ok(KmsDecryptOutput {
            plaintext: SensitiveBytes::new(plaintext),
            key_id: scope.key_arn(&key_id),
        })
    }

    pub(crate) fn validate_key_internal(
        &self,
        request: KmsValidateKeyRequest,
    ) -> Result<KmsValidateKeyOutput, KmsError> {
        validate_internal_call(&request.call)?;
        let scope = self.internal_key_scope(&request.key_id, &request.call)?;
        let key_id =
            if self.is_own_managed_alias(&request.key_id, &scope, &request.call.source_service) {
                self.service_default_key_unrotated(&scope, &request.call.source_service)?
            } else {
                self.resolve_key_selector(&request.key_id, &scope)?
            };
        self.store
            .with_key(&scope, &key_id, |key| {
                if (scope.account_id != request.call.account_id
                    && key.manager != KeyManager::Customer)
                    || key
                        .owner_service
                        .as_deref()
                        .is_some_and(|owner| owner != request.call.source_service)
                {
                    Err(KmsError::AccessDenied)
                } else if key.is_enabled() {
                    Ok(())
                } else {
                    Err(inactive_key_error(key))
                }
            })
            .ok_or(KmsError::NotFound)??;
        Ok(KmsValidateKeyOutput {
            key_arn: scope.key_arn(&key_id),
        })
    }

    fn service_default_key(&self, scope: &Scope, service: &str) -> Result<String, KmsError> {
        let id = self.service_default_key_unrotated(scope, service)?;
        self.rotate_if_due(scope, &id)?;
        Ok(id)
    }

    fn service_default_key_unrotated(
        &self,
        scope: &Scope,
        service: &str,
    ) -> Result<String, KmsError> {
        if !matches!(service, "ssm" | "secretsmanager" | "s3" | "dynamodb") {
            return Err(KmsError::AccessDenied);
        }
        self.store.service_default_key(scope, service, || {
            let mut record =
                new_key_record(format!("Default key for {service}"), KeyManager::Aws, scope)?;
            record.owner_service = Some(service.to_owned());
            record.rotation.enabled = true;
            record.rotation.next_date = Some((self.clock)()? + 365.0 * 86400.0);
            if matches!(service, "s3" | "dynamodb") {
                record.policy = KeyPolicy::parse(json!({"Statement": {
                    "Effect":"Allow", "Principal":"*", "Action":["kms:GenerateDataKey","kms:Decrypt","kms:Encrypt"],
                    "Resource":"*", "Condition":{"StringEquals":{
                        "kms:CallerAccount":scope.account_id,
                        "kms:ViaService":format!("{service}.{}.amazonaws.com", scope.region)
                    }}
                }}).to_string())?;
                record.explicit_policy = true;
            }
            Ok(record)
        })
    }

    fn is_own_managed_alias(&self, key_id: &str, scope: &Scope, service: &str) -> bool {
        if !matches!(service, "ssm" | "secretsmanager" | "s3" | "dynamodb") {
            return false;
        }
        let alias = format!("alias/aws/{service}");
        key_id == alias || key_id == scope.alias_arn(&alias)
    }

    fn encrypt(&self, body: &Map<String, Value>, scope: &Scope) -> Result<Value, KmsError> {
        require_known_fields(
            body,
            &[
                "KeyId",
                "Plaintext",
                "EncryptionContext",
                "GrantTokens",
                "EncryptionAlgorithm",
                "DryRun",
            ],
        )?;
        reject_nonempty_array(body, "GrantTokens")?;
        require_enum(body, "EncryptionAlgorithm", "SYMMETRIC_DEFAULT")?;
        if optional_bool(body, "DryRun")?.unwrap_or(false) {
            return Err(KmsError::Unsupported);
        }
        let key_id = self.resolve_key_id(required_string(body, "KeyId")?, scope)?;
        let plaintext = decode_blob(body, "Plaintext", 4096)?;
        let context = crypto::canonical_context(&encryption_context(body)?)?;
        let result = self
            .store
            .with_key(scope, &key_id, |key| {
                if !key.is_enabled() {
                    return Err(inactive_key_error(key));
                }
                crypto::seal(
                    &key.material,
                    scope,
                    &key.key_id,
                    key.material_version,
                    &context,
                    plaintext,
                )
                .map(|ciphertext| (ciphertext, scope.key_arn(&key.key_id)))
            })
            .ok_or(KmsError::NotFound)??;
        Ok(json!({
            "CiphertextBlob": STANDARD.encode(result.0),
            "KeyId": result.1,
            "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"
        }))
    }

    fn decrypt(&self, body: &Map<String, Value>, scope: &Scope) -> Result<Value, KmsError> {
        require_known_fields(
            body,
            &[
                "CiphertextBlob",
                "EncryptionContext",
                "GrantTokens",
                "KeyId",
                "EncryptionAlgorithm",
                "Recipient",
                "DryRun",
                "DryRunModifiers",
            ],
        )?;
        reject_nonempty_array(body, "DryRunModifiers")?;
        require_enum(body, "EncryptionAlgorithm", "SYMMETRIC_DEFAULT")?;
        if body.contains_key("Recipient") || optional_bool(body, "DryRun")?.unwrap_or(false) {
            return Err(KmsError::Unsupported);
        }
        let ciphertext = decode_blob(body, "CiphertextBlob", crypto::MAX_ENVELOPE)?;
        let envelope = crypto::parse_envelope(&ciphertext)?;
        if envelope.scope != *scope {
            return Err(KmsError::InvalidCiphertext);
        }
        if let Some(requested) = optional_string(body, "KeyId")? {
            if self.resolve_key_id(requested, scope)? != envelope.key_id {
                return Err(KmsError::InvalidCiphertext);
            }
        }
        let context = crypto::canonical_context(&encryption_context(body)?)?;
        let key_id = envelope.key_id.clone();
        if let Some(tokens) = body.get("GrantTokens") {
            self.store.validate_grant_tokens(
                scope,
                &key_id,
                tokens.as_array().ok_or(KmsError::Validation)?,
            )?;
        }
        self.rotate_if_due(scope, &key_id)?;
        let key_arn = scope.key_arn(&key_id);
        let mut plaintext = self
            .store
            .with_key(scope, &key_id, |key| {
                if !key.is_enabled() {
                    return Err(inactive_key_error(key));
                }
                let material = key
                    .material_for(envelope.material_version)
                    .ok_or(KmsError::InvalidCiphertext)?;
                crypto::open(material, envelope, &context)
            })
            .ok_or(KmsError::InvalidCiphertext)??;
        let encoded_plaintext = STANDARD.encode(&plaintext);
        plaintext.zeroize();
        Ok(json!({
            "KeyId": key_arn,
            "Plaintext": encoded_plaintext,
            "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"
        }))
    }

    fn generate_data_key(
        &self,
        body: &Map<String, Value>,
        scope: &Scope,
    ) -> Result<Value, KmsError> {
        require_known_fields(
            body,
            &[
                "KeyId",
                "KeySpec",
                "NumberOfBytes",
                "EncryptionContext",
                "GrantTokens",
                "DryRun",
                "Recipient",
            ],
        )?;
        reject_nonempty_array(body, "GrantTokens")?;
        if body.contains_key("Recipient") || optional_bool(body, "DryRun")?.unwrap_or(false) {
            return Err(KmsError::Unsupported);
        }
        let length = match (body.get("KeySpec"), body.get("NumberOfBytes")) {
            (Some(Value::String(spec)), None) if spec == "AES_128" => 16,
            (Some(Value::String(spec)), None) if spec == "AES_256" => 32,
            (None, Some(Value::Number(number))) => {
                usize::try_from(number.as_u64().ok_or(KmsError::Validation)?)
                    .map_err(|_| KmsError::Validation)?
            }
            _ => return Err(KmsError::Validation),
        };
        let key_id = self.resolve_key_id(required_string(body, "KeyId")?, scope)?;
        let context = crypto::canonical_context(&encryption_context(body)?)?;
        let plaintext = Zeroizing::new(crypto::generate_data_key(length)?);
        let result = self
            .store
            .with_key(scope, &key_id, |key| {
                if !key.is_enabled() {
                    return Err(inactive_key_error(key));
                }
                crypto::seal(
                    &key.material,
                    scope,
                    &key.key_id,
                    key.material_version,
                    &context,
                    plaintext.to_vec(),
                )
                .map(|ciphertext| (ciphertext, scope.key_arn(&key.key_id)))
            })
            .ok_or(KmsError::NotFound)??;
        let encoded_plaintext = STANDARD.encode(&plaintext);
        Ok(
            json!({"CiphertextBlob": STANDARD.encode(result.0), "Plaintext": encoded_plaintext, "KeyId": result.1}),
        )
    }

    fn validate_alias_target(&self, value: &str, scope: &Scope) -> Result<String, KmsError> {
        let key_id = parse_direct_key_id(value, scope)?;
        self.store
            .with_key(scope, &key_id, |key| {
                if key.manager != KeyManager::Customer {
                    Err(KmsError::AccessDenied)
                } else if !key.is_enabled() {
                    Err(KmsError::InvalidState)
                } else {
                    Ok(())
                }
            })
            .ok_or(KmsError::NotFound)??;
        Ok(key_id)
    }

    fn resolve_key_id(&self, value: &str, scope: &Scope) -> Result<String, KmsError> {
        let id = self.resolve_key_selector(value, scope)?;
        self.rotate_if_due(scope, &id)?;
        Ok(id)
    }
    fn resolve_key_selector(&self, value: &str, scope: &Scope) -> Result<String, KmsError> {
        let alias_name = if value.starts_with("alias/") {
            validate_alias_name(value)?;
            Some(value.to_owned())
        } else if value.starts_with("arn:") {
            let alias_prefix = format!("arn:aws:kms:{}:{}:alias/", scope.region, scope.account_id);
            if let Some(suffix) = value.strip_prefix(&alias_prefix) {
                let alias_name = format!("alias/{suffix}");
                validate_alias_name(&alias_name)?;
                Some(alias_name)
            } else {
                return parse_direct_key_id(value, scope);
            }
        } else {
            None
        };

        match alias_name {
            Some(alias_name) => self
                .store
                .alias_target(scope, &alias_name)
                .ok_or(KmsError::NotFound),
            None => parse_direct_key_id(value, scope),
        }
    }
}

fn new_key_record(
    description: String,
    manager: KeyManager,
    scope: &Scope,
) -> Result<KeyRecord, KmsError> {
    Ok(KeyRecord {
        key_id: Uuid::new_v4().to_string(),
        description,
        creation_date: now_epoch()?,
        state: KeyState::Enabled,
        manager,
        owner_service: None,
        policy: KeyPolicy::default_for(&scope.account_id),
        explicit_policy: false,
        material_version: 1,
        material: crypto::generate_material()?,
        tags: BTreeMap::new(),
        historical_materials: BTreeMap::new(),
        rotation: Default::default(),
    })
}

fn inactive_key_error(key: &KeyRecord) -> KmsError {
    if matches!(key.state, KeyState::Disabled) {
        KmsError::Disabled
    } else {
        KmsError::InvalidState
    }
}

impl KmsService {
    fn internal_policy_allows(
        &self,
        key: &KeyRecord,
        scope: &Scope,
        call: &KmsCallContext,
        action: &str,
        encryption: &BTreeMap<String, String>,
    ) -> bool {
        let owner_account = &scope.account_id;
        if call.iam_policy_denied {
            return false;
        }
        let caller_account = call
            .caller_arn
            .as_deref()
            .and_then(|arn| {
                locallycloud_core::integration::arn::Arn::parse(arn)
                    .ok()
                    .map(|arn| arn.account_id)
            })
            .unwrap_or_else(|| call.account_id.clone());
        if &caller_account != owner_account
            && (key.manager != KeyManager::Customer || !call.iam_policy_allowed)
        {
            return false;
        }
        if call.replication_grant_id.is_none()
            && !key.explicit_policy
            && (call.caller_arn.is_none()
                || (key.manager == KeyManager::Aws
                    && matches!(call.source_service.as_str(), "ssm" | "secretsmanager")
                    && key.owner_service.as_deref() == Some(call.source_service.as_str())))
        {
            // Unknown development identities retain permissive-mode behavior. The strict IAM
            // capability sets iam_policy_denied for unresolved identities before reaching here.
            return true;
        }
        let mut context = BTreeMap::from([
            ("kms:calleraccount".into(), vec![caller_account.to_string()]),
            (
                "kms:viaservice".into(),
                vec![format!(
                    "{}.{}.amazonaws.com",
                    call.source_service, call.region
                )],
            ),
            (
                "kms:encryptioncontextkeys".into(),
                encryption.keys().cloned().collect(),
            ),
        ]);
        if let Some(source) = &call.source {
            context.insert("aws:sourcearn".into(), vec![source.arn.clone()]);
            context.insert("aws:sourceaccount".into(), vec![source.account_id.clone()]);
        }
        if action == "kms:CreateGrant" && call.source_service == "dynamodb" {
            context.insert("kms:grantisforawsresource".into(), vec!["true".into()]);
        }
        for (key, value) in encryption {
            context
                .entry(format!(
                    "kms:encryptioncontext:{}",
                    key.to_ascii_lowercase()
                ))
                .or_insert_with(Vec::new)
                .push(value.clone());
        }
        let replication_grant = call.replication_grant_id.as_deref();
        let grant_allows = || {
            action == "kms:Decrypt"
                && &caller_account == owner_account
                && self.decrypt_grant_allows(
                    scope,
                    &key.key_id,
                    call.grant_principal_id.as_deref(),
                    encryption,
                    replication_grant,
                )
        };
        let replication_allowed = replication_grant.is_some() && grant_allows();
        if replication_grant.is_some() && !replication_allowed {
            return false;
        }
        let permissive_sqs_root = if call.caller_arn.is_none()
            && call.source.is_none()
            && call.source_service == "sqs"
            && &call.account_id == owner_account
            && replication_grant.is_none()
            && matches!(action, "kms:GenerateDataKey" | "kms:Decrypt")
        {
            let account_root = format!("arn:aws:iam::{owner_account}:root");
            // Saving the default account delegation must preserve local SQS access. Any
            // key-policy Deny keeps this fallback disabled for unresolved credentials.
            (key.policy.has_default_account_delegation(&account_root)
                && self
                    .registry
                    .upgrade()
                    .and_then(|registry| registry.internal_dispatcher())
                    .is_some_and(|dispatcher| !dispatcher.strict_sigv4_required()))
            .then_some(account_root)
        } else {
            None
        };
        key.policy.allows_with_grant(
            call.caller_arn
                .as_deref()
                .or(permissive_sqs_root.as_deref()),
            action,
            owner_account,
            call.iam_policy_allowed,
            &context,
            || replication_allowed || (replication_grant.is_none() && grant_allows()),
        )
    }
}

fn policy_name(body: &Map<String, Value>) -> Result<(), KmsError> {
    match optional_string(body, "PolicyName")? {
        None | Some("default") => Ok(()),
        _ => Err(KmsError::NotFound),
    }
}

fn validate_internal_call(call: &KmsCallContext) -> Result<(), KmsError> {
    if call.source_service.is_empty()
        || call.account_id.is_empty()
        || call.region.is_empty()
        || call.request_id.is_empty()
    {
        Err(KmsError::Validation)
    } else {
        Ok(())
    }
}

fn validate_internal_context(context: &BTreeMap<String, String>) -> Result<(), KmsError> {
    if context.len() > 64
        || context
            .iter()
            .any(|(key, value)| key.is_empty() || value.is_empty())
    {
        Err(KmsError::Validation)
    } else {
        Ok(())
    }
}

fn now_epoch() -> Result<f64, KmsError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .map_err(|_| KmsError::Internal)
}

fn required_string<'a>(body: &'a Map<String, Value>, field: &str) -> Result<&'a str, KmsError> {
    body.get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(KmsError::Validation)
}

fn optional_string<'a>(
    body: &'a Map<String, Value>,
    field: &str,
) -> Result<Option<&'a str>, KmsError> {
    body.get(field)
        .map(|value| value.as_str().ok_or(KmsError::Validation))
        .transpose()
}

fn optional_bool(body: &Map<String, Value>, field: &str) -> Result<Option<bool>, KmsError> {
    body.get(field)
        .map(|value| value.as_bool().ok_or(KmsError::Validation))
        .transpose()
}

fn require_enum(body: &Map<String, Value>, field: &str, supported: &str) -> Result<(), KmsError> {
    match optional_string(body, field)? {
        Some(value) if value != supported => Err(KmsError::Unsupported),
        _ => Ok(()),
    }
}

fn reject_nonempty_array(body: &Map<String, Value>, field: &str) -> Result<(), KmsError> {
    let Some(value) = body.get(field) else {
        return Ok(());
    };
    let values = value.as_array().ok_or(KmsError::Validation)?;
    if values.is_empty() {
        Ok(())
    } else {
        Err(KmsError::Unsupported)
    }
}

fn require_known_fields(body: &Map<String, Value>, known: &[&str]) -> Result<(), KmsError> {
    if body.keys().all(|field| known.contains(&field.as_str())) {
        Ok(())
    } else {
        Err(KmsError::Validation)
    }
}

pub(crate) fn encryption_context(
    body: &Map<String, Value>,
) -> Result<BTreeMap<String, String>, KmsError> {
    let Some(value) = body.get("EncryptionContext") else {
        return Ok(BTreeMap::new());
    };
    let object = value.as_object().ok_or(KmsError::Validation)?;
    if object.len() > 64 {
        return Err(KmsError::Validation);
    }
    object
        .iter()
        .map(|(key, value)| {
            let value = value.as_str().ok_or(KmsError::Validation)?;
            if key.is_empty() || value.is_empty() {
                return Err(KmsError::Validation);
            }
            Ok((key.clone(), value.to_owned()))
        })
        .collect()
}

fn decode_blob(
    body: &Map<String, Value>,
    field: &str,
    maximum: usize,
) -> Result<Vec<u8>, KmsError> {
    let encoded = required_string(body, field)?;
    if encoded.len() > maximum.saturating_mul(2) {
        return Err(KmsError::Validation);
    }
    let decoded = STANDARD
        .decode(encoded)
        .map_err(|_| KmsError::Serialization)?;
    if decoded.len() > maximum {
        return Err(KmsError::Validation);
    }
    Ok(decoded)
}

fn parse_direct_key_id(value: &str, scope: &Scope) -> Result<String, KmsError> {
    if value.starts_with("arn:") {
        let prefix = format!("arn:aws:kms:{}:{}:key/", scope.region, scope.account_id);
        let key_id = value.strip_prefix(&prefix).ok_or(KmsError::NotFound)?;
        if key_id.is_empty() || key_id.contains('/') {
            return Err(KmsError::Validation);
        }
        return Ok(key_id.to_owned());
    }
    if value.is_empty() || value.contains('/') {
        return Err(KmsError::Validation);
    }
    Ok(value.to_owned())
}

fn validate_alias_name(value: &str) -> Result<(), KmsError> {
    if value.len() > 256 {
        return Err(KmsError::LimitExceeded);
    }
    let suffix = value
        .strip_prefix("alias/")
        .ok_or(KmsError::InvalidAliasName)?;
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b'-'))
    {
        return Err(KmsError::InvalidAliasName);
    }
    Ok(())
}

fn required_alias_name<'a>(body: &'a Map<String, Value>, field: &str) -> Result<&'a str, KmsError> {
    let value = required_string(body, field)?;
    validate_alias_name(value)?;
    if value.starts_with("alias/aws/") {
        Err(KmsError::InvalidAliasName)
    } else {
        Ok(value)
    }
}

#[cfg(test)]
mod tests;
