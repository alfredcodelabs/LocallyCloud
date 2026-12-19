//! Table-scoped KMS data keys for encrypted storage. This does not enable public SSE support.
pub mod catalog;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use locallycloud_core::integration::authorization::AuthorizationRequest;
use locallycloud_core::integration::identity::CallerIdentity;
use locallycloud_core::integration::kms::{
    KmsAuthorizeCachedKeyRequest, KmsCallContext, KmsDataKeyAction, KmsDecryptRequest,
    KmsGenerateDataKeyRequest, KmsInternalError, KmsReplicationGrantRequest, KmsServiceKey,
    KmsValidateKeyRequest, SensitiveBytes,
};
use locallycloud_core::integration::{InternalDispatcher, RequestIdentity};
use locallycloud_state::StateCipher;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DdbError;

const MAX_ENVELOPE: usize = 64 * 1024;
const MAX_WRAPPED_KEY: usize = 16 * 1024;

/// Physical identity is independent of the reusable AWS table name.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "StoredScope")]
pub struct TableKeyScope {
    account: String,
    region: String,
    table: String,
    storage_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredScope {
    account: String,
    region: String,
    table: String,
    storage_id: Uuid,
}

impl TryFrom<StoredScope> for TableKeyScope {
    type Error = DdbError;

    fn try_from(scope: StoredScope) -> Result<Self, Self::Error> {
        Self::new(
            &scope.account,
            &scope.region,
            &scope.table,
            scope.storage_id,
        )
    }
}

impl TableKeyScope {
    pub fn new(
        account: &str,
        region: &str,
        table: &str,
        storage_id: Uuid,
    ) -> Result<Self, DdbError> {
        crate::streams::validate_scope_values(account, region)?;
        crate::store::validate_table_name(table)?;
        if storage_id.is_nil() {
            return Err(DdbError::Validation(
                "A physical table identity is required".into(),
            ));
        }
        Ok(Self {
            account: account.into(),
            region: region.into(),
            table: table.into(),
            storage_id,
        })
    }

    pub fn storage_id(&self) -> Uuid {
        self.storage_id
    }

    pub fn table_name(&self) -> &str {
        &self.table
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    fn context(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("aws:dynamodb:tableName".into(), self.table.clone()),
            ("aws:dynamodb:subscriberId".into(), self.account.clone()),
        ])
    }

    fn validate_call(&self, call: &KmsCallContext) -> Result<(), KmsInternalError> {
        if call.source_service != KmsServiceKey::DynamoDb.service_name()
            || call.account_id != self.account
            || call.region != self.region
            || call.request_id.is_empty()
        {
            return Err(KmsInternalError::InvalidRequest);
        }
        Ok(())
    }

    fn validate_key_arn(&self, arn: &str) -> Result<(), KmsInternalError> {
        let prefix = format!("arn:aws:kms:{}:{}:key/", self.region, self.account);
        let id = arn
            .strip_prefix(&prefix)
            .ok_or(KmsInternalError::InvalidCiphertext)?;
        if id.is_empty()
            || id.len() > 256
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(KmsInternalError::InvalidCiphertext);
        }
        Ok(())
    }
}

/// Only authenticated metadata containing the KMS-wrapped key is durable.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableKeyEnvelope {
    version: u8,
    sealed: Vec<u8>,
}

impl fmt::Debug for TableKeyEnvelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TableKeyEnvelope")
            .field("version", &self.version)
            .field("sealed_bytes", &self.sealed.len())
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedKey {
    key_arn: String,
    ciphertext: Vec<u8>,
}

/// Plaintext exists only long enough to initialize the encrypted table worker.
#[derive(Debug)]
pub struct TableKeyMaterial {
    pub plaintext: SensitiveBytes,
    pub envelope: TableKeyEnvelope,
    pub key_arn: String,
}

pub struct TableKeys {
    dispatcher: Arc<InternalDispatcher>,
    metadata_cipher: Arc<StateCipher>,
    timeout: Duration,
}

impl TableKeys {
    pub fn new(dispatcher: Arc<InternalDispatcher>, metadata_cipher: Arc<StateCipher>) -> Self {
        Self {
            dispatcher,
            metadata_cipher,
            timeout: crate::DynamoDbConfig::default().kms_timeout(),
        }
    }

    pub fn with_config(
        dispatcher: Arc<InternalDispatcher>,
        metadata_cipher: Arc<StateCipher>,
        config: &crate::DynamoDbConfig,
    ) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            dispatcher,
            metadata_cipher,
            timeout: config.kms_timeout(),
        })
    }

    /// Rebuild IAM decisions for the current caller, including warm-worker requests.
    pub fn decryption_context(
        &self,
        scope: &TableKeyScope,
        envelope: &TableKeyEnvelope,
        request_id: &str,
        identity: RequestIdentity,
        delegated: Option<CallerIdentity>,
    ) -> Result<KmsCallContext, KmsInternalError> {
        let wrapped = self.wrapped_key(scope, envelope)?;
        self.call_context(
            scope,
            &wrapped.key_arn,
            KmsDataKeyAction::Decrypt.as_str(),
            request_id,
            identity,
            delegated,
        )
    }

    /// Resolve aliases before IAM evaluation and generate against the same canonical key.
    pub async fn generation_context(
        &self,
        scope: &TableKeyScope,
        key_id: Option<&str>,
        request_id: &str,
        identity: RequestIdentity,
        delegated: Option<CallerIdentity>,
    ) -> Result<(KmsCallContext, String), KmsInternalError> {
        // Resolve the caller first: strict unknown callers cannot create a service default key.
        let call = KmsCallContext {
            source_service: "dynamodb".into(),
            account_id: scope.account.clone(),
            region: scope.region.clone(),
            request_id: request_id.into(),
            caller_arn: self.caller(scope, &identity, &delegated)?,
            grant_principal_id: None,
            replication_grant_id: None,
            source: None,
            iam_policy_allowed: false,
            iam_policy_denied: false,
        };
        scope.validate_call(&call)?;
        let request = KmsValidateKeyRequest {
            call,
            key_id: Self::key_selector(key_id)?,
        };
        let resolved = self
            .dispatcher
            .kms_validate_key_bounded(request, self.timeout)
            .await?;
        scope.validate_key_arn(&resolved.key_arn)?;
        let call = self.call_context(
            scope,
            &resolved.key_arn,
            KmsDataKeyAction::Generate.as_str(),
            request_id,
            identity,
            delegated,
        )?;
        Ok((call, resolved.key_arn))
    }

    fn call_context(
        &self,
        scope: &TableKeyScope,
        key_arn: &str,
        action: &str,
        request_id: &str,
        identity: RequestIdentity,
        delegated: Option<CallerIdentity>,
    ) -> Result<KmsCallContext, KmsInternalError> {
        let caller = self.caller(scope, &identity, &delegated)?;
        let encryption = scope.context();
        let mut context: BTreeMap<String, Vec<String>> = encryption
            .iter()
            .map(|(key, value)| {
                (
                    format!("kms:encryptioncontext:{}", key.to_ascii_lowercase()),
                    vec![value.clone()],
                )
            })
            .collect();
        context.insert(
            "kms:encryptioncontextkeys".into(),
            encryption.keys().cloned().collect(),
        );
        context.insert(
            "kms:viaservice".into(),
            vec![format!("dynamodb.{}.amazonaws.com", scope.region)],
        );
        context.insert(
            "kms:calleraccount".into(),
            vec![caller
                .as_deref()
                .and_then(|arn| arn.split(':').nth(4))
                .unwrap_or(&scope.account)
                .into()],
        );
        context.insert("aws:requestedregion".into(), vec![scope.region.clone()]);
        if let Some(caller) = &caller {
            context.insert("aws:principalarn".into(), vec![caller.clone()]);
        }
        let grant_principal_id = if action == KmsDataKeyAction::Decrypt.as_str() {
            self.dispatcher
                .kms_grant_principal_id(&identity, delegated.as_ref())
        } else {
            None
        };
        if action == "kms:CreateGrant" {
            context.insert("kms:grantisforawsresource".into(), vec!["true".into()]);
        }
        let authorization = AuthorizationRequest {
            request_identity: identity,
            delegated_identity: delegated,
            source_service: "dynamodb".into(),
            action: action.into(),
            resource: key_arn.into(),
            context,
        };
        let denied = (caller.is_some() || self.dispatcher.strict_sigv4_required())
            && self
                .dispatcher
                .identity_policy_denies(authorization.clone());
        Ok(KmsCallContext {
            source_service: "dynamodb".into(),
            account_id: scope.account.clone(),
            region: scope.region.clone(),
            request_id: request_id.into(),
            caller_arn: caller,
            grant_principal_id,
            replication_grant_id: None,
            source: None,
            iam_policy_allowed: self.dispatcher.identity_policy_allows(authorization),
            iam_policy_denied: denied,
        })
    }

    pub(crate) async fn create_replication_grant(
        &self,
        scope: &TableKeyScope,
        key_arn: &str,
        request_id: &str,
        identity: RequestIdentity,
        delegated: Option<CallerIdentity>,
    ) -> Result<String, KmsInternalError> {
        let call = self.call_context(
            scope,
            key_arn,
            "kms:CreateGrant",
            request_id,
            identity,
            delegated,
        )?;
        self.dispatcher
            .kms_create_replication_grant_bounded(
                KmsReplicationGrantRequest {
                    call,
                    key_id: key_arn.into(),
                    table_name: scope.table.clone(),
                    storage_id: scope.storage_id,
                },
                self.timeout,
            )
            .await
    }

    pub(crate) fn replication_context(
        &self,
        scope: &TableKeyScope,
        key_arn: &str,
        grant_id: &str,
    ) -> Result<KmsCallContext, KmsInternalError> {
        let role_arn =
            locallycloud_core::integration::dynamodb::replication_role_arn(scope.account());
        let mut call = self.call_context(
            scope,
            key_arn,
            KmsDataKeyAction::Decrypt.as_str(),
            "dynamodb-replication",
            RequestIdentity {
                account_id: scope.account().into(),
                access_key_id: None,
                arn: None,
            },
            Some(CallerIdentity::AssumedRole {
                role_arn,
                session_name: "DynamoDBReplication".into(),
            }),
        )?;
        call.replication_grant_id = Some(grant_id.into());
        Ok(call)
    }

    fn caller(
        &self,
        scope: &TableKeyScope,
        identity: &RequestIdentity,
        delegated: &Option<CallerIdentity>,
    ) -> Result<Option<String>, KmsInternalError> {
        let caller = match delegated {
            Some(CallerIdentity::AssumedRole { role_arn, .. }) => Some(role_arn.clone()),
            Some(CallerIdentity::ServicePrincipal { .. }) => {
                return Err(KmsInternalError::AccessDenied)
            }
            Some(CallerIdentity::Default) | None => self
                .dispatcher
                .resolve_caller_arn(identity)
                .map_err(|_| KmsInternalError::AccessDenied)?,
        };
        // Match KMS/STS: unregistered development credentials are root only in permissive mode.
        let caller = match caller {
            None if self.dispatcher.strict_sigv4_required() => {
                return Err(KmsInternalError::AccessDenied)
            }
            None => Some(format!("arn:aws:iam::{}:root", scope.account)),
            caller => caller,
        };
        Ok(caller)
    }

    /// Recheck permissions and key state without decrypting a cached data key again.
    pub async fn authorize(
        &self,
        scope: &TableKeyScope,
        call: KmsCallContext,
        envelope: &TableKeyEnvelope,
    ) -> Result<(), KmsInternalError> {
        self.authorize_action(scope, call, envelope, KmsDataKeyAction::Decrypt)
            .await
    }

    pub async fn authorize_action(
        &self,
        scope: &TableKeyScope,
        call: KmsCallContext,
        envelope: &TableKeyEnvelope,
        action: KmsDataKeyAction,
    ) -> Result<(), KmsInternalError> {
        scope.validate_call(&call)?;
        let wrapped = self.wrapped_key(scope, envelope)?;
        self.dispatcher
            .kms_authorize_cached_key_bounded(
                KmsAuthorizeCachedKeyRequest {
                    call,
                    key_id: wrapped.key_arn,
                    ciphertext: SensitiveBytes::new(wrapped.ciphertext),
                    encryption_context: scope.context(),
                    action,
                },
                self.timeout,
            )
            .await
    }

    pub async fn generate(
        &self,
        scope: &TableKeyScope,
        call: KmsCallContext,
        key_id: Option<&str>,
    ) -> Result<TableKeyMaterial, KmsInternalError> {
        scope.validate_call(&call)?;
        let key_id = Self::key_selector(key_id)?;
        let generated = self
            .dispatcher
            .kms_generate_data_key_bounded(
                KmsGenerateDataKeyRequest {
                    call,
                    key_id,
                    number_of_bytes: 32,
                    encryption_context: scope.context(),
                },
                self.timeout,
            )
            .await?;
        scope.validate_key_arn(&generated.key_id)?;
        if generated.plaintext.as_slice().len() != 32
            || generated.ciphertext.as_slice().is_empty()
            || generated.ciphertext.as_slice().len() > MAX_WRAPPED_KEY
        {
            return Err(KmsInternalError::InvalidCiphertext);
        }
        let key_arn = generated.key_id;
        let wrapped = WrappedKey {
            key_arn: key_arn.clone(),
            ciphertext: generated.ciphertext.as_slice().to_vec(),
        };
        let encoded = serde_json::to_vec(&wrapped).map_err(|_| KmsInternalError::Internal)?;
        let id = scope.storage_id.to_string();
        let sealed = self
            .metadata_cipher
            .seal(
                &[
                    "dynamodb-table-key-v1",
                    &scope.account,
                    &scope.region,
                    &scope.table,
                    &id,
                ],
                &encoded,
            )
            .map_err(|_| KmsInternalError::Internal)?;
        if sealed.len() > MAX_ENVELOPE {
            return Err(KmsInternalError::Internal);
        }
        Ok(TableKeyMaterial {
            plaintext: generated.plaintext,
            envelope: TableKeyEnvelope { version: 1, sealed },
            key_arn,
        })
    }

    pub async fn open(
        &self,
        scope: &TableKeyScope,
        call: KmsCallContext,
        envelope: &TableKeyEnvelope,
    ) -> Result<SensitiveBytes, KmsInternalError> {
        scope.validate_call(&call)?;
        let wrapped = self.wrapped_key(scope, envelope)?;
        let opened = self
            .dispatcher
            .kms_decrypt_bounded(
                KmsDecryptRequest {
                    call,
                    key_id: Some(wrapped.key_arn.clone()),
                    ciphertext: SensitiveBytes::new(wrapped.ciphertext),
                    encryption_context: scope.context(),
                },
                self.timeout,
            )
            .await?;
        if opened.key_id != wrapped.key_arn || opened.plaintext.as_slice().len() != 32 {
            return Err(KmsInternalError::InvalidCiphertext);
        }
        Ok(opened.plaintext)
    }
    pub fn key_arn(
        &self,
        scope: &TableKeyScope,
        envelope: &TableKeyEnvelope,
    ) -> Result<String, KmsInternalError> {
        Ok(self.wrapped_key(scope, envelope)?.key_arn)
    }

    fn key_selector(key_id: Option<&str>) -> Result<String, KmsInternalError> {
        match key_id {
            Some(id) if !id.is_empty() && id.len() <= 2048 => Ok(id.to_owned()),
            Some(_) => Err(KmsInternalError::InvalidRequest),
            None => Ok(format!(
                "alias/aws/{}",
                KmsServiceKey::DynamoDb.service_name()
            )),
        }
    }

    fn wrapped_key(
        &self,
        scope: &TableKeyScope,
        envelope: &TableKeyEnvelope,
    ) -> Result<WrappedKey, KmsInternalError> {
        if envelope.version != 1 || envelope.sealed.len() > MAX_ENVELOPE {
            return Err(KmsInternalError::InvalidCiphertext);
        }
        let id = scope.storage_id.to_string();
        let decoded = self
            .metadata_cipher
            .open(
                &[
                    "dynamodb-table-key-v1",
                    &scope.account,
                    &scope.region,
                    &scope.table,
                    &id,
                ],
                &envelope.sealed,
            )
            .map_err(|_| KmsInternalError::InvalidCiphertext)?;
        let wrapped: WrappedKey =
            serde_json::from_slice(&decoded).map_err(|_| KmsInternalError::InvalidCiphertext)?;
        scope.validate_key_arn(&wrapped.key_arn)?;
        if wrapped.ciphertext.is_empty() || wrapped.ciphertext.len() > MAX_WRAPPED_KEY {
            return Err(KmsInternalError::InvalidCiphertext);
        }
        Ok(wrapped)
    }
}
