use base64::{engine::general_purpose::STANDARD, Engine};
use locallycloud_core::integration::arn::Arn;
use locallycloud_core::registry::ServiceName;
use serde_json::{json, Map, Value};

use super::{
    optional_bool, optional_string, reject_nonempty_array, require_known_fields, required_string,
    KmsService,
};
use crate::{
    error::KmsError,
    grants::{Constraint, DecryptGrant},
    model::Scope,
};

const MAX_PRINCIPAL_BYTES: usize = 256;
const MAX_NAME_BYTES: usize = 256;
const MAX_GRANT_ID_BYTES: usize = 128;
const MAX_CONSTRAINT_ENTRIES: usize = 8;
const MAX_CONSTRAINT_VALUE_CHARS: usize = 384;

impl KmsService {
    pub(crate) fn create_decrypt_grant(
        &self,
        body: &Map<String, Value>,
        scope: &Scope,
        issued_by: String,
    ) -> Result<Value, KmsError> {
        require_known_fields(
            body,
            &[
                "KeyId",
                "GranteePrincipal",
                "Operations",
                "Constraints",
                "Name",
                "GrantTokens",
                "DryRun",
            ],
        )?;
        reject_nonempty_array(body, "GrantTokens")?;
        if optional_bool(body, "DryRun")?.unwrap_or(false) {
            return Err(KmsError::Unsupported);
        }
        let operations = body
            .get("Operations")
            .and_then(Value::as_array)
            .ok_or(KmsError::Validation)?;
        if operations.is_empty() || operations.iter().any(|operation| !operation.is_string()) {
            return Err(KmsError::Validation);
        }
        if !matches!(operations.as_slice(), [Value::String(operation)] if operation == "Decrypt") {
            return Err(KmsError::Unsupported);
        }
        let grantee = required_string(body, "GranteePrincipal")?;
        if grantee.len() > MAX_PRINCIPAL_BYTES {
            return Err(KmsError::Validation);
        }
        let arn = Arn::parse(grantee).map_err(|_| KmsError::Validation)?;
        if arn.account_id != scope.account_id {
            return Err(KmsError::Unsupported);
        }
        let principal_id = self.iam_principal_id(grantee).ok_or(KmsError::Validation)?;
        let name = optional_string(body, "Name")?;
        if name.is_some_and(|name| {
            name.is_empty()
                || name.len() > MAX_NAME_BYTES
                || !name.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'/' | b'_' | b'-')
                })
        }) {
            return Err(KmsError::Validation);
        }
        let constraint = body.get("Constraints").map(parse_constraint).transpose()?;
        let key_id = self.resolve_key_id(required_string(body, "KeyId")?, scope)?;
        let (id, token) = self.store.create_grant(
            scope,
            &key_id,
            &DecryptGrant {
                grantee: grantee.to_owned(),
                principal_id,
                issued_by,
                name: name.map(str::to_owned),
                constraint,
            },
        )?;
        Ok(json!({"GrantId": id, "GrantToken": STANDARD.encode(token)}))
    }

    pub(super) fn revoke_grant(
        &self,
        body: &Map<String, Value>,
        scope: &Scope,
    ) -> Result<Value, KmsError> {
        require_known_fields(body, &["KeyId", "GrantId", "DryRun"])?;
        if optional_bool(body, "DryRun")?.unwrap_or(false) {
            return Err(KmsError::Unsupported);
        }
        let grant_id = required_string(body, "GrantId")?;
        if grant_id.len() > MAX_GRANT_ID_BYTES {
            return Err(KmsError::Validation);
        }
        let key_id = self.resolve_key_id(required_string(body, "KeyId")?, scope)?;
        self.store.revoke_grant(scope, &key_id, grant_id)?;
        Ok(json!({}))
    }

    fn iam_principal_id(&self, arn: &str) -> Option<String> {
        self.registry
            .upgrade()?
            .authorization_evaluator(&ServiceName::new("iam"))?
            .iam_principal_id(arn)
    }

    pub(crate) fn decrypt_grant_allows(
        &self,
        scope: &Scope,
        key_id: &str,
        principal_id: Option<&str>,
        context: &std::collections::BTreeMap<String, String>,
    ) -> bool {
        principal_id.is_some_and(|id| {
            self.store
                .grant_allows_decrypt(scope, key_id, id, context)
                .unwrap_or(false)
        })
    }
}

fn parse_constraint(constraint: &Value) -> Result<Constraint, KmsError> {
    let object = constraint.as_object().ok_or(KmsError::Validation)?;
    let (kind, entries) = object
        .iter()
        .next()
        .filter(|_| object.len() == 1)
        .ok_or(KmsError::Validation)?;
    let entries = entries.as_object().ok_or(KmsError::Validation)?;
    if entries.is_empty() || entries.len() > MAX_CONSTRAINT_ENTRIES {
        return Err(KmsError::Validation);
    }
    let pairs = entries
        .iter()
        .map(|(key, value)| {
            let value = value
                .as_str()
                .filter(|value| {
                    !value.is_empty() && value.chars().count() <= MAX_CONSTRAINT_VALUE_CHARS
                })
                .ok_or(KmsError::Validation)?;
            if key.is_empty() {
                return Err(KmsError::Validation);
            }
            Ok((key.clone(), value.to_owned()))
        })
        .collect::<Result<_, _>>()?;
    match kind.as_str() {
        "EncryptionContextEquals" => Ok(Constraint::Equals(pairs)),
        "EncryptionContextSubset" => Ok(Constraint::Subset(pairs)),
        _ => Err(KmsError::Unsupported),
    }
}
