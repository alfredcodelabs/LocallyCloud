//! Version-specific layer grants, as defined by the Lambda layer permission APIs.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{error::LambdaError, model::LayerStore};

const STATEMENT_ID_MAX: usize = 100;
const LAYER_NAME_MAX: usize = 140;
const LAYER_VERSION_ARN_MAX: usize = 140;
const POLICY_SIZE_MAX: usize = 20 * 1024;
const ORGANIZATION_ID_MIN_SUFFIX: usize = 10;
const ORGANIZATION_ID_MAX_SUFFIX: usize = 32;
pub(crate) const GET_LAYER_VERSION: &str = "lambda:GetLayerVersion";

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct LayerPolicy {
    revision: String,
    statements: BTreeMap<String, Value>,
}
impl Default for LayerPolicy {
    fn default() -> Self {
        Self {
            revision: uuid::Uuid::new_v4().to_string(),
            statements: BTreeMap::new(),
        }
    }
}
impl LayerPolicy {
    pub(crate) fn is_empty(&self) -> bool {
        self.statements.is_empty()
    }
    pub(crate) fn document(&self) -> String {
        json!({"Version":"2012-10-17", "Statement":self.statements.values().collect::<Vec<_>>()})
            .to_string()
    }
    fn check_revision(&self, revision: Option<&str>) -> Result<(), LambdaError> {
        if revision.is_some_and(|revision| revision != self.revision) {
            return Err(LambdaError::PreconditionFailed(
                "The RevisionId provided does not match the latest RevisionId".into(),
            ));
        }
        Ok(())
    }
    pub(crate) fn grants_account(&self, account: &str, organization: Option<&str>) -> bool {
        let root = format!("arn:aws:iam::{account}:root");
        self.statements.values().any(|statement| {
            let principal = statement["Principal"] == "*" || statement["Principal"]["AWS"] == root;
            let condition = match statement.get("Condition") {
                None => true,
                Some(condition) => organization.is_some_and(|organization| {
                    condition == &json!({"StringEquals":{"aws:PrincipalOrgID":organization}})
                }),
            };
            principal && condition
        })
    }
}

pub(crate) struct LayerReference {
    pub(crate) owner: String,
    pub(crate) name: String,
    pub(crate) version: u64,
}
impl LayerReference {
    pub(crate) fn arn(&self, region: &str) -> String {
        format!(
            "{}:{}",
            crate::model::layer_arn(region, &self.owner, &self.name),
            self.version
        )
    }
    pub(crate) fn parse(arn: &str, region: &str) -> Result<Self, LambdaError> {
        let parts: Vec<_> = arn.split(':').collect();
        let ["arn", "aws", "lambda", arn_region, owner, "layer", name, version] = parts.as_slice()
        else {
            return Err(invalid("layer version ARN"));
        };
        if *arn_region != region || !valid_account(owner) || !valid_name(name) {
            return Err(invalid("layer version ARN"));
        }
        Ok(Self {
            owner: (*owner).into(),
            name: (*name).into(),
            version: parse_version(version)?,
        })
    }
    pub(crate) fn from_api_arn(arn: &str, region: &str) -> Result<Self, LambdaError> {
        if arn.len() > LAYER_VERSION_ARN_MAX {
            return Err(invalid("Arn"));
        }
        Self::parse(arn, region)
    }
    pub(crate) fn from_path(
        name: &str,
        version: &str,
        region: &str,
        caller: &str,
    ) -> Result<Self, LambdaError> {
        let decoded = crate::service::percent_decode_path(name);
        if decoded.len() > LAYER_NAME_MAX {
            return Err(invalid("LayerName"));
        }
        if decoded.starts_with("arn:") {
            return Self::parse(&format!("{decoded}:{version}"), region);
        }
        if !valid_name(&decoded) {
            return Err(invalid("LayerName"));
        }
        Ok(Self {
            owner: caller.into(),
            name: decoded,
            version: parse_version(version)?,
        })
    }
    pub(crate) fn require_owner(&self, caller: &str) -> Result<(), LambdaError> {
        if self.owner != caller {
            return Err(LambdaError::unexplained_denial());
        }
        Ok(())
    }
}
fn valid_account(account: &str) -> bool {
    account.len() == 12 && account.bytes().all(|byte| byte.is_ascii_digit())
}
fn valid_organization(organization: &str) -> bool {
    organization.strip_prefix("o-").is_some_and(|suffix| {
        (ORGANIZATION_ID_MIN_SUFFIX..=ORGANIZATION_ID_MAX_SUFFIX).contains(&suffix.len())
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    })
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= LAYER_NAME_MAX
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}
fn parse_version(version: &str) -> Result<u64, LambdaError> {
    version
        .parse()
        .ok()
        .filter(|version| *version > 0)
        .ok_or_else(|| invalid("VersionNumber"))
}
fn invalid(field: &str) -> LambdaError {
    LambdaError::InvalidParameterValue(format!("Invalid {field}"))
}
fn statement_id(id: &str) -> Result<(), LambdaError> {
    if id.is_empty()
        || id.len() > STATEMENT_ID_MAX
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    {
        return Err(invalid("StatementId"));
    }
    Ok(())
}
fn required<'a>(input: &'a Value, name: &str) -> Result<&'a str, LambdaError> {
    input
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(name))
}
impl LayerStore {
    pub(crate) fn policy(&self, reference: &LayerReference, region: &str) -> Option<LayerPolicy> {
        self.records
            .get(&Self::key(&reference.owner, region, &reference.name))
            .filter(|record| record.versions.contains_key(&reference.version))
            .and_then(|record| record.policies.get(&reference.version).cloned())
    }
    pub(crate) fn require_layer_access(
        &self,
        reference: &LayerReference,
        region: &str,
        caller: &str,
        organization: Option<&str>,
    ) -> Result<(), LambdaError> {
        // Cross-account existence is revealed only after a grant.
        if reference.owner != caller
            && !self
                .policy(reference, region)
                .is_some_and(|policy| policy.grants_account(caller, organization))
        {
            return Err(LambdaError::unexplained_denial());
        }
        self.require_layer_version(reference, region)
    }
    pub(crate) fn require_layer_version(
        &self,
        reference: &LayerReference,
        region: &str,
    ) -> Result<(), LambdaError> {
        if self
            .get_version(&reference.owner, region, &reference.name, reference.version)
            .is_none()
        {
            return Err(LambdaError::ResourceNotFound(
                "Layer version not found".into(),
            ));
        }
        Ok(())
    }
    pub(crate) fn add_layer_permission(
        &self,
        reference: &LayerReference,
        region: &str,
        input: &Value,
        revision: Option<&str>,
    ) -> Result<Value, LambdaError> {
        let organization = match input.get("OrganizationId") {
            None => None,
            Some(Value::String(value)) if value.is_empty() => None,
            Some(Value::String(value)) if valid_organization(value) => Some(value.as_str()),
            _ => return Err(invalid("OrganizationId")),
        };
        let id = required(input, "StatementId")?;
        statement_id(id)?;
        if required(input, "Action")? != GET_LAYER_VERSION {
            return Err(invalid("Action"));
        }
        let principal = required(input, "Principal")?;
        if organization.is_some() && principal != "*" {
            return Err(invalid("Principal"));
        }
        let principal = match principal {
            "*" => json!("*"),
            account if valid_account(account) => {
                json!({"AWS":format!("arn:aws:iam::{account}:root")})
            }
            arn if arn
                .strip_prefix("arn:aws:iam::")
                .and_then(|value| value.strip_suffix(":root"))
                .is_some_and(valid_account) =>
            {
                json!({"AWS":arn})
            }
            _ => return Err(invalid("Principal")),
        };
        let mut record = self
            .records
            .get_mut(&Self::key(&reference.owner, region, &reference.name))
            .filter(|record| record.versions.contains_key(&reference.version))
            .ok_or_else(|| LambdaError::ResourceNotFound("Layer version not found".into()))?;
        let mut policy = record
            .policies
            .get(&reference.version)
            .cloned()
            .unwrap_or_default();
        policy.check_revision(revision)?;
        if policy.statements.contains_key(id) {
            return Err(LambdaError::ResourceConflict(
                "The statement id provided already exists".into(),
            ));
        }
        let mut statement = json!({"Sid":id,"Effect":"Allow","Principal":principal,"Action":GET_LAYER_VERSION,"Resource":reference.arn(region)});
        if let Some(organization) = organization {
            statement["Condition"] = json!({"StringEquals":{"aws:PrincipalOrgID":organization}});
        }
        policy.statements.insert(id.into(), statement.clone());
        if policy.document().len() > POLICY_SIZE_MAX {
            return Err(LambdaError::PolicyLengthExceeded(
                "The resource policy is too large".into(),
            ));
        }
        policy.revision = uuid::Uuid::new_v4().to_string();
        let result = json!({"Statement":statement.to_string(),"RevisionId":policy.revision});
        record.policies.insert(reference.version, policy);
        Ok(result)
    }
    pub(crate) fn get_layer_policy(
        &self,
        reference: &LayerReference,
        region: &str,
    ) -> Result<Value, LambdaError> {
        let policy = self
            .policy(reference, region)
            .filter(|policy| !policy.is_empty())
            .ok_or_else(|| {
                LambdaError::ResourceNotFound("No policy found for this layer version".into())
            })?;
        Ok(json!({"Policy":policy.document(),"RevisionId":policy.revision}))
    }
    pub(crate) fn remove_layer_permission(
        &self,
        reference: &LayerReference,
        region: &str,
        id: &str,
        revision: Option<&str>,
    ) -> Result<(), LambdaError> {
        statement_id(id)?;
        let mut record = self
            .records
            .get_mut(&Self::key(&reference.owner, region, &reference.name))
            .filter(|record| record.versions.contains_key(&reference.version))
            .ok_or_else(|| LambdaError::ResourceNotFound("Layer version not found".into()))?;
        let policy = record.policies.get_mut(&reference.version).ok_or_else(|| {
            LambdaError::ResourceNotFound("No policy found for this layer version".into())
        })?;
        policy.check_revision(revision)?;
        if policy.statements.remove(id).is_none() {
            return Err(LambdaError::ResourceNotFound("Statement not found".into()));
        }
        policy.revision = uuid::Uuid::new_v4().to_string();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_references_reject_wrong_service_region_partition_and_invalid_components() {
        for arn in [
            "arn:aws:s3:us-east-1:111111111111:layer:shared:1",
            "arn:other:lambda:us-east-1:111111111111:layer:shared:1",
            "arn:aws:lambda:eu-west-1:111111111111:layer:shared:1",
            "arn:aws:lambda:us-east-1:bad:layer:shared:1",
            "arn:aws:lambda:us-east-1:111111111111:layer:../shared:1",
            "arn:aws:lambda:us-east-1:111111111111:layer:shared:0",
            "arn:aws:lambda:us-east-1:111111111111:layer:shared:1:extra",
        ] {
            assert!(LayerReference::parse(arn, "us-east-1").is_err(), "{arn}");
        }
    }

    #[test]
    fn pre_policy_layer_records_restore_without_cross_account_grants() {
        let store = LayerStore::new();
        crate::control_plane::publish_layer_version(
            &store,
            "us-east-1",
            "111111111111",
            "shared",
            &json!({
                "Content":{"ZipFile":"UEsFBgAAAAAAAAAAAAAAAAAAAAAAAA=="}
            }),
        )
        .unwrap();
        let key = LayerStore::key("111111111111", "us-east-1", "shared");
        let mut old = serde_json::to_value(store.records.get(&key).unwrap().value()).unwrap();
        old.as_object_mut().unwrap().remove("policies");
        let restored: crate::model::LayerRecord = serde_json::from_value(old).unwrap();
        store.records.insert(key, restored);
        let reference = LayerReference::parse(
            "arn:aws:lambda:us-east-1:111111111111:layer:shared:1",
            "us-east-1",
        )
        .unwrap();
        store
            .require_layer_access(&reference, "us-east-1", "111111111111", None)
            .unwrap();
        assert!(store
            .require_layer_access(&reference, "us-east-1", "222222222222", None)
            .is_err());
    }
}
