use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Clone, Eq, Hash, PartialEq)]
pub(crate) struct Scope {
    pub(crate) account_id: String,
    pub(crate) region: String,
}

impl Scope {
    pub(crate) fn new(account_id: &str, region: &str) -> Self {
        Self {
            account_id: account_id.to_owned(),
            region: region.to_owned(),
        }
    }

    pub(crate) fn parameter_arn(&self, name: &str) -> String {
        let name = name.strip_prefix('/').unwrap_or(name);
        format!(
            "arn:aws:ssm:{}:{}:parameter/{name}",
            self.region, self.account_id
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SecretString(String);

impl SecretString {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum ParameterValue {
    Plain(SecretString),
    StringList(SecretString),
    Encrypted {
        ciphertext: Vec<u8>,
        key_arn: String,
        key_id: String,
    },
}

impl ParameterValue {
    pub(crate) fn parameter_type(&self) -> &'static str {
        match self {
            Self::Plain(_) => "String",
            Self::StringList(_) => "StringList",
            Self::Encrypted { .. } => "SecureString",
        }
    }

    pub(crate) fn key_id(&self) -> Option<&str> {
        match self {
            Self::Plain(_) | Self::StringList(_) => None,
            Self::Encrypted { key_id, .. } => Some(key_id),
        }
    }
}

pub(crate) const RESOURCE_POLICY_BYTES: usize = 1024;
// Native safety ceiling, not an AWS resource-policy quota. Includes opaque IDs and hashes.
pub(crate) const MAX_NATIVE_RESOURCE_POLICY_BYTES: usize = 64 * 1024;
pub(crate) const STANDARD_PARAMETER_BYTES: usize = 4 * 1024;
pub(crate) const ADVANCED_PARAMETER_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ParameterTier {
    #[default]
    Standard,
    Advanced,
}

impl ParameterTier {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Advanced => "Advanced",
        }
    }
    pub(crate) fn value_limit(self) -> usize {
        match self {
            Self::Standard => STANDARD_PARAMETER_BYTES,
            Self::Advanced => ADVANCED_PARAMETER_BYTES,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct ResourcePolicy {
    pub(crate) policy_id: String,
    pub(crate) policy_hash: String,
    pub(crate) policy: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ParameterRecord {
    #[serde(default)]
    pub(crate) generation: String,
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    pub(crate) value: ParameterValue,
    pub(crate) version: u64,
    pub(crate) last_modified_date: f64,
    pub(crate) tags: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) tier: ParameterTier,
    #[serde(default)]
    pub(crate) resource_policies: std::collections::BTreeMap<String, ResourcePolicy>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub(crate) labels: std::collections::BTreeMap<String, u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ParameterVersion {
    pub(crate) description: Option<String>,
    pub(crate) value: ParameterValue,
    pub(crate) version: u64,
    pub(crate) last_modified_date: f64,
    pub(crate) tier: ParameterTier,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) labels: Vec<String>,
}

impl From<&ParameterRecord> for ParameterVersion {
    fn from(record: &ParameterRecord) -> Self {
        Self {
            description: record.description.clone(),
            value: record.value.clone(),
            version: record.version,
            last_modified_date: record.last_modified_date,
            tier: record.tier,
            labels: Vec::new(),
        }
    }
}

impl From<&ParameterValue> for ParameterValueSnapshot {
    fn from(value: &ParameterValue) -> Self {
        match value {
            ParameterValue::Plain(value) => Self::Plain(value.expose().to_owned()),
            ParameterValue::StringList(value) => Self::StringList(value.expose().to_owned()),
            ParameterValue::Encrypted {
                ciphertext,
                key_arn,
                ..
            } => Self::Encrypted {
                ciphertext: ciphertext.clone(),
                key_arn: key_arn.clone(),
            },
        }
    }
}

pub(crate) enum ParameterValueSnapshot {
    Plain(String),
    StringList(String),
    Encrypted {
        ciphertext: Vec<u8>,
        key_arn: String,
    },
}

pub(crate) struct ParameterSnapshot {
    pub(crate) generation: String,
    pub(crate) tier: ParameterTier,
    pub(crate) resource_policies: Vec<ResourcePolicy>,
    pub(crate) tags: std::collections::BTreeMap<String, String>,
    pub(crate) name: String,
    pub(crate) value: ParameterValueSnapshot,
    pub(crate) version: u64,
    pub(crate) last_modified_date: f64,
}

pub(crate) struct ParameterMetadataSnapshot {
    pub(crate) generation: String,
    pub(crate) tier: ParameterTier,
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    pub(crate) parameter_type: &'static str,
    pub(crate) key_id: Option<String>,
    pub(crate) version: u64,
    pub(crate) last_modified_date: f64,
}
