//! Verified attributes for AssumeRole sessions; role tags are overlaid at evaluation time.
//!
//! Contracts: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
//! https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html
//! https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::{error::IamStsError, query::QueryRequest};

const SOURCE_IDENTITY_MIN: usize = 2;
const SOURCE_IDENTITY_MAX: usize = 256;
const TRANSITIVE_KEY_MAX: usize = 128;
static TAG_CHARACTERS: LazyLock<Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(r"^[\p{L}\p{Z}\p{N}_.:/=+\-@]*$"));

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct SessionAttributes {
    pub(crate) tags: BTreeMap<String, String>,
    pub(crate) transitive_keys: BTreeSet<String>,
    pub(crate) source_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ec2_role_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ec2_boot_id: Option<String>,
}

pub(crate) struct AssumeRoleAttributes {
    pub(crate) session: SessionAttributes,
    pub(crate) context: BTreeMap<String, Vec<String>>,
}

impl AssumeRoleAttributes {
    pub(crate) fn parse(
        query: &QueryRequest,
        inherited: Option<&SessionAttributes>,
    ) -> Result<Self, IamStsError> {
        let tags = requested_tags(query)?;
        let transitive = requested_transitive_keys(query)?;
        let source_identity = query
            .get_raw("SourceIdentity")
            .map(validate_source_identity)
            .transpose()?;
        let mut context = BTreeMap::new();
        if !tags.is_empty() {
            context.insert("aws:tagkeys".into(), tags.keys().cloned().collect());
            for (key, value) in &tags {
                context.insert(
                    format!("aws:requesttag/{}", key.to_lowercase()),
                    vec![value.clone()],
                );
            }
        }
        if !transitive.is_empty() {
            context.insert("sts:transitivetagkeys".into(), transitive.clone());
        }
        if let Some(source) = &source_identity {
            context.insert("sts:sourceidentity".into(), vec![source.clone()]);
        }
        let mut attributes = SessionAttributes {
            tags,
            transitive_keys: transitive
                .into_iter()
                .map(|key| key.to_lowercase())
                .collect(),
            source_identity,
            ec2_role_id: None,
            ec2_boot_id: None,
        };
        if let Some(inherited) = inherited {
            for (key, value) in &inherited.tags {
                if !inherited.transitive_keys.contains(&key.to_lowercase()) {
                    continue;
                }
                if attributes
                    .tags
                    .keys()
                    .any(|tag| tag.to_lowercase() == key.to_lowercase())
                {
                    return Err(IamStsError::ValidationError(
                        "A session tag cannot override an inherited transitive tag".into(),
                    ));
                }
                attributes.tags.insert(key.clone(), value.clone());
                attributes.transitive_keys.insert(key.to_lowercase());
            }
            if let Some(source) = &inherited.source_identity {
                if attributes
                    .source_identity
                    .as_ref()
                    .is_some_and(|value| value != source)
                {
                    return Err(IamStsError::AccessDenied(
                        "SourceIdentity cannot be changed during role chaining".into(),
                    ));
                }
                attributes.source_identity = Some(source.clone());
            }
        }
        if attributes.tags.len() > crate::workload_identity::TAG_LIMIT {
            return Err(invalid("Tags"));
        }
        Ok(Self {
            session: attributes,
            context,
        })
    }
}

impl SessionAttributes {
    pub(crate) fn principal_tags(
        &self,
        role: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        let mut tags = role.clone();
        for (key, value) in &self.tags {
            tags.retain(|role_key, _| role_key.to_lowercase() != key.to_lowercase());
            tags.insert(key.clone(), value.clone());
        }
        tags
    }

    pub(crate) fn required_actions(&self) -> Vec<&'static str> {
        let mut actions = vec!["sts:AssumeRole"];
        if !self.tags.is_empty() || !self.transitive_keys.is_empty() {
            actions.push("sts:TagSession");
        }
        if self.source_identity.is_some() {
            actions.push("sts:SetSourceIdentity");
        }
        actions
    }
}

fn invalid(field: &str) -> IamStsError {
    IamStsError::ValidationError(format!("Invalid {field}"))
}

fn valid_tag_characters(value: &str) -> Result<bool, IamStsError> {
    TAG_CHARACTERS
        .as_ref()
        .map(|pattern| pattern.is_match(value))
        .map_err(|_| IamStsError::InternalFailure("Session tag validation unavailable".into()))
}

fn requested_tags(query: &QueryRequest) -> Result<BTreeMap<String, String>, IamStsError> {
    let tags = crate::workload_identity::tags(query).map_err(|error| match error {
        IamStsError::InvalidInput(message) => IamStsError::ValidationError(message),
        other => other,
    })?;
    for (key, value) in &tags {
        if key.to_ascii_lowercase().starts_with("aws:")
            || !valid_tag_characters(key)?
            || !valid_tag_characters(value)?
        {
            return Err(invalid("Tags"));
        }
    }
    Ok(tags)
}

fn requested_transitive_keys(query: &QueryRequest) -> Result<Vec<String>, IamStsError> {
    let keys = query.list("TransitiveTagKeys.member");
    if keys.len() > crate::workload_identity::TAG_LIMIT {
        return Err(invalid("TransitiveTagKeys"));
    }
    for field in query
        .parameter_names()
        .filter(|field| field.starts_with("TransitiveTagKeys."))
    {
        let index = field
            .strip_prefix("TransitiveTagKeys.member.")
            .and_then(|index| index.parse::<usize>().ok())
            .filter(|index| (1..=keys.len()).contains(index))
            .ok_or_else(|| invalid("TransitiveTagKeys"))?;
        if field != format!("TransitiveTagKeys.member.{index}") {
            return Err(invalid("TransitiveTagKeys"));
        }
    }
    let mut seen = BTreeSet::new();
    for key in &keys {
        if key.is_empty()
            || key.chars().count() > TRANSITIVE_KEY_MAX
            || !valid_tag_characters(key)?
            || !seen.insert(key.to_lowercase())
        {
            return Err(invalid("TransitiveTagKeys"));
        }
    }
    Ok(keys)
}

fn validate_source_identity(value: &str) -> Result<String, IamStsError> {
    if !(SOURCE_IDENTITY_MIN..=SOURCE_IDENTITY_MAX).contains(&value.len())
        || value.starts_with("aws:")
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_+=,.@-".contains(&byte))
    {
        return Err(invalid("SourceIdentity"));
    }
    Ok(value.into())
}
