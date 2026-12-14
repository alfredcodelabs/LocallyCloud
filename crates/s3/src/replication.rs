//! Live, same-account replication configuration for versioned general-purpose buckets.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::addr::validate_bucket_name;
use crate::error::S3Error;
use crate::xml::{parse_with_limits, XmlNode};

pub(crate) const QUERY: &str = "replication";
pub(crate) const ACTION_GET: &str = "s3:GetReplicationConfiguration";
pub(crate) const ACTION_PUT: &str = "s3:PutReplicationConfiguration";
pub(crate) const ACTION_READ_VERSION: &str = "s3:GetObjectVersionForReplication";
pub(crate) const ACTION_READ_TAGS: &str = "s3:GetObjectVersionTagging";
pub(crate) const ACTION_REPLICATE: &str = "s3:ReplicateObject";
pub(crate) const ACTION_REPLICATE_TAGS: &str = "s3:ReplicateTags";
pub(crate) const ACTION_REPLICATE_DELETE: &str = "s3:ReplicateDelete";
pub(crate) const SERVICE_PRINCIPAL: &str = "s3.amazonaws.com";
const MAX_CONFIGURATION_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONFIGURATION_NODES: usize = 36_000;
const MAX_RULES: usize = 1000;
const MAX_TAGS: usize = 10;
const MAX_PREFIX_BYTES: usize = 1024;
const MAX_RULE_ID_BYTES: usize = 255;
const MAX_TAG_KEY_BYTES: usize = 128;
const MAX_TAG_VALUE_BYTES: usize = 256;
const MAX_ROLE_ARN_BYTES: usize = 2048;
pub(crate) const JOB_QUERY: &str = "locallycloud-replication";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Configuration {
    pub role: String,
    pub xml: String,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Rule {
    pub destination: String,
    pub storage_class: Option<String>,
    enabled: bool,
    pub delete_marker: bool,
    priority: u32,
    prefix: String,
    tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Job {
    pub source: String,
    pub destination: String,
    pub source_created: OffsetDateTime,
    pub destination_created: OffsetDateTime,
    pub key: String,
    pub version: String,
    pub role: String,
    pub storage_class: Option<String>,
    pub delete_marker: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum Status {
    Pending {
        destinations: BTreeSet<String>,
        failed: bool,
    },
    Completed,
    Failed,
    Replica,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum MarkerReplication {
    NotReplicated,
    Tracked(Status),
}

impl Status {
    pub(crate) fn blocks_lifecycle(&self) -> bool {
        matches!(self, Self::Pending { .. } | Self::Failed)
    }

    pub fn header(&self) -> &'static str {
        match self {
            Self::Pending { .. } => "PENDING",
            Self::Completed => "COMPLETED",
            Self::Failed => "FAILED",
            Self::Replica => "REPLICA",
        }
    }
}

pub(crate) fn valid_role(role: &str, account: &str) -> bool {
    role.len() <= MAX_ROLE_ARN_BYTES
        && role
            .strip_prefix(&format!("arn:aws:iam::{account}:role/"))
            .is_some_and(|path| {
                !path.is_empty()
                    && !path.ends_with('/')
                    && path.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric()
                            || matches!(byte, b'_' | b'-' | b'/' | b'+' | b'=' | b',' | b'.' | b'@')
                    })
            })
}

impl Configuration {
    pub fn parse(body: &[u8]) -> Result<Self, S3Error> {
        let root = parse_with_limits(body, MAX_CONFIGURATION_BYTES, MAX_CONFIGURATION_NODES)?;
        if root.name != "ReplicationConfiguration" {
            return Err(S3Error::MalformedXML);
        }
        fields(&root, &["Role", "Rule"], Some("Rule"))?;
        let role = required(&root, "Role", MAX_ROLE_ARN_BYTES)?.to_owned();
        if role.is_empty() {
            return Err(S3Error::MalformedXML);
        }
        let mut rules = Vec::new();
        let mut ids = BTreeSet::new();
        for node in root.children.iter().filter(|node| node.name == "Rule") {
            if rules.len() == MAX_RULES {
                return Err(invalid(
                    "ReplicationConfiguration allows at most 1000 rules",
                ));
            }
            if let Some(id) = scalar(node, "ID", MAX_RULE_ID_BYTES)? {
                if !ids.insert(id) {
                    return Err(invalid("Replication rule IDs must be unique"));
                }
            }
            rules.push(parse_rule(node)?);
        }
        if rules.is_empty() {
            return Err(S3Error::MalformedXML);
        }
        let xml = std::str::from_utf8(body)
            .map_err(|_| S3Error::MalformedXML)?
            .to_owned();
        Ok(Self { role, xml, rules })
    }

    pub fn matching<'a>(
        &'a self,
        key: &str,
        tags: &BTreeMap<String, String>,
        delete_marker: bool,
    ) -> BTreeMap<&'a str, &'a Rule> {
        let mut selected = BTreeMap::<&str, &Rule>::new();
        for rule in self.rules.iter().filter(|rule| {
            rule.enabled
                && key.starts_with(&rule.prefix)
                && rule
                    .tags
                    .iter()
                    .all(|(key, value)| tags.get(key) == Some(value))
        }) {
            let winner = selected.entry(rule.destination.as_str()).or_insert(rule);
            if rule.priority > winner.priority {
                *winner = rule;
            }
        }
        if delete_marker {
            selected.retain(|_, rule| rule.delete_marker);
        }
        selected
    }
}

fn parse_rule(node: &XmlNode) -> Result<Rule, S3Error> {
    fields(
        node,
        &[
            "ID",
            "Status",
            "Priority",
            "Prefix",
            "Filter",
            "Destination",
            "DeleteMarkerReplication",
        ],
        None,
    )?;
    let enabled = status(node)?;
    let destination = child(node, "Destination").ok_or(S3Error::MalformedXML)?;
    fields(destination, &["Bucket", "StorageClass"], None)?;
    let destination_arn = required(destination, "Bucket", MAX_ROLE_ARN_BYTES)?;
    let bucket = destination_arn
        .strip_prefix("arn:aws:s3:::")
        .ok_or_else(|| invalid("Destination must identify a general-purpose S3 bucket"))?;
    validate_bucket_name(bucket)?;
    let storage_class = scalar(destination, "StorageClass", MAX_RULE_ID_BYTES)?.map(str::to_owned);
    if storage_class.as_deref().is_some_and(|value| {
        !matches!(
            value,
            "STANDARD"
                | "STANDARD_IA"
                | "ONEZONE_IA"
                | "INTELLIGENT_TIERING"
                | "GLACIER"
                | "GLACIER_IR"
                | "DEEP_ARCHIVE"
        )
    }) {
        return Err(invalid(
            "Replication Destination.StorageClass is unsupported",
        ));
    }
    let legacy_prefix = scalar(node, "Prefix", MAX_PREFIX_BYTES)?;
    let filter = child(node, "Filter");
    if filter.is_some() && legacy_prefix.is_some() {
        return Err(invalid(
            "Replication rule cannot specify both Prefix and Filter",
        ));
    }
    let explicit_priority = scalar(node, "Priority", MAX_RULE_ID_BYTES)?;
    if filter.is_some()
        && (explicit_priority.is_none() || child(node, "DeleteMarkerReplication").is_none())
    {
        return Err(invalid(
            "Replication Filter requires Priority and DeleteMarkerReplication",
        ));
    }
    let priority = explicit_priority
        .map(|value| {
            value
                .parse::<u32>()
                .map_err(|_| invalid("Invalid replication Priority"))
        })
        .transpose()?
        .unwrap_or_default();
    let (prefix, tags) = if let Some(filter) = filter {
        parse_filter(filter)?
    } else {
        (
            legacy_prefix.unwrap_or_default().to_owned(),
            BTreeMap::new(),
        )
    };
    let delete_marker = if let Some(marker) = child(node, "DeleteMarkerReplication") {
        fields(marker, &["Status"], None)?;
        status(marker)?
    } else {
        filter.is_none()
    };
    if delete_marker && !tags.is_empty() {
        return Err(invalid(
            "Tag-based replication cannot replicate delete markers",
        ));
    }
    Ok(Rule {
        destination: bucket.to_owned(),
        storage_class,
        enabled,
        delete_marker,
        priority,
        prefix,
        tags,
    })
}

fn parse_filter(filter: &XmlNode) -> Result<(String, BTreeMap<String, String>), S3Error> {
    fields(filter, &["Prefix", "Tag", "And"], None)?;
    let mut tags = BTreeMap::new();
    let prefix = match filter.children.as_slice() {
        [child] if child.name == "Prefix" => required(filter, "Prefix", MAX_PREFIX_BYTES)?,
        [child] if child.name == "Tag" => {
            add_tag(child, &mut tags)?;
            ""
        }
        [child] if child.name == "And" => {
            fields(child, &["Prefix", "Tag"], Some("Tag"))?;
            if child.children.len() < 2 {
                return Err(S3Error::MalformedXML);
            }
            for element in child.children.iter().filter(|node| node.name == "Tag") {
                add_tag(element, &mut tags)?;
            }
            scalar(child, "Prefix", MAX_PREFIX_BYTES)?.unwrap_or_default()
        }
        _ => return Err(S3Error::MalformedXML),
    };
    Ok((prefix.to_owned(), tags))
}

fn add_tag(node: &XmlNode, tags: &mut BTreeMap<String, String>) -> Result<(), S3Error> {
    fields(node, &["Key", "Value"], None)?;
    let key = required(node, "Key", MAX_TAG_KEY_BYTES)?;
    let value = required(node, "Value", MAX_TAG_VALUE_BYTES)?;
    if key.is_empty()
        || tags.len() >= MAX_TAGS
        || tags.insert(key.to_owned(), value.to_owned()).is_some()
    {
        return Err(invalid("Invalid replication filter tag set"));
    }
    Ok(())
}

fn fields(node: &XmlNode, names: &[&str], repeated: Option<&str>) -> Result<(), S3Error> {
    if !node.text.trim().is_empty() {
        return Err(S3Error::MalformedXML);
    }
    let mut seen = BTreeSet::new();
    for child in &node.children {
        let name = child.name.as_str();
        if !names.contains(&name) {
            return Err(S3Error::NotImplemented(format!(
                "Unsupported replication property {name}"
            )));
        }
        if Some(name) != repeated && !seen.insert(name) {
            return Err(S3Error::MalformedXML);
        }
    }
    Ok(())
}

fn child<'a>(node: &'a XmlNode, name: &str) -> Option<&'a XmlNode> {
    node.children.iter().find(|child| child.name == name)
}

fn scalar<'a>(node: &'a XmlNode, name: &str, maximum: usize) -> Result<Option<&'a str>, S3Error> {
    child(node, name)
        .map(|child| {
            if !child.children.is_empty() || child.text.len() > maximum {
                return Err(S3Error::MalformedXML);
            }
            Ok(child.text.as_str())
        })
        .transpose()
}

fn required<'a>(node: &'a XmlNode, name: &str, maximum: usize) -> Result<&'a str, S3Error> {
    scalar(node, name, maximum)?.ok_or(S3Error::MalformedXML)
}

fn status(node: &XmlNode) -> Result<bool, S3Error> {
    match required(node, "Status", 8)? {
        "Enabled" => Ok(true),
        "Disabled" => Ok(false),
        _ => Err(S3Error::MalformedXML),
    }
}

fn invalid(message: &str) -> S3Error {
    S3Error::InvalidArgument(message.into())
}
