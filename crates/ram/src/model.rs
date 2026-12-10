use crate::error::RamError;
use locallycloud_core::integration::arn::Arn;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const SERVICE_PRINCIPAL: &str = "ram.amazonaws.com";
pub(crate) const SUBNET_RESOURCE_TYPE: &str = "ec2:Subnet";
pub(crate) const SUBNET_PERMISSION_NAME: &str = "AWSRAMDefaultPermissionSubnet";
pub(crate) const SUBNET_PERMISSION_ARN: &str =
    "arn:aws:ram::aws:permission/AWSRAMDefaultPermissionSubnet";
pub(crate) const SUBNET_PERMISSION_VERSION: i32 = 1;
// https://docs.aws.amazon.com/ram/latest/userguide/service-quotas.html
pub(crate) const MAX_SHARES_PER_REGION: usize = 25_000;
pub(crate) const MAX_ASSOCIATIONS_PER_SHARE: usize = 5_000;
pub(crate) const MAX_ASSOCIATIONS_PER_REGION: usize = 25_000;
pub(crate) const MAX_RESOURCES_PER_CALL: usize = 100;
pub(crate) const MAX_TAGS: usize = 50;
pub(crate) const MAX_TAG_KEY_CHARS: usize = 128;
pub(crate) const MAX_TAG_VALUE_CHARS: usize = 256;
pub(crate) const MAX_PAGE_RESULTS: usize = 500;
// Native safeguards; these are not AWS resource quotas.
pub(crate) const MAX_BODY_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_FIELD_BYTES: usize = 16 * 1024;
pub(crate) const MAX_TOKEN_BYTES: usize = 4096;
pub(crate) const MAX_RECORD_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct ShareKey {
    pub account: String,
    pub region: String,
    pub id: String,
}

impl ShareKey {
    pub(crate) fn arn(&self) -> String {
        format!(
            "arn:aws:ram:{}:{}:resource-share/{}",
            self.region, self.account, self.id
        )
    }

    pub(crate) fn parse(value: &str) -> Result<Self, RamError> {
        field(value)?;
        let arn = Arn::parse(value).map_err(|_| RamError::MalformedArn)?;
        let id = arn
            .resource
            .strip_prefix("resource-share/")
            .ok_or(RamError::MalformedArn)?;
        if arn.partition != "aws"
            || arn.service != "ram"
            || !arn.has_valid_account()
            || arn.region.is_empty()
            || id.is_empty()
            || id.contains('/')
            || id.len() > MAX_FIELD_BYTES
        {
            return Err(RamError::MalformedArn);
        }
        Ok(Self {
            account: arn.account_id,
            region: arn.region,
            id: id.into(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) enum Principal {
    Account(String),
    Organization {
        arn: String,
        id: String,
        management_account: String,
    },
}

impl Principal {
    pub(crate) fn parse(value: &str) -> Result<Self, RamError> {
        field(value)?;
        if valid_account(value) {
            return Ok(Self::Account(value.into()));
        }
        let arn = Arn::parse(value).map_err(|_| RamError::MalformedArn)?;
        if arn.partition != "aws"
            || arn.service != "organizations"
            || !arn.has_valid_account()
            || !arn.region.is_empty()
        {
            return Err(RamError::NotPermitted);
        }
        if arn.resource.starts_with("ou/") {
            return Err(RamError::Unsupported("organizational-unit principals"));
        }
        let id = arn
            .resource
            .strip_prefix("organization/")
            .ok_or(RamError::NotPermitted)?;
        if !id.starts_with("o-")
            || id.len() <= 2
            || !id[2..]
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err(RamError::MalformedArn);
        }
        Ok(Self::Organization {
            arn: value.into(),
            id: id.into(),
            management_account: arn.account_id,
        })
    }

    pub(crate) fn value(&self) -> &str {
        match self {
            Self::Account(account) => account,
            Self::Organization { arn, .. } => arn,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ResourceShare {
    pub key: ShareKey,
    pub name: String,
    pub organization_id: String,
    pub management_account: String,
    pub allow_external_principals: bool,
    pub resources: BTreeSet<String>,
    pub principals: BTreeSet<Principal>,
    pub tags: BTreeMap<String, String>,
    pub created_at: f64,
    pub updated_at: f64,
    pub permission: bool,
    pub revision: u64,
}

impl ResourceShare {
    pub(crate) fn output(&self) -> serde_json::Value {
        serde_json::json!({
            "resourceShareArn":self.key.arn(), "name":self.name,
            "owningAccountId":self.key.account, "allowExternalPrincipals":self.allow_external_principals,
            "status":"ACTIVE", "featureSet":"STANDARD",
            "creationTime":self.created_at, "lastUpdatedTime":self.updated_at,
            "tags":self.tags.iter().map(|(key,value)|serde_json::json!({"key":key,"value":value})).collect::<Vec<_>>()
        })
    }
}

pub(crate) fn valid_account(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_digit())
}

pub(crate) fn field(value: &str) -> Result<(), RamError> {
    if value.len() > MAX_FIELD_BYTES {
        Err(RamError::Safeguard)
    } else if value.is_empty() || value.contains('\0') {
        Err(RamError::InvalidParameter)
    } else {
        Ok(())
    }
}

pub(crate) fn subnet_arn(value: &str, owner: &str, region: &str) -> Result<String, RamError> {
    field(value)?;
    let arn = Arn::parse(value).map_err(|_| RamError::MalformedArn)?;
    let id = arn
        .resource
        .strip_prefix("subnet/")
        .ok_or(RamError::Unsupported(
            "resource types other than ec2:Subnet",
        ))?;
    if arn.partition != "aws"
        || arn.service != "ec2"
        || !arn.has_valid_account()
        || arn.account_id != owner
        || arn.region != region
        || !id.starts_with("subnet-")
        || id.contains('/')
        || id.len() <= "subnet-".len()
    {
        return Err(RamError::UnknownResource);
    }
    Ok(id.into())
}
