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
pub(crate) const PARAMETER_RESOURCE_TYPE: &str = "ssm:Parameter";
pub(crate) const PARAMETER_PERMISSION_NAME: &str = "AWSRAMDefaultPermissionSSMParameterReadOnly";
pub(crate) const PARAMETER_PERMISSION_ARN: &str =
    "arn:aws:ram::aws:permission/AWSRAMDefaultPermissionSSMParameterReadOnly";
pub(crate) const PARAMETER_PERMISSION_VERSION: i32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResourceKind {
    Subnet,
    Parameter,
}
impl ResourceKind {
    pub(crate) const ALL: [Self; 2] = [Self::Subnet, Self::Parameter];
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Subnet => SUBNET_RESOURCE_TYPE,
            Self::Parameter => PARAMETER_RESOURCE_TYPE,
        }
    }
    pub(crate) fn service(self) -> &'static str {
        match self {
            Self::Subnet => "ec2",
            Self::Parameter => "ssm",
        }
    }
    pub(crate) fn from_type(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str().eq_ignore_ascii_case(value))
    }
    pub(crate) fn permission(self) -> ManagedPermission {
        match self {
            Self::Subnet => ManagedPermission::Subnet,
            Self::Parameter => ManagedPermission::SsmParameterReadOnly,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) enum ManagedPermission {
    #[default]
    None,
    Subnet,
    SsmParameterReadOnly,
}
impl<'de> Deserialize<'de> for ManagedPermission {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = ManagedPermission;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a supported managed permission or a legacy boolean")
            }
            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(if value {
                    ManagedPermission::Subnet
                } else {
                    ManagedPermission::None
                })
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "None" => Ok(ManagedPermission::None),
                    "Subnet" => Ok(ManagedPermission::Subnet),
                    "SsmParameterReadOnly" => Ok(ManagedPermission::SsmParameterReadOnly),
                    _ => Err(E::unknown_variant(
                        value,
                        &["None", "Subnet", "SsmParameterReadOnly"],
                    )),
                }
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}
impl ManagedPermission {
    pub(crate) fn kind(self) -> Option<ResourceKind> {
        match self {
            Self::None => None,
            Self::Subnet => Some(ResourceKind::Subnet),
            Self::SsmParameterReadOnly => Some(ResourceKind::Parameter),
        }
    }
    pub(crate) fn arn(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Subnet => Some(SUBNET_PERMISSION_ARN),
            Self::SsmParameterReadOnly => Some(PARAMETER_PERMISSION_ARN),
        }
    }
    pub(crate) fn name_and_version(self) -> Option<(&'static str, i32)> {
        match self {
            Self::None => None,
            Self::Subnet => Some((SUBNET_PERMISSION_NAME, SUBNET_PERMISSION_VERSION)),
            Self::SsmParameterReadOnly => {
                Some((PARAMETER_PERMISSION_NAME, PARAMETER_PERMISSION_VERSION))
            }
        }
    }
    pub(crate) fn summary(self) -> Option<serde_json::Value> {
        let kind = self.kind()?;
        let (name, version) = self.name_and_version()?;
        Some(
            serde_json::json!({"arn":self.arn()?,"version":version.to_string(),"defaultVersion":true,"name":name,"resourceType":kind.as_str(),"status":"ATTACHABLE","isResourceTypeDefault":true,"permissionType":"AWS_MANAGED","featureSet":"STANDARD"}),
        )
    }
    pub(crate) fn actions(self) -> &'static [&'static str] {
        match self {
            Self::None => &[],
            Self::Subnet => &[
                "ec2:RunInstances",
                "ec2:CreateNetworkInterface",
                "ec2:DescribeSubnets",
            ],
            Self::SsmParameterReadOnly => &[
                "ssm:DescribeParameters",
                "ssm:GetParameter",
                "ssm:GetParameters",
            ],
        }
    }
}

pub(crate) fn resource_arn(
    value: &str,
    owner: &str,
    region: &str,
) -> Result<(ResourceKind, String), RamError> {
    field(value)?;
    let arn = Arn::parse(value).map_err(|_| RamError::MalformedArn)?;
    if arn.partition != "aws"
        || !arn.has_valid_account()
        || arn.account_id != owner
        || arn.region != region
    {
        return Err(RamError::UnknownResource);
    }
    match arn.service.as_str() {
        "ec2" => Ok((ResourceKind::Subnet, subnet_arn(value, owner, region)?)),
        "ssm" => {
            let name = arn
                .resource
                .strip_prefix("parameter/")
                .filter(|name| !name.is_empty() && !name.contains(':'))
                .ok_or(RamError::UnknownResource)?;
            Ok((ResourceKind::Parameter, name.into()))
        }
        _ => Err(RamError::Unsupported(
            "resource types other than ec2:Subnet and ssm:Parameter",
        )),
    }
}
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
    pub permission: ManagedPermission,
    #[serde(default)]
    pub parameter_generations: BTreeMap<String, String>,
    pub revision: u64,
}

impl ResourceShare {
    pub(crate) fn resource_kind(&self) -> Result<Option<ResourceKind>, RamError> {
        let mut kind = self.permission.kind();
        for arn in &self.resources {
            let (next, _) = resource_arn(arn, &self.key.account, &self.key.region)?;
            if kind.is_some_and(|kind| kind != next) {
                return Err(RamError::Unsupported("mixed resource types in one share"));
            }
            kind = Some(next);
        }
        Ok(kind)
    }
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
