//! Tag validation and durable mutations for native EC2 resources.
use super::*;

const MAX_TAGS: usize = 50;
const MAX_TAG_REQUEST_MEMBERS: usize = 1_000;

#[derive(Clone, Copy)]
pub(super) enum TagWrite {
    Create,
    Delete,
}

#[derive(Clone, Copy)]
pub(super) enum TagResourceKind {
    DhcpOptions,
    VpcEndpoint,
}

impl TagResourceKind {
    pub(super) fn parse(id: &str) -> Result<Self, Ec2Error> {
        let (prefix, _) = id
            .split_once('-')
            .filter(|(_, suffix)| {
                matches!(suffix.len(), 8 | 17)
                    && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
            .ok_or_else(|| Ec2Error::unsupported("Tagging resource type"))?;
        match prefix {
            dhcp::PREFIX => Ok(Self::DhcpOptions),
            endpoints::ID_PREFIX => Ok(Self::VpcEndpoint),
            _ => Err(Ec2Error::unsupported("Tagging resource type")),
        }
    }

    pub(super) fn arn_kind(self) -> &'static str {
        match self {
            Self::DhcpOptions => dhcp::RECORD,
            Self::VpcEndpoint => endpoints::ARN_KIND,
        }
    }

    fn load(self, scope: Option<&ScopeState>, id: &str) -> Result<TagResource, Ec2Error> {
        match self {
            Self::DhcpOptions => scope
                .and_then(|scope| scope.dhcp_options.get(id))
                .cloned()
                .map(TagResource::DhcpOptions)
                .ok_or_else(|| {
                    Ec2Error::new(
                        "InvalidDhcpOptionID.NotFound",
                        "The DHCP options set does not exist",
                    )
                }),
            Self::VpcEndpoint => scope
                .and_then(|scope| scope.vpc_endpoints.get(id))
                .cloned()
                .map(TagResource::VpcEndpoint)
                .ok_or_else(|| {
                    Ec2Error::new(
                        "InvalidVpcEndpointId.NotFound",
                        "The VPC endpoint does not exist",
                    )
                }),
        }
    }
}

enum TagResource {
    DhcpOptions(dhcp::DhcpOptions),
    VpcEndpoint(endpoints::VpcEndpoint),
}

impl TagResource {
    fn tags_mut(&mut self) -> &mut BTreeMap<String, String> {
        match self {
            Self::DhcpOptions(item) => &mut item.tags,
            Self::VpcEndpoint(item) => &mut item.tags,
        }
    }

    fn change(&self) -> Result<Change, Ec2Error> {
        match self {
            Self::DhcpOptions(item) => Change::put(dhcp::RECORD, &item.id, item),
            Self::VpcEndpoint(item) => Change::put(endpoints::RECORD, &item.id, item),
        }
    }

    fn publish(self, scope: &mut ScopeState) {
        match self {
            Self::DhcpOptions(item) => {
                scope.dhcp_options.insert(item.id.clone(), item);
            }
            Self::VpcEndpoint(item) => {
                scope.vpc_endpoints.insert(item.id.clone(), item);
            }
        }
    }
}

fn invalid_tag_request(message: &str) -> Ec2Error {
    Ec2Error::new("InvalidParameterValue", message)
}

impl Input {
    pub(super) fn vpc_endpoint_tags(&self) -> Result<BTreeMap<String, String>, Ec2Error> {
        let mut allowed = vec![
            "Action",
            "Version",
            "DryRun",
            "VpcId",
            "ServiceName",
            "VpcEndpointType",
            "PrivateDnsEnabled",
            "ClientToken",
            "PolicyDocument",
        ];
        allowed.extend(self.fields.keys().filter_map(|name| {
            ["RouteTableId", "SubnetId", "SecurityGroupId"]
                .iter()
                .any(|prefix| indexed_key(name, prefix).is_some())
                .then_some(name.as_str())
        }));
        self.resource_tags(endpoints::ARN_KIND, &allowed)
    }

    pub(super) fn vpc_tags(&self) -> Result<BTreeMap<String, String>, Ec2Error> {
        self.resource_tags(
            "vpc",
            &[
                "Action",
                "Version",
                "CidrBlock",
                "DryRun",
                "InstanceTenancy",
                "AmazonProvidedIpv6CidrBlock",
            ],
        )
    }

    pub(super) fn subnet_tags(&self) -> Result<BTreeMap<String, String>, Ec2Error> {
        self.resource_tags(
            "subnet",
            &[
                "Action",
                "Version",
                "VpcId",
                "CidrBlock",
                "AvailabilityZone",
                "DryRun",
            ],
        )
    }

    pub(super) fn security_group_tags(&self) -> Result<BTreeMap<String, String>, Ec2Error> {
        self.resource_tags(
            "security-group",
            &[
                "Action",
                "Version",
                "DryRun",
                "VpcId",
                "GroupName",
                "GroupDescription",
            ],
        )
    }

    pub(super) fn normalize_instance_network(&mut self) -> Result<(), Ec2Error> {
        // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InstanceNetworkInterfaceSpecification.html
        const DEVICE_INDEX: &str = "NetworkInterface.1.DeviceIndex";
        let mut members = Vec::new();
        for name in self
            .fields
            .keys()
            .filter(|name| name.starts_with("NetworkInterface."))
        {
            let member = name
                .strip_prefix("NetworkInterface.1.")
                .ok_or_else(|| Ec2Error::unsupported(name))?;
            let target = match member {
                "DeviceIndex" => {
                    let index = self.required(name)?.parse::<u32>().map_err(|_| {
                        Ec2Error::new(
                            "InvalidParameterValue",
                            format!("{name} must be an integer"),
                        )
                    })?;
                    if index != 0 {
                        return Err(Ec2Error::unsupported(name));
                    }
                    None
                }
                "AssociatePublicIpAddress" | "DeleteOnTermination" => {
                    let enabled = self.required(name)?.parse::<bool>().map_err(|_| {
                        Ec2Error::new("InvalidParameterValue", format!("{name} must be a boolean"))
                    })?;
                    if member == "AssociatePublicIpAddress" {
                        self.associate_public_ipv4 = Some(enabled);
                    } else if !enabled {
                        return Err(Ec2Error::unsupported(name));
                    }
                    None
                }
                "SubnetId" => Some(member.to_owned()),
                _ if indexed_key(member, "SecurityGroupId").is_some() => Some(member.to_owned()),
                _ => return Err(Ec2Error::unsupported(name)),
            };
            members.push((name.clone(), target));
        }
        if members.is_empty() {
            return Ok(());
        }
        self.required(DEVICE_INDEX)?;
        if self.fields.keys().any(|name| {
            name == "SubnetId"
                || indexed_key(name, "SecurityGroupId").is_some()
                || indexed_key(name, "SecurityGroup").is_some()
        }) {
            return Err(Ec2Error::new(
                "InvalidParameterCombination",
                "Network interfaces cannot be specified with an instance-level subnet or security groups",
            ));
        }
        for (name, target) in members {
            if let (Some(target), Some(values)) = (target, self.fields.remove(&name)) {
                self.fields.insert(target, values);
            }
        }
        Ok(())
    }

    pub(super) fn normalize_instance_defaults(&mut self) -> Result<(), Ec2Error> {
        // The local OCI instance always uses its assigned CPU quota without a
        // credit balance and has no detailed monitoring. These explicit defaults
        // are equivalent to omission, including for existing idempotency tokens.
        // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RunInstances.html
        const SUPPORTED_DEFAULTS: &[(&str, &str)] = &[
            (
                "CreditSpecification.CpuCredits",
                instance_types::UNLIMITED_CPU_CREDITS,
            ),
            ("DisableApiStop", "false"),
            ("DisableApiTermination", "false"),
            ("EbsOptimized", "false"),
            ("HibernationOptions.Configured", "false"),
            ("Monitoring.Enabled", "false"),
            ("Placement.Tenancy", "default"),
        ];
        for &(field, supported) in SUPPORTED_DEFAULTS {
            if let Some(requested) = self.one(field)? {
                if requested != supported {
                    return Err(Ec2Error::unsupported(field));
                }
                self.fields.remove(field);
            }
        }
        Ok(())
    }

    pub(super) fn instance_tags(&self) -> Result<BTreeMap<String, String>, Ec2Error> {
        let mut allowed = vec![
            "Action",
            "Version",
            "DryRun",
            "ImageId",
            "InstanceType",
            "MinCount",
            "MaxCount",
            "SubnetId",
            INSTANCE_PLACEMENT_ZONE,
            "ClientToken",
            instance_user_data::PARAMETER,
            instance_profile::PROFILE_ARN,
            instance_profile::PROFILE_NAME,
        ];
        allowed.extend_from_slice(instance_metadata::LAUNCH_FIELDS);
        allowed.extend_from_slice(root_volume::LAUNCH_FIELDS);
        allowed.extend(self.fields.keys().filter_map(|key| {
            (indexed_key(key, "SecurityGroupId").is_some()
                || indexed_key(key, "SecurityGroup").is_some())
            .then_some(key.as_str())
        }));
        self.resource_tags("instance", &allowed)
    }

    pub(super) fn direct_tags(
        &self,
        write: TagWrite,
    ) -> Result<BTreeMap<String, Option<String>>, Ec2Error> {
        let mut indexes = std::collections::BTreeSet::new();
        for name in self.fields.keys() {
            if ["Action", "Version", "DryRun"].contains(&name.as_str())
                || indexed_key(name, "ResourceId").is_some()
            {
                continue;
            }
            let (index, field) = name
                .strip_prefix("Tag.")
                .and_then(|tail| tail.split_once('.'))
                .ok_or_else(|| Ec2Error::unsupported(name))?;
            let index = index
                .parse::<usize>()
                .ok()
                .filter(|number| {
                    (1..=MAX_TAG_REQUEST_MEMBERS).contains(number) && number.to_string() == index
                })
                .ok_or_else(|| invalid_tag_request("Invalid tag list index"))?;
            if !matches!(field, "Key" | "Value") {
                return Err(Ec2Error::unsupported(name));
            }
            indexes.insert(index);
        }
        if indexes.is_empty() && matches!(write, TagWrite::Create) {
            return Err(Ec2Error::new("MissingParameter", "Tag is required"));
        }
        let mut tags = BTreeMap::new();
        for (position, index) in indexes.into_iter().enumerate() {
            if position + 1 != index {
                return Err(invalid_tag_request("Tag indexes must be consecutive"));
            }
            let key = self.required(&format!("Tag.{index}.Key"))?;
            let value = self.one(&format!("Tag.{index}.Value"))?;
            security_group_tags::validate_tag(key, value.unwrap_or_default())?;
            let value = match write {
                TagWrite::Create => Some(value.unwrap_or_default().into()),
                TagWrite::Delete => value.map(str::to_owned),
            };
            if tags.insert(key.into(), value).is_some() {
                return Err(invalid_tag_request("Duplicate tag key"));
            }
        }
        Ok(tags)
    }

    pub(super) fn resource_tags(
        &self,
        resource_type: &str,
        allowed: &[&str],
    ) -> Result<BTreeMap<String, String>, Ec2Error> {
        let mut indexes = std::collections::BTreeSet::new();
        for key in self.fields.keys() {
            if allowed.contains(&key.as_str()) || key == "TagSpecification.1.ResourceType" {
                continue;
            }
            let Some((index, field)) = key
                .strip_prefix("TagSpecification.1.Tag.")
                .and_then(|suffix| suffix.split_once('.'))
            else {
                return Err(Ec2Error::unsupported(key));
            };
            let number = index
                .parse::<usize>()
                .ok()
                .filter(|number| (1..=50).contains(number) && number.to_string() == index);
            let Some(number) = number else {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Invalid tag list index",
                ));
            };
            if !matches!(field, "Key" | "Value") {
                return Err(Ec2Error::unsupported(key));
            }
            indexes.insert(number);
        }
        let declared_type = self.one("TagSpecification.1.ResourceType")?;
        if declared_type.is_none() && indexes.is_empty() {
            return Ok(BTreeMap::new());
        }
        if declared_type != Some(resource_type) {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                format!("Tag specification requires {resource_type} resource type"),
            ));
        }
        let mut tags = BTreeMap::new();
        for (expected, index) in indexes.into_iter().enumerate() {
            if index != expected + 1 {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Tag indexes must be consecutive",
                ));
            }
            let key = self.required(&format!("TagSpecification.1.Tag.{index}.Key"))?;
            let value = self
                .one(&format!("TagSpecification.1.Tag.{index}.Value"))?
                .unwrap_or("");
            validate_tag(key, value)?;
            if tags.insert(key.into(), value.into()).is_some() {
                return Err(Ec2Error::new("InvalidParameterValue", "Duplicate tag key"));
            }
        }
        Ok(tags)
    }
}

pub(super) fn validate_tag(key: &str, value: &str) -> Result<(), Ec2Error> {
    if key.chars().count() > 127
        || key.to_ascii_lowercase().starts_with("aws:")
        || value.chars().count() > 256
        || !xml_text(key)
        || !xml_text(value)
    {
        return Err(Ec2Error::new(
            "InvalidParameterValue",
            "Invalid EC2 resource tag",
        ));
    }
    Ok(())
}

pub(super) fn tags_xml(tags: &BTreeMap<String, String>) -> String {
    let items: String = tags
        .iter()
        .map(|(key, value)| {
            format!(
                "<item><key>{}</key><value>{}</value></item>",
                escape(key),
                escape(value)
            )
        })
        .collect();
    format!("<tagSet>{items}</tagSet>")
}

pub(super) fn xml_text(value: &str) -> bool {
    value.chars().all(|ch| {
        matches!(ch, '\t' | '\n' | '\r') || (ch >= ' ' && ch != '\u{fffe}' && ch != '\u{ffff}')
    })
}

pub(super) fn tag_filter(tags: &BTreeMap<String, String>, name: &str, values: &[String]) -> bool {
    match name {
        "tag-key" => tags.keys().any(|key| values.contains(key)),
        _ => name
            .strip_prefix("tag:")
            .and_then(|key| tags.get(key))
            .is_some_and(|value| values.contains(value)),
    }
}

impl Ec2Handler {
    pub(super) fn write_tags(
        &self,
        key: (String, String),
        input: &Input,
        write: TagWrite,
    ) -> Result<String, Ec2Error> {
        let tags = input.direct_tags(write)?;
        let ids = input.indexed("ResourceId")?;
        if ids.is_empty() {
            return Err(Ec2Error::new("MissingParameter", "ResourceId is required"));
        }
        if ids.len() > MAX_TAG_REQUEST_MEMBERS {
            return Err(invalid_tag_request("Too many tag resource IDs"));
        }
        let kinds = ids
            .iter()
            .map(|id| TagResourceKind::parse(id))
            .collect::<Result<Vec<_>, _>>()?;
        input.dry_run()?;
        let mut states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let mut next = Vec::with_capacity(ids.len());
        for (kind, id) in kinds.into_iter().zip(ids) {
            let mut resource = kind.load(states.get(&key), &id)?;
            let current = resource.tags_mut();
            match write {
                TagWrite::Create => current.extend(tags.iter().filter_map(|(key, value)| {
                    value.as_ref().map(|value| (key.clone(), value.clone()))
                })),
                TagWrite::Delete if tags.is_empty() => {
                    current.retain(|key, _| key.to_ascii_lowercase().starts_with("aws:"));
                }
                TagWrite::Delete => current.retain(|key, value| {
                    tags.get(key).is_none_or(|expected| {
                        expected.as_ref().is_some_and(|expected| expected != value)
                    })
                }),
            }
            if current.len() > MAX_TAGS {
                return Err(Ec2Error::new(
                    "TagLimitExceeded",
                    "EC2 resource tag limit exceeded",
                ));
            }
            next.push(resource);
        }
        let changes = next
            .iter()
            .map(TagResource::change)
            .collect::<Result<Vec<_>, _>>()?;
        let scope = states.get_mut(&key).ok_or_else(Self::sharing_unavailable)?;
        self.persist(&key, &changes)?;
        for resource in next {
            resource.publish(scope);
        }
        Ok("<return>true</return>".into())
    }
}
