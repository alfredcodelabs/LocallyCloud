//! Durable EC2 DHCP option sets and their associations to owned VPCs.
use super::*;
use std::net::IpAddr;

pub(super) const RECORD: &str = "dhcp-options";
pub(super) const ASSOCIATION: &str = "dhcp-association";
pub(super) const PREFIX: &str = "dopt";
const DEFAULT: &str = "default";
const PROVIDED_DNS: &str = "AmazonProvidedDNS";
const MAX_TAGS: usize = 50;
const MAX_TAG_REQUEST_MEMBERS: usize = 1000;
const MAX_DHCP_OPTIONS: usize = 6;
const MAX_DNS_SERVERS: usize = 4;
const MAX_NETBIOS_SERVERS: usize = 4;
const MAX_NTP_SERVERS: usize = 8;
const MIN_IPV6_LEASE: u32 = 140;
const MAX_IPV6_LEASE: u32 = i32::MAX as u32;
const QUERY_MEMBERS: &[&str] = &["Action", "Version", "DryRun"];
const FILTERS: &[&str] = &["dhcp-options-id", "owner-id", "key", "value", "tag-key"];

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct DhcpOptions {
    pub(super) id: String,
    options: BTreeMap<String, Vec<String>>,
    pub(super) tags: BTreeMap<String, String>,
}

#[derive(Clone, Copy)]
pub(super) enum TagWrite {
    Create,
    Delete,
}

fn invalid(message: &str) -> Ec2Error {
    Ec2Error::new("InvalidParameterValue", message)
}

fn not_found() -> Ec2Error {
    Ec2Error::new(
        "InvalidDhcpOptionID.NotFound",
        "The DHCP options set does not exist",
    )
}

fn valid_id(value: &str) -> bool {
    value.strip_prefix("dopt-").is_some_and(|suffix| {
        matches!(suffix.len(), 8 | 17) && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

impl Input {
    pub(super) fn dhcp_tags(&self) -> Result<BTreeMap<String, String>, Ec2Error> {
        let mut allowed = QUERY_MEMBERS.to_vec();
        allowed.extend(self.fields.keys().filter_map(|key| {
            key.starts_with("DhcpConfiguration.")
                .then_some(key.as_str())
        }));
        self.resource_tags(RECORD, &allowed)
    }

    fn dhcp_configuration(&self) -> Result<BTreeMap<String, Vec<String>>, Ec2Error> {
        let mut indexes = std::collections::BTreeSet::new();
        for key in self
            .fields
            .keys()
            .filter_map(|key| key.strip_prefix("DhcpConfiguration."))
        {
            let (index, field) = key
                .split_once('.')
                .ok_or_else(|| invalid("Invalid DHCP option field"))?;
            let index = index
                .parse::<usize>()
                .ok()
                .filter(|number| {
                    (1..=MAX_DHCP_OPTIONS).contains(number) && number.to_string() == index
                })
                .ok_or_else(|| invalid("Invalid DHCP option index"))?;
            if field != "Key"
                && !indexed_key(field, "Value")
                    .is_some_and(|index| (1..=MAX_NTP_SERVERS).contains(&index))
            {
                return Err(invalid("Invalid DHCP option field"));
            }
            indexes.insert(index);
        }
        if indexes.is_empty() {
            return Err(Ec2Error::new(
                "MissingParameter",
                "DhcpConfiguration is required",
            ));
        }
        let mut options = BTreeMap::new();
        for (position, index) in indexes.into_iter().enumerate() {
            if position + 1 != index {
                return Err(invalid("DHCP option indexes must be consecutive"));
            }
            let prefix = format!("DhcpConfiguration.{index}");
            let key = self.required(&format!("{prefix}.Key"))?;
            let mut values = self.indexed(&format!("{prefix}.Value"))?;
            if matches!(
                key,
                "domain-name-servers" | "netbios-name-servers" | "ntp-servers"
            ) {
                let mut normalized = Vec::new();
                for value in &values {
                    for part in value.split(',') {
                        if normalized.len() == MAX_NTP_SERVERS {
                            return Err(invalid("Too many DHCP server addresses"));
                        }
                        normalized.push(part.trim().to_owned());
                    }
                }
                values = normalized;
            }
            validate_values(key, &values)?;
            if options.insert(key.into(), values).is_some() {
                return Err(invalid("Duplicate DHCP option"));
            }
        }
        if options.contains_key("netbios-name-servers")
            && !options.contains_key("netbios-node-type")
        {
            return Err(invalid("NetBIOS name servers require a NetBIOS node type"));
        }
        Ok(options)
    }

    pub(super) fn direct_dhcp_tags(
        &self,
        write: TagWrite,
    ) -> Result<BTreeMap<String, Option<String>>, Ec2Error> {
        let mut indexes = std::collections::BTreeSet::new();
        for name in self.fields.keys() {
            if QUERY_MEMBERS.contains(&name.as_str()) || indexed_key(name, "ResourceId").is_some() {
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
                .ok_or_else(|| invalid("Invalid tag list index"))?;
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
                return Err(invalid("Tag indexes must be consecutive"));
            }
            let key = self.required(&format!("Tag.{index}.Key"))?;
            let value = self.one(&format!("Tag.{index}.Value"))?;
            security_group_tags::validate_tag(key, value.unwrap_or_default())?;
            let value = match write {
                TagWrite::Create => Some(value.unwrap_or_default().into()),
                TagWrite::Delete => value.map(str::to_owned),
            };
            if tags.insert(key.into(), value).is_some() {
                return Err(invalid("Duplicate tag key"));
            }
        }
        Ok(tags)
    }
}

fn validate_values(key: &str, values: &[String]) -> Result<(), Ec2Error> {
    let valid = match key {
        "domain-name" => matches!(values, [value] if value.len() <= 255 && !value.is_empty()
            && value.bytes().all(|byte| byte == b' ' || byte.is_ascii_alphanumeric() || b"._-".contains(&byte))),
        "domain-name-servers" => {
            matches!(values, [value] if value == PROVIDED_DNS) || ipv4_list(values, MAX_DNS_SERVERS)
        }
        "netbios-name-servers" => ipv4_list(values, MAX_NETBIOS_SERVERS),
        "ntp-servers" => {
            let ips: Result<Vec<IpAddr>, _> = values.iter().map(|value| value.parse()).collect();
            ips.is_ok_and(|ips| {
                !ips.is_empty()
                    && ips.len() <= MAX_NTP_SERVERS
                    && ips.iter().filter(|ip| ip.is_ipv4()).count() <= MAX_NTP_SERVERS / 2
                    && ips.iter().filter(|ip| ip.is_ipv6()).count() <= MAX_NTP_SERVERS / 2
            })
        }
        "netbios-node-type" => {
            matches!(values, [value] if matches!(value.as_str(), "1" | "2" | "4" | "8"))
        }
        "ipv6-address-preferred-lease-time" => matches!(values, [value] if value.parse::<u32>()
            .is_ok_and(|lease| (MIN_IPV6_LEASE..=MAX_IPV6_LEASE).contains(&lease))),
        _ => return Err(Ec2Error::unsupported("DHCP option key")),
    };
    if valid {
        Ok(())
    } else {
        Err(invalid("Invalid DHCP option value"))
    }
}

fn ipv4_list(values: &[String], limit: usize) -> bool {
    !values.is_empty()
        && values.len() <= limit
        && values.iter().all(|value| value.parse::<Ipv4Addr>().is_ok())
}

impl Ec2Handler {
    pub(super) fn create_dhcp_options(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        let tags = input.dhcp_tags()?;
        let configuration = input.dhcp_configuration()?;
        input.dry_run()?;
        let id = input.resource_id(PREFIX);
        let options = DhcpOptions {
            id: id.clone(),
            options: configuration,
            tags,
        };
        let mut states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        self.persist(&key, &[Change::put(RECORD, &id, &options)?])?;
        let response = format!("<dhcpOptions>{}</dhcpOptions>", options.xml(&key.0));
        states
            .entry(key)
            .or_default()
            .dhcp_options
            .insert(id, options);
        Ok(response)
    }

    pub(super) fn describe_dhcp_options(
        &self,
        key: (String, String),
        request: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow_describe_with_members(
            "DhcpOptionsId",
            FILTERS,
            &["MaxResults", "NextToken"],
        )?;
        let ids = input.indexed("DhcpOptionsId")?;
        let filters = input.filters()?;
        let page = QueryPage::parse(
            request,
            input,
            !ids.is_empty(),
            QueryPageResource::DhcpOptions,
        )?;
        let states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let scope = states.get(&key);
        for id in &ids {
            if !scope.is_some_and(|scope| scope.dhcp_options.contains_key(id)) {
                return Err(not_found());
            }
        }
        let mut options = scope
            .into_iter()
            .flat_map(|scope| scope.dhcp_options.values())
            .filter(|set| {
                page.after.is_none_or(|after| set.id.as_str() > after)
                    && (ids.is_empty() || ids.contains(&set.id))
                    && filters
                        .iter()
                        .all(|(name, values)| set.matches(&key.0, name, values))
            });
        let mut body = String::new();
        let mut last = None;
        for set in options.by_ref().take(page.limit) {
            body.push_str(&format!("<item>{}</item>", set.xml(&key.0)));
            last = Some(set.id.as_str());
        }
        let cursor = match (last, options.next()) {
            (Some(last), Some(_)) => format!(
                "<nextToken>{}{}</nextToken>",
                escape(&page.prefix),
                escape(last)
            ),
            _ => String::new(),
        };
        Ok(format!("<dhcpOptionsSet>{body}</dhcpOptionsSet>{cursor}"))
    }

    pub(super) fn associate_dhcp_options(
        &self,
        key: (String, String),
        request: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&["Action", "Version", "DryRun", "DhcpOptionsId", "VpcId"])?;
        let vpc = input.required("VpcId")?;
        let id = input.required("DhcpOptionsId")?;
        let expected = if request
            .headers
            .get("x-locallycloud-verified-internal-scope")
            .is_some_and(|header| header == "1")
        {
            request
                .headers
                .get(axum::http::header::IF_MATCH)
                .map(|header| {
                    header
                        .to_str()
                        .ok()
                        .filter(|id| *id == DEFAULT || valid_id(id))
                        .ok_or_else(|| invalid("Invalid DHCP association precondition"))
                })
                .transpose()?
        } else {
            None
        };
        input.dry_run()?;
        let mut states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let scope = states
            .get_mut(&key)
            .filter(|scope| scope.vpcs.contains_key(vpc))
            .ok_or_else(|| Ec2Error::new("InvalidVpcID.NotFound", "The VPC does not exist"))?;
        let current = scope
            .dhcp_associations
            .get(vpc)
            .map_or(DEFAULT, String::as_str);
        if expected.is_some_and(|expected| expected != current) {
            return Err(Ec2Error::new(
                "PreconditionFailed",
                "VPC DHCP association has changed",
            ));
        }
        if id != DEFAULT && !scope.dhcp_options.contains_key(id) {
            return Err(not_found());
        }
        if current != id {
            if id == DEFAULT {
                self.persist(&key, &[Change::delete(ASSOCIATION, vpc)])?;
                scope.dhcp_associations.remove(vpc);
            } else {
                self.persist(&key, &[Change::put(ASSOCIATION, vpc, &id)?])?;
                scope.dhcp_associations.insert(vpc.into(), id.into());
            }
        }
        Ok("<return>true</return>".into())
    }

    pub(super) fn delete_dhcp_options(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&["Action", "Version", "DryRun", "DhcpOptionsId"])?;
        let id = input.required("DhcpOptionsId")?;
        input.dry_run()?;
        let mut states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let scope = states
            .get_mut(&key)
            .filter(|scope| scope.dhcp_options.contains_key(id))
            .ok_or_else(not_found)?;
        if scope.dhcp_associations.values().any(|value| value == id) {
            return Err(Ec2Error::new(
                "DependencyViolation",
                "The DHCP options set is associated with a VPC",
            ));
        }
        self.persist(&key, &[Change::delete(RECORD, id)])?;
        scope.dhcp_options.remove(id);
        Ok("<return>true</return>".into())
    }

    pub(super) fn write_dhcp_tags(
        &self,
        key: (String, String),
        input: &Input,
        write: TagWrite,
    ) -> Result<String, Ec2Error> {
        let tags = input.direct_dhcp_tags(write)?;
        let ids = input.indexed("ResourceId")?;
        if ids.is_empty() {
            return Err(Ec2Error::new("MissingParameter", "ResourceId is required"));
        }
        if ids.len() > MAX_TAG_REQUEST_MEMBERS {
            return Err(invalid("Too many tag resource IDs"));
        }
        if ids.iter().any(|id| !valid_id(id)) {
            return Err(Ec2Error::unsupported("Tagging resource type"));
        }
        input.dry_run()?;
        let mut states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let scope = states.get_mut(&key).ok_or_else(not_found)?;
        let mut next = Vec::new();
        for id in &ids {
            let mut options = scope.dhcp_options.get(id).cloned().ok_or_else(not_found)?;
            match write {
                TagWrite::Create => options.tags.extend(tags.iter().filter_map(|(key, value)| {
                    value.as_ref().map(|value| (key.clone(), value.clone()))
                })),
                TagWrite::Delete if tags.is_empty() => {
                    options
                        .tags
                        .retain(|key, _| key.to_ascii_lowercase().starts_with("aws:"));
                }
                TagWrite::Delete => options.tags.retain(|key, value| {
                    tags.get(key).is_none_or(|expected| {
                        expected.as_ref().is_some_and(|expected| expected != value)
                    })
                }),
            }
            if options.tags.len() > MAX_TAGS {
                return Err(Ec2Error::new(
                    "TagLimitExceeded",
                    "DHCP options tag limit exceeded",
                ));
            }
            next.push(options);
        }
        let changes = next
            .iter()
            .map(|set| Change::put(RECORD, &set.id, set))
            .collect::<Result<Vec<_>, _>>()?;
        self.persist(&key, &changes)?;
        for set in next {
            scope.dhcp_options.insert(set.id.clone(), set);
        }
        Ok("<return>true</return>".into())
    }
}

impl DhcpOptions {
    fn xml(&self, owner: &str) -> String {
        let configuration = self
            .options
            .iter()
            .map(|(key, values)| {
                let values = values
                    .iter()
                    .map(|value| format!("<item><value>{}</value></item>", escape(value)))
                    .collect::<String>();
                format!(
                    "<item><key>{}</key><valueSet>{values}</valueSet></item>",
                    escape(key)
                )
            })
            .collect::<String>();
        format!("<dhcpOptionsId>{}</dhcpOptionsId><ownerId>{}</ownerId><dhcpConfigurationSet>{configuration}</dhcpConfigurationSet>{}",
            escape(&self.id), escape(owner), tags_xml(&self.tags))
    }

    fn matches(&self, owner: &str, filter: &str, values: &[String]) -> bool {
        match filter {
            "dhcp-options-id" => values.contains(&self.id),
            "owner-id" => values.iter().any(|value| value == owner),
            "key" => self.options.keys().any(|key| values.contains(key)),
            "value" => self
                .options
                .values()
                .flatten()
                .any(|value| values.contains(value)),
            name => security_group_tags::tag_filter(&self.tags, name, values),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{call, id, request};
    use super::*;

    #[tokio::test]
    async fn dhcp_association_precondition_is_atomic_and_internal() {
        let handler = Ec2Handler::default();
        let (_, vpc) = call(
            &handler,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.22.0.0%2F16",
        )
        .await;
        let vpc = id(&vpc, "vpcId");
        let (_, options) = call(&handler, "111", "us-east-1", "Action=CreateDhcpOptions&DhcpConfiguration.1.Key=domain-name-servers&DhcpConfiguration.1.Value.1=AmazonProvidedDNS").await;
        let set = id(&options, "dhcpOptionsId");
        let associate = format!("Action=AssociateDhcpOptions&VpcId={vpc}&DhcpOptionsId={set}");
        let clear = format!("Action=AssociateDhcpOptions&VpcId={vpc}&DhcpOptionsId=default");
        let condition = axum::http::header::IF_MATCH;
        let internal = "x-locallycloud-verified-internal-scope";
        let mut external = request("111", "us-east-1", &associate);
        external
            .headers
            .insert(condition.clone(), "dopt-00000000".parse().unwrap());
        assert_eq!(handler.handle(external).await.status(), 200);

        let mut stale = request("111", "us-east-1", &clear);
        stale.headers.insert(internal, "1".parse().unwrap());
        stale
            .headers
            .insert(condition.clone(), "default".parse().unwrap());
        assert_eq!(handler.handle(stale).await.status(), 412);
        let describe = format!("Action=DescribeVpcs&VpcId.1={vpc}");
        let (_, body) = call(&handler, "111", "us-east-1", &describe).await;
        assert_eq!(id(&body, "dhcpOptionsId"), set);

        let mut confirmed = request("111", "us-east-1", &clear);
        confirmed.headers.insert(internal, "1".parse().unwrap());
        confirmed.headers.insert(condition, set.parse().unwrap());
        assert_eq!(handler.handle(confirmed).await.status(), 200);
        let (_, body) = call(&handler, "111", "us-east-1", &describe).await;
        assert!(!body.contains("dhcpOptionsId"));
    }
}
