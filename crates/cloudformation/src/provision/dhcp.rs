//! CloudFormation lifecycle for EC2 DHCP options and VPC associations.
use super::ec2::{ec2_id, ec2_tag, ec2_tag_fields};
use super::*;

pub(crate) const OPTIONS: &str = "AWS::EC2::DHCPOptions";
pub(crate) const ASSOCIATION: &str = "AWS::EC2::VPCDHCPOptionsAssociation";
const NO_OPTIONS: &str = "default";
const OPTIONS_PROPERTIES: &[&str] = &[
    "DomainName",
    "DomainNameServers",
    "Ipv6AddressPreferredLeaseTime",
    "NetbiosNameServers",
    "NetbiosNodeType",
    "NtpServers",
    "Tags",
];
const ASSOCIATION_PROPERTIES: &[&str] = &["VpcId", "DhcpOptionsId"];

pub(super) fn validate_property_names(
    logical: &str,
    kind: &str,
    props: &Value,
) -> Result<(), CfnError> {
    let fields = if kind == OPTIONS {
        OPTIONS_PROPERTIES
    } else {
        ASSOCIATION_PROPERTIES
    };
    ensure_known_properties(logical, kind, props, fields)
}

fn option_fields(logical: &str, props: &Value) -> Result<Vec<(String, String)>, CfnError> {
    validate_property_names(logical, OPTIONS, props)?;
    let mut fields = ec2_tag_fields(logical, props, "dhcp-options")?;
    let mut configurations = Vec::new();
    let mut has_servers = false;
    for (property, key) in [
        ("DomainNameServers", "domain-name-servers"),
        ("NetbiosNameServers", "netbios-name-servers"),
        ("NtpServers", "ntp-servers"),
    ] {
        if let Some(values) = props.get(property) {
            let values = values
                .as_array()
                .filter(|values| !values.is_empty())
                .and_then(|values| {
                    values
                        .iter()
                        .map(Value::as_str)
                        .map(|value| value.filter(|value| !value.is_empty()))
                        .collect::<Option<Vec<_>>>()
                })
                .ok_or_else(|| invalid_property(logical, property))?;
            configurations.push((
                key,
                values.into_iter().map(str::to_owned).collect::<Vec<_>>(),
            ));
            has_servers = true;
        }
    }
    if !has_servers {
        return Err(CfnError::Validation(format!(
            "{OPTIONS} {logical} requires DomainNameServers, NetbiosNameServers, or NtpServers"
        )));
    }
    if let Some(value) = props.get("DomainName") {
        let value = value
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid_property(logical, "DomainName"))?;
        configurations.push(("domain-name", vec![value.into()]));
    }
    for (property, key) in [
        ("NetbiosNodeType", "netbios-node-type"),
        (
            "Ipv6AddressPreferredLeaseTime",
            "ipv6-address-preferred-lease-time",
        ),
    ] {
        if let Some(value) = props.get(property) {
            let value = value
                .as_u64()
                .ok_or_else(|| invalid_property(logical, property))?;
            configurations.push((key, vec![value.to_string()]));
        }
    }
    for (index, (key, values)) in configurations.into_iter().enumerate() {
        let prefix = format!("DhcpConfiguration.{}", index + 1);
        fields.push((format!("{prefix}.Key"), key.into()));
        for (index, value) in values.into_iter().enumerate() {
            fields.push((format!("{prefix}.Value.{}", index + 1), value));
        }
    }
    Ok(fields)
}

fn invalid_property(logical: &str, property: &str) -> CfnError {
    CfnError::Validation(format!("{OPTIONS} {logical} has invalid {property}"))
}

struct Association {
    vpc: String,
    options: String,
}

impl Association {
    fn parse(logical: &str, props: &Value) -> Result<Self, CfnError> {
        validate_property_names(logical, ASSOCIATION, props)?;
        Ok(Self {
            vpc: required_property(props, "VpcId", logical)?,
            options: required_property(props, "DhcpOptionsId", logical)?,
        })
    }

    fn resolution(&self) -> ResolvedResource {
        ResolvedResource {
            ref_value: format!("{}|{}", self.options, self.vpc),
            attributes: BTreeMap::new(),
        }
    }
}

enum AssociationWrite {
    Applied,
    Outdated,
    MissingVpc,
}

impl Provisioner {
    pub(super) async fn create_dhcp_options(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let fields = option_fields(logical, props)?;
        let args: Vec<_> = fields
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        let xml = self.call_ec2("CreateDhcpOptions", &args, logical).await?;
        let id = ec2_id(&xml, "dhcpOptionsId", "dopt-", logical)?;
        Ok(ResolvedResource {
            ref_value: id.clone(),
            attributes: [("DhcpOptionsId".into(), id)].into(),
        })
    }

    pub(super) async fn update_dhcp_tags(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ec2_tag_fields(logical, props, "dhcp-options")?;
        let previous = parse_cfn_tags(logical, OPTIONS, previous)?;
        let desired = parse_cfn_tags(logical, OPTIONS, props)?;
        let removed: Vec<_> = previous
            .iter()
            .filter(|(key, _)| !desired.contains_key(*key))
            .collect();
        let written: Vec<_> = desired
            .iter()
            .filter(|(key, value)| previous.get(*key) != Some(*value))
            .collect();
        if !removed.is_empty() {
            self.write_dhcp_tags(logical, &current.ref_value, "DeleteTags", &removed)
                .await?;
        }
        if !written.is_empty() {
            if let Err(error) = self
                .write_dhcp_tags(logical, &current.ref_value, "CreateTags", &written)
                .await
            {
                return Err(
                    match self
                        .write_dhcp_tags(logical, &current.ref_value, "CreateTags", &removed)
                        .await
                    {
                        Err(cleanup) => with_cleanup_failure(error, cleanup),
                        Ok(()) => error,
                    },
                );
            }
        }
        Ok(current.clone())
    }

    async fn write_dhcp_tags(
        &self,
        logical: &str,
        id: &str,
        action: &str,
        tags: &[(&String, &String)],
    ) -> Result<(), CfnError> {
        if tags.is_empty() {
            return Ok(());
        }
        let mut fields = vec![("ResourceId.1".to_owned(), id)];
        for (index, (key, value)) in tags.iter().enumerate() {
            fields.push((format!("Tag.{}.Key", index + 1), key.as_str()));
            fields.push((format!("Tag.{}.Value", index + 1), value.as_str()));
        }
        let args: Vec<_> = fields
            .iter()
            .map(|(key, value)| (key.as_str(), *value))
            .collect();
        self.call_ec2(action, &args, logical).await?;
        Ok(())
    }

    pub(super) async fn delete_dhcp_options(&self, id: &str) -> Result<(), CfnError> {
        let (status, response) = self
            .ec2_query("DeleteDhcpOptions", &[("DhcpOptionsId", id)], form_host())
            .await?;
        if (200..300).contains(&status)
            || (status == 400
                && ec2_response_code(&response) == Some("InvalidDhcpOptionID.NotFound"))
        {
            return Ok(());
        }
        Err(ec2_dhcp_error("DeleteDhcpOptions", id, status, &response))
    }

    pub(super) async fn create_dhcp_association(
        &self,
        logical: &str,
        props: &Value,
        previous: Option<&Value>,
    ) -> Result<ResolvedResource, CfnError> {
        let desired = Association::parse(logical, props)?;
        let previous = previous
            .map(|props| Association::parse(logical, props))
            .transpose()?;
        let expected = previous
            .as_ref()
            .filter(|prior| prior.vpc == desired.vpc)
            .map(|prior| prior.options.as_str());
        self.set_dhcp_association(logical, &desired, expected)
            .await?;
        Ok(desired.resolution())
    }

    pub(crate) async fn restore_dhcp_association(
        &self,
        logical: &str,
        previous: &Value,
        applied: &Value,
    ) -> Result<(), CfnError> {
        let desired = Association::parse(logical, previous)?;
        let applied = Association::parse(logical, applied)?;
        self.set_dhcp_association(logical, &desired, Some(&applied.options))
            .await
    }

    async fn set_dhcp_association(
        &self,
        logical: &str,
        desired: &Association,
        expected: Option<&str>,
    ) -> Result<(), CfnError> {
        match self
            .write_dhcp_association(logical, &desired.vpc, &desired.options, expected)
            .await?
        {
            AssociationWrite::Applied => Ok(()),
            AssociationWrite::Outdated => Err(CfnError::ResourceFailed(format!(
                "DHCP association for {logical} changed outside the stack"
            ))),
            AssociationWrite::MissingVpc => Err(CfnError::ResourceFailed(format!(
                "EC2 AssociateDhcpOptions for {logical} failed: InvalidVpcID.NotFound"
            ))),
        }
    }

    pub(super) async fn delete_dhcp_association(&self, props: &Value) -> Result<(), CfnError> {
        let association = Association::parse(ASSOCIATION, props)?;
        self.write_dhcp_association(
            ASSOCIATION,
            &association.vpc,
            NO_OPTIONS,
            Some(&association.options),
        )
        .await?;
        Ok(())
    }

    async fn write_dhcp_association(
        &self,
        logical: &str,
        vpc: &str,
        options: &str,
        expected: Option<&str>,
    ) -> Result<AssociationWrite, CfnError> {
        let mut headers = form_host();
        if let Some(expected) = expected {
            headers.insert(
                http::header::IF_MATCH,
                HeaderValue::from_str(expected).map_err(|_| CfnError::Internal)?,
            );
        }
        let (status, response) = self
            .ec2_query(
                "AssociateDhcpOptions",
                &[("VpcId", vpc), ("DhcpOptionsId", options)],
                headers,
            )
            .await?;
        match (status, ec2_response_code(&response)) {
            (200..=299, _) => Ok(AssociationWrite::Applied),
            (412, Some("PreconditionFailed")) => Ok(AssociationWrite::Outdated),
            (400, Some("InvalidVpcID.NotFound")) => Ok(AssociationWrite::MissingVpc),
            _ => Err(ec2_dhcp_error(
                "AssociateDhcpOptions",
                logical,
                status,
                &response,
            )),
        }
    }
}

fn ec2_response_code(body: &[u8]) -> Option<&str> {
    ec2_tag(std::str::from_utf8(body).ok()?, "Code")
}

fn ec2_dhcp_error(action: &str, logical: &str, status: u16, body: &[u8]) -> CfnError {
    let code = ec2_response_code(body).unwrap_or("UnknownError");
    CfnError::ResourceFailed(format!(
        "EC2 {action} for {logical} failed ({status}): {code}"
    ))
}
