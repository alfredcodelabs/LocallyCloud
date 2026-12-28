use super::*;
use std::collections::BTreeSet;

const RULE_ID: &str = "SecurityGroupRuleId";

pub(super) fn default_ingress(group_id: &str) -> Vec<IngressRule> {
    vec![IngressRule {
        id: resource_id("sgr"),
        peer_owner: None,
        protocol: "-1".into(),
        description: None,
        from_port: None,
        to_port: None,
        peer: RulePeer::Group(group_id.into()),
    }]
}

pub(super) fn default_egress() -> Vec<IngressRule> {
    vec![IngressRule {
        id: resource_id("sgr"),
        peer_owner: None,
        protocol: "-1".into(),
        description: None,
        from_port: None,
        to_port: None,
        peer: RulePeer::Cidr(
            Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).expect("valid IPv4 default route"),
        ),
    }]
}

impl Ec2Handler {
    pub(super) fn authorize_security_group_egress(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        self.change_security_rule(key, input, true, true)
    }

    pub(super) fn revoke_security_group_egress(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        // Terraform attempts to revoke AWS's default IPv6 rule too. VPCs in this
        // emulator have no IPv6 range, so that rule is genuinely absent.
        if input
            .fields
            .contains_key("IpPermissions.1.Ipv6Ranges.1.CidrIpv6")
        {
            input.allow(&[
                "Action",
                "Version",
                "DryRun",
                "GroupId",
                "IpPermissions.1.IpProtocol",
                "IpPermissions.1.FromPort",
                "IpPermissions.1.ToPort",
                "IpPermissions.1.Ipv6Ranges.1.CidrIpv6",
            ])?;
            input.dry_run()?;
            let id = input.required("GroupId")?;
            if input.required("IpPermissions.1.IpProtocol")? != "-1"
                || input.required("IpPermissions.1.FromPort")? != "0"
                || input.required("IpPermissions.1.ToPort")? != "0"
                || input.required("IpPermissions.1.Ipv6Ranges.1.CidrIpv6")? != "::/0"
            {
                return Err(Ec2Error::unsupported("IPv6 egress rule"));
            }
            let state = self.scopes.lock().unwrap();
            if !state
                .get(&key)
                .is_some_and(|scope| scope.security_groups.contains_key(id))
            {
                return Err(Ec2Error::new(
                    "InvalidGroup.NotFound",
                    format!("The security group '{id}' does not exist"),
                ));
            }
            return Err(Ec2Error::new(
                "InvalidPermission.NotFound",
                "The specified IPv6 rule does not exist",
            ));
        }
        self.change_security_rule(key, input, true, false)
    }
}

impl Ec2Handler {
    pub(super) fn change_security_rule(
        &self,
        key: (String, String),
        input: &Input,
        egress: bool,
        authorize: bool,
    ) -> Result<String, Ec2Error> {
        input.dry_run()?;
        let id = input.required("GroupId")?;
        if !authorize
            && input
                .fields
                .keys()
                .any(|key| key.starts_with("SecurityGroupRuleId."))
        {
            return self.revoke_security_rules_by_id(key, input, id, egress);
        }
        let permissions = input.ingress_rules()?;
        let mut state = self.scopes.lock().unwrap();
        let scope = state.get_mut(&key).ok_or_else(|| {
            Ec2Error::new("InvalidGroup.NotFound", "The security group does not exist")
        })?;
        let mut group = scope.security_groups.get(id).cloned().ok_or_else(|| {
            Ec2Error::new("InvalidGroup.NotFound", "The security group does not exist")
        })?;
        let mut items = String::new();
        for (mut rule, owner) in permissions {
            if egress && matches!(rule.peer, RulePeer::CloudFrontOrigin) {
                return Err(Ec2Error::unsupported("CloudFront origin-facing egress"));
            }
            if let RulePeer::Group(peer_id) = &rule.peer {
                let referenced = scope.security_groups.get(peer_id).ok_or_else(|| {
                    Ec2Error::new(
                        "InvalidGroup.NotFound",
                        "The referenced security group does not exist",
                    )
                })?;
                if referenced.vpc_id != group.vpc_id
                    || owner
                        .as_ref()
                        .is_some_and(|owner| owner != &referenced.owner)
                {
                    return Err(Ec2Error::new(
                        "InvalidGroup.NotFound",
                        "The referenced security group is not in this VPC and account",
                    ));
                }
                rule.peer_owner =
                    (referenced.owner != group.owner).then(|| referenced.owner.clone());
            }
            let rules = if egress {
                &mut group.egress
            } else {
                &mut group.ingress
            };
            let position = rules.iter().position(|existing| {
                existing.protocol == rule.protocol
                    && existing.from_port == rule.from_port
                    && existing.to_port == rule.to_port
                    && existing.peer == rule.peer
            });
            match (authorize, position) {
                (true, Some(_)) => {
                    return Err(Ec2Error::new(
                        "InvalidPermission.Duplicate",
                        "The specified rule already exists",
                    ))
                }
                (false, None) => {
                    return Err(Ec2Error::new(
                        "InvalidPermission.NotFound",
                        "The specified rule does not exist",
                    ))
                }
                (false, Some(index)) => {
                    rules.remove(index);
                }
                (true, None) => {
                    if rules
                        .iter()
                        .map(|existing| existing.peer.weight())
                        .sum::<usize>()
                        + rule.peer.weight()
                        > MAX_SECURITY_GROUP_RULES
                    {
                        return Err(Ec2Error::new(
                            "RulesPerSecurityGroupLimitExceeded",
                            "Too many security group rules",
                        ));
                    }
                    rule.id = resource_id("sgr");
                    items.push_str(&rule_item(&group.id, &group.owner, &rule, egress));
                    rules.push(rule);
                }
            }
        }
        self.persist(&key, &[Change::put("sg", id, &group)?])?;
        scope.security_groups.insert(id.into(), group);
        if authorize {
            Ok(format!(
                "<return>true</return><securityGroupRuleSet>{items}</securityGroupRuleSet>"
            ))
        } else {
            Ok("<return>true</return>".into())
        }
    }

    fn revoke_security_rules_by_id(
        &self,
        key: (String, String),
        input: &Input,
        group_id: &str,
        egress: bool,
    ) -> Result<String, Ec2Error> {
        input.validate_describe(&[RULE_ID], &[], &["GroupId"])?;
        let ids = rule_ids(input)?;
        let mut state = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let scope = state.get_mut(&key).ok_or_else(group_not_found)?;
        let mut group = scope
            .security_groups
            .get(group_id)
            .cloned()
            .ok_or_else(group_not_found)?;
        let rules = if egress {
            &mut group.egress
        } else {
            &mut group.ingress
        };
        let mut items = String::new();
        for id in ids {
            let position = rules
                .iter()
                .position(|rule| rule.id == id)
                .ok_or_else(|| rule_not_found(&id))?;
            let rule = rules.remove(position);
            items.push_str(&rule_item(group_id, &group.owner, &rule, egress));
        }
        self.persist(&key, &[Change::put("sg", group_id, &group)?])?;
        scope.security_groups.insert(group_id.into(), group);
        Ok(format!("<return>true</return><revokedSecurityGroupRuleSet>{items}</revokedSecurityGroupRuleSet>"))
    }

    pub(super) fn describe_security_group_rules(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.validate_describe(
            &[RULE_ID],
            &["group-id", "security-group-rule-id"],
            &["MaxResults", "NextToken"],
        )?;
        let ids = rule_ids(input)?;
        let page = QueryPage::parse(
            req,
            input,
            !ids.is_empty(),
            QueryPageResource::SecurityGroupRules,
        )?;
        let filters = input.filters()?;
        let scopes = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let groups = scopes
            .get(&(req.account_id.clone(), req.region.clone()))
            .into_iter()
            .flat_map(|scope| scope.security_groups.values());
        let mut matched = BTreeMap::new();
        let mut existing = BTreeSet::new();
        for group in groups {
            for (egress, rule) in group
                .ingress
                .iter()
                .map(|rule| (false, rule))
                .chain(group.egress.iter().map(|rule| (true, rule)))
            {
                if !ids.is_empty() {
                    if !ids.contains(&rule.id) {
                        continue;
                    }
                    existing.insert(rule.id.as_str());
                }
                if page.after.is_some_and(|after| rule.id.as_str() <= after)
                    || !filters.iter().all(|(name, values)| {
                        let actual = if name == "group-id" {
                            &group.id
                        } else {
                            &rule.id
                        };
                        values
                            .iter()
                            .any(|value| images::filter_matches(value, actual))
                    })
                {
                    continue;
                }
                matched.insert(rule.id.as_str(), (group, rule, egress));
            }
        }
        if let Some(id) = ids.iter().find(|id| !existing.contains(id.as_str())) {
            return Err(rule_not_found(id));
        }
        let has_more = matched.len() > page.limit;
        let mut items = String::new();
        let mut last_id = None;
        for (id, (group, rule, egress)) in matched.into_iter().take(page.limit) {
            items.push_str(&rule_item(&group.id, &group.owner, rule, egress));
            last_id = Some(id);
        }
        let next = last_id
            .filter(|_| has_more)
            .map(|id| format!("<nextToken>{}{id}</nextToken>", escape(&page.prefix)))
            .unwrap_or_default();
        Ok(format!(
            "<securityGroupRuleSet>{items}</securityGroupRuleSet>{next}"
        ))
    }
}

fn group_not_found() -> Ec2Error {
    Ec2Error::new("InvalidGroup.NotFound", "The security group does not exist")
}

fn rule_not_found(id: &str) -> Ec2Error {
    Ec2Error::new(
        "InvalidSecurityGroupRuleId.NotFound",
        format!("The security group rule '{id}' does not exist"),
    )
}

fn rule_ids(input: &Input) -> Result<BTreeSet<String>, Ec2Error> {
    let ids = input.indexed(RULE_ID)?;
    if let Some(id) = ids.iter().find(|id| {
        id.strip_prefix("sgr-").is_none_or(|suffix| {
            suffix.len() != 17 || !suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    }) {
        return Err(Ec2Error::new(
            "InvalidSecurityGroupRuleId.Malformed",
            format!("Invalid security group rule ID: {id}"),
        ));
    }
    Ok(ids.into_iter().collect())
}

fn rule_item(group: &str, owner: &str, rule: &IngressRule, egress: bool) -> String {
    let peer = match &rule.peer {
        RulePeer::Cidr(cidr) => format!("<cidrIpv4>{cidr}</cidrIpv4>"),
        RulePeer::CloudFrontOrigin => format!(
            "<prefixListId>{}</prefixListId>",
            super::cloudfront_origin::PREFIX_LIST_ID
        ),
        RulePeer::Group(id) => format!(
            "<referencedGroupInfo><groupId>{}</groupId><userId>{}</userId></referencedGroupInfo>",
            escape(id),
            escape(rule.peer_owner.as_deref().unwrap_or(owner)),
        ),
    };
    let description = rule
        .description
        .as_ref()
        .map(|value| format!("<description>{}</description>", escape(value)))
        .unwrap_or_default();
    format!(
        "<item><groupId>{}</groupId><groupOwnerId>{}</groupOwnerId><securityGroupRuleId>{}</securityGroupRuleId><isEgress>{egress}</isEgress><ipProtocol>{}</ipProtocol>{}{peer}{description}</item>",
        escape(group), escape(owner), escape(&rule.id), escape(&rule.protocol),
        ports_xml(rule.from_port, rule.to_port),
    )
}

pub(super) fn permission_xml(rule: &IngressRule, owner: &str) -> String {
    let description = rule
        .description
        .as_ref()
        .map(|value| format!("<description>{}</description>", escape(value)))
        .unwrap_or_default();
    let peer = match &rule.peer {
        RulePeer::Cidr(cidr) => {
            format!("<groups/><ipRanges><item><cidrIp>{cidr}</cidrIp>{description}</item></ipRanges><prefixListIds/>")
        }
        RulePeer::Group(id) => format!(
            "<groups><item><userId>{}</userId><groupId>{}</groupId>{description}</item></groups><ipRanges/><prefixListIds/>",
            escape(rule.peer_owner.as_deref().unwrap_or(owner)),
            escape(id)
        ),
        RulePeer::CloudFrontOrigin => format!("<groups/><ipRanges/><prefixListIds><item><prefixListId>{}</prefixListId>{description}</item></prefixListIds>", super::cloudfront_origin::PREFIX_LIST_ID),
    };
    format!(
        "<item><ipProtocol>{}</ipProtocol>{}{peer}<ipv6Ranges/></item>",
        escape(&rule.protocol),
        ports_xml(rule.from_port, rule.to_port)
    )
}
