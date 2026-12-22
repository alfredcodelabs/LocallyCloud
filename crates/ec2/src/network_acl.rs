//! Read the immutable default ACL that belongs to each native IPv4 VPC.
use super::*;

pub(super) const ID_PREFIX: &str = "acl-";
const ASSOCIATION_PREFIX: &str = "aclassoc-";
const DEFAULT_RULES: [(u16, &str); 2] = [(100, "allow"), (32_767, "deny")];
const ALL_PROTOCOLS: &str = "-1";
const ALL_IPV4: &str = "0.0.0.0/0";
const ID_PARAMETER: &str = "NetworkAclId";

#[derive(Clone, Copy)]
enum Filter {
    AssociationId,
    AssociationAclId,
    AssociationSubnetId,
    Default,
    Id,
    Owner,
    Vpc,
}

const FILTERS: [(&str, Filter); 7] = [
    ("association.association-id", Filter::AssociationId),
    ("association.network-acl-id", Filter::AssociationAclId),
    ("association.subnet-id", Filter::AssociationSubnetId),
    ("default", Filter::Default),
    ("network-acl-id", Filter::Id),
    ("owner-id", Filter::Owner),
    ("vpc-id", Filter::Vpc),
];

impl Ec2Handler {
    pub(super) fn describe_network_acls(
        &self,
        key: (String, String),
        request: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow_describe_with_members(
            ID_PARAMETER,
            &FILTERS.map(|(name, _)| name),
            &["MaxResults", "NextToken"],
        )?;
        let ids = input.indexed(ID_PARAMETER)?;
        let vpc_ids = ids
            .iter()
            .map(|id| {
                ec2_id_suffix(id, ID_PREFIX)
                    .map(|suffix| (format!("vpc-{suffix}"), id))
                    .ok_or_else(|| {
                        Ec2Error::new(
                            "InvalidNetworkAclId.Malformed",
                            "The network ACL ID is malformed",
                        )
                    })
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let page = QueryPage::parse(
            request,
            input,
            !ids.is_empty(),
            QueryPageResource::NetworkAcls,
        )?;
        let filters = input.filters()?;
        let filters = filters
            .iter()
            .map(|(name, values)| {
                let filter = FILTERS
                    .iter()
                    .find_map(|(key, filter)| (*key == name.as_str()).then_some(*filter))
                    .ok_or_else(|| Ec2Error::unsupported(&format!("Filter {name}")))?;
                Ok((filter, values.as_slice()))
            })
            .collect::<Result<Vec<_>, Ec2Error>>()?;
        let scopes = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let scope = scopes.get(&key);
        for (vpc_id, id) in &vpc_ids {
            if scope.is_none_or(|scope| !scope.vpcs.contains_key(vpc_id)) {
                return Err(Ec2Error::new(
                    "InvalidNetworkAclID.NotFound",
                    format!("The network ACL '{id}' does not exist"),
                ));
            }
        }
        let Some(scope) = scope else {
            return Ok("<networkAclSet/>".into());
        };
        let mut subnets_by_vpc = HashMap::<&str, Vec<&str>>::new();
        for subnet in scope.subnets.values() {
            if !vpc_ids.is_empty() && !vpc_ids.contains_key(&subnet.vpc_id) {
                continue;
            }
            subnets_by_vpc
                .entry(&subnet.vpc_id)
                .or_default()
                .push(&subnet.id);
        }

        let mut results = scope.vpcs.values().filter_map(|vpc| {
            // Both IDs preserve their persisted parent suffix. Old VPCs and subnets
            // acquire the same ACL and association after every restart.
            let acl_id = format!("{ID_PREFIX}{}", vpc.id.strip_prefix("vpc-")?);
            let subnets = subnets_by_vpc
                .get(vpc.id.as_str())
                .map_or(&[][..], Vec::as_slice);
            (page.after.is_none_or(|after| acl_id.as_str() > after)
                && (vpc_ids.is_empty() || vpc_ids.contains_key(&vpc.id))
                && filters
                    .iter()
                    .all(|(filter, values)| filter.matches(&acl_id, vpc, subnets, values)))
            .then_some((acl_id, vpc, subnets))
        });

        let mut body = String::new();
        let mut last_id = None;
        for (acl_id, vpc, subnets) in results.by_ref().take(page.limit) {
            body.push_str(&acl_xml(&acl_id, vpc, subnets));
            last_id = Some(acl_id);
        }
        let next = match (last_id, results.next()) {
            (Some(id), Some(_)) => format!("<nextToken>{}{id}</nextToken>", escape(&page.prefix)),
            _ => String::new(),
        };
        Ok(format!("<networkAclSet>{body}</networkAclSet>{next}"))
    }
}

impl Filter {
    fn matches(self, id: &str, vpc: &Vpc, subnets: &[&str], values: &[String]) -> bool {
        let matches = |field: &str| {
            values
                .iter()
                .any(|value| images::filter_matches(value, field))
        };
        match self {
            Self::AssociationId => subnets
                .iter()
                .filter_map(|subnet| association_id(subnet))
                .any(|association| matches(&association)),
            Self::AssociationAclId => !subnets.is_empty() && matches(id),
            Self::AssociationSubnetId => subnets.iter().any(|subnet| matches(subnet)),
            Self::Default => matches("true"),
            Self::Id => matches(id),
            Self::Owner => matches(&vpc.owner),
            Self::Vpc => matches(&vpc.id),
        }
    }
}

fn association_id(subnet: &str) -> Option<String> {
    subnet
        .strip_prefix("subnet-")
        .map(|suffix| format!("{ASSOCIATION_PREFIX}{suffix}"))
}

fn acl_xml(id: &str, vpc: &Vpc, subnets: &[&str]) -> String {
    let id = escape(id);
    let mut association_set = String::new();
    for subnet in subnets {
        if let Some(association) = association_id(subnet) {
            association_set.push_str(&format!(
                "<item><networkAclAssociationId>{}</networkAclAssociationId><networkAclId>{id}</networkAclId><subnetId>{}</subnetId></item>",
                escape(&association),
                escape(subnet),
            ));
        }
    }
    let mut entry_set = String::new();
    for egress in [true, false] {
        for (number, action) in DEFAULT_RULES {
            entry_set.push_str(&format!(
                "<item><ruleNumber>{number}</ruleNumber><protocol>{ALL_PROTOCOLS}</protocol><ruleAction>{action}</ruleAction><egress>{egress}</egress><cidrBlock>{ALL_IPV4}</cidrBlock></item>"
            ));
        }
    }
    format!(
        "<item><networkAclId>{id}</networkAclId><vpcId>{}</vpcId><ownerId>{}</ownerId><default>true</default><entrySet>{entry_set}</entrySet><associationSet>{association_set}</associationSet><tagSet/></item>",
        escape(&vpc.id),
        escape(&vpc.owner),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::durability_tests::TestDb;
    use crate::tests::{call, id};

    async fn request(handler: &Ec2Handler, form: &str) -> String {
        let (status, body) = call(handler, "111", "us-east-1", form).await;
        assert_eq!(status, 200, "{body}");
        body
    }

    #[tokio::test]
    async fn default_acl_follows_owned_durable_vpc_and_subnet_lifecycle() {
        let db = TestDb::new();
        let handler = db.handler(7).unwrap();
        let created = request(&handler, "Action=CreateVpc&CidrBlock=10.64.0.0%2F16").await;
        let vpc = id(&created, "vpcId");
        let read = format!(
            "Action=DescribeNetworkAcls&Filter.1.Name=vpc-id&Filter.1.Value.1={vpc}&Filter.2.Name=default&Filter.2.Value.1=true"
        );
        let empty = request(&handler, &read).await;
        let acl = id(&empty, "networkAclId");
        assert!(acl.starts_with("acl-"));
        assert!(empty.contains("<associationSet></associationSet>"));
        assert_eq!(empty.matches("<ruleNumber>100</ruleNumber>").count(), 2);
        assert_eq!(empty.matches("<ruleNumber>32767</ruleNumber>").count(), 2);

        let created = request(
            &handler,
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.64.1.0%2F24&AvailabilityZone=us-east-1a"),
        )
        .await;
        let subnet = id(&created, "subnetId");
        let association_filter = format!(
            "Action=DescribeNetworkAcls&Filter.1.Name=association.subnet-id&Filter.1.Value.1={subnet}"
        );
        let associated = request(&handler, &association_filter).await;
        assert_eq!(id(&associated, "networkAclId"), acl);
        let association = id(&associated, "networkAclAssociationId");
        assert!(association.starts_with("aclassoc-"));
        drop(handler);

        let restored = db.handler(7).unwrap();
        let by_id = format!("Action=DescribeNetworkAcls&NetworkAclId.1={acl}");
        let associated = request(&restored, &by_id).await;
        assert_eq!(id(&associated, "networkAclAssociationId"), association);
        for (account, region) in [("222", "us-east-1"), ("111", "us-west-2")] {
            let (status, body) = call(&restored, account, region, &by_id).await;
            assert_eq!(status, 400, "{body}");
            assert!(body.contains("<Code>InvalidNetworkAclID.NotFound</Code>"));
            let (status, body) = call(&restored, account, region, &read).await;
            assert_eq!(status, 200, "{body}");
            assert!(!body.contains(&acl), "{body}");
        }

        request(&restored, &format!("Action=DeleteSubnet&SubnetId={subnet}")).await;
        let current = request(&restored, &by_id).await;
        assert!(!current.contains(&association));
        request(&restored, &format!("Action=DeleteVpc&VpcId={vpc}")).await;
        let (status, body) = call(&restored, "111", "us-east-1", &by_id).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("<Code>InvalidNetworkAclID.NotFound</Code>"));
    }

    #[tokio::test]
    async fn default_acl_page_uses_scoped_cursor() {
        let handler = Ec2Handler::default();
        for index in 0..6 {
            request(
                &handler,
                &format!("Action=CreateVpc&CidrBlock=10.{index}.0.0%2F16"),
            )
            .await;
        }
        let first = request(&handler, "Action=DescribeNetworkAcls&MaxResults=5").await;
        assert_eq!(first.matches("<networkAclId>").count(), 5);
        let token = id(&first, "nextToken");
        let next = format!("Action=DescribeNetworkAcls&MaxResults=5&NextToken={token}");
        let second = request(&handler, &next).await;
        assert_eq!(second.matches("<networkAclId>").count(), 1);
        assert!(!first.contains(&id(&second, "networkAclId")));
        assert!(!second.contains("<nextToken>"));
        let (status, body) = call(&handler, "222", "us-east-1", &next).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("<Code>InvalidNextToken</Code>"));
    }

    #[tokio::test]
    async fn malformed_id_returns_valid_query_xml() {
        let handler = Ec2Handler::default();
        let (status, body) = call(
            &handler,
            "111",
            "us-east-1",
            "Action=DescribeNetworkAcls&NetworkAclId.1=acl-bad%00",
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("<Code>InvalidNetworkAclId.Malformed</Code>"));
        assert!(!body.contains('\0'));
    }
}
