use super::{first_available_private_ip, Ec2Error, Ec2Handler, Input, RouteTarget};

pub(super) const PREFIX_LIST_ID: &str = "pl-00000003";
const PREFIX_LIST_NAME: &str = "com.amazonaws.global.cloudfront.origin-facing";
pub(super) const PREFIX_LIST_WEIGHT: usize = 55;

impl Ec2Handler {
    pub(super) fn describe_managed_prefix_lists(&self, input: &Input) -> Result<String, Ec2Error> {
        input.allow_describe(
            "PrefixListId",
            &[
                "prefix-list-id",
                "prefix-list-name",
                "owner-id",
                "address-family",
            ],
        )?;
        let ids = input.indexed("PrefixListId")?;
        let filters = input.filters()?;
        let selected = (ids.is_empty() || ids.iter().any(|id| id == PREFIX_LIST_ID))
            && filters.iter().all(|(key, values)| {
                let actual = match key.as_str() {
                    "prefix-list-id" => PREFIX_LIST_ID,
                    "prefix-list-name" => PREFIX_LIST_NAME,
                    "owner-id" => "AWS",
                    "address-family" => "IPv4",
                    _ => return false,
                };
                values.iter().any(|value| value == actual)
            });
        let item = if selected {
            format!("<item><prefixListId>{PREFIX_LIST_ID}</prefixListId><prefixListName>{PREFIX_LIST_NAME}</prefixListName><addressFamily>IPv4</addressFamily><ownerId>AWS</ownerId><state>create-complete</state><maxEntries>{PREFIX_LIST_WEIGHT}</maxEntries><version>1</version></item>")
        } else {
            String::new()
        };
        Ok(format!("<prefixListSet>{item}</prefixListSet>"))
    }

    /// Check the IPv4 VPC prerequisites using the ALB's owned subnet selection.
    pub fn cloudfront_origin_network_available(
        &self,
        account: &str,
        region: &str,
        vpc_id: &str,
        subnets: &[(String, String)],
    ) -> bool {
        let Ok(scopes) = self.scopes.lock() else {
            return false;
        };
        let Some(scope) = scopes.get(&(account.into(), region.into())) else {
            return false;
        };
        scope
            .vpcs
            .get(vpc_id)
            .is_some_and(|vpc| vpc.owner == account)
            && scope
                .internet_gateways
                .values()
                .any(|gateway| gateway.vpc_id.as_deref() == Some(vpc_id))
            && subnets.iter().any(|(id, _)| {
                scope.subnets.get(id).is_some_and(|subnet| {
                    subnet.vpc_id == vpc_id
                        && subnet.owner == account
                        && scope
                            .route_table_for_subnet(vpc_id, id)
                            .is_some_and(|table| {
                                !table
                                    .routes
                                    .values()
                                    .any(|target| matches!(target, RouteTarget::InternetGateway(_)))
                            })
                        && first_available_private_ip(subnet.cidr, scope.occupied_private_ips(id))
                            .is_some()
                })
            })
    }
}
