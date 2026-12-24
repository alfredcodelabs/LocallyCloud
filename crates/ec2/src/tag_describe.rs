//! EC2 tag descriptions for resources with native tag storage.
use super::security_group_tags::xml_text;
use super::*;
use std::collections::BTreeSet;

const FILTER_NAMES: &[&str] = &["resource-id", "resource-type", "key", "value", "tag-key"];

enum TagFilter<'a> {
    ResourceId,
    ResourceType,
    Key,
    Value,
    KeyValue(&'a str),
}

impl<'a> TagFilter<'a> {
    fn parse(name: &'a str) -> Result<Self, Ec2Error> {
        Ok(match name {
            "resource-id" => Self::ResourceId,
            "resource-type" => Self::ResourceType,
            "key" => Self::Key,
            "value" => Self::Value,
            _ => Self::KeyValue(
                name.strip_prefix("tag:")
                    .ok_or_else(|| Ec2Error::unsupported(&format!("Filter {name}")))?,
            ),
        })
    }

    fn matches(&self, row: &TagRow<'_>, values: &[String]) -> bool {
        let field = match self {
            Self::ResourceId => return values.iter().any(|id| id == row.id),
            Self::ResourceType => row.kind,
            Self::Key => row.key,
            Self::Value => row.value,
            Self::KeyValue(key) if *key == row.key => row.value,
            Self::KeyValue(_) => return false,
        };
        values
            .iter()
            .any(|pattern| images::filter_matches(pattern, field))
    }
}

struct TagRow<'a> {
    id: &'a str,
    kind: &'static str,
    key: &'a str,
    value: &'a str,
}

impl Ec2Handler {
    pub(super) fn describe_tags(
        &self,
        request: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.validate_describe(&[], FILTER_NAMES, &["MaxResults", "NextToken"])?;
        let filters = input.filters()?;
        let filters = filters
            .iter()
            .map(|(name, values)| Ok((TagFilter::parse(name)?, values.as_slice())))
            .collect::<Result<Vec<_>, Ec2Error>>()?;
        let resource_ids: BTreeSet<&str> = filters
            .iter()
            .find_map(|(filter, values)| match filter {
                TagFilter::ResourceId => Some(values.iter().map(String::as_str).collect()),
                _ => None,
            })
            .ok_or_else(|| {
                Ec2Error::unsupported("DescribeTags without an exact resource-id filter")
            })?;
        for (filter, values) in &filters {
            if matches!(filter, TagFilter::ResourceId) && !values.iter().all(|id| is_exact_id(id)) {
                return Err(Ec2Error::unsupported(
                    "DescribeTags requires exact resource-id values",
                ));
            }
        }

        let limit = input
            .one("MaxResults")?
            .map_or(Ok(QueryPage::MAX_RESULTS), |value| {
                value
                    .parse::<usize>()
                    .ok()
                    .filter(|value| {
                        (QueryPage::MIN_RESULTS..=QueryPage::MAX_RESULTS).contains(value)
                    })
                    .ok_or_else(|| {
                        Ec2Error::new(
                            "InvalidParameterValue",
                            format!(
                                "MaxResults must be between {} and {}",
                                QueryPage::MIN_RESULTS,
                                QueryPage::MAX_RESULTS
                            ),
                        )
                    })
            })?;
        let cursor_prefix = format!("tags:{}:{}:", request.account_id, request.region);
        let after = input
            .one("NextToken")?
            .map(|token| {
                token
                    .strip_prefix(&cursor_prefix)
                    .and_then(|suffix| suffix.split_once(':'))
                    .filter(|(id, key)| {
                        resource_ids.contains(id) && !key.is_empty() && xml_text(key)
                    })
                    .ok_or_else(|| Ec2Error::new("InvalidNextToken", "Invalid pagination token"))
            })
            .transpose()?;
        let scopes = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let owned = scopes.get(&(request.account_id.clone(), request.region.clone()));
        let mut items = String::new();
        let mut count = 0;
        let mut last = None;
        let mut next_token = String::new();
        'resources: for id in resource_ids {
            let Some((kind, tags)) = self.tagged_resource(&scopes, owned, request, id) else {
                continue;
            };
            for (key, value) in tags {
                let row = TagRow {
                    id,
                    kind,
                    key,
                    value,
                };
                let position = (id, key.as_str());
                if after.is_some_and(|after| position <= after)
                    || !filters
                        .iter()
                        .all(|(filter, values)| filter.matches(&row, values))
                {
                    continue;
                }
                if let Some((last_id, last_key)) = last.filter(|_| count == limit) {
                    next_token = format!(
                        "<nextToken>{}</nextToken>",
                        escape(&format!("{cursor_prefix}{last_id}:{last_key}"))
                            .replace('\r', "&#13;")
                    );
                    break 'resources;
                }
                items.push_str(&format!(
                    "<item><resourceId>{}</resourceId><resourceType>{kind}</resourceType><key>{}</key><value>{}</value></item>",
                    escape(id), escape(key), escape(value),
                ));
                count += 1;
                last = Some(position);
            }
        }
        Ok(format!("<tagSet>{items}</tagSet>{next_token}"))
    }

    fn tagged_resource<'a>(
        &self,
        scopes: &'a HashMap<(String, String), ScopeState>,
        owned: Option<&'a ScopeState>,
        request: &ServiceRequest,
        id: &str,
    ) -> Option<(&'static str, &'a BTreeMap<String, String>)> {
        let (prefix, _) = id.split_once('-')?;
        let resource_kind = match prefix {
            "i" => ResourceKind::Instance,
            "vpc" => ResourceKind::Vpc,
            "subnet" => ResourceKind::Subnet,
            "sg" => ResourceKind::SecurityGroup,
            dhcp::PREFIX => return Some((dhcp::RECORD, &owned?.dhcp_options.get(id)?.tags)),
            endpoints::ID_PREFIX => {
                return Some((endpoints::ARN_KIND, &owned?.vpc_endpoints.get(id)?.tags));
            }
            _ => return None,
        };
        let scope = scopes.get(&self.owned_resource_key(
            scopes,
            &request.account_id,
            &request.region,
            resource_kind,
            id,
        )?)?;
        match resource_kind {
            ResourceKind::Instance => Some(("instance", &scope.instances.get(id)?.tags)),
            ResourceKind::Vpc => Some(("vpc", &scope.vpcs.get(id)?.tags)),
            ResourceKind::Subnet => Some(("subnet", &scope.subnets.get(id)?.tags)),
            ResourceKind::SecurityGroup => {
                Some(("security-group", &scope.security_groups.get(id)?.tags))
            }
            ResourceKind::NetworkInterface => None,
        }
    }
}

fn is_exact_id(id: &str) -> bool {
    id.split_once('-').is_some_and(|(prefix, suffix)| {
        !prefix.is_empty()
            && prefix.bytes().all(|byte| byte.is_ascii_lowercase())
            && matches!(suffix.len(), 8 | 17)
            && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{call, id, instance_network, mock_runtime};

    #[tokio::test]
    async fn instance_tag_reads_match_terraform_and_hide_foreign_tags() {
        let handler = Ec2Handler::with_instance_runtime(mock_runtime(false).await);
        let (_, subnet, _) = instance_network(&handler).await;
        let launch = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}&TagSpecification.1.ResourceType=instance&TagSpecification.1.Tag.1.Key=Name&TagSpecification.1.Tag.1.Value=Web%26API");
        let (status, body) = call(&handler, "111", "us-east-1", &launch).await;
        assert_eq!(status, 200, "{body}");
        let instance_id = id(&body, "instanceId");
        let by_id =
            format!("Action=DescribeTags&Filter.1.Name=resource-id&Filter.1.Value.1={instance_id}");
        let terraform =
            format!("{by_id}&Filter.2.Name=key&Filter.2.Value.1=aws%3Aec2launchtemplate%3Aid");
        let (status, body) = call(&handler, "111", "us-east-1", &terraform).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<tagSet></tagSet>"));
        let by_name = format!("{by_id}&Filter.2.Name=tag%3AName&Filter.2.Value.1=Web*");
        let (status, body) = call(&handler, "111", "us-east-1", &by_name).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(
            "<resourceType>instance</resourceType><key>Name</key><value>Web&amp;API</value>"
        ));
        for (account, region) in [("222", "us-east-1"), ("111", "us-west-2")] {
            let (status, foreign) = call(&handler, account, region, &by_id).await;
            assert_eq!(status, 200, "{foreign}");
            assert!(foreign.contains("<tagSet></tagSet>"));
        }
    }

    #[tokio::test]
    async fn lists_native_tag_pages_with_a_scoped_cursor() {
        let handler = Ec2Handler::default();
        let mut create = String::from(
            "Action=CreateVpc&CidrBlock=10.82.0.0%2F16&TagSpecification.1.ResourceType=vpc",
        );
        for index in 1..=6 {
            create.push_str(&format!("&TagSpecification.1.Tag.{index}.Key=tag:{index}&TagSpecification.1.Tag.{index}.Value=value{index}"));
        }
        let (status, body) = call(&handler, "111", "us-east-1", &create).await;
        assert_eq!(status, 200, "{body}");
        let vpc_id = id(&body, "vpcId");
        let request = format!(
            "Action=DescribeTags&Filter.1.Name=resource-id&Filter.1.Value.1={vpc_id}&MaxResults=5"
        );
        let (status, first) = call(&handler, "111", "us-east-1", &request).await;
        assert_eq!(status, 200, "{first}");
        assert_eq!(first.matches("<item>").count(), 5);
        let cursor = id(&first, "nextToken");
        let request = format!("{request}&NextToken={cursor}");
        let (status, second) = call(&handler, "111", "us-east-1", &request).await;
        assert_eq!(status, 200, "{second}");
        assert_eq!(second.matches("<item>").count(), 1);
        assert!(second.contains("<key>tag:6</key><value>value6</value>"));
        assert!(!second.contains("<nextToken>"));
        let (status, foreign) = call(&handler, "222", "us-east-1", &request).await;
        assert_eq!(status, 400, "{foreign}");
        assert!(foreign.contains("<Code>InvalidNextToken</Code>"));
        let (_, unscoped) = call(&handler, "111", "us-east-1", "Action=DescribeTags").await;
        assert!(unscoped.contains("<Code>UnsupportedOperation</Code>"));
    }
}
