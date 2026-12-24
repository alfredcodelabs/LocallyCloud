//! Query operations for native instance capacity and attributes.
use std::borrow::Cow;

use std::fmt::Write as _;

use super::images::filter_matches;
use super::instance_types;
use super::{
    escape, Change, Ec2Error, Ec2Handler, Input, InstanceState, QueryPage, QueryPageResource,
    ResourceKind, ServiceRequest,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};

const MAX_INSTANCE_TYPES: usize = 100;
const TYPE_FILTERS: &[&str] = &[
    "instance-type",
    "memory-info.size-in-mib",
    "processor-info.supported-architecture",
    "vcpu-info.default-vcpus",
    "burstable-performance-supported",
];
pub(super) const SOURCE_DEST_CHECK: &str = "sourceDestCheck";
const SOURCE_DEST_CHECK_VALUE: &str = "SourceDestCheck.Value";

pub(super) fn describe_types(request: &ServiceRequest, input: &Input) -> Result<String, Ec2Error> {
    input.allow_describe_with_members(
        "InstanceType",
        TYPE_FILTERS,
        &["IncludeUnsupportedInRegion", "MaxResults", "NextToken"],
    )?;
    if !matches!(
        input.one("IncludeUnsupportedInRegion")?,
        None | Some("true" | "false")
    ) {
        return Err(Ec2Error::new(
            "InvalidParameterValue",
            "IncludeUnsupportedInRegion must be true or false",
        ));
    }
    let types = input.indexed("InstanceType")?;
    if types.len() > MAX_INSTANCE_TYPES {
        return Err(Ec2Error::new(
            "InvalidParameterValue",
            format!("At most {MAX_INSTANCE_TYPES} instance types are supported per request"),
        ));
    }
    let catalog = instance_types::catalog();
    if let Some(unknown) = types.iter().find(|kind| !catalog.contains_key(*kind)) {
        return Err(Ec2Error::new(
            "InvalidParameterValue",
            format!("The instance type '{unknown}' is unavailable"),
        ));
    }
    let page = QueryPage::parse(request, input, false, QueryPageResource::InstanceTypes)?;
    let filters = input.filters()?;
    input.dry_run()?;

    let mut body = String::new();
    let mut emitted = 0;
    let mut last = None;
    let mut next = None;
    for (name, shape) in catalog {
        if page.after.is_some_and(|after| name.as_str() <= after)
            || (!types.is_empty() && !types.contains(name))
        {
            continue;
        }
        let memory = shape.capacity.memory_mib.to_string();
        let vcpus = shape.capacity.vcpus.to_string();
        let architecture = shape.capacity.architecture.as_str();
        let burstable = shape.burstable.to_string();
        let fields =
            TYPE_FILTERS
                .iter()
                .zip([name.as_str(), &memory, architecture, &vcpus, &burstable]);
        if !filters.iter().all(|(name, patterns)| {
            fields.clone().any(|(field, value)| {
                *field == name
                    && patterns
                        .iter()
                        .any(|pattern| filter_matches(pattern, value))
            })
        }) {
            continue;
        }
        if emitted == page.limit {
            next = last;
            break;
        }
        let _ = write!(
            body,
            "<item><instanceType>{}</instanceType><vCpuInfo><defaultVCpus>{vcpus}</defaultVCpus></vCpuInfo>\
             <memoryInfo><sizeInMiB>{memory}</sizeInMiB></memoryInfo>\
             <processorInfo><supportedArchitectures><item>{architecture}</item></supportedArchitectures></processorInfo>\
             <burstablePerformanceSupported>{burstable}</burstablePerformanceSupported></item>",
            escape(name),
        );
        emitted += 1;
        last = Some(name);
    }
    if body.is_empty() {
        return Ok("<instanceTypeSet/>".into());
    }
    let token = next.map_or_else(String::new, |last| {
        format!(
            "<nextToken>{}{}</nextToken>",
            escape(&page.prefix),
            escape(last)
        )
    });
    Ok(format!("<instanceTypeSet>{body}</instanceTypeSet>{token}"))
}

impl Ec2Handler {
    pub(super) fn describe_instance_credits(
        &self,
        request: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstanceCreditSpecifications.html
        const MAX_INSTANCE_IDS: usize = 1_000;
        input.allow_describe_with_members(
            "InstanceId",
            &["instance-id"],
            &["MaxResults", "NextToken"],
        )?;
        let ids = input.indexed("InstanceId")?;
        if ids.len() > MAX_INSTANCE_IDS {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                format!("Specify at most {MAX_INSTANCE_IDS} instance IDs"),
            ));
        }
        let filters = input.filters()?;
        let page = QueryPage::parse(
            request,
            input,
            !ids.is_empty(),
            QueryPageResource::InstanceCredits,
        )?;
        let states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let selected = super::shared::selected_locations(
            self.described_resource_locations(request, &states, ResourceKind::Instance),
            &ids,
            "InvalidInstanceID.NotFound",
        )?;
        let mut body = String::new();
        let mut last = None;
        let mut next = String::new();
        let mut emitted = 0;
        for (id, key) in &selected {
            if page.after.is_some_and(|after| id.as_str() <= after)
                || !filters
                    .iter()
                    .all(|(_, values)| values.iter().any(|value| filter_matches(value, id)))
            {
                continue;
            }
            let Some(instance) = states.get(key).and_then(|scope| scope.instances.get(id)) else {
                continue;
            };
            let burstable = instance_types::catalog()
                .get(&instance.spec.instance_type)
                .is_some_and(|shape| shape.burstable);
            let credits = match (burstable, ids.is_empty()) {
                (true, _) => instance_types::UNLIMITED_CPU_CREDITS,
                (false, false) => "standard",
                (false, true) => continue,
            };
            if emitted == page.limit {
                if let Some(last) = last {
                    next = format!(
                        "<nextToken>{}{}</nextToken>",
                        escape(&page.prefix),
                        escape(last)
                    );
                }
                break;
            }
            let _ = write!(
                body,
                "<item><cpuCredits>{credits}</cpuCredits><instanceId>{}</instanceId></item>",
                escape(id)
            );
            emitted += 1;
            last = Some(id.as_str());
        }
        Ok(format!(
            "<instanceCreditSpecificationSet>{body}</instanceCreditSpecificationSet>{next}"
        ))
    }

    pub(super) fn describe_instance_attribute(
        &self,
        request: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&[
            "Action",
            "Version",
            "DryRun",
            "dryRun",
            "Attribute",
            "attribute",
            "InstanceId",
            "instanceId",
        ])?;
        // EC2 clients use both the documented Query spelling and the SDK model's spelling.
        let attr = query_member(input, "Attribute", "attribute")?;
        let id = attribute_instance_id(input)?;
        let states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let (scope, instance) = self
            .owned_resource_key(
                &states,
                &request.account_id,
                &request.region,
                ResourceKind::Instance,
                id,
            )
            .and_then(|key| {
                let scope = states.get(&key)?;
                scope.instances.get(id).map(|instance| (scope, instance))
            })
            .ok_or_else(|| {
                Ec2Error::new("InvalidInstanceID.NotFound", "The instance does not exist")
            })?;
        let value = match attr {
            "disableApiStop" | "disableApiTermination" => Some(Cow::Borrowed("false")),
            // A natural exit of the OCI instance transitions it to Terminated.
            "instanceInitiatedShutdownBehavior" => Some(Cow::Borrowed("terminate")),
            "instanceType" => Some(Cow::Borrowed(instance.spec.instance_type.as_str())),
            SOURCE_DEST_CHECK => scope
                .network_interfaces
                .get(&instance.eni_id)
                .map(|eni| Cow::Owned(eni.source_dest_check.to_string())),
            "userData" => instance
                .spec
                .user_data
                .as_deref()
                .map(|data| Cow::Owned(STANDARD.encode(data))),
            _ => return Err(Ec2Error::unsupported(attr)),
        };
        Input::check_dry_run(query_alias(input, "DryRun", "dryRun")?)?;
        let mut response = format!("<instanceId>{}</instanceId>", escape(id));
        if let Some(value) = value {
            response.push_str(&format!(
                "<{attr}><value>{}</value></{attr}>",
                escape(value.as_ref())
            ));
        }
        Ok(response)
    }

    pub(super) fn modify_instance_attribute(
        &self,
        request: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        let (id, enabled) = source_dest_check_update(input)?;
        let mut states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let key = self
            .owned_resource_key(
                &states,
                &request.account_id,
                &request.region,
                ResourceKind::Instance,
                id,
            )
            .ok_or_else(|| {
                Ec2Error::new("InvalidInstanceID.NotFound", "The instance does not exist")
            })?;
        let scope = states.get_mut(&key).ok_or_else(Self::sharing_unavailable)?;
        let instance = scope
            .instances
            .get(id)
            .ok_or_else(Self::sharing_unavailable)?;
        if !matches!(
            instance.state,
            InstanceState::Running | InstanceState::Stopped
        ) {
            return Err(Ec2Error::new(
                "IncorrectInstanceState",
                "The instance must be running or stopped",
            ));
        }
        let eni = scope
            .network_interfaces
            .get_mut(&instance.eni_id)
            .filter(|eni| eni.owner == request.account_id)
            .ok_or_else(Self::sharing_unavailable)?;
        Input::check_dry_run(query_alias(input, "DryRun", "dryRun")?)?;
        if eni.source_dest_check != enabled {
            let mut proposed = eni.clone();
            proposed.source_dest_check = enabled;
            self.persist(&key, &[Change::put("eni", &proposed.id, &proposed)?])?;
            *eni = proposed;
        }
        Ok("<return>true</return>".into())
    }
}

pub(super) fn source_dest_check_update(input: &Input) -> Result<(&str, bool), Ec2Error> {
    input.allow(&[
        "Action",
        "Version",
        "DryRun",
        "dryRun",
        "InstanceId",
        "instanceId",
        "Attribute",
        "attribute",
        SOURCE_DEST_CHECK_VALUE,
    ])?;
    if let Some(attribute) = query_alias(input, "Attribute", "attribute")? {
        if attribute != SOURCE_DEST_CHECK {
            return Err(Ec2Error::unsupported(attribute));
        }
    }
    let id = attribute_instance_id(input)?;
    let enabled = input
        .required(SOURCE_DEST_CHECK_VALUE)?
        .parse::<bool>()
        .map_err(|_| {
            Ec2Error::new(
                "InvalidParameterValue",
                "SourceDestCheck must be true or false",
            )
        })?;
    Ok((id, enabled))
}

pub(super) fn attribute_instance_id(input: &Input) -> Result<&str, Ec2Error> {
    query_member(input, "InstanceId", "instanceId")
}

fn query_member<'a>(input: &'a Input, name: &str, sdk_name: &str) -> Result<&'a str, Ec2Error> {
    query_alias(input, name, sdk_name)?
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            Ec2Error::new(
                "MissingParameter",
                format!("The request must contain the parameter {name}"),
            )
        })
}

fn query_alias<'a>(
    input: &'a Input,
    name: &str,
    sdk_name: &str,
) -> Result<Option<&'a str>, Ec2Error> {
    match (input.one(name)?, input.one(sdk_name)?) {
        (Some(_), Some(_)) => Err(Ec2Error::new(
            "InvalidParameterValue",
            format!("Specify {name} only once"),
        )),
        (canonical, alias) => Ok(canonical.or(alias)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{call, id, instance_network, mock_runtime};
    use crate::TEST_INSTANCE_TYPE;

    const ACCOUNT: &str = "111";
    const REGION: &str = "us-east-1";

    #[tokio::test]
    async fn instance_type_projects_native_capacity_and_supports_filters() {
        let h = Ec2Handler::default();
        let request = "Action=DescribeInstanceTypes&InstanceType.1=t3.micro&Filter.1.Name=instance-type&Filter.1.Value.1=t3.*";
        let (status, body) = call(&h, ACCOUNT, REGION, request).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(id(&body, "instanceType"), "t3.micro");
        assert_eq!(id(&body, "defaultVCpus"), "2");
        assert_eq!(id(&body, "sizeInMiB"), "1024");
        assert_eq!(id(&body, "burstablePerformanceSupported"), "true");
        let (status, empty) = call(&h, ACCOUNT, REGION, &request.replace("t3.*", "c7g.*")).await;
        assert_eq!(status, 200);
        assert!(empty.contains("<instanceTypeSet/>"));
        let (status, invalid) = call(&h, ACCOUNT, REGION, &format!("{request}&MaxResults=4")).await;
        assert_eq!(status, 400);
        assert!(invalid.contains("<Code>InvalidParameterValue</Code>"));
    }

    #[tokio::test]
    async fn instance_types_page_only_over_matching_records_in_the_request_scope() {
        let handler = Ec2Handler::default();
        let request = "Action=DescribeInstanceTypes&MaxResults=5&Filter.1.Name=processor-info.supported-architecture&Filter.1.Value.1=arm64";
        let (status, first) = call(&handler, ACCOUNT, REGION, request).await;
        assert_eq!(status, 200, "{first}");
        assert_eq!(first.matches("<instanceType>t4g.").count(), 5);
        let next = format!("{request}&NextToken={}", id(&first, "nextToken"));
        let (status, second) = call(&handler, ACCOUNT, REGION, &next).await;
        assert_eq!(status, 200, "{second}");
        assert_eq!(second.matches("<instanceType>t4g.").count(), 2);
        assert!(!second.contains("<nextToken>"));
        for name in ["small", "xlarge"] {
            assert!(!first.contains(&format!("<instanceType>t4g.{name}</instanceType>")));
            assert!(second.contains(&format!("<instanceType>t4g.{name}</instanceType>")));
        }
        let (status, body) = call(&handler, "222", REGION, &next).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("InvalidNextToken"));
    }

    #[tokio::test]
    async fn describes_owned_instance_defaults_and_the_primary_attachment() {
        let h = Ec2Handler::with_instance_runtime(mock_runtime(false).await);
        let (_, subnet, _) = instance_network(&h).await;
        let launch = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}");
        let (status, body) = call(&h, ACCOUNT, REGION, &launch).await;
        assert_eq!(status, 200, "{body}");
        let instance_id = id(&body, "instanceId");
        let request = format!("Action=DescribeInstances&InstanceId.1={instance_id}");
        let (status, describe) = call(&h, ACCOUNT, REGION, &request).await;
        assert_eq!(status, 200, "{describe}");
        assert!(describe.contains("<attachment><deviceIndex>0</deviceIndex><status>attached</status><deleteOnTermination>true</deleteOnTermination></attachment>"));

        let query = format!("Action=DescribeInstanceAttribute&instanceId={instance_id}");
        for (attr, value) in [
            ("disableApiStop", "false"),
            ("disableApiTermination", "false"),
            ("instanceInitiatedShutdownBehavior", "terminate"),
        ] {
            let (status, body) =
                call(&h, ACCOUNT, REGION, &format!("{query}&attribute={attr}")).await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(id(&body, "instanceId"), instance_id);
            assert!(body.contains(&format!("<{attr}><value>{value}</value></{attr}>")));
        }
        let user_data = format!("{query}&attribute=userData");
        let (status, absent) = call(&h, ACCOUNT, REGION, &user_data).await;
        assert_eq!(status, 200);
        assert!(!absent.contains("<userData"));
        let (status, foreign) = call(&h, "222", REGION, &user_data).await;
        assert_eq!(status, 400);
        assert!(foreign.contains("<Code>InvalidInstanceID.NotFound</Code>"));

        let (status, terminated) = call(
            &h,
            ACCOUNT,
            REGION,
            &format!("Action=TerminateInstances&InstanceId.1={instance_id}"),
        )
        .await;
        assert_eq!(status, 200, "{terminated}");
        let (status, describe) = call(&h, ACCOUNT, REGION, &request).await;
        assert_eq!(status, 200, "{describe}");
        assert!(describe.contains("<networkInterfaceSet></networkInterfaceSet>"));
    }
}
