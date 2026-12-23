//! Query operations for native instance capacity and attributes.
use std::borrow::Cow;

use super::images::{
    filter_matches, ARCHITECTURE, LOCAL_IMAGE_HTTP_INSTANCE_TYPE, LOCAL_IMAGE_HTTP_MEMORY_MIB,
    LOCAL_IMAGE_HTTP_VCPUS,
};
use super::{
    escape, Change, Ec2Error, Ec2Handler, Input, InstanceState, ResourceKind, ServiceRequest,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};

const MAX_INSTANCE_TYPES: usize = 100;
const MIN_PAGE_SIZE: u16 = 5;
const MAX_PAGE_SIZE: u16 = 100;
const BURSTABLE: bool = false;
pub(super) const SOURCE_DEST_CHECK: &str = "sourceDestCheck";
const SOURCE_DEST_CHECK_VALUE: &str = "SourceDestCheck.Value";

pub(super) fn describe_types(input: &Input) -> Result<String, Ec2Error> {
    let memory = LOCAL_IMAGE_HTTP_MEMORY_MIB.to_string();
    let vcpus = LOCAL_IMAGE_HTTP_VCPUS.to_string();
    let burstable = BURSTABLE.to_string();
    let fields = [
        ("instance-type", LOCAL_IMAGE_HTTP_INSTANCE_TYPE),
        ("memory-info.size-in-mib", &memory),
        ("processor-info.supported-architecture", ARCHITECTURE),
        ("vcpu-info.default-vcpus", &vcpus),
        ("burstable-performance-supported", &burstable),
    ];
    input.allow_describe_with_members(
        "InstanceType",
        &fields.map(|(name, _)| name),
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
    if input.one("MaxResults")?.is_some_and(|value| {
        !value
            .parse::<u16>()
            .is_ok_and(|value| (MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&value))
    }) {
        return Err(Ec2Error::new(
            "InvalidParameterValue",
            format!("MaxResults must be between {MIN_PAGE_SIZE} and {MAX_PAGE_SIZE}"),
        ));
    }
    if input.one("NextToken")?.is_some() {
        return Err(Ec2Error::new(
            "InvalidNextToken",
            "Invalid pagination token",
        ));
    }
    let types = input.indexed("InstanceType")?;
    if types.len() > MAX_INSTANCE_TYPES {
        return Err(Ec2Error::new(
            "InvalidParameterValue",
            format!("At most {MAX_INSTANCE_TYPES} instance types are supported per request"),
        ));
    }
    if let Some(unknown) = types
        .iter()
        .find(|kind| *kind != LOCAL_IMAGE_HTTP_INSTANCE_TYPE)
    {
        return Err(Ec2Error::new(
            "InvalidParameterValue",
            format!("The instance type '{unknown}' is unavailable"),
        ));
    }
    if !input.filters()?.into_iter().all(|(name, values)| {
        fields.iter().any(|(field, value)| {
            *field == name && values.iter().any(|pattern| filter_matches(pattern, value))
        })
    }) {
        return Ok("<instanceTypeSet/>".into());
    }
    Ok(format!(
        "<instanceTypeSet><item><instanceType>{LOCAL_IMAGE_HTTP_INSTANCE_TYPE}</instanceType>\
         <vCpuInfo><defaultVCpus>{vcpus}</defaultVCpus></vCpuInfo>\
         <memoryInfo><sizeInMiB>{memory}</sizeInMiB></memoryInfo>\
         <processorInfo><supportedArchitectures><item>{ARCHITECTURE}</item></supportedArchitectures></processorInfo>\
         <burstablePerformanceSupported>{burstable}</burstablePerformanceSupported></item></instanceTypeSet>"
    ))
}

impl Ec2Handler {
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

    const ACCOUNT: &str = "111";
    const REGION: &str = "us-east-1";

    #[tokio::test]
    async fn instance_type_projects_native_capacity_and_supports_filters() {
        let h = Ec2Handler::default();
        let request = "Action=DescribeInstanceTypes&InstanceType.1=t3.micro&Filter.1.Name=instance-type&Filter.1.Value.1=t3.*";
        let (status, body) = call(&h, ACCOUNT, REGION, request).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(id(&body, "instanceType"), LOCAL_IMAGE_HTTP_INSTANCE_TYPE);
        assert_eq!(
            id(&body, "defaultVCpus"),
            LOCAL_IMAGE_HTTP_VCPUS.to_string()
        );
        assert_eq!(
            id(&body, "sizeInMiB"),
            LOCAL_IMAGE_HTTP_MEMORY_MIB.to_string()
        );
        assert_eq!(id(&body, "burstablePerformanceSupported"), "false");
        let (status, empty) = call(&h, ACCOUNT, REGION, &request.replace("t3.*", "c7g.*")).await;
        assert_eq!(status, 200);
        assert!(empty.contains("<instanceTypeSet/>"));
        let (status, invalid) = call(&h, ACCOUNT, REGION, &format!("{request}&MaxResults=4")).await;
        assert_eq!(status, 400);
        assert!(invalid.contains("<Code>InvalidParameterValue</Code>"));
    }

    #[tokio::test]
    async fn describes_owned_instance_defaults_and_the_primary_attachment() {
        let h = Ec2Handler::with_instance_runtime(mock_runtime(false).await);
        let (_, subnet, _) = instance_network(&h).await;
        let launch = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType=t3.micro&MinCount=1&MaxCount=1&SubnetId={subnet}");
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
