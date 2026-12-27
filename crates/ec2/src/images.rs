use super::root_volume::{RootVolumeConfig, VolumeType};
use super::Architecture;
use super::{
    ec2_id_suffix, escape, Ec2Error, Ec2Handler, Input, QueryPage, QueryPageResource,
    ServiceRequest,
};
use axum::http::StatusCode;
use locallycloud_core::integration::arn::AWS_ACCOUNT_ID_DIGITS;
use locallycloud_core::integration::authorization::AuthorizationError;
use locallycloud_core::integration::ecs::ECS_AGENT_INTROSPECTION_PORT;
use serde::Deserialize;
use std::fmt::Write;

pub struct LocalImage {
    pub kind: LocalImageKind,
    pub name: &'static str,
    pub id: &'static str,
    pub architecture: Architecture,
    pub port: u16,
    pub executable: &'static str,
    root_device: Option<RootDevice>,
    virtualization_type: Option<&'static str>,
}

struct RootDevice {
    name: &'static str,
    kind: &'static str,
    volume: RootVolumeConfig,
    delete_on_termination: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LocalImageKind {
    Http,
    Ecs,
}

pub const LOCAL_IMAGE_HTTP: LocalImage = LocalImage {
    kind: LocalImageKind::Http,
    name: "ami-locallycloud-http",
    id: "ami-locallycloud-http",
    architecture: Architecture::NATIVE,
    port: 8080,
    executable: "/bin/httpd",
    root_device: None,
    virtualization_type: None,
};

pub const LOCAL_IMAGE_HTTP_ID: &str = LOCAL_IMAGE_HTTP.id;
pub const LOCAL_IMAGE_HTTP_PORT: u16 = LOCAL_IMAGE_HTTP.port;
const ECS_IMAGE: LocalImage = LocalImage {
    kind: LocalImageKind::Ecs,
    name: "locallycloud-ecs",
    id: match Architecture::NATIVE {
        Architecture::X86_64 => "ami-10ca1ec5000000864",
        Architecture::Arm64 => "ami-10ca1ec500000a064",
    },
    port: ECS_AGENT_INTROSPECTION_PORT,
    // https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-optimized_AMI.html
    // https://github.com/aws/amazon-ecs-ami/blob/main/al2023.pkr.hcl
    virtualization_type: Some("hvm"),
    root_device: Some(RootDevice {
        name: "/dev/xvda",
        kind: "ebs",
        volume: RootVolumeConfig {
            size_gib: 30,
            volume_type: VolumeType::Gp3,
        },
        delete_on_termination: true,
    }),
    ..LOCAL_IMAGE_HTTP
};

// Sorted by ID for the EC2 pagination cursor.
const IMAGES: &[LocalImage] = &[ECS_IMAGE, LOCAL_IMAGE_HTTP];

pub fn local_image(id: &str) -> Option<&'static LocalImage> {
    IMAGES.iter().find(|image| image.id == id)
}

/// Maps the AWS AL2023 image-ID parameter to the bundled ECS host for this architecture.
pub fn public_image_parameter(name: &str) -> Option<&'static str> {
    // https://docs.aws.amazon.com/AmazonECS/latest/developerguide/retrieve-ecs-optimized_AMI.html
    let path = match ECS_IMAGE.architecture {
        Architecture::X86_64 => {
            "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
        }
        Architecture::Arm64 => {
            "/aws/service/ecs/optimized-ami/amazon-linux-2023/arm64/recommended/image_id"
        }
    };
    (name == path).then_some(ECS_IMAGE.id)
}

const STATE: &str = "available";
const IMAGE_TYPE: &str = "machine";
const PUBLIC: &str = "false";
const OWNER_ALIASES: &[&str] = &["self", "amazon", "aws-backup-vault", "aws-marketplace"];
const INCLUDE_DEPRECATED: &str = "IncludeDeprecated";
const INCLUDE_DISABLED: &str = "IncludeDisabled";
const SSM_IMAGE_PREFIX: &str = "resolve:ssm:";
const SSM_REFERENCE_PREFIX: &str = "aws/reference/";
const MAX_SSM_RESPONSE_BYTES: usize = 64 * 1024;
const IMAGE_FILTERS: &[&str] = &[
    "image-id",
    "name",
    "architecture",
    "state",
    "image-type",
    "is-public",
    "owner-id",
    "virtualization-type",
    "block-device-mapping.delete-on-termination",
    "block-device-mapping.device-name",
    "block-device-mapping.volume-size",
    "block-device-mapping.volume-type",
    "root-device-name",
    "root-device-type",
];
const ABSENT_IMAGE_FILTERS: &[&str] = &[
    "block-device-mapping.encrypted",
    "block-device-mapping.snapshot-id",
    "public-ssm-parameter-name",
];

impl LocalImage {
    pub(super) fn root_volume(&self) -> Option<(&'static str, RootVolumeConfig)> {
        self.root_device
            .as_ref()
            .map(|root| (root.name, root.volume))
    }

    fn filter_value<'a>(&'a self, name: &str, owner: &'a str) -> Option<std::borrow::Cow<'a, str>> {
        let value = match name {
            "image-id" => self.id,
            "name" => self.name,
            "architecture" => self.architecture.as_str(),
            "state" => STATE,
            "image-type" => IMAGE_TYPE,
            "is-public" => PUBLIC,
            "owner-id" => owner,
            "virtualization-type" => self.virtualization_type?,
            "root-device-name" | "block-device-mapping.device-name" => {
                self.root_device.as_ref()?.name
            }
            "root-device-type" => self.root_device.as_ref()?.kind,
            "block-device-mapping.volume-type" => {
                self.root_device.as_ref()?.volume.volume_type.as_str()
            }
            "block-device-mapping.delete-on-termination" => {
                return Some(
                    self.root_device
                        .as_ref()?
                        .delete_on_termination
                        .to_string()
                        .into(),
                );
            }
            "block-device-mapping.volume-size" => {
                return Some(
                    self.root_device
                        .as_ref()?
                        .volume
                        .size_gib
                        .to_string()
                        .into(),
                );
            }
            _ => return None,
        };
        Some(value.into())
    }
}

impl Ec2Handler {
    pub(super) async fn resolve_instance_image_alias(
        &self,
        request: &ServiceRequest,
        input: &mut Input,
    ) -> Result<(), Ec2Error> {
        let Some(name) = input
            .one("ImageId")?
            .and_then(|image| image.strip_prefix(SSM_IMAGE_PREFIX))
        else {
            return Ok(());
        };
        let name = name.trim();
        if name.starts_with("arn:")
            || name
                .trim_start_matches('/')
                .starts_with(SSM_REFERENCE_PREFIX)
        {
            return Err(Ec2Error::unsupported(
                "ImageId SSM parameter references outside the local parameter namespace",
            ));
        }
        if name.is_empty() {
            return Err(invalid_ssm_parameter(name));
        }
        let dispatcher = self
            .registry
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .and_then(|registry| registry.internal_dispatcher())
            .ok_or_else(ssm_unavailable)?;
        let response = dispatcher
            .forward_ec2_image_parameter_read(request, name)
            .await
            .map_err(|error| match error {
                AuthorizationError::Denied => ssm_access_denied(),
                AuthorizationError::InvalidRequest => invalid_ssm_parameter(name),
                AuthorizationError::Unavailable | AuthorizationError::Internal => ssm_unavailable(),
            })?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::FORBIDDEN => return Err(ssm_access_denied()),
            StatusCode::BAD_REQUEST => return Err(invalid_ssm_parameter(name)),
            _ => return Err(ssm_unavailable()),
        }
        let body = axum::body::to_bytes(response.into_body(), MAX_SSM_RESPONSE_BYTES)
            .await
            .map_err(|_| ssm_unavailable())?;
        let response: ParameterLookup =
            serde_json::from_slice(&body).map_err(|_| ssm_unavailable())?;
        let [parameter] = response.parameters.as_slice() else {
            return Err(invalid_ssm_parameter(name));
        };
        if parameter.kind != "String" {
            return Err(invalid_ssm_parameter(name));
        }
        if local_image(&parameter.value).is_none()
            && ec2_id_suffix(&parameter.value, "ami-").is_none()
        {
            return Err(Ec2Error::new(
                "InvalidAMIID.Malformed",
                "The SSM parameter does not contain an AMI ID",
            ));
        }
        // EC2 authorizes the resolved image and fingerprints it for ClientToken replay.
        input
            .fields
            .insert("ImageId".into(), vec![parameter.value.clone()]);
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ParameterLookup {
    parameters: Vec<ImageParameter>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ImageParameter {
    #[serde(rename = "Type")]
    kind: String,
    value: String,
}

fn invalid_ssm_parameter(name: &str) -> Ec2Error {
    Ec2Error::new(
        "SsmInvalidParameter",
        format!("The following aliases are invalid: {name}"),
    )
}

fn ssm_access_denied() -> Ec2Error {
    Ec2Error::new(
        "UnauthorizedOperation",
        "You are not authorized to read the SSM image parameter",
    )
}

fn ssm_unavailable() -> Ec2Error {
    Ec2Error::new(
        "InternalError",
        "SSM image parameter resolution is unavailable",
    )
}

pub(super) fn describe(request: &ServiceRequest, input: &Input) -> Result<String, Ec2Error> {
    let filters = IMAGE_FILTERS
        .iter()
        .chain(ABSENT_IMAGE_FILTERS)
        .copied()
        .collect::<Vec<_>>();
    input.validate_describe(
        &["ImageId", "Owner"],
        &filters,
        &[
            INCLUDE_DEPRECATED,
            INCLUDE_DISABLED,
            "MaxResults",
            "NextToken",
        ],
    )?;

    for flag in [INCLUDE_DEPRECATED, INCLUDE_DISABLED] {
        if !matches!(input.one(flag)?, None | Some("true" | "false")) {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                format!("{flag} must be true or false"),
            ));
        }
    }
    let page = QueryPage::parse(request, input, false, QueryPageResource::Images)?;
    let ids = input.indexed("ImageId")?;
    let owners = input.indexed("Owner")?;
    if owners.iter().any(|owner| {
        let account_id =
            owner.len() == AWS_ACCOUNT_ID_DIGITS && owner.bytes().all(|byte| byte.is_ascii_digit());
        !(OWNER_ALIASES.contains(&owner.as_str()) || account_id)
    }) {
        return Err(Ec2Error::new(
            "InvalidUserID.Malformed",
            "Invalid image owner",
        ));
    }
    for id in &ids {
        if local_image(id).is_some() {
            continue;
        }
        let code = if ec2_id_suffix(id, "ami-").is_some() {
            "InvalidAMIID.NotFound"
        } else {
            "InvalidAMIID.Malformed"
        };
        return Err(Ec2Error::new(code, format!("Invalid AMI ID: {id}")));
    }

    let owner_matches = owners.is_empty()
        || owners
            .iter()
            .any(|owner| owner == "self" || owner == &request.account_id);
    if !owner_matches {
        return Ok("<imagesSet/>".into());
    }
    let filters = input.filters()?;
    let mut items = String::new();
    let mut next = "";
    let owner = escape(&request.account_id);
    let mut matches = IMAGES
        .iter()
        .filter(|image| {
            (ids.is_empty() || ids.iter().any(|id| id == image.id))
                && page.after.is_none_or(|after| image.id > after)
                && filters.iter().all(|(name, patterns)| {
                    image
                        .filter_value(name, &request.account_id)
                        .is_some_and(|value| {
                            patterns
                                .iter()
                                .any(|pattern| filter_matches(pattern, &value))
                        })
                })
        })
        .peekable();
    for image in matches.by_ref().take(page.limit) {
        let _ = write!(
            items,
            "<item><imageId>{}</imageId><name>{}</name><imageState>{STATE}</imageState>\
             <imageOwnerId>{owner}</imageOwnerId><isPublic>{PUBLIC}</isPublic>\
             <architecture>{}</architecture><imageType>{IMAGE_TYPE}</imageType>",
            image.id,
            image.name,
            image.architecture.as_str(),
        );
        if let Some(kind) = image.virtualization_type {
            let _ = write!(items, "<virtualizationType>{kind}</virtualizationType>");
        }
        if let Some(device) = &image.root_device {
            let _ = write!(
                items,
                "<rootDeviceType>{}</rootDeviceType><rootDeviceName>{}</rootDeviceName>\
                 <blockDeviceMapping><item><deviceName>{}</deviceName><ebs>\
                 <volumeSize>{}</volumeSize><volumeType>{}</volumeType>\
                 <deleteOnTermination>{}</deleteOnTermination></ebs></item></blockDeviceMapping>",
                device.kind,
                device.name,
                device.name,
                device.volume.size_gib,
                device.volume.volume_type.as_str(),
                device.delete_on_termination,
            );
        }
        items.push_str("</item>");
        next = image.id;
    }
    if items.is_empty() {
        return Ok("<imagesSet/>".into());
    }
    let token = if matches.peek().is_some() {
        format!("<nextToken>{}{next}</nextToken>", escape(&page.prefix))
    } else {
        String::new()
    };
    Ok(format!("<imagesSet>{items}</imagesSet>{token}"))
}

// EC2 filters support case-sensitive wildcards and escaping.
pub(super) fn filter_matches(pattern: &str, value: &str) -> bool {
    let mut pattern = pattern.as_bytes();
    let mut value = value.as_bytes();
    let mut wildcard = None;
    loop {
        match (pattern, value) {
            ([], []) => return true,
            ([b'*', rest @ ..], _) => {
                pattern = rest;
                wildcard = Some((rest, value));
            }
            ([b'?', rest @ ..], [_, tail @ ..]) => {
                pattern = rest;
                value = tail;
            }
            ([b'\\', literal, rest @ ..], [first, tail @ ..]) if literal == first => {
                pattern = rest;
                value = tail;
            }
            ([literal, rest @ ..], [first, tail @ ..]) if *literal != b'\\' && literal == first => {
                pattern = rest;
                value = tail;
            }
            _ => {
                let Some((suffix, [_, tail @ ..])) = wildcard else {
                    return false;
                };
                pattern = suffix;
                value = tail;
                wildcard = Some((suffix, tail));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{tests::call, Ec2Handler};

    const ARCHITECTURE: &str = Architecture::NATIVE.as_str();
    const ACCOUNT: &str = "111111111111";
    const REGION: &str = "us-east-1";

    #[tokio::test]
    async fn pages_native_images_and_describes_the_ecs_ami_by_id() {
        let handler = Ec2Handler::default();
        let query = "Action=DescribeImages&MaxResults=1";
        let (status, first) = call(&handler, ACCOUNT, REGION, query).await;
        assert_eq!(status, 200, "{first}");
        assert!(first.contains(ECS_IMAGE.id), "{first}");
        assert!(!first.contains(LOCAL_IMAGE_HTTP_ID), "{first}");
        let cursor = first
            .split_once("<nextToken>")
            .unwrap()
            .1
            .split_once("</nextToken>")
            .unwrap()
            .0;
        let query = format!("{query}&NextToken={cursor}");
        let (status, second) = call(&handler, ACCOUNT, REGION, &query).await;
        assert_eq!(status, 200, "{second}");
        assert!(second.contains(LOCAL_IMAGE_HTTP_ID), "{second}");
        assert!(!second.contains("<nextToken>"), "{second}");
        assert!(!second.contains("<virtualizationType>"), "{second}");
        let query = format!("Action=DescribeImages&ImageId.1={}", ECS_IMAGE.id);
        let (status, body) = call(&handler, ACCOUNT, REGION, &query).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(ECS_IMAGE.id), "{body}");
        assert!(!body.contains(LOCAL_IMAGE_HTTP_ID), "{body}");
        for metadata in [
            "<virtualizationType>hvm</virtualizationType>",
            "<rootDeviceName>/dev/xvda</rootDeviceName>",
            "<rootDeviceType>ebs</rootDeviceType>",
            "<blockDeviceMapping><item><deviceName>/dev/xvda</deviceName>",
            "<volumeSize>30</volumeSize><volumeType>gp3</volumeType>",
        ] {
            assert!(body.contains(metadata), "{body}");
        }
        let (status, matches) = call(&handler, ACCOUNT, REGION,
            "Action=DescribeImages&Filter.1.Name=root-device-type&Filter.1.Value.1=ebs&Filter.2.Name=block-device-mapping.volume-size&Filter.2.Value.1=30",
        ).await;
        assert_eq!(status, 200);
        assert!(matches.contains(ECS_IMAGE.id));
        assert!(!matches.contains(LOCAL_IMAGE_HTTP_ID));
        let (status, hvm) = call(
            &handler,
            ACCOUNT,
            REGION,
            "Action=DescribeImages&Filter.1.Name=virtualization-type&Filter.1.Value.1=hvm",
        )
        .await;
        assert_eq!(status, 200, "{hvm}");
        assert!(hvm.contains(ECS_IMAGE.id), "{hvm}");
        assert!(!hvm.contains(LOCAL_IMAGE_HTTP_ID), "{hvm}");
    }

    // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeImages.html
    #[tokio::test]
    async fn describes_local_image_by_id_owner_and_filters() {
        let handler = Ec2Handler::default();
        let query = format!(
            "Action=DescribeImages&ImageId.1={LOCAL_IMAGE_HTTP_ID}&Owner.1=self&\
             Filter.1.Name=name&Filter.1.Value.1=ami-locallycloud-h%3Ftp&\
             Filter.2.Name=architecture&Filter.2.Value.1=other&Filter.2.Value.2={ARCHITECTURE}"
        );
        let (status, body) = call(&handler, ACCOUNT, REGION, &query).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(&format!("<imageId>{LOCAL_IMAGE_HTTP_ID}</imageId>")));
        assert!(body.contains(&format!("<architecture>{ARCHITECTURE}</architecture>")));
        assert!(body.contains(&format!("<imageOwnerId>{ACCOUNT}</imageOwnerId>")));

        for scope in [
            "Owner.1=amazon",
            "Owner.1=222222222222",
            "Filter.1.Name=name&Filter.1.Value.1=AMI-*",
            "Filter.1.Name=name&Filter.1.Value.1=ami-locallycloud-%5C*",
        ] {
            let (status, body) = call(
                &handler,
                ACCOUNT,
                REGION,
                &format!("Action=DescribeImages&{scope}"),
            )
            .await;
            assert_eq!(status, 200, "{body}");
            assert!(body.contains("<imagesSet/>"), "{body}");
        }
    }

    // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeImages.html
    #[tokio::test]
    async fn device_and_public_alias_filters_exclude_local_oci_image() {
        let handler = Ec2Handler::default();
        for filter in ABSENT_IMAGE_FILTERS {
            let query = format!(
                "Action=DescribeImages&ImageId.1={LOCAL_IMAGE_HTTP_ID}&Owner.1=self&\
                 Filter.1.Name=name&Filter.1.Value.1={LOCAL_IMAGE_HTTP_ID}&\
                 Filter.2.Name={filter}&Filter.2.Value.1=unmatched&Filter.2.Value.2=%2A"
            );
            let (status, body) = call(&handler, ACCOUNT, REGION, &query).await;
            assert_eq!(status, 200, "{filter}: {body}");
            assert!(body.contains("<imagesSet/>"), "{filter}: {body}");
        }
    }

    #[tokio::test]
    async fn rejects_unknown_ids_and_invalid_queries() {
        let handler = Ec2Handler::default();
        for (query, code) in [
            ("ImageId.1=ami-0123456789abcdef0", "InvalidAMIID.NotFound"),
            ("ImageId.1=not-an-ami", "InvalidAMIID.Malformed"),
            ("Owner.1=invalid", "InvalidUserID.Malformed"),
            (
                "Filter.1.Name=tag%3Atest&Filter.1.Value.1=value",
                "UnsupportedOperation",
            ),
            ("NextToken=stale", "InvalidNextToken"),
            ("MaxResults=0", "InvalidParameterValue"),
            ("DryRun=true", "DryRunOperation"),
        ] {
            let (status, body) = call(
                &handler,
                ACCOUNT,
                REGION,
                &format!("Action=DescribeImages&{query}"),
            )
            .await;
            assert_eq!(status, 400, "{body}");
            assert!(body.contains(&format!("<Code>{code}</Code>")), "{body}");
        }
    }
}
