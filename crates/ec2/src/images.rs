use super::{ec2_id_suffix, escape, Ec2Error, Ec2Handler, Input, ServiceRequest};
use axum::http::StatusCode;
use locallycloud_core::integration::authorization::AuthorizationError;
use serde::Deserialize;

pub struct LocalImage {
    pub id: &'static str,
    pub architecture: &'static str,
    pub instance_type: &'static str,
    pub port: u16,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub executable: &'static str,
}

impl LocalImage {
    pub fn supports_launch(&self, image_id: &str, instance_type: &str) -> bool {
        self.id == image_id && self.instance_type == instance_type
    }
}

pub const LOCAL_IMAGE_HTTP: LocalImage = LocalImage {
    id: "ami-locallycloud-http",
    architecture: if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    },
    instance_type: "t3.micro",
    port: 8080,
    vcpus: 2,
    memory_mib: 1024,
    executable: "/bin/httpd",
};

pub const LOCAL_IMAGE_HTTP_ID: &str = LOCAL_IMAGE_HTTP.id;
pub const LOCAL_IMAGE_HTTP_INSTANCE_TYPE: &str = LOCAL_IMAGE_HTTP.instance_type;
pub const LOCAL_IMAGE_HTTP_PORT: u16 = LOCAL_IMAGE_HTTP.port;
pub const LOCAL_IMAGE_HTTP_VCPUS: u32 = LOCAL_IMAGE_HTTP.vcpus;
pub const LOCAL_IMAGE_HTTP_MEMORY_MIB: u32 = LOCAL_IMAGE_HTTP.memory_mib;
pub(super) const ARCHITECTURE: &str = LOCAL_IMAGE_HTTP.architecture;
const STATE: &str = "available";
const IMAGE_TYPE: &str = "machine";
const PUBLIC: &str = "false";
const OWNER_ALIASES: &[&str] = &["self", "amazon", "aws-backup-vault", "aws-marketplace"];
const INCLUDE_DEPRECATED: &str = "IncludeDeprecated";
const INCLUDE_DISABLED: &str = "IncludeDisabled";
const SSM_IMAGE_PREFIX: &str = "resolve:ssm:";
const SSM_REFERENCE_PREFIX: &str = "aws/reference/";
const MAX_SSM_RESPONSE_BYTES: usize = 64 * 1024;
// The local OCI image has no virtual block devices or public SSM alias.
const ABSENT_IMAGE_FILTERS: &[&str] = &[
    "block-device-mapping.delete-on-termination",
    "block-device-mapping.device-name",
    "block-device-mapping.encrypted",
    "block-device-mapping.snapshot-id",
    "block-device-mapping.volume-size",
    "block-device-mapping.volume-type",
    "public-ssm-parameter-name",
    "root-device-name",
    "root-device-type",
];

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
        if parameter.value != LOCAL_IMAGE_HTTP.id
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
    let attrs = [
        ("image-id", LOCAL_IMAGE_HTTP_ID),
        ("name", LOCAL_IMAGE_HTTP_ID),
        ("architecture", ARCHITECTURE),
        ("state", STATE),
        ("image-type", IMAGE_TYPE),
        ("is-public", PUBLIC),
        ("owner-id", request.account_id.as_str()),
    ];
    let filters = attrs
        .iter()
        .map(|(key, _)| *key)
        .chain(ABSENT_IMAGE_FILTERS.iter().copied())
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
    if input
        .one("MaxResults")?
        .is_some_and(|value| !value.parse::<i32>().is_ok_and(|limit| limit > 0))
    {
        return Err(Ec2Error::new(
            "InvalidParameterValue",
            "MaxResults must be positive",
        ));
    }
    // The singleton catalog fits on a single page for any valid page size.
    if input.one("NextToken")?.is_some() {
        return Err(Ec2Error::new(
            "InvalidNextToken",
            "Invalid pagination token",
        ));
    }

    let owners = input.indexed("Owner")?;
    if owners.iter().any(|owner| {
        !OWNER_ALIASES.contains(&owner.as_str())
            && !(owner.len() == 12 && owner.bytes().all(|byte| byte.is_ascii_digit()))
    }) {
        return Err(Ec2Error::new(
            "InvalidUserID.Malformed",
            "Invalid image owner",
        ));
    }
    for id in input.indexed("ImageId")? {
        if id == LOCAL_IMAGE_HTTP_ID {
            continue;
        }
        let code = if ec2_id_suffix(&id, "ami-").is_some() {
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
    let filters_match = input.filters()?.into_iter().all(|(name, values)| {
        attrs.iter().any(|(key, value)| {
            *key == name && values.iter().any(|pattern| filter_matches(pattern, value))
        })
    });
    if !(owner_matches && filters_match) {
        return Ok("<imagesSet/>".into());
    }
    Ok(format!(
        "<imagesSet><item><imageId>{LOCAL_IMAGE_HTTP_ID}</imageId><name>{LOCAL_IMAGE_HTTP_ID}</name>\
         <imageState>{STATE}</imageState><imageOwnerId>{}</imageOwnerId><isPublic>{PUBLIC}</isPublic>\
         <architecture>{ARCHITECTURE}</architecture><imageType>{IMAGE_TYPE}</imageType></item></imagesSet>",
        escape(&request.account_id),
    ))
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

    const ACCOUNT: &str = "111111111111";
    const REGION: &str = "us-east-1";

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
