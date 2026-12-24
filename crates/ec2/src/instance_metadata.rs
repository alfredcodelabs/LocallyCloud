//! Launch-time options for the IPv4 instance metadata endpoint.
use serde::{Deserialize, Serialize};

use super::{Ec2Error, Input};

const HTTP_ENDPOINT: &str = "MetadataOptions.HttpEndpoint";
const HTTP_TOKENS: &str = "MetadataOptions.HttpTokens";
const HOP_LIMIT: &str = "1";
const DISABLED: &str = "disabled";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MetadataHttpEndpoint {
    #[default]
    Enabled,
    Disabled,
}

impl MetadataHttpEndpoint {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => DISABLED,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MetadataHttpTokens {
    #[default]
    Required,
    Optional,
}

impl MetadataHttpTokens {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstanceMetadataOptions {
    pub http_endpoint: MetadataHttpEndpoint,
    pub http_tokens: MetadataHttpTokens,
}

impl InstanceMetadataOptions {
    // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InstanceMetadataOptionsRequest.html
    pub(super) fn parse_launch(input: &mut Input) -> Result<Self, Ec2Error> {
        let http_endpoint = match input.one(HTTP_ENDPOINT)? {
            None | Some("enabled") => MetadataHttpEndpoint::Enabled,
            Some(DISABLED) => MetadataHttpEndpoint::Disabled,
            Some(_) => {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    format!("{HTTP_ENDPOINT} must be enabled or disabled"),
                ))
            }
        };
        let http_tokens = match input.one(HTTP_TOKENS)? {
            None | Some("required") => MetadataHttpTokens::Required,
            Some("optional") => MetadataHttpTokens::Optional,
            Some(_) => {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    format!("{HTTP_TOKENS} must be required or optional"),
                ))
            }
        };
        for (key, default) in [
            ("MetadataOptions.HttpPutResponseHopLimit", HOP_LIMIT),
            ("MetadataOptions.HttpProtocolIpv6", DISABLED),
            ("MetadataOptions.InstanceMetadataTags", DISABLED),
        ] {
            if let Some(value) = input.one(key)? {
                if value != default {
                    return Err(Ec2Error::unsupported(key));
                }
                input.fields.remove(key);
            }
        }
        // Explicit defaults have the same fingerprint as older requests that omitted them.
        for (key, default) in [
            (HTTP_ENDPOINT, MetadataHttpEndpoint::default().as_str()),
            (HTTP_TOKENS, MetadataHttpTokens::default().as_str()),
        ] {
            if input.one(key)? == Some(default) {
                input.fields.remove(key);
            }
        }
        Ok(Self {
            http_endpoint,
            http_tokens,
        })
    }

    pub(super) fn xml(self) -> String {
        format!("<metadataOptions><state>applied</state><httpTokens>{}</httpTokens><httpPutResponseHopLimit>{HOP_LIMIT}</httpPutResponseHopLimit><httpEndpoint>{}</httpEndpoint><httpProtocolIpv6>{DISABLED}</httpProtocolIpv6><instanceMetadataTags>{DISABLED}</instanceMetadataTags></metadataOptions>", self.http_tokens.as_str(), self.http_endpoint.as_str())
    }
}

pub(super) const LAUNCH_FIELDS: &[&str] = &[HTTP_ENDPOINT, HTTP_TOKENS];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::durability_tests::TestDb;
    use crate::tests::{call, id, instance_network, mock_runtime};
    use crate::{LOCAL_IMAGE_HTTP_ID, TEST_INSTANCE_TYPE};

    #[tokio::test]
    async fn launch_metadata_options_survive_restore_and_scope_the_client_token() {
        let db = TestDb::new();
        let mut handler = db.handler(7).unwrap();
        handler.runtime = Some(mock_runtime(false).await);
        let (_, subnet, _) = instance_network(&handler).await;
        let launch = format!("Action=RunInstances&ImageId={LOCAL_IMAGE_HTTP_ID}&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}&ClientToken=metadata");
        let (status, response) = call(
            &handler,
            "111",
            "us-east-1",
            &format!("{launch}&{HTTP_TOKENS}=invalid"),
        )
        .await;
        assert_eq!(status, 400, "{response}");
        assert!(response.contains("InvalidParameterValue"));
        let (_, response) = call(
            &handler,
            "111",
            "us-east-1",
            "Action=DescribeNetworkInterfaces",
        )
        .await;
        assert!(!response.contains("<networkInterfaceId>"));

        let options = format!("{launch}&{HTTP_TOKENS}=optional&{HTTP_ENDPOINT}=disabled");
        let (status, response) = call(&handler, "111", "us-east-1", &options).await;
        assert_eq!(status, 200, "{response}");
        let instance = id(&response, "instanceId");
        let (status, replay) = call(
            &handler,
            "111",
            "us-east-1",
            &format!("{options}&MetadataOptions.HttpProtocolIpv6=disabled"),
        )
        .await;
        assert_eq!(status, 200, "{replay}");
        assert_eq!(id(&replay, "instanceId"), instance);
        let (status, mismatch) = call(&handler, "111", "us-east-1", &launch).await;
        assert_eq!(status, 400, "{mismatch}");
        assert!(mismatch.contains("IdempotentParameterMismatch"));

        drop(handler);
        let restored = db.handler(7).unwrap();
        let (status, describe) = call(
            &restored,
            "111",
            "us-east-1",
            &format!("Action=DescribeInstances&InstanceId.1={instance}"),
        )
        .await;
        assert_eq!(status, 200, "{describe}");
        assert!(describe.contains("<httpTokens>optional</httpTokens>"));
        assert!(describe.contains("<httpEndpoint>disabled</httpEndpoint>"));
    }
}
