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

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct MetadataUpdate {
    pub(super) endpoint: Option<MetadataHttpEndpoint>,
    pub(super) tokens: Option<MetadataHttpTokens>,
}

impl MetadataUpdate {
    fn parse(input: &Input, endpoint: &str, tokens: &str) -> Result<Self, Ec2Error> {
        let endpoint = match input.one(endpoint)? {
            None => None,
            Some("enabled") => Some(MetadataHttpEndpoint::Enabled),
            Some(DISABLED) => Some(MetadataHttpEndpoint::Disabled),
            Some(_) => {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    format!("{endpoint} must be enabled or disabled"),
                ))
            }
        };
        let tokens = match input.one(tokens)? {
            None => None,
            Some("required") => Some(MetadataHttpTokens::Required),
            Some("optional") => Some(MetadataHttpTokens::Optional),
            Some(_) => {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    format!("{tokens} must be required or optional"),
                ))
            }
        };
        Ok(Self { endpoint, tokens })
    }

    pub(super) fn parse_modify(input: &Input) -> Result<Self, Ec2Error> {
        input.allow(&[
            "Action",
            "Version",
            "DryRun",
            "InstanceId",
            "HttpEndpoint",
            "HttpTokens",
            "HttpPutResponseHopLimit",
            "HttpProtocolIpv6",
            "InstanceMetadataTags",
        ])?;
        let update = Self::parse(input, "HttpEndpoint", "HttpTokens")?;
        let limits = [
            "HttpPutResponseHopLimit",
            "HttpProtocolIpv6",
            "InstanceMetadataTags",
        ];
        validate_fixed_options(input, limits)?;
        Ok(update)
    }

    fn apply(self, existing: InstanceMetadataOptions) -> InstanceMetadataOptions {
        InstanceMetadataOptions {
            http_endpoint: self.endpoint.unwrap_or(existing.http_endpoint),
            http_tokens: self.tokens.unwrap_or(existing.http_tokens),
        }
    }
}

fn validate_fixed_options(input: &Input, names: [&str; 3]) -> Result<(), Ec2Error> {
    for (name, supported) in names.into_iter().zip([HOP_LIMIT, DISABLED, DISABLED]) {
        if let Some(value) = input.one(name)? {
            if value != supported {
                return Err(Ec2Error::unsupported(name));
            }
        }
    }
    Ok(())
}

impl InstanceMetadataOptions {
    // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InstanceMetadataOptionsRequest.html
    pub(super) fn parse_launch(input: &mut Input) -> Result<Self, Ec2Error> {
        let options =
            MetadataUpdate::parse(input, HTTP_ENDPOINT, HTTP_TOKENS)?.apply(Self::default());
        let limits = [
            "MetadataOptions.HttpPutResponseHopLimit",
            "MetadataOptions.HttpProtocolIpv6",
            "MetadataOptions.InstanceMetadataTags",
        ];
        validate_fixed_options(input, limits)?;
        for key in limits {
            input.fields.remove(key);
        }
        // Explicit defaults retain the original launch fingerprint.
        for (key, default) in [
            (HTTP_ENDPOINT, MetadataHttpEndpoint::default().as_str()),
            (HTTP_TOKENS, MetadataHttpTokens::default().as_str()),
        ] {
            if input.one(key)? == Some(default) {
                input.fields.remove(key);
            }
        }
        Ok(options)
    }

    fn xml_members(self, state: &str) -> String {
        format!("<state>{state}</state><httpTokens>{}</httpTokens><httpPutResponseHopLimit>{HOP_LIMIT}</httpPutResponseHopLimit><httpEndpoint>{}</httpEndpoint><httpProtocolIpv6>{DISABLED}</httpProtocolIpv6><instanceMetadataTags>{DISABLED}</instanceMetadataTags>", self.http_tokens.as_str(), self.http_endpoint.as_str())
    }

    pub(super) fn xml(self) -> String {
        format!(
            "<metadataOptions>{}</metadataOptions>",
            self.xml_members("applied")
        )
    }
}

impl super::Ec2Handler {
    // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstanceMetadataOptions.html
    pub(super) async fn modify_instance_metadata_options(
        &self,
        req: &super::ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        let id = input.required("InstanceId")?.to_owned();
        let update = input
            .metadata_update
            .ok_or_else(Self::sharing_unavailable)?;
        input.dry_run()?;
        let handler = self.clone();
        let account = req.account_id.clone();
        let region = req.region.clone();
        tokio::spawn(async move {
            let _permit = handler
                .instance_operations
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Self::sharing_unavailable())?;
            handler
                .apply_metadata_options(&account, &region, &id, update)
                .await
        })
        .await
        .map_err(|_| Self::sharing_unavailable())?
    }

    async fn apply_metadata_options(
        &self,
        account: &str,
        region: &str,
        id: &str,
        update: MetadataUpdate,
    ) -> Result<String, Ec2Error> {
        use super::{Change, InstanceState, ResourceKind};
        let missing = || Ec2Error::new("InvalidInstanceID.NotFound", "The instance does not exist");
        let (key, state, previous) = {
            let scopes = self
                .scopes
                .lock()
                .map_err(|_| Self::sharing_unavailable())?;
            let key = self
                .owned_resource_key(&scopes, account, region, ResourceKind::Instance, id)
                .ok_or_else(missing)?;
            let instance = scopes
                .get(&key)
                .and_then(|scope| scope.instances.get(id))
                .ok_or_else(missing)?;
            (key, instance.state, instance.spec.metadata_options)
        };
        let running = match state {
            InstanceState::Running => true,
            InstanceState::Stopped => false,
            _ => {
                return Err(Ec2Error::new(
                    "IncorrectInstanceState",
                    "The instance must be running or stopped",
                ))
            }
        };
        let options = update.apply(previous);
        let result = |id: &str, state: &str| {
            format!(
                "<instanceId>{}</instanceId><instanceMetadataOptions>{}</instanceMetadataOptions>",
                super::escape(id),
                options.xml_members(state)
            )
        };
        if previous == options {
            return Ok(result(id, "applied"));
        }
        let prepared = if running {
            let runtime = self
                .runtime
                .as_ref()
                .ok_or_else(Self::sharing_unavailable)?;
            Some(runtime.prepare_metadata_update(id, options).await?)
        } else {
            None
        };
        let handler = self.clone();
        let id = id.to_owned();
        let body = result(&id, if running { "pending" } else { "applied" });
        tokio::task::spawn_blocking(move || {
            let mut scopes = handler
                .scopes
                .lock()
                .map_err(|_| Self::sharing_unavailable())?;
            let instance = scopes
                .get_mut(&key)
                .and_then(|scope| scope.instances.get_mut(&id))
                .ok_or_else(missing)?;
            if instance.state != state {
                return Err(Ec2Error::new(
                    "IncorrectInstanceState",
                    "The instance changed state during the metadata update",
                ));
            }
            let mut revised = instance.clone();
            revised.spec.metadata_options = options;
            handler.persist(&key, &[Change::put("instance", &id, &revised)?])?;
            if let Some(activate) = prepared {
                activate();
            }
            *instance = revised;
            Ok(body)
        })
        .await
        .map_err(|_| Self::sharing_unavailable())?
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
