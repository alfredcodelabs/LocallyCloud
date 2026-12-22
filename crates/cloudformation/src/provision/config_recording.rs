//! CloudFormation configuration for an AWS Config recorder and its delivery channel.
use super::*;

pub(crate) const RECORDER: &str = "AWS::Config::ConfigurationRecorder";
pub(crate) const CHANNEL: &str = "AWS::Config::DeliveryChannel";
const RECORDER_PROPERTIES: &[&str] = &[
    "Name",
    "RoleARN",
    "RecordingGroup",
    "RecordingMode",
    "StartedOnCreate",
];
const CHANNEL_PROPERTIES: &[&str] = &[
    "Name",
    "S3BucketName",
    "S3KeyPrefix",
    "S3KmsKeyArn",
    "SnsTopicARN",
    "ConfigSnapshotDeliveryProperties",
];
const DEFAULT_RECORDER: &str = "default";
const MAX_NAME: usize = 256;
const MAX_PROPERTY_DEPTH: usize = 8;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Recorder,
    Channel,
}

pub(super) enum Put<'a> {
    Create { stack: &'a str },
    Update { physical_id: &'a str },
}

impl Kind {
    pub(super) fn parse(resource_type: &str) -> Result<Self, CfnError> {
        match resource_type {
            RECORDER => Ok(Self::Recorder),
            CHANNEL => Ok(Self::Channel),
            _ => Err(CfnError::Internal),
        }
    }

    pub(super) fn validate_properties(self, logical: &str, props: &Value) -> Result<(), CfnError> {
        let (resource_type, properties) = match self {
            Self::Recorder => (RECORDER, RECORDER_PROPERTIES),
            Self::Channel => (CHANNEL, CHANNEL_PROPERTIES),
        };
        ensure_known_properties(logical, resource_type, props, properties)
    }

    fn explicit_name(self, logical: &str, props: &Value) -> Result<Option<String>, CfnError> {
        if props.get("Name").is_some() {
            return required_property(props, "Name", logical).map(Some);
        }
        Ok(match self {
            Self::Recorder => Some(DEFAULT_RECORDER.into()),
            Self::Channel => None,
        })
    }

    fn creation_name(self, logical: &str, stack: &str, props: &Value) -> Result<String, CfnError> {
        Ok(self
            .explicit_name(logical, props)?
            .unwrap_or_else(|| generate_name(stack, logical, MAX_NAME)))
    }

    pub(super) fn validate_update(
        self,
        logical: &str,
        previous: &Value,
        props: &Value,
    ) -> Result<(), CfnError> {
        if self.explicit_name(logical, previous)? != self.explicit_name(logical, props)? {
            return Err(CfnError::Validation(format!(
                "{logical} cannot change Name in place. Remove the resource and create it in a separate stack update."
            )));
        }
        self.validate_configuration(logical, props)
    }

    fn validate_configuration(self, logical: &str, props: &Value) -> Result<(), CfnError> {
        self.validate_properties(logical, props)?;
        let required = match self {
            Self::Recorder => {
                match props.get("StartedOnCreate") {
                    None | Some(Value::Bool(false)) => {}
                    Some(Value::Bool(true)) => {
                        return Err(CfnError::ResourceFailed(format!(
                            "UnsupportedOperation: {logical} cannot set StartedOnCreate to true"
                        )));
                    }
                    Some(_) => {
                        return Err(CfnError::Validation(format!(
                            "{logical} requires boolean property StartedOnCreate"
                        )));
                    }
                }
                "RoleARN"
            }
            Self::Channel => "S3BucketName",
        };
        required_property(props, required, logical)?;
        Ok(())
    }
}

// Configuration Recorder and Delivery Channel use the same property names as the
// API, with a different initial letter, including members of nested structures.
fn lower_initials(value: &mut Value, logical: &str, depth: usize) -> Result<(), CfnError> {
    if depth > MAX_PROPERTY_DEPTH {
        return Err(CfnError::Validation(format!(
            "{logical} has too many nested properties"
        )));
    }
    match value {
        Value::Object(object) => {
            for (mut name, mut child) in std::mem::take(object) {
                let Some(initial) = name.get_mut(..1).filter(|initial| {
                    initial
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_uppercase)
                }) else {
                    return Err(CfnError::Validation(format!(
                        "{logical} has an invalid configuration property name"
                    )));
                };
                initial.make_ascii_lowercase();
                lower_initials(&mut child, logical, depth + 1)?;
                object.insert(name, child);
            }
        }
        Value::Array(items) => {
            for item in items {
                lower_initials(item, logical, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

impl Provisioner {
    pub(super) async fn put_config_recording_resource(
        &self,
        logical: &str,
        kind: Kind,
        props: &Value,
        put: Put<'_>,
    ) -> Result<ResolvedResource, CfnError> {
        kind.validate_configuration(logical, props)?;
        let (name, condition) = match put {
            Put::Create { stack } => (
                kind.creation_name(logical, stack, props)?,
                http::header::IF_NONE_MATCH,
            ),
            Put::Update { physical_id } => (physical_id.to_owned(), http::header::IF_MATCH),
        };
        let mut configuration = props.clone();
        configuration
            .as_object_mut()
            .ok_or(CfnError::Internal)?
            .remove("StartedOnCreate");
        lower_initials(&mut configuration, logical, 0)?;
        configuration["name"] = Value::from(name.as_str());
        let (operation, request) = match kind {
            Kind::Recorder => (
                "PutConfigurationRecorder",
                json!({"ConfigurationRecorder": configuration}),
            ),
            Kind::Channel => (
                "PutDeliveryChannel",
                json!({"DeliveryChannel": configuration}),
            ),
        };
        let mut headers = json_11_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("{CONFIG_TARGET}.{operation}"))
                .map_err(|_| CfnError::Internal)?,
        );
        headers.insert(condition, HeaderValue::from_static("*"));
        let (status, response) = self
            .call(
                CONFIG_SERVICE,
                Method::POST,
                "/",
                headers,
                Bytes::from(request.to_string()),
            )
            .await?;
        let response = provisioning_json_response(CONFIG_SERVICE, logical, status, &response)?;
        let attributes = match kind {
            Kind::Recorder => [(
                "ResourceARN".into(),
                required_response_string(&response["ConfigurationRecorder"], "arn", logical)?,
            )]
            .into(),
            Kind::Channel => BTreeMap::new(),
        };
        Ok(ResolvedResource {
            ref_value: name,
            attributes,
        })
    }

    pub(super) async fn delete_config_recording_resource(
        &self,
        kind: Kind,
        name: &str,
    ) -> Result<(), CfnError> {
        let (operation, request, not_found) = match kind {
            Kind::Recorder => (
                "DeleteConfigurationRecorder",
                json!({"ConfigurationRecorderName": name}),
                "NoSuchConfigurationRecorderException",
            ),
            Kind::Channel => (
                "DeleteDeliveryChannel",
                json!({"DeliveryChannelName": name}),
                "NoSuchDeliveryChannelException",
            ),
        };
        self.delete_aws_json_11(
            CONFIG_SERVICE,
            &format!("{CONFIG_TARGET}.{operation}"),
            request,
            name,
            &[not_found],
        )
        .await
    }
}
