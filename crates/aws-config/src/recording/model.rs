use super::{Error, RecordingError};
use crate::wire::Tag;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(super) const DEFAULT_NAME: &str = "default";
pub(super) const MAX_NAME: usize = 256;
const MAX_OVERRIDE_DESCRIPTION: usize = 256;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct PutRecorder {
    pub(super) configuration_recorder: RecorderInput,
    #[serde(default)]
    pub(super) tags: Vec<Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RecorderInput {
    pub(super) name: Option<String>,
    #[serde(rename = "roleARN")]
    pub(super) role_arn: Option<String>,
    pub(super) recording_group: Option<RecordingGroup>,
    pub(super) recording_mode: Option<RecordingMode>,
    pub(super) arn: Option<String>,
    pub(super) service_principal: Option<String>,
    pub(super) recording_scope: Option<String>,
    pub(super) connector_arn: Option<String>,
    pub(super) scope_configuration: Option<Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Recorder {
    pub(super) name: String,
    pub(super) arn: String,
    #[serde(rename = "roleARN")]
    pub(super) role_arn: String,
    pub(super) recording_group: RecordingGroup,
    pub(super) recording_mode: RecordingMode,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RecordingGroup {
    #[serde(default)]
    all_supported: bool,
    #[serde(default)]
    include_global_resource_types: bool,
    #[serde(default)]
    resource_types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exclusion_by_resource_types: Option<ResourceTypes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recording_strategy: Option<RecordingStrategy>,
}

impl Default for RecordingGroup {
    fn default() -> Self {
        Self {
            all_supported: true,
            include_global_resource_types: false,
            resource_types: Vec::new(),
            exclusion_by_resource_types: None,
            recording_strategy: None,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResourceTypes {
    resource_types: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordingStrategy {
    use_only: Strategy,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
enum Strategy {
    #[serde(rename = "ALL_SUPPORTED_RESOURCE_TYPES")]
    AllSupported,
    #[serde(rename = "INCLUSION_BY_RESOURCE_TYPES")]
    Include,
    #[serde(rename = "EXCLUSION_BY_RESOURCE_TYPES")]
    Exclude,
}

impl RecordingGroup {
    pub(super) fn validate(&self) -> Result<(), Error> {
        let has_inclusions = !self.resource_types.is_empty();
        let exclusions = self
            .exclusion_by_resource_types
            .as_ref()
            .map(|types| types.resource_types.as_slice());
        let strategy = self.recording_strategy.as_ref().map(|value| value.use_only);
        let valid = match strategy {
            Some(Strategy::AllSupported) | None if self.all_supported => {
                !has_inclusions && exclusions.is_none()
            }
            Some(Strategy::Include) | None => {
                !self.all_supported
                    && !self.include_global_resource_types
                    && has_inclusions
                    && exclusions.is_none()
            }
            Some(Strategy::Exclude) => {
                !self.all_supported && exclusions.is_some_and(|values| !values.is_empty())
            }
            Some(Strategy::AllSupported) => false,
        };
        if !valid
            || !valid_resource_types(&self.resource_types)
            || exclusions.is_some_and(|values| !valid_resource_types(values))
        {
            return Err(RecordingError::RecordingGroup.into());
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RecordingMode {
    recording_frequency: RecordingFrequency,
    #[serde(default)]
    recording_mode_overrides: Vec<RecordingModeOverride>,
}

impl Default for RecordingMode {
    fn default() -> Self {
        Self {
            recording_frequency: RecordingFrequency::Continuous,
            recording_mode_overrides: Vec::new(),
        }
    }
}

impl RecordingMode {
    pub(super) fn validate(&self) -> Result<(), Error> {
        // RecordingModeOverrides has max 1 in the AWS Config SDK model.
        if self.recording_mode_overrides.len() > 1 {
            return Err(Error::Validation);
        }
        for item in &self.recording_mode_overrides {
            if item.resource_types.is_empty()
                || !valid_resource_types(&item.resource_types)
                || item.description.as_ref().is_some_and(|description| {
                    description.is_empty() || description.chars().count() > MAX_OVERRIDE_DESCRIPTION
                })
            {
                return Err(Error::Validation);
            }
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordingModeOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    recording_frequency: RecordingFrequency,
    resource_types: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum RecordingFrequency {
    Continuous,
    Daily,
}

fn valid_resource_types(values: &[String]) -> bool {
    values.iter().all(|value| {
        let mut parts = value.split("::");
        matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some("AWS"), Some(service), Some(resource), None)
                if [service, resource].into_iter().all(|part| {
                    !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
                })
        )
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct PutChannel {
    pub(super) delivery_channel: Channel,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Channel {
    #[serde(default = "default_name")]
    pub(super) name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) s3_bucket_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) s3_key_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) s3_kms_key_arn: Option<String>,
    #[serde(rename = "snsTopicARN", skip_serializing_if = "Option::is_none")]
    pub(super) sns_topic_arn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) config_snapshot_delivery_properties: Option<SnapshotProperties>,
}

fn default_name() -> String {
    DEFAULT_NAME.into()
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SnapshotProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    delivery_frequency: Option<SnapshotFrequency>,
}

#[derive(Clone, Deserialize, Serialize)]
enum SnapshotFrequency {
    #[serde(rename = "One_Hour")]
    One,
    #[serde(rename = "Three_Hours")]
    Three,
    #[serde(rename = "Six_Hours")]
    Six,
    #[serde(rename = "Twelve_Hours")]
    Twelve,
    #[serde(rename = "TwentyFour_Hours")]
    TwentyFour,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct RecorderSelector {
    pub(super) arn: Option<String>,
    pub(super) service_principal: Option<String>,
    #[serde(default)]
    pub(super) configuration_recorder_names: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct ChannelSelector {
    #[serde(default)]
    pub(super) delivery_channel_names: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct RecorderName {
    pub(super) configuration_recorder_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct ChannelName {
    pub(super) delivery_channel_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SnapshotChannelName {
    pub(super) delivery_channel_name: String,
}
