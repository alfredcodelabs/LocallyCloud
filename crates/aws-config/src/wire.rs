//! AWS Config JSON 1.1 protocol and bounded input types.
use axum::response::Response;
use locallycloud_core::{error_mapping::AwsError, registry::AwsProtocol};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const CONTENT_TYPE: &str = "application/x-amz-json-1.1";
pub(super) const TARGET: &str = "StarlingDoveService";
pub(super) const MAX_TAGS: usize = 50;
const MAX_TAG_KEY: usize = 128;
const MAX_TAG_VALUE: usize = 256;
// Bound an authorization with 50 fully escaped tags.
pub(super) const BODY_LIMIT: usize = 128 * 1024;

#[derive(Debug)]
pub(super) enum Error {
    UnknownOperation,
    InvalidParameter,
    InvalidNextToken,
    Validation,
    NotFound,
    TooManyTags,
    Denied,
    Exists,
    Recording(super::recording::RecordingError),
    Unsupported(&'static str),
    Internal,
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Internal
    }
}

impl Error {
    pub(super) fn response(self, request_id: &str) -> Response {
        let (code, message, status) = match self {
            Self::UnknownOperation => ("UnknownOperationException", "Unknown operation", 400),
            Self::InvalidParameter => (
                "InvalidParameterValueException",
                "The request contains invalid parameters",
                400,
            ),
            Self::InvalidNextToken => (
                "InvalidNextTokenException",
                "The specified next token is not valid.",
                400,
            ),
            Self::Validation => (
                "ValidationException",
                "The request contains invalid parameters",
                400,
            ),
            Self::NotFound => (
                "ResourceNotFoundException",
                "The specified resource does not exist",
                400,
            ),
            Self::TooManyTags => (
                "TooManyTagsException",
                "The resource tag limit has been reached",
                400,
            ),
            Self::Denied => (
                "AccessDeniedException",
                "The request is not authorized",
                403,
            ),
            Self::Exists => (
                "ResourceAlreadyExistsException",
                "The aggregation authorization already exists",
                409,
            ),
            Self::Recording(error) => error.wire(),
            Self::Unsupported(feature) => ("UnsupportedOperation", feature, 400),
            Self::Internal => ("InternalFailure", "An internal error occurred", 500),
        };
        AwsError::new(code, message, status)
            .with_request_id(request_id)
            .render(AwsProtocol::Json11)
            .into_response()
    }
}

#[derive(Clone, Copy, Deserialize)]
pub(super) enum Operation {
    PutAggregationAuthorization,
    DescribeAggregationAuthorizations,
    DeleteAggregationAuthorization,
    ListTagsForResource,
    TagResource,
    UntagResource,
    PutConfigurationRecorder,
    DescribeConfigurationRecorders,
    DescribeConfigurationRecorderStatus,
    DeleteConfigurationRecorder,
    StartConfigurationRecorder,
    StopConfigurationRecorder,
    PutDeliveryChannel,
    DescribeDeliveryChannels,
    DescribeDeliveryChannelStatus,
    DeleteDeliveryChannel,
    DeliverConfigSnapshot,
}

impl Operation {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::PutAggregationAuthorization => "PutAggregationAuthorization",
            Self::DescribeAggregationAuthorizations => "DescribeAggregationAuthorizations",
            Self::DeleteAggregationAuthorization => "DeleteAggregationAuthorization",
            Self::ListTagsForResource => "ListTagsForResource",
            Self::TagResource => "TagResource",
            Self::UntagResource => "UntagResource",
            Self::PutConfigurationRecorder => "PutConfigurationRecorder",
            Self::DescribeConfigurationRecorders => "DescribeConfigurationRecorders",
            Self::DescribeConfigurationRecorderStatus => "DescribeConfigurationRecorderStatus",
            Self::DeleteConfigurationRecorder => "DeleteConfigurationRecorder",
            Self::StartConfigurationRecorder => "StartConfigurationRecorder",
            Self::StopConfigurationRecorder => "StopConfigurationRecorder",
            Self::PutDeliveryChannel => "PutDeliveryChannel",
            Self::DescribeDeliveryChannels => "DescribeDeliveryChannels",
            Self::DescribeDeliveryChannelStatus => "DescribeDeliveryChannelStatus",
            Self::DeleteDeliveryChannel => "DeleteDeliveryChannel",
            Self::DeliverConfigSnapshot => "DeliverConfigSnapshot",
        }
    }

    pub(super) fn action(self) -> String {
        format!("config:{}", self.name())
    }

    pub(super) fn writes(self) -> bool {
        !matches!(
            self,
            Self::DescribeAggregationAuthorizations
                | Self::ListTagsForResource
                | Self::DescribeConfigurationRecorders
                | Self::DescribeConfigurationRecorderStatus
                | Self::DescribeDeliveryChannels
                | Self::DescribeDeliveryChannelStatus
                | Self::StartConfigurationRecorder
                | Self::StopConfigurationRecorder
                | Self::DeliverConfigSnapshot
        )
    }

    pub(super) fn decode<T: DeserializeOwned>(self, bytes: &[u8]) -> Result<T, Error> {
        serde_json::from_slice(bytes).map_err(|_| match self {
            Self::PutAggregationAuthorization
            | Self::DescribeAggregationAuthorizations
            | Self::DeleteAggregationAuthorization => Error::InvalidParameter,
            _ => Error::Validation,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Pair {
    pub(super) authorized_account_id: String,
    pub(super) authorized_aws_region: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Put {
    pub(super) authorized_account_id: String,
    pub(super) authorized_aws_region: String,
    #[serde(default)]
    pub(super) tags: Vec<Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Page {
    #[serde(default)]
    pub(super) limit: u32,
    pub(super) next_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct TagPage {
    pub(super) resource_arn: String,
    #[serde(default)]
    pub(super) limit: u32,
    pub(super) next_token: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Tag {
    pub(super) key: String,
    pub(super) value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct TagWrite {
    pub(super) resource_arn: String,
    pub(super) tags: Vec<Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Untag {
    pub(super) resource_arn: String,
    pub(super) tag_keys: Vec<String>,
}

pub(super) fn validate_tags(
    tags: Vec<Tag>,
    allow_empty: bool,
) -> Result<BTreeMap<String, String>, Error> {
    if tags.len() > MAX_TAGS || (!allow_empty && tags.is_empty()) {
        return Err(Error::Validation);
    }
    let mut result = BTreeMap::new();
    for Tag { key, value } in tags {
        if !valid_key(&key)
            || value.chars().count() > MAX_TAG_VALUE
            || value.chars().any(char::is_control)
        {
            return Err(Error::Validation);
        }
        if result.insert(key, value).is_some() {
            return Err(Error::Validation);
        }
    }
    Ok(result)
}

pub(super) fn validate_keys(keys: Vec<String>) -> Result<BTreeSet<String>, Error> {
    if keys.is_empty() || keys.len() > MAX_TAGS || !keys.iter().all(|key| valid_key(key)) {
        return Err(Error::Validation);
    }
    Ok(keys.into_iter().collect())
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.chars().count() <= MAX_TAG_KEY
        && !key.to_ascii_lowercase().starts_with("aws:")
        && !key.chars().any(char::is_control)
}
