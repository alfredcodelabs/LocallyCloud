use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::integration::authorization::Refusal;

#[derive(Debug)]
pub(crate) enum SsmError {
    Serialization,
    UnsupportedOperation(&'static str),
    ResourceNotFound,
    ResourcePolicyInvalidParameter,
    ResourcePolicyNotFound,
    ResourcePolicyConflict,
    ResourcePolicyLimitExceeded,
    ResourcePolicyAggregateLimit,
    MalformedResourcePolicyDocument,
    Validation,
    ValidationMessage(&'static str),
    UnknownOperation,
    UnsupportedParameterType,
    ParameterAlreadyExists,
    ParameterNotFound,
    ParameterVersionNotFound,
    ParameterVersionLabelLimitExceeded,
    ParameterMaxVersionLimitExceeded,
    InvalidKeyId,
    InvalidResourceType,
    InvalidResourceId,
    InvalidNextToken,
    InvalidFilterKey,
    InvalidFilterOption,
    InvalidFilterValue,
    Internal,
    Persistence,
    AccessDenied,
    /// A same-account IAM denial with the AWS explanation.
    AccessDeniedExplained(String),
}

const ACCESS_DENIED: &str = "AccessDeniedException";
const UNEXPLAINED_DENIAL: &str = "Not authorized to access the parameter";
const ACCESS_DENIED_STATUS: u16 = 403;

/// AWS explains same-account IAM denials; other refusals keep the generic message.
impl From<Refusal> for SsmError {
    fn from(refusal: Refusal) -> Self {
        match refusal.denial {
            Some(denial) => SsmError::AccessDeniedExplained(denial.message()),
            None => SsmError::AccessDenied,
        }
    }
}

impl From<SsmError> for AwsError {
    fn from(error: SsmError) -> Self {
        let (code, message, status) = match error {
            SsmError::UnsupportedOperation(member) => return AwsError::new("UnsupportedOperation", format!("{member} is not implemented"), 400),
            SsmError::ResourceNotFound => ("ResourceNotFoundException", "The specified parameter to be shared could not be found.", 400),
            SsmError::ResourcePolicyInvalidParameter => ("ResourcePolicyInvalidParameterException", "One or more parameters specified for the call aren't valid.", 400),
            SsmError::ResourcePolicyNotFound => ("ResourcePolicyNotFoundException", "No policies with the specified policy ID and hash could be found.", 400),
            SsmError::ResourcePolicyConflict => ("ResourcePolicyConflictException", "The hash provided in the call doesn't match the stored hash.", 400),
            SsmError::ResourcePolicyAggregateLimit => return AwsError::new("UnsupportedOperation", format!("Combined resource policies exceed this emulator's native safety ceiling of {} bytes, including policy IDs and hashes; this is not an AWS quota", crate::model::MAX_NATIVE_RESOURCE_POLICY_BYTES), 400),
            SsmError::ResourcePolicyLimitExceeded => return AwsError::new("ResourcePolicyLimitExceededException", format!("A policy can't be greater than {} bytes in size.", crate::model::RESOURCE_POLICY_BYTES), 400),
            SsmError::MalformedResourcePolicyDocument => ("MalformedResourcePolicyDocumentException", "The specified policy document is malformed or invalid.", 400),
            SsmError::AccessDenied => (ACCESS_DENIED, UNEXPLAINED_DENIAL, ACCESS_DENIED_STATUS),
            SsmError::AccessDeniedExplained(message) => {
                return AwsError::new(ACCESS_DENIED, message, ACCESS_DENIED_STATUS);
            }
            SsmError::InvalidNextToken => {
                ("InvalidNextToken", "The specified token is invalid", 400)
            }
            SsmError::InvalidFilterKey => (
                "InvalidFilterKey",
                "The specified filter key is unsupported",
                400,
            ),
            SsmError::InvalidFilterOption => (
                "InvalidFilterOption",
                "The specified filter option is invalid",
                400,
            ),
            SsmError::InvalidFilterValue => (
                "InvalidFilterValue",
                "The specified filter value is invalid",
                400,
            ),
            SsmError::Serialization => (
                "SerializationException",
                "The request could not be deserialized",
                400,
            ),
            SsmError::ValidationMessage(message) => ("ValidationException", message, 400),
            SsmError::Validation => (
                "ValidationException",
                "The request contains invalid parameters",
                400,
            ),
            SsmError::UnknownOperation => (
                "UnknownOperationException",
                "The requested SSM operation is not supported by this milestone",
                400,
            ),
            SsmError::UnsupportedParameterType => (
                "UnsupportedParameterType",
                "Only String, StringList and SecureString parameter types are supported",
                400,
            ),
            SsmError::ParameterAlreadyExists => (
                "ParameterAlreadyExists",
                "The parameter already exists and overwrite was not enabled",
                400,
            ),
            SsmError::InvalidKeyId => {
                ("InvalidKeyId", "The KMS key is invalid or unavailable", 400)
            }
            SsmError::ParameterVersionLabelLimitExceeded => (
                "ParameterVersionLabelLimitExceeded",
                "The parameter version cannot have more labels",
                400,
            ),
            SsmError::ParameterMaxVersionLimitExceeded => (
                "ParameterMaxVersionLimitExceeded",
                "The oldest parameter version has labels and cannot be overwritten",
                400,
            ),
            SsmError::ParameterVersionNotFound => (
                "ParameterVersionNotFound",
                "The requested parameter version was not found",
                400,
            ),
            SsmError::ParameterNotFound => (
                "ParameterNotFound",
                "The requested parameter was not found",
                400,
            ),
            SsmError::InvalidResourceType => (
                "InvalidResourceType",
                "The resource type must be Parameter",
                400,
            ),
            SsmError::InvalidResourceId => (
                "InvalidResourceId",
                "The requested parameter resource was not found",
                400,
            ),
            SsmError::Internal | SsmError::Persistence => (
                "InternalServerError",
                "The request could not be completed",
                500,
            ),
        };
        AwsError::new(code, message, status)
    }
}
