use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::integration::authorization::Refusal;

const ACCESS_DENIED: &str = "AccessDeniedException";
const UNEXPLAINED_DENIAL: &str = "The caller is not authorized to use this key";
/// KMS reports AccessDeniedException with HTTP 400.
const ACCESS_DENIED_STATUS: u16 = 400;

#[derive(Debug, Clone)]
pub(crate) enum KmsError {
    Serialization,
    Validation,
    InvalidAliasName,
    InvalidMarker,
    InvalidGrantToken,
    TagLimitExceeded,
    LimitExceeded,
    GrantLimit,
    GrantNotFound,
    Conflict,
    AlreadyExists,
    NotFound,
    InvalidState,
    Disabled,
    InvalidCiphertext,
    AccessDenied,
    /// A same-account IAM denial with the AWS explanation.
    AccessDeniedExplained(String),
    PolicyLockout,
    Unsupported,
    Internal,
    MissingMasterKey,
    InvalidMasterKey,
    StoredKeyUnavailable,
}

/// AWS explains same-account IAM denials; other refusals keep the generic message.
impl From<Refusal> for KmsError {
    fn from(refusal: Refusal) -> Self {
        match refusal.denial {
            Some(denial) => KmsError::AccessDeniedExplained(denial.message()),
            None => KmsError::AccessDenied,
        }
    }
}

impl KmsError {
    pub(crate) fn startup_message(self) -> &'static str {
        match self {
            Self::MissingMasterKey => "LOCALLYCLOUD_KMS_MASTER_KEY is required",
            Self::InvalidMasterKey => "LOCALLYCLOUD_KMS_MASTER_KEY must be base64 for exactly 32 bytes",
            Self::StoredKeyUnavailable => "stored KMS key cannot be decrypted; restore the original master key or check the state database",
            _ => "KMS state could not be loaded; check the state database",
        }
    }

    pub(crate) fn into_aws(self) -> AwsError {
        let (code, message, status) = match self {
            Self::Conflict => (
                "ConflictException",
                "An automatic rotation is scheduled within the next 20 minutes",
                400,
            ),
            Self::InvalidMarker => (
                "InvalidMarkerException",
                "The pagination marker is invalid",
                400,
            ),
            Self::InvalidGrantToken => (
                "InvalidGrantTokenException",
                "The grant token is invalid",
                400,
            ),
            Self::TagLimitExceeded => (
                "LimitExceededException",
                "A KMS key cannot have more than 50 tags",
                400,
            ),
            Self::Serialization => (
                "SerializationException",
                "The request could not be deserialized",
                400,
            ),
            Self::Validation => (
                "ValidationException",
                "The request contains invalid parameters",
                400,
            ),
            Self::InvalidAliasName => (
                "InvalidAliasNameException",
                "The alias name is invalid",
                400,
            ),
            Self::LimitExceeded => (
                "LimitExceededException",
                "The alias name exceeds the maximum length",
                400,
            ),
            Self::GrantLimit => (
                "LimitExceededException",
                "The key has reached the maximum number of grants",
                400,
            ),
            Self::GrantNotFound => (
                "NotFoundException",
                "The requested grant was not found",
                400,
            ),
            Self::AlreadyExists => (
                "AlreadyExistsException",
                "The requested alias already exists",
                400,
            ),
            Self::NotFound => ("NotFoundException", "The requested key was not found", 400),
            Self::Disabled => ("DisabledException", "The key is disabled", 400),
            Self::InvalidState => (
                "KMSInvalidStateException",
                "The key is not in a valid state for this operation",
                400,
            ),
            Self::InvalidCiphertext => (
                "InvalidCiphertextException",
                "The ciphertext or encryption context is invalid",
                400,
            ),
            Self::PolicyLockout => (
                "MalformedPolicyDocumentException",
                "The new key policy will not allow you to update the key policy in the future",
                400,
            ),
            Self::AccessDenied => (ACCESS_DENIED, UNEXPLAINED_DENIAL, ACCESS_DENIED_STATUS),
            Self::AccessDeniedExplained(message) => {
                return AwsError::new(ACCESS_DENIED, message, ACCESS_DENIED_STATUS);
            }
            Self::Unsupported => (
                "UnsupportedOperationException",
                "This KMS operation or parameter is not supported by this milestone",
                400,
            ),
            Self::Internal
            | Self::MissingMasterKey
            | Self::InvalidMasterKey
            | Self::StoredKeyUnavailable => (
                "KMSInternalException",
                "The request could not be completed",
                500,
            ),
        };
        AwsError::new(code, message, status)
    }
}

pub(crate) fn unknown_operation() -> AwsError {
    AwsError::new(
        "UnknownOperationException",
        "The requested KMS operation is not supported",
        400,
    )
}
