use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::integration::authorization::{AuthorizationError, Refusal};
use locallycloud_core::integration::kms::KmsInternalError;

#[derive(Debug)]
pub(crate) enum SecretsError {
    InvalidParameter,
    PasswordLengthTooShort,
    PasswordCharacterTypeExcluded,
    PasswordCharactersExcluded,
    InvalidRequest,
    ServiceManaged,
    InvalidNextToken,
    InvalidSortBy(String),
    InvalidSortOrder(String),
    ResourceExists,
    ResourceNotFound,
    EncryptionFailure,
    DecryptionFailure,
    AccessDenied,
    /// A same-account IAM denial with the AWS explanation.
    AccessDeniedExplained(String),
    UnsupportedOperation,
    UnsupportedField(&'static str),
    PaginationCapacity,
    UnknownOperation,
    Internal,
    Persistence,
}

const ACCESS_DENIED: &str = "AccessDeniedException";
const UNEXPLAINED_DENIAL: &str = "The request is not authorized";
/// Secrets Manager reports AccessDeniedException with HTTP 400.
const ACCESS_DENIED_STATUS: u16 = 400;

impl SecretsError {
    /// AWS explains same-account IAM denials; other refusals keep the generic message.
    pub(crate) fn from_refusal(refusal: Refusal) -> Self {
        match refusal.denial {
            Some(denial) => Self::AccessDeniedExplained(denial.message()),
            None => Self::from_authorization(refusal.error),
        }
    }

    pub(crate) fn from_authorization(error: AuthorizationError) -> Self {
        match error {
            AuthorizationError::Denied => Self::AccessDenied,
            AuthorizationError::Unavailable
            | AuthorizationError::InvalidRequest
            | AuthorizationError::Internal => Self::Internal,
        }
    }

    pub(crate) fn from_encrypt(error: KmsInternalError) -> Self {
        match error {
            KmsInternalError::AccessDenied => Self::AccessDenied,
            KmsInternalError::Unavailable | KmsInternalError::Internal => Self::EncryptionFailure,
            KmsInternalError::InvalidRequest
            | KmsInternalError::NotFound
            | KmsInternalError::Disabled
            | KmsInternalError::InvalidState
            | KmsInternalError::InvalidCiphertext => Self::EncryptionFailure,
        }
    }

    pub(crate) fn from_decrypt(error: KmsInternalError) -> Self {
        match error {
            KmsInternalError::AccessDenied => Self::AccessDenied,
            KmsInternalError::Unavailable | KmsInternalError::Internal => Self::DecryptionFailure,
            KmsInternalError::InvalidRequest
            | KmsInternalError::NotFound
            | KmsInternalError::Disabled
            | KmsInternalError::InvalidState
            | KmsInternalError::InvalidCiphertext => Self::DecryptionFailure,
        }
    }
}

impl From<SecretsError> for AwsError {
    fn from(error: SecretsError) -> Self {
        let (code, message, status) = match error {
            SecretsError::InvalidParameter => (
                "InvalidParameterException",
                "The request contains invalid parameters",
                400,
            ),
            SecretsError::PasswordLengthTooShort => (
                "InvalidParameterException",
                "Password length is too short based on the required types.",
                400,
            ),
            SecretsError::PasswordCharacterTypeExcluded => (
                "InvalidParameterException",
                "All characters of the desired type have been excluded.",
                400,
            ),
            SecretsError::PasswordCharactersExcluded => (
                "InvalidRequestException",
                "All characters have been excluded from selection.",
                400,
            ),
            SecretsError::InvalidRequest => (
                "InvalidRequestException",
                "The request is not valid for the current secret state",
                400,
            ),
            SecretsError::ServiceManaged => (
                "InvalidRequestException",
                "The secret is managed by another service, and you must use that service to update it",
                400,
            ),
            SecretsError::InvalidNextToken => (
                "InvalidNextTokenException",
                "The pagination token is invalid for this request",
                400,
            ),
            SecretsError::InvalidSortBy(value) => {
                return invalid_sort_value(
                    "sortBy",
                    &value,
                    "last-accessed-date, name, created-date, last-changed-date",
                );
            }
            SecretsError::InvalidSortOrder(value) => {
                return invalid_sort_value("sortOrder", &value, "asc, desc");
            }
            SecretsError::ResourceExists => (
                "ResourceExistsException",
                "The requested secret or version already exists",
                400,
            ),
            SecretsError::ResourceNotFound => (
                "ResourceNotFoundException",
                "The requested secret or version was not found",
                400,
            ),
            SecretsError::EncryptionFailure => (
                "EncryptionFailure",
                "Secrets Manager could not encrypt the secret value",
                400,
            ),
            SecretsError::DecryptionFailure => (
                "DecryptionFailure",
                "Secrets Manager could not decrypt the secret value",
                400,
            ),
            SecretsError::AccessDenied => (ACCESS_DENIED, UNEXPLAINED_DENIAL, ACCESS_DENIED_STATUS),
            SecretsError::AccessDeniedExplained(message) => {
                return AwsError::new(ACCESS_DENIED, message, ACCESS_DENIED_STATUS);
            }
            SecretsError::UnsupportedOperation => (
                "UnsupportedOperationException",
                "The requested Secrets Manager operation is not implemented",
                400,
            ),
            SecretsError::UnsupportedField(field) => {
                return AwsError::new(
                    "UnsupportedOperationException",
                    format!("The {field} parameter is not implemented"),
                    400,
                );
            }
            SecretsError::PaginationCapacity => (
                "UnsupportedOperationException",
                "The native Secrets Manager pagination safeguard was exceeded",
                400,
            ),
            SecretsError::UnknownOperation => (
                "UnknownOperationException",
                "The requested Secrets Manager operation is unknown",
                400,
            ),
            SecretsError::Internal | SecretsError::Persistence => (
                "InternalServiceError",
                "Secrets Manager could not complete the request",
                500,
            ),
        };
        AwsError::new(code, message, status)
    }
}

fn invalid_sort_value(field: &str, value: &str, allowed: &str) -> AwsError {
    AwsError::new(
        "ValidationException",
        format!("1 validation error detected: Value '{value}' at '{field}' failed to satisfy constraint: Member must satisfy enum value set: [{allowed}]"),
        400,
    )
}
