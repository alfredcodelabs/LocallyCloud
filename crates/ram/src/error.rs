use axum::response::Response;
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::integration::authorization::{AuthorizationError, Refusal};
use locallycloud_core::integration::sharing::SharingError;
use locallycloud_core::registry::AwsProtocol;

#[derive(Debug)]
pub(crate) enum RamError {
    InvalidParameter,
    InvalidNextToken,
    MalformedArn,
    UnknownResource,
    NotPermitted,
    IdempotentMismatch,
    ResourceLimit,
    TagLimit,
    TagPolicy,
    Denied(String),
    Unsupported(&'static str),
    Safeguard,
    UnknownOperation,
    Unavailable,
    Internal,
}

impl From<SharingError> for RamError {
    fn from(error: SharingError) -> Self {
        match error {
            SharingError::Denied => Self::NotPermitted,
            SharingError::InvalidRequest => Self::InvalidParameter,
            SharingError::Unavailable => Self::Unavailable,
            SharingError::Unsupported => {
                Self::Unsupported("organization or resource inventory capability")
            }
        }
    }
}

impl From<AuthorizationError> for RamError {
    fn from(error: AuthorizationError) -> Self {
        match error {
            AuthorizationError::Denied => Self::Denied("The request is not authorized".into()),
            AuthorizationError::InvalidRequest => Self::InvalidParameter,
            AuthorizationError::Unavailable => Self::Unavailable,
            AuthorizationError::Internal => Self::Internal,
        }
    }
}

impl From<Refusal> for RamError {
    fn from(error: Refusal) -> Self {
        if error.error == AuthorizationError::Denied {
            Self::Denied(error.message_or("The request is not authorized"))
        } else {
            error.error.into()
        }
    }
}

impl RamError {
    pub(crate) fn response(self, request_id: &str) -> Response {
        let (code, message, status) = match self {
            Self::InvalidParameter => (
                "InvalidParameterException",
                "The request contains invalid parameters".into(),
                400,
            ),
            Self::InvalidNextToken => (
                "InvalidNextTokenException",
                "The pagination token is invalid for this request".into(),
                400,
            ),
            Self::MalformedArn => (
                "MalformedArnException",
                "The resource ARN is invalid".into(),
                400,
            ),
            Self::UnknownResource => (
                "UnknownResourceException",
                "The requested resource could not be found".into(),
                400,
            ),
            Self::NotPermitted => (
                "OperationNotPermittedException",
                "The operation is not permitted for this organization or resource".into(),
                400,
            ),
            Self::IdempotentMismatch => (
                "IdempotentParameterMismatchException",
                "The client token was already used with different parameters".into(),
                400,
            ),
            Self::ResourceLimit => (
                "ResourceShareLimitExceededException",
                "The request exceeds the AWS RAM resource-share association limit".into(),
                400,
            ),
            Self::TagLimit => (
                "TagLimitExceededException",
                "The request exceeds the AWS RAM tag limit".into(),
                400,
            ),
            Self::TagPolicy => (
                "TagPolicyViolationException",
                "The request contains an invalid or reserved tag key".into(),
                400,
            ),
            Self::Denied(message) => ("AccessDeniedException", message, 403),
            Self::Unsupported(field) => (
                "UnsupportedOperationException",
                format!("The native RAM implementation does not support {field}"),
                400,
            ),
            Self::Safeguard => (
                "UnsupportedOperationException",
                "The request exceeds the native RAM persistence or transport safeguard".into(),
                400,
            ),
            Self::UnknownOperation => (
                "UnknownOperationException",
                "The requested RAM operation is not implemented".into(),
                400,
            ),
            Self::Unavailable => (
                "ServiceUnavailableException",
                "The resource sharing service is unavailable".into(),
                503,
            ),
            Self::Internal => (
                "ServerInternalException",
                "The resource sharing state could not be committed or loaded".into(),
                500,
            ),
        };
        AwsError::new(code, message, status)
            .with_request_id(request_id)
            .render(AwsProtocol::RestJson)
            .into_response()
    }
}
