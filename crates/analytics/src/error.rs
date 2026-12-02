use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::integration::authorization::Refusal;

const ACCESS_DENIED: &str = "AccessDeniedException";
const UNEXPLAINED_DENIAL: &str = "User is not authorized to perform this action";
/// Glue reports AccessDeniedException with HTTP 400.
const ACCESS_DENIED_STATUS: u16 = 400;

/// AWS explains same-account IAM denials; other refusals keep the generic message.
impl From<Refusal> for AnalyticsError {
    fn from(refusal: Refusal) -> Self {
        match refusal.denial {
            Some(denial) => AnalyticsError::AccessDeniedExplained(denial.message()),
            None => AnalyticsError::AccessDenied,
        }
    }
}

#[derive(Debug)]
pub(crate) enum AnalyticsError {
    InvalidInput,
    Unsupported(&'static str),
    AlreadyExists,
    EntityNotFound,
    ConcurrentModification,
    AccessDenied,
    /// A same-account IAM denial with the AWS explanation.
    AccessDeniedExplained(String),
    UnknownOperation,
    Internal,
}

impl From<AnalyticsError> for AwsError {
    fn from(error: AnalyticsError) -> Self {
        let (code, message, status) = match error {
            AnalyticsError::Unsupported(message) => ("InvalidInputException", message, 400),
            AnalyticsError::InvalidInput => (
                "InvalidInputException",
                "The request contains invalid input",
                400,
            ),
            AnalyticsError::AlreadyExists => (
                "AlreadyExistsException",
                "The requested catalog resource already exists",
                400,
            ),
            AnalyticsError::EntityNotFound => (
                "EntityNotFoundException",
                "The requested catalog resource was not found",
                400,
            ),
            AnalyticsError::ConcurrentModification => (
                "ConcurrentModificationException",
                "The table was modified concurrently",
                400,
            ),
            AnalyticsError::AccessDenied => {
                (ACCESS_DENIED, UNEXPLAINED_DENIAL, ACCESS_DENIED_STATUS)
            }
            AnalyticsError::AccessDeniedExplained(message) => {
                return AwsError::new(ACCESS_DENIED, message, ACCESS_DENIED_STATUS);
            }
            AnalyticsError::UnknownOperation => (
                "UnknownOperationException",
                "The requested Glue operation is unknown",
                400,
            ),
            AnalyticsError::Internal => (
                "InternalServiceException",
                "Glue could not complete the request",
                500,
            ),
        };
        AwsError::new(code, message, status)
    }
}
