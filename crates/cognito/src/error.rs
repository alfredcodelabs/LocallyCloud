//! Cognito User Pools exception contracts, separate from startup and token responses.
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::integration::authorization::Refusal;
#[derive(Debug, Clone)]
pub(crate) enum CognitoError {
    InvalidParameter,
    CodeMismatch,
    ExpiredCode,
    CodeDeliveryFailure,
    TooManyFailedAttempts,
    ResourceNotFound,
    UserNotFound,
    UsernameExists,
    InvalidPassword,
    NotAuthorized,
    UserNotConfirmed,
    AccessDenied,
    /// A same-account IAM denial with the AWS explanation.
    AccessDeniedExplained(String),
    Unsupported,
    UnsupportedProperty(&'static str),
    UnknownOperation,
    Internal,
}

const ACCESS_DENIED: &str = "AccessDeniedException";
const UNEXPLAINED_DENIAL: &str = "Caller is not authorized for this Cognito operation";
const ACCESS_DENIED_STATUS: u16 = 403;

/// AWS explains same-account IAM denials; other refusals keep the generic message.
impl From<Refusal> for CognitoError {
    fn from(refusal: Refusal) -> Self {
        match refusal.denial {
            Some(denial) => CognitoError::AccessDeniedExplained(denial.message()),
            None => CognitoError::AccessDenied,
        }
    }
}

impl CognitoError {
    pub(crate) fn into_aws(self) -> AwsError {
        let (code, message, status) = match self {
            Self::CodeMismatch => ("CodeMismatchException", "Invalid verification code", 400),
            Self::ExpiredCode => ("ExpiredCodeException", "Verification code has expired", 400),
            Self::CodeDeliveryFailure => (
                "CodeDeliveryFailureException",
                "Verification code delivery failed",
                400,
            ),
            Self::TooManyFailedAttempts => (
                "TooManyFailedAttemptsException",
                "Too many failed verification attempts",
                400,
            ),
            Self::AccessDenied => (ACCESS_DENIED, UNEXPLAINED_DENIAL, ACCESS_DENIED_STATUS),
            Self::AccessDeniedExplained(message) => {
                return AwsError::new(ACCESS_DENIED, message, ACCESS_DENIED_STATUS);
            }
            Self::UserNotConfirmed => ("UserNotConfirmedException", "User is not confirmed", 400),
            Self::InvalidParameter => (
                "InvalidParameterException",
                "Invalid request parameter",
                400,
            ),
            Self::ResourceNotFound => (
                "ResourceNotFoundException",
                "User pool or client not found",
                400,
            ),
            Self::UserNotFound => ("UserNotFoundException", "User does not exist", 400),
            Self::UsernameExists => ("UsernameExistsException", "User already exists", 400),
            Self::InvalidPassword => (
                "InvalidPasswordException",
                "Password does not meet policy",
                400,
            ),
            Self::NotAuthorized => (
                "NotAuthorizedException",
                "Incorrect username or password",
                400,
            ),
            Self::Unsupported => (
                "UnsupportedOperationException",
                "Cognito operation or property is not supported",
                400,
            ),
            Self::UnsupportedProperty(property) => {
                return AwsError::new(
                    "UnsupportedOperationException",
                    format!("Cognito configuration for {property} is not supported"),
                    400,
                );
            }
            Self::UnknownOperation => (
                "UnknownOperationException",
                "Unknown Cognito operation",
                400,
            ),
            Self::Internal => ("InternalErrorException", "Cognito request failed", 500),
        };
        AwsError::new(code, message, status)
    }
}

/// Return only an implemented, static operation name; never log arbitrary request headers.
pub(crate) fn operation_name(value: &str) -> Option<&'static str> {
    const OPERATIONS: &[&str] = &[
        "CreateUserPool",
        "DescribeUserPool",
        "GetUserPoolMfaConfig",
        "SetUserPoolMfaConfig",
        "ListUserPools",
        "DeleteUserPool",
        "CreateUserPoolClient",
        "DescribeUserPoolClient",
        "ListUserPoolClients",
        "DeleteUserPoolClient",
        "AdminCreateUser",
        "AdminSetUserPassword",
        "AdminGetUser",
        "GetUser",
        "ListUsers",
        "AdminDeleteUser",
        "AdminInitiateAuth",
        "SignUp",
        "ConfirmSignUp",
        "AdminConfirmSignUp",
        "InitiateAuth",
        "RespondToAuthChallenge",
        "AdminRespondToAuthChallenge",
    ];
    OPERATIONS.iter().copied().find(|name| *name == value)
}
