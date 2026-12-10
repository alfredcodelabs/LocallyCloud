use axum::response::Response;
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::registry::AwsProtocol;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Error {
    AccessDenied,
    DependencyDenied,
    AlreadyInOrganization,
    NotInOrganization,
    AccountNotFound,
    ParentNotFound,
    HandshakeNotFound,
    HandshakeAlreadyCompleted,
    HandshakeAccountAlreadyInOrganization,
    InvalidHandshakeTransition,
    ManagementAccountCannotLeave,
    OrganizationNotEmpty,
    DuplicateHandshake,
    InvalidInput(&'static str),
    Serialization,
    UnknownOperation,
    Unsupported(&'static str),
    Internal,
    NativeCapacity,
}

impl Error {
    pub(crate) fn response(self, request_id: &str) -> Response {
        let (code, message, status) = match self {
            Self::AccessDenied => ("AccessDeniedException", "You don't have permissions to perform the requested operation.".to_owned(), 400),
            Self::DependencyDenied => ("AccessDeniedForDependencyException", "The operation requires permission to create the Organizations service-linked role.".to_owned(), 400),
            Self::AlreadyInOrganization => ("AlreadyInOrganizationException", "This account is already a member of an organization.".to_owned(), 400),
            Self::NotInOrganization => ("AWSOrganizationsNotInUseException", "The account isn't a member of an organization.".to_owned(), 400),
            Self::AccountNotFound => ("AccountNotFoundException", "The specified account couldn't be found in the organization.".to_owned(), 400),
            Self::ParentNotFound => ("ParentNotFoundException", "The specified root or parent could not be found.".to_owned(), 400),
            Self::HandshakeNotFound => ("HandshakeNotFoundException", "The specified handshake couldn't be found.".to_owned(), 400),
            Self::HandshakeAlreadyCompleted => ("HandshakeAlreadyInStateException", "The specified handshake has already been completed.".to_owned(), 400),
            Self::HandshakeAccountAlreadyInOrganization => ("HandshakeConstraintViolationException", "The invited account is already a member of an organization.".to_owned(), 400),
            Self::InvalidHandshakeTransition => ("InvalidHandshakeTransitionException", "The requested handshake transition is not valid.".to_owned(), 400),
            Self::ManagementAccountCannotLeave => ("ConstraintViolationException", "The management account cannot leave the organization.".to_owned(), 400),
            Self::OrganizationNotEmpty => ("OrganizationNotEmptyException", "The organization still contains member accounts.".to_owned(), 400),
            Self::DuplicateHandshake => ("DuplicateHandshakeException", "An active invitation already exists for the account.".to_owned(), 400),
            Self::InvalidInput(field) => ("InvalidInputException", format!("The {field} parameter is invalid."), 400),
            Self::Serialization => ("SerializationException", "The request could not be deserialized.".to_owned(), 400),
            Self::UnknownOperation => ("UnknownOperationException", "The requested Organizations operation is unknown.".to_owned(), 400),
            Self::Unsupported(field) => ("UnsupportedOperation", format!("{field} is not implemented by native Organizations membership."), 400),
            Self::NativeCapacity => ("UnsupportedOperation", "The native Organizations safety ceiling was exceeded; this is not an AWS quota.".to_owned(), 400),
            Self::Internal => ("ServiceException", "Organizations state is unavailable; the operation was not completed.".to_owned(), 500),
        };
        AwsError::new(code, message, status)
            .with_request_id(request_id)
            .render(AwsProtocol::Json11)
            .into_response()
    }
}
