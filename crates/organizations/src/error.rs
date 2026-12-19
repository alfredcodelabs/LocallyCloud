use axum::response::Response;
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::registry::AwsProtocol;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Error {
    OuNotFound,
    DuplicateOu,
    OuNotEmpty,
    SourceParentNotFound,
    DestinationParentNotFound,
    RootNotFound,
    TargetNotFound,
    ChildNotFound,
    DuplicateAccount,
    PolicyNotFound,
    DuplicatePolicy,
    PolicyInUse,
    PolicyAlreadyAttached,
    PolicyNotAttached,
    PolicyTypeAlreadyEnabled,
    PolicyTypeNotEnabled,
    AwsManagedPolicy,
    MalformedPolicy,
    Constraint(&'static str),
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
            Self::OuNotFound => ("OrganizationalUnitNotFoundException", "The organizational unit could not be found.".to_owned(), 400),
            Self::DuplicateOu => ("DuplicateOrganizationalUnitException", "An organizational unit with that name already exists under the parent.".to_owned(), 400),
            Self::OuNotEmpty => ("OrganizationalUnitNotEmptyException", "The organizational unit still contains accounts or organizational units.".to_owned(), 400),
            Self::DestinationParentNotFound => ("DestinationParentNotFoundException", "The specified destination root or organizational unit could not be found.".to_owned(), 400),
            Self::RootNotFound => ("RootNotFoundException", "The specified root could not be found.".to_owned(), 400),
            Self::TargetNotFound => ("TargetNotFoundException", "The specified policy target could not be found.".to_owned(), 400),
            Self::ChildNotFound => ("ChildNotFoundException", "The specified child account or organizational unit could not be found.".to_owned(), 400),
            Self::SourceParentNotFound => ("SourceParentNotFoundException", "The account is not in the specified source parent.".to_owned(), 400),
            Self::DuplicateAccount => ("DuplicateAccountException", "The account is already in the destination parent.".to_owned(), 400),
            Self::PolicyNotFound => ("PolicyNotFoundException", "The policy could not be found.".to_owned(), 400),
            Self::DuplicatePolicy => ("DuplicatePolicyException", "A policy with that name already exists.".to_owned(), 400),
            Self::PolicyInUse => ("PolicyInUseException", "The policy is attached to an entity.".to_owned(), 400),
            Self::PolicyAlreadyAttached => ("DuplicatePolicyAttachmentException", "The policy is already attached to the target.".to_owned(), 400),
            Self::PolicyNotAttached => ("PolicyNotAttachedException", "The policy is not attached to the target.".to_owned(), 400),
            Self::PolicyTypeAlreadyEnabled => ("PolicyTypeAlreadyEnabledException", "The policy type is already enabled for this root.".to_owned(), 400),
            Self::PolicyTypeNotEnabled => ("PolicyTypeNotEnabledException", "The policy type is not enabled for this root.".to_owned(), 400),
            Self::AwsManagedPolicy => ("InvalidInputException", "AWS managed policies cannot be modified or deleted.".to_owned(), 400),
            Self::MalformedPolicy => ("MalformedPolicyDocumentException", "The service control policy document is malformed.".to_owned(), 400),
            Self::Constraint(message) => ("ConstraintViolationException", message.to_owned(), 400),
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
