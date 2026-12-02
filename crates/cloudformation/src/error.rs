//! CloudFormation error model, rendered as a Query-protocol XML error.

use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::integration::authorization::Refusal;
use locallycloud_core::registry::AwsProtocol;

pub const CFN_XMLNS: &str = "http://cloudformation.amazonaws.com/doc/2010-05-15/";

const ACCESS_DENIED: &str = "AccessDenied";
const UNEXPLAINED_DENIAL: &str = "Not authorized to perform this CloudFormation operation";
const ACCESS_DENIED_STATUS: u16 = 403;

/// The Query AccessDenied error; AWS explains same-account IAM denials.
pub(crate) fn access_denied(refusal: &Refusal, request_id: &str) -> axum::response::Response {
    locallycloud_core::observability::log_service_error(
        "cloudformation",
        None,
        request_id,
        ACCESS_DENIED,
        ACCESS_DENIED_STATUS,
    );
    AwsError::new(
        ACCESS_DENIED,
        refusal.message_or(UNEXPLAINED_DENIAL),
        ACCESS_DENIED_STATUS,
    )
    .with_request_id(request_id.to_owned())
    .with_xml_namespace(CFN_XMLNS)
    .render(AwsProtocol::Query)
    .into_response()
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CfnError {
    #[error("{0}")]
    AccessDenied(String),
    #[error("{0}")]
    TokenAlreadyExists(String),
    #[error("{0}")]
    ChangeSetNotFound(String),
    /// Client validation failure (missing/invalid parameters, stack-does-not-exist, …).
    #[error("{0}")]
    Validation(String),
    /// A stack with the same name already exists.
    #[error("{0}")]
    AlreadyExists(String),
    /// A resource failed to provision during a stack operation.
    #[error("{0}")]
    ResourceFailed(String),
    /// The caller did not acknowledge IAM resources in the template.
    #[error("{0}")]
    InsufficientCapabilities(String),
    /// The change set cannot run in its current status.
    #[error("{0}")]
    InvalidChangeSetStatus(String),
    /// An unsupported operation was requested.
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    LimitExceeded(String),
    #[error("Internal error.")]
    Internal,
}

impl CfnError {
    pub fn code(&self) -> &'static str {
        match self {
            CfnError::AccessDenied(_) => "AccessDenied",
            CfnError::TokenAlreadyExists(_) => "TokenAlreadyExistsException",
            CfnError::ChangeSetNotFound(_) => "ChangeSetNotFound",
            CfnError::Validation(_) => "ValidationError",
            CfnError::AlreadyExists(_) => "AlreadyExistsException",
            CfnError::ResourceFailed(_) => "ResourceFailed",
            CfnError::InsufficientCapabilities(_) => "InsufficientCapabilitiesException",
            CfnError::InvalidChangeSetStatus(_) => "InvalidChangeSetStatus",
            CfnError::Unsupported(_) => "UnsupportedOperation",
            CfnError::LimitExceeded(_) => "LimitExceededException",
            CfnError::Internal => "InternalFailure",
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            CfnError::AccessDenied(_) => 403,
            CfnError::TokenAlreadyExists(_) => 400,
            CfnError::ChangeSetNotFound(_) => 404,
            CfnError::AlreadyExists(_) => 400,
            CfnError::Validation(_) => 400,
            CfnError::InvalidChangeSetStatus(_) => 400,
            CfnError::Unsupported(_) => 400,
            CfnError::ResourceFailed(_) => 400,
            CfnError::InsufficientCapabilities(_) => 400,
            CfnError::LimitExceeded(_) => 400,
            CfnError::Internal => 500,
        }
    }

    fn sender_fault(&self) -> bool {
        !matches!(self, CfnError::Internal)
    }

    pub fn into_response(
        self,
        request_id: &str,
        operation: Option<&str>,
    ) -> axum::response::Response {
        locallycloud_core::observability::log_service_error(
            "cloudformation",
            operation,
            request_id,
            self.code(),
            self.http_status(),
        );
        let mut err = AwsError::new(self.code(), self.to_string(), self.http_status())
            .with_request_id(request_id.to_string())
            .with_xml_namespace(CFN_XMLNS);
        err.sender_fault = self.sender_fault();
        err.render(AwsProtocol::Query).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn does_not_exist_is_400_validation() {
        let e = CfnError::Validation("Stack with id s does not exist".into());
        assert_eq!(e.code(), "ValidationError");
        assert_eq!(e.http_status(), 400);
    }
}
