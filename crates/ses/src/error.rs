use axum::response::Response;
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::integration::authorization::Refusal;
use locallycloud_core::registry::AwsProtocol;

#[derive(Debug)]
pub(crate) enum Error {
    BadRequest(&'static str),
    Rejected(&'static str),
    Missing,
    Exists,
    AccessDenied,
    /// A same-account IAM denial with the AWS explanation.
    AccessDeniedExplained(String),
    Capacity,
    Storage,
    Unsupported,
}
const UNEXPLAINED_DENIAL: &str = "Not authorized to perform this SES operation";
const ACCESS_DENIED_STATUS: u16 = 403;

/// AWS explains same-account IAM denials; other refusals keep the generic message.
impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        match refusal.denial {
            Some(denial) => Self::AccessDeniedExplained(denial.message()),
            None => Self::AccessDenied,
        }
    }
}

impl Error {
    fn access_denied_code(wire: crate::protocol::WireProtocol) -> &'static str {
        match wire {
            crate::protocol::WireProtocol::Query => "AccessDenied",
            crate::protocol::WireProtocol::RestJson => "AccessDeniedException",
        }
    }

    pub fn response(self, request_id: &str, wire: crate::protocol::WireProtocol) -> Response {
        use crate::protocol::WireProtocol::{Query, RestJson};
        let (code, message, status) = match (self, wire) {
            (Self::AccessDeniedExplained(message), _) => {
                return Self::render(
                    Self::access_denied_code(wire),
                    message,
                    ACCESS_DENIED_STATUS,
                    request_id,
                    wire,
                );
            }
            (Self::BadRequest(message), Query) => ("InvalidParameterValue", message, 400),
            (Self::BadRequest(message), RestJson) => ("BadRequestException", message, 400),
            (Self::Rejected(message), _) => ("MessageRejected", message, 400),
            (Self::Missing, Query) => (
                "InvalidParameterValue",
                "The specified resource does not exist",
                400,
            ),
            (Self::Missing, RestJson) => (
                "NotFoundException",
                "The specified resource does not exist",
                404,
            ),
            (Self::Exists, _) => (
                "AlreadyExistsException",
                "The specified resource already exists",
                400,
            ),
            (Self::AccessDenied, _) => (
                Self::access_denied_code(wire),
                UNEXPLAINED_DENIAL,
                ACCESS_DENIED_STATUS,
            ),
            (Self::Capacity, Query) => (
                "Throttling",
                "The local SES pending delivery budget is exhausted",
                400,
            ),
            (Self::Capacity, RestJson) => (
                "TooManyRequestsException",
                "The local SES pending delivery budget is exhausted",
                429,
            ),
            (Self::Storage, _) => (
                "InternalFailure",
                "SES state could not be committed or loaded",
                500,
            ),
            (Self::Unsupported, Query) => (
                "InvalidAction",
                "This SES operation is not implemented",
                400,
            ),
            (Self::Unsupported, RestJson) => (
                "NotFoundException",
                "This SES operation is not implemented",
                404,
            ),
        };
        Self::render(code, message, status, request_id, wire)
    }

    fn render(
        code: &str,
        message: impl Into<String>,
        status: u16,
        request_id: &str,
        wire: crate::protocol::WireProtocol,
    ) -> Response {
        let error = AwsError::new(code, message, status).with_request_id(request_id);
        if wire == crate::protocol::WireProtocol::Query {
            error
                .with_xml_namespace("http://ses.amazonaws.com/doc/2010-12-01/")
                .render(AwsProtocol::Query)
                .into_response()
        } else {
            error.render(AwsProtocol::RestJson).into_response()
        }
    }
}
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}
