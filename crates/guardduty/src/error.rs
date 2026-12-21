use axum::response::Response;
use locallycloud_core::{error_mapping::AwsError, registry::AwsProtocol};

#[derive(Debug)]
pub(crate) enum Error {
    Invalid(&'static str),
    MissingDetector,
    DetectorExists,
    Denied,
    Unsupported(&'static str),
    Internal,
}

impl Error {
    pub fn response(self, request_id: &str) -> Response {
        let (code, message, status) = match self {
            Self::Invalid(member) => (
                "BadRequestException",
                format!("The request is rejected because the parameter {member} has an invalid value."),
                400,
            ),
            Self::MissingDetector => (
                "BadRequestException",
                "The request is rejected because the input detectorId is not owned by the current account.".into(),
                400,
            ),
            Self::DetectorExists => (
                "BadRequestException",
                "The request is rejected because a detector already exists for the current account.".into(),
                400,
            ),
            Self::Denied => (
                "AccessDeniedException",
                "The request is not authorized.".into(),
                403,
            ),
            Self::Unsupported(member) => (
                "UnsupportedOperation",
                format!("GuardDuty does not support {member} locally."),
                501,
            ),
            Self::Internal => (
                "InternalServerErrorException",
                "An internal error occurred.".into(),
                500,
            ),
        };
        let mut response = AwsError::new(code, &message, status)
            .with_request_id(request_id)
            .render(AwsProtocol::RestJson);
        if code == "BadRequestException" {
            response.body =
                serde_json::json!({"type": "InvalidInputException", "message": message})
                    .to_string();
        }
        response.into_response()
    }
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Internal
    }
}
