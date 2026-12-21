use axum::response::Response;
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::registry::AwsProtocol;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error("An application with that name already exists")]
    Duplicate,
    #[error("Application not found")]
    NotFound,
    #[error("The application quota has been reached")]
    Quota,
    #[error("{0}")]
    Denied(String),
    #[error("This AppConfig operation is unavailable")]
    Unsupported,
    #[error("AppConfig could not complete the request")]
    Internal,
}

impl Error {
    pub(crate) fn response(self, request_id: &str, operation: Option<&str>) -> Response {
        let (code, status) = match self {
            Self::Invalid(_) | Self::Duplicate => ("BadRequestException", 400),
            Self::NotFound => ("ResourceNotFoundException", 404),
            Self::Quota => ("ServiceQuotaExceededException", 402),
            Self::Denied(_) => ("AccessDeniedException", 403),
            Self::Unsupported => ("UnsupportedOperation", 501),
            Self::Internal => {
                locallycloud_core::observability::log_service_error(
                    crate::SERVICE,
                    operation,
                    request_id,
                    "appconfig_internal",
                    500,
                );
                ("InternalServerException", 500)
            }
        };
        AwsError::new(code, self.to_string(), status)
            .with_request_id(request_id)
            .render(AwsProtocol::RestJson)
            .into_response()
    }
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Internal
    }
}
