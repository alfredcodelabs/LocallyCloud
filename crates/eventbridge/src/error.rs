use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::integration::authorization::{AuthorizationError, Refusal};
use locallycloud_core::observability::log_service_error;
use locallycloud_core::registry::AwsProtocol;

macro_rules! error_type {
    ($name:ident, $service:literal, $protocol:expr, {$($variant:ident => ($code:literal, $status:literal)),+ $(,)?}) => {
        #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
        pub enum $name {
            $(#[error("{0}")] $variant(String),)+
        }
        impl $name {
            pub fn code(&self) -> &'static str {
                match self { $(Self::$variant(_) => $code,)+ }
            }
            pub fn http_status(&self) -> u16 {
                match self { $(Self::$variant(_) => $status,)+ }
            }
            pub fn into_response(
                self,
                request_id: &str,
                operation: Option<&str>,
            ) -> axum::response::Response {
                log_service_error($service, operation, request_id, self.code(), self.http_status());
                AwsError::new(self.code(), self.to_string(), self.http_status())
                    .with_request_id(request_id.to_string())
                    .render($protocol)
                    .into_response()
            }
        }
    };
}

error_type!(EventsError, "events", AwsProtocol::Json11, {
    AccessDenied => ("AccessDeniedException", 403),
    ResourceNotFound => ("ResourceNotFoundException", 400),
    ResourceAlreadyExists => ("ResourceAlreadyExistsException", 400),
    InvalidToken => ("InvalidToken", 400),
    InvalidEventPattern => ("InvalidEventPatternException", 400),
    MalformedDetail => ("MalformedDetail", 400),
    Validation => ("ValidationException", 400),
    ManagedRule => ("ManagedRuleException", 400),
    ConcurrentModification => ("ConcurrentModificationException", 400),
    LimitExceeded => ("LimitExceededException", 400),
    UnknownOperation => ("UnknownOperationException", 400),
    NotImplemented => ("NotImplementedException", 501),
    Internal => ("InternalException", 500),
});

error_type!(SchedulerError, "scheduler", AwsProtocol::RestJson, {
    AccessDenied => ("AccessDeniedException", 403),
    ResourceNotFound => ("ResourceNotFoundException", 404),
    Conflict => ("ConflictException", 409),
    Validation => ("ValidationException", 400),
    ServiceQuotaExceeded => ("ServiceQuotaExceededException", 402),
    Throttling => ("ThrottlingException", 429),
    Internal => ("InternalServerException", 500),
});

error_type!(PipesError, "pipes", AwsProtocol::RestJson, {
    AccessDenied => ("AccessDeniedException", 403),
    NotFound => ("NotFoundException", 404),
    Conflict => ("ConflictException", 409),
    Validation => ("ValidationException", 400),
    ServiceQuotaExceeded => ("ServiceQuotaExceededException", 402),
    Throttling => ("ThrottlingException", 429),
    Internal => ("InternalException", 500),
});
/// AWS explains same-account IAM denials; other refusals keep the service's generic text.
macro_rules! access_denied {
    ($name:ident, $unexplained:literal) => {
        impl From<Refusal> for $name {
            fn from(refusal: Refusal) -> Self {
                Self::AccessDenied(refusal.message_or($unexplained))
            }
        }
    };
}

impl EventsError {
    pub(crate) fn unexplained_denial() -> Self {
        Refusal::from(AuthorizationError::Denied).into()
    }
}

access_denied!(
    EventsError,
    "User is not authorized to perform this EventBridge operation"
);
access_denied!(
    SchedulerError,
    "User is not authorized to perform this Scheduler operation"
);
access_denied!(
    PipesError,
    "User is not authorized to perform this Pipes operation"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn duplicate_event_bus_uses_documented_json11_error_and_request_id() {
        let response = EventsError::ResourceAlreadyExists("already exists".into())
            .into_response("owned-eventbridge-request", None);
        assert_eq!(response.status(), 400);
        assert_eq!(
            response.headers()["x-amzn-requestid"],
            "owned-eventbridge-request"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["__type"], "ResourceAlreadyExistsException");
        assert_eq!(body["message"], "already exists");
    }

    #[test]
    fn events_and_rest_errors_use_distinct_protocol_shapes() {
        let events = EventsError::InvalidEventPattern("bad".into()).into_response("r", None);
        assert_eq!(events.status(), 400);
        assert_eq!(
            events.headers()["content-type"],
            "application/x-amz-json-1.1"
        );
        let scheduler = SchedulerError::Conflict("exists".into()).into_response("r", None);
        assert_eq!(scheduler.status(), 409);
        assert_eq!(scheduler.headers()["content-type"], "application/json");
        assert_eq!(scheduler.headers()["x-amzn-errortype"], "ConflictException");
        let pipes = PipesError::NotFound("gone".into()).into_response("r", None);
        assert_eq!(pipes.status(), 404);
        assert_eq!(pipes.headers()["x-amzn-errortype"], "NotFoundException");
    }
}
