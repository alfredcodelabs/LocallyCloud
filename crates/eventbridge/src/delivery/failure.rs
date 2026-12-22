//! Sanitized EventBridge Classic target failure metadata.
use locallycloud_core::integration::delivery::{DeliveryError, FailureClass};
use serde_json::{json, Map, Value};

use super::DeliveryRequest;

#[derive(Clone, Copy)]
pub(super) enum FailureKind {
    Unauthorized,
    KeyUnauthorized,
    MissingTarget,
    InvalidTarget,
    Throttled,
    TimedOut,
    ServiceUnavailable,
    Rejected,
}

impl FailureKind {
    pub(super) const fn description(self) -> (&'static str, &'static str) {
        match self {
            Self::Unauthorized => ("NO_PERMISSIONS", "EventBridge could not access the target."),
            Self::KeyUnauthorized => (
                "NO_PERMISSIONS",
                "EventBridge could not use the target's KMS key.",
            ),
            Self::MissingTarget => ("NO_RESOURCE", "The target resource does not exist."),
            Self::InvalidTarget => ("INVALID_PARAMETER", "The target invocation is invalid."),
            Self::Throttled => ("THROTTLING", "The target throttled the invocation."),
            Self::TimedOut => (
                "TIMEOUT",
                "The target delivery exceeded the maximum event age.",
            ),
            Self::ServiceUnavailable => ("INTERNAL_ERROR", "The target service is unavailable."),
            Self::Rejected => ("ERROR_FROM_TARGET", "The target rejected the invocation."),
        }
    }
}

pub(super) struct TargetFailure {
    kind: FailureKind,
    retries: Option<u32>,
    exhausted: Option<Exhausted>,
}

#[derive(Clone, Copy)]
enum Exhausted {
    Age,
    Attempts,
}

impl TargetFailure {
    pub(super) const fn new(kind: FailureKind, retries: Option<u32>) -> Self {
        Self {
            kind,
            retries,
            exhausted: None,
        }
    }

    pub(super) const fn expired(retries: Option<u32>) -> Self {
        Self {
            kind: FailureKind::TimedOut,
            retries,
            exhausted: Some(Exhausted::Age),
        }
    }

    pub(super) fn attributes(&self, original: &DeliveryRequest) -> Value {
        // https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-rule-dlq.html
        let (code, message) = self.kind.description();
        let mut attrs = Map::new();
        for (key, value) in [
            ("ERROR_CODE", code),
            ("ERROR_MESSAGE", message),
            ("TARGET_ARN", original.arn.as_str()),
        ] {
            attrs.insert(key.into(), string_attribute(value));
        }
        if let Some(arn) = &original.source_arn {
            attrs.insert("RULE_ARN".into(), string_attribute(arn));
        }
        if let Some(retries) = self.retries {
            attrs.insert(
                "RETRY_ATTEMPTS".into(),
                string_attribute(&retries.to_string()),
            );
        }
        if let Some(exhausted) = self.exhausted {
            let condition = match exhausted {
                Exhausted::Age => "MaximumEventAgeInSeconds",
                Exhausted::Attempts => "MaximumRetryAttempts",
            };
            attrs.insert(
                "EXHAUSTED_RETRY_CONDITION".into(),
                string_attribute(condition),
            );
        }
        Value::Object(attrs)
    }
}

impl From<DeliveryError> for TargetFailure {
    fn from(error: DeliveryError) -> Self {
        let kind = match (error.error_code.as_deref(), error.last_status) {
            (Some("KMS.AccessDeniedException" | "KmsAccessDenied"), _) => {
                FailureKind::KeyUnauthorized
            }
            (Some("AccessDenied" | "AccessDeniedException" | "UnauthorizedOperation"), _)
            | (_, 401 | 403) => FailureKind::Unauthorized,
            (Some("AWS.SimpleQueueService.NonExistentQueue" | "QueueDoesNotExist"), _)
            | (_, 404) => FailureKind::MissingTarget,
            (_, 429) => FailureKind::Throttled,
            (_, 500..=599) => FailureKind::ServiceUnavailable,
            _ => FailureKind::Rejected,
        };
        Self {
            kind,
            retries: Some(error.attempts.saturating_sub(1)),
            exhausted: (error.class == FailureClass::Retriable).then_some(Exhausted::Attempts),
        }
    }
}

fn string_attribute(value: &str) -> Value {
    json!({"DataType": "String", "StringValue": value})
}
