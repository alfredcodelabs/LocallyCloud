use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http::{HeaderMap, HeaderValue, Method, Uri};
use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::arn::Arn;
use locallycloud_core::integration::authorization::{
    verified_caller, AuthorizationError, ServiceRoleAuthorizationRequest,
};
use locallycloud_core::integration::correlation::CorrelationContext;
use locallycloud_core::integration::delivery::CrossServiceCall;
use locallycloud_core::integration::identity::CallerIdentity;
use locallycloud_core::integration::lambda::MAX_ASYNC_PAYLOAD_BYTES;
use locallycloud_core::integration::pattern::IntegrationPatternId;
use locallycloud_core::integration::request_context::verified_request_context;
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::error::LogsError;
use crate::model::{PendingSubscriptionDelivery, ScopeKey};

const LOGS_PRINCIPAL: &str = "logs.amazonaws.com";
const SUBSCRIPTION_ROLE_SESSION: &str = "cloudwatch-logs";
const MAX_ROLE_ARN_BYTES: usize = 2048;
const MAX_DESTINATION_ARN_BYTES: usize = 2048;
const KINESIS_PARTITION_KEY_BYTES: usize = 64;
const KINESIS_RECORD_BYTES: usize = 1024 * 1024;
const FIREHOSE_RECORD_BYTES: usize = 1000 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum Destination {
    // A string is also the value stored in older Lambda subscription and delivery rows.
    Lambda(String),
    Stream(StreamDestination),
    Logical(crate::destinations::DestinationRef),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StreamDestination {
    kind: StreamKind,
    arn: String,
    name: String,
    role_arn: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum StreamKind {
    Kinesis,
    Firehose,
}

impl StreamKind {
    fn service(self) -> &'static str {
        match self {
            Self::Kinesis => "kinesis",
            Self::Firehose => "firehose",
        }
    }

    fn action(self) -> &'static str {
        match self {
            Self::Kinesis => "kinesis:PutRecord",
            Self::Firehose => "firehose:PutRecord",
        }
    }

    fn target(self) -> &'static str {
        match self {
            Self::Kinesis => "Kinesis_20131202.PutRecord",
            Self::Firehose => "Firehose_20150804.PutRecord",
        }
    }
}

impl Destination {
    pub(crate) fn parse(
        value: &str,
        role: Option<String>,
        scope: &ScopeKey,
    ) -> Result<Self, LogsError> {
        if value.len() > MAX_DESTINATION_ARN_BYTES {
            return Err(invalid_destination());
        }
        let arn = Arn::parse(value).map_err(|_| invalid_destination())?;
        if arn.partition != "aws" || arn.region != scope.region || arn.to_arn_string() != value {
            return Err(invalid_destination());
        }
        if arn.service == "logs" && arn.account_id != scope.account_id {
            if let Some(role_arn) = role.as_deref() {
                validate_role_arn(role_arn, scope)?;
            }
            return crate::destinations::DestinationRef::from_arn(arn, role).map(Self::Logical);
        }
        if arn.account_id != scope.account_id {
            return Err(invalid_destination());
        }
        let (prefix, max_name, kind) = match arn.service.as_str() {
            "lambda" => ("function:", 64, None),
            "kinesis" => ("stream/", 128, Some(StreamKind::Kinesis)),
            "firehose" => ("deliverystream/", 64, Some(StreamKind::Firehose)),
            _ => return Err(invalid_destination()),
        };
        let Some(name) = arn.resource.strip_prefix(prefix).filter(|name| {
            !name.is_empty()
                && name.len() <= max_name
                && name.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'-' | b'_')
                        || (kind.is_some() && b == b'.')
                })
        }) else {
            return Err(invalid_destination());
        };
        match (kind, role) {
            (None, None) => Ok(Self::Lambda(name.into())),
            (None, Some(_)) => Err(LogsError::InvalidParameter(
                "roleArn is not supported for direct Lambda subscriptions".into(),
            )),
            (Some(_), None) => Err(LogsError::InvalidParameter(
                "roleArn is required for a stream destination".into(),
            )),
            (Some(kind), Some(role_arn)) => {
                validate_role_arn(&role_arn, scope)?;
                Ok(Self::Stream(StreamDestination {
                    kind,
                    arn: value.into(),
                    name: name.into(),
                    role_arn,
                }))
            }
        }
    }

    pub(crate) fn role_arn(&self) -> Option<&str> {
        match self {
            Self::Lambda(_) => None,
            Self::Logical(reference) => reference.sender_role_arn.as_deref(),
            Self::Stream(stream) => Some(&stream.role_arn),
        }
    }

    pub(crate) fn payload_limit(&self) -> usize {
        match self {
            Self::Lambda(_) => MAX_ASYNC_PAYLOAD_BYTES,
            Self::Stream(stream) => match stream.kind {
                StreamKind::Kinesis => KINESIS_RECORD_BYTES - KINESIS_PARTITION_KEY_BYTES,
                StreamKind::Firehose => FIREHOSE_RECORD_BYTES,
            },
            Self::Logical(_) => FIREHOSE_RECORD_BYTES,
        }
    }
}

fn validate_role_arn(role_arn: &str, scope: &ScopeKey) -> Result<(), LogsError> {
    let prefix = format!("arn:aws:iam::{}:role/", scope.account_id);
    if role_arn.len() > MAX_ROLE_ARN_BYTES
        || !role_arn.strip_prefix(&prefix).is_some_and(|path| {
            !path.is_empty()
                && !path.ends_with('/')
                && path.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'_' | b'-' | b'/' | b'+' | b'=' | b',' | b'.' | b'@')
                })
        })
    {
        return Err(LogsError::InvalidParameter(
            "roleArn must identify a role in this account".into(),
        ));
    }
    Ok(())
}

fn invalid_destination() -> LogsError {
    LogsError::InvalidParameter(
        "destinationArn must identify a supported target or logical destination in this Region"
            .into(),
    )
}

pub(crate) fn source_arn(scope: &ScopeKey, group: &str) -> String {
    format!(
        "arn:aws:logs:{}:{}:log-group:{group}",
        scope.region, scope.account_id
    )
}

impl StreamDestination {
    pub(crate) fn validate(
        &self,
        registry: &ServiceRegistry,
        scope: &ScopeKey,
        group: &str,
        request: &ServiceRequest,
    ) -> Result<(), LogsError> {
        self.validate_from(registry, scope, &source_arn(scope, group), request)
    }

    pub(crate) fn validate_from(
        &self,
        registry: &ServiceRegistry,
        scope: &ScopeKey,
        source: &str,
        operator: &ServiceRequest,
    ) -> Result<(), LogsError> {
        if registry
            .native_handler(&ServiceName::new(self.kind.service()))
            .is_none()
            || registry.internal_dispatcher().is_none()
        {
            return Err(LogsError::OperationUnavailable(
                "a native stream destination and internal dispatcher are required".into(),
            ));
        }
        self.authorize_from(registry, scope, source, Some(operator))
            .map_err(|error| match error {
                AuthorizationError::Denied | AuthorizationError::InvalidRequest => {
                    LogsError::AccessDenied(
                        "The subscription role cannot be assigned to deliver to this stream".into(),
                    )
                }
                AuthorizationError::Internal | AuthorizationError::Unavailable => {
                    LogsError::OperationUnavailable(
                        "subscription role authorization is unavailable".into(),
                    )
                }
            })
    }

    pub(crate) fn authorize(
        &self,
        registry: &ServiceRegistry,
        scope: &ScopeKey,
        group: &str,
        operator: Option<&ServiceRequest>,
    ) -> Result<(), AuthorizationError> {
        self.authorize_from(registry, scope, &source_arn(scope, group), operator)
    }

    pub(crate) fn authorize_from(
        &self,
        registry: &ServiceRegistry,
        owner: &ScopeKey,
        source: &str,
        operator: Option<&ServiceRequest>,
    ) -> Result<(), AuthorizationError> {
        authorize_role(
            registry,
            owner,
            source,
            &self.role_arn,
            self.kind.action(),
            &self.arn,
            operator,
        )
    }

    pub(crate) fn call(
        &self,
        delivery: &PendingSubscriptionDelivery,
        payload: Vec<u8>,
    ) -> Result<CrossServiceCall, LogsError> {
        self.call_in_scope(delivery, &delivery.group_key.scope, payload)
    }

    pub(crate) fn call_in_scope(
        &self,
        delivery: &PendingSubscriptionDelivery,
        target_scope: &ScopeKey,
        payload: Vec<u8>,
    ) -> Result<CrossServiceCall, LogsError> {
        let scope = &delivery.group_key.scope;
        let data = STANDARD.encode(payload);
        let (body, pattern) = match self.kind {
            StreamKind::Kinesis => {
                let mut key = Sha256::new();
                if delivery.random_distribution {
                    key.update(delivery.id.to_be_bytes());
                } else {
                    key.update(delivery.group_key.name.as_bytes());
                    key.update([0]);
                    key.update(delivery.log_stream_name.as_bytes());
                }
                (
                    json!({"StreamName":self.name,"Data":data,"PartitionKey":format!("{:x}", key.finalize())}),
                    IntegrationPatternId("logs->kinesis"),
                )
            }
            StreamKind::Firehose => (
                json!({"DeliveryStreamName":self.name,"Record":{"Data":data}}),
                IntegrationPatternId("logs->firehose"),
            ),
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-amz-json-1.1"),
        );
        headers.insert("x-amz-target", HeaderValue::from_static(self.kind.target()));
        for (header, value) in [
            (
                "x-locallycloud-source-arn",
                source_arn(scope, &delivery.group_key.name),
            ),
            ("x-locallycloud-source-account", scope.account_id.clone()),
            (
                "authorization",
                format!(
                    "AWS4-HMAC-SHA256 Credential=locallycloud/19700101/{}/{}/aws4_request",
                    target_scope.region,
                    self.kind.service()
                ),
            ),
        ] {
            headers.insert(
                header,
                HeaderValue::from_str(&value).map_err(|_| {
                    LogsError::ServiceUnavailable("invalid subscription metadata".into())
                })?,
            );
        }
        Ok(CrossServiceCall {
            source_service: ServiceName::new("logs"),
            account_id: target_scope.account_id.clone(),
            region: target_scope.region.clone(),
            method: Method::POST,
            uri: Uri::from_static("/"),
            headers,
            body: body.to_string().into(),
            identity: CallerIdentity::AssumedRole {
                role_arn: self.role_arn.clone(),
                session_name: SUBSCRIPTION_ROLE_SESSION.into(),
            },
            correlation: CorrelationContext::root(),
            pattern: Some(pattern),
        })
    }
}

pub(crate) fn authorize_role(
    registry: &ServiceRegistry,
    owner: &ScopeKey,
    source: &str,
    role_arn: &str,
    action: &str,
    resource: &str,
    operator: Option<&ServiceRequest>,
) -> Result<(), AuthorizationError> {
    let evaluator = registry
        .authorization_evaluator(&ServiceName::new("iam"))
        .ok_or(AuthorizationError::Unavailable)?;
    let mut authorization = ServiceRoleAuthorizationRequest {
        execution_region: Some(owner.region.clone()),
        role_arn: role_arn.into(),
        source_arn: Some(source.into()),
        service_principal: LOGS_PRINCIPAL.into(),
        action: action.into(),
        resource: resource.into(),
        caller: RequestIdentity {
            account_id: owner.account_id.clone(),
            access_key_id: None,
            arn: None,
        },
        caller_context: Default::default(),
        delegated_caller: None,
    };
    if let Some(request) = operator {
        if evaluator.strict_sigv4_required() {
            (authorization.caller, authorization.delegated_caller) =
                verified_caller(evaluator.as_ref(), request)?;
            authorization.caller_context = verified_request_context(request);
        }
        evaluator.authorize_service_role(authorization)
    } else {
        evaluator.authorize_service_role_execution(authorization)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GroupKey, SubscriptionDeliveryStatus, SubscriptionFilter};

    #[test]
    fn legacy_lambda_filters_and_pending_deliveries_decode() {
        let filter: SubscriptionFilter = serde_json::from_value(json!({
            "name":"existing","pattern_text":"","destination_arn":"arn:aws:lambda:us-east-1:000000000000:function:worker",
            "function_name":"worker","distribution":"ByLogStream","creation_time_ms":1,"revision":1
        })).unwrap();
        assert!(matches!(filter.destination, Destination::Lambda(ref name) if name == "worker"));
        let delivery: PendingSubscriptionDelivery = serde_json::from_value(json!({
            "id":1,"group_key":{"scope":{"account_id":"000000000000","region":"us-east-1"},"name":"orders"},
            "filter_name":"existing","filter_revision":1,"function_name":"worker","log_stream_name":"app",
            "events":[],"status":"Pending"
        })).unwrap();
        assert!(matches!(delivery.destination, Destination::Lambda(ref name) if name == "worker"));
        assert!(!delivery.random_distribution);
    }

    #[test]
    fn logical_destination_keeps_only_a_sender_account_role() {
        let sender = ScopeKey::new("111122223333", "us-east-1");
        let arn = "arn:aws:logs:us-east-1:444455556666:destination:receiver";
        let sender_role = "arn:aws:iam::111122223333:role/log-validation";
        let recipient_role = "arn:aws:iam::444455556666:role/log-delivery";
        assert!(matches!(
            Destination::parse(arn, Some(recipient_role.into()), &sender),
            Err(LogsError::InvalidParameter(_))
        ));
        assert!(matches!(
            Destination::parse(
                "arn:aws:lambda:us-east-1:111122223333:function:worker",
                Some(sender_role.into()),
                &sender,
            ),
            Err(LogsError::InvalidParameter(_))
        ));
        let destination = Destination::parse(arn, Some(sender_role.into()), &sender).unwrap();
        let row = serde_json::to_value(destination).unwrap();
        let restored: Destination = serde_json::from_value(row).unwrap();
        assert_eq!(restored.role_arn(), Some(sender_role));
        assert!(matches!(
            restored,
            Destination::Logical(reference) if reference.arn() == arn
        ));

        let legacy: Destination = serde_json::from_value(json!({
            "scope": {"account_id":"444455556666","region":"us-east-1"},
            "name": "receiver"
        }))
        .unwrap();
        assert!(matches!(&legacy, Destination::Logical(_)));
        assert!(legacy.role_arn().is_none());
    }

    #[test]
    fn firehose_uses_raw_gzip_bytes_and_assumed_subscription_role() {
        let scope = ScopeKey::new("000000000000", "us-east-1");
        let role = "arn:aws:iam::000000000000:role/logs";
        let arn = "arn:aws:firehose:us-east-1:000000000000:deliverystream/records";
        assert!(Destination::parse(arn, None, &scope).is_err());
        assert!(Destination::parse(
            arn,
            Some(role.into()),
            &ScopeKey::new("000000000000", "us-east-2")
        )
        .is_err());
        let destination = Destination::parse(arn, Some(role.into()), &scope).unwrap();
        let delivery = PendingSubscriptionDelivery {
            id: 1,
            group_key: GroupKey {
                scope,
                name: "orders".into(),
            },
            destination,
            filter_name: "firehose".into(),
            filter_revision: 1,
            log_stream_name: "app".into(),
            events: Vec::new(),
            status: SubscriptionDeliveryStatus::Pending,
            random_distribution: false,
        };
        let Destination::Stream(target) = &delivery.destination else {
            panic!("expected a stream destination");
        };
        let bytes = vec![0x1f, 0x8b, 0x08, 0x00];
        let call = target.call(&delivery, bytes.clone()).unwrap();
        assert_eq!(call.headers["x-amz-target"], "Firehose_20150804.PutRecord");
        assert!(
            matches!(call.identity, CallerIdentity::AssumedRole { role_arn, .. } if role_arn == role)
        );
        let body: serde_json::Value = serde_json::from_slice(&call.body).unwrap();
        assert_eq!(body["DeliveryStreamName"], "records");
        assert_eq!(
            STANDARD
                .decode(body["Record"]["Data"].as_str().unwrap())
                .unwrap(),
            bytes
        );
    }
}
