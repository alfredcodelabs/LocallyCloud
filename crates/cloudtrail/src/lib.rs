//! Bounded, regional CloudTrail management event history.
//!
//! Supports persisted S3 trail lifecycle and bounded delivery of the management operations
//! captured below. Data-event selectors, organization trails and log digests are unavailable.

mod config;
mod trails;

pub use config::CloudTrailConfig;

use locallycloud_core::integration::authorization::Refusal;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use locallycloud_core::audit::{CompletionObserver, DispatchOutcome};
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::registry::AwsProtocol;
use serde_json::{json, Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

// IAM is a global service. CloudTrail records its events in the commercial
// partition's home region, independent of the caller's configured region.
// https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html
const IAM_EVENT_REGION: &str = "us-east-1";

const MAX_BODY: usize = 128 * 1024;
const MAX_HISTORY_PER_SCOPE: usize = 10_000;
const MAX_TOKENS: usize = 256;
const MAX_LOOKUP_RESULTS: u64 = 50;
const MAX_LOOKUP_ATTRIBUTE_BYTES: usize = 2000;
const MAX_LOOKUP_TOKEN_BYTES: usize = 128;
const HISTORY_AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);
const TOKEN_AGE: Duration = Duration::from_secs(15 * 60);

#[derive(Clone)]
struct AuditEvent {
    id: String,
    request_id: String,
    time: SystemTime,
    account: String,
    region: String,
    name: String,
    source: EventSource,
    error_code: Option<String>,
}

enum LookupAttribute<'a> {
    Name(&'a str),
    Source(&'a str),
    Id(&'a str),
    ReadOnly(bool),
}

struct Page {
    scope: (String, String),
    query: String,
    events: Vec<AuditEvent>,
    offset: usize,
    expires: SystemTime,
}

#[derive(Default)]
struct State {
    history: HashMap<(String, String), VecDeque<AuditEvent>>,
    pages: HashMap<String, Page>,
}

/// The same object is installed as NativeHandler and Core CompletionObserver.
/// It never holds the ServiceRegistry, so registry ownership is acyclic.
#[derive(Default)]
pub struct CloudTrailService {
    state: Mutex<State>,
    trails: trails::Trails,
}

impl CloudTrailService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn with_state(
        registry: std::sync::Weak<locallycloud_core::registry::ServiceRegistry>,
        db: Arc<locallycloud_state::StateDb>,
    ) -> Result<Arc<Self>, String> {
        Self::with_state_and_config(registry, db, CloudTrailConfig::default())
    }

    pub fn with_state_and_config(
        registry: std::sync::Weak<locallycloud_core::registry::ServiceRegistry>,
        db: Arc<locallycloud_state::StateDb>,
        config: CloudTrailConfig,
    ) -> Result<Arc<Self>, String> {
        config.validate()?;
        Ok(Arc::new(Self {
            state: Mutex::new(State::default()),
            trails: trails::Trails::with_state(registry, db, config)?,
        }))
    }

    fn lookup(&self, request: &ServiceRequest, body: &Map<String, Value>) -> Result<Value, Error> {
        const FIELDS: &[&str] = &[
            "StartTime",
            "EndTime",
            "LookupAttributes",
            "MaxResults",
            "NextToken",
            "EventCategory",
        ];
        if body.keys().any(|key| !FIELDS.contains(&key.as_str())) {
            return Err(Error::new(
                "InvalidLookupAttributesException",
                "Unsupported lookup field",
            ));
        }
        if body.contains_key("EventCategory") {
            return Err(Error::new(
                "UnsupportedOperationException",
                "Insights event history is unavailable",
            ));
        }
        let max = body
            .get("MaxResults")
            .map_or(Some(MAX_LOOKUP_RESULTS), Value::as_u64)
            .filter(|count| (1..=MAX_LOOKUP_RESULTS).contains(count))
            .ok_or_else(|| {
                Error::new(
                    "InvalidMaxResultsException",
                    format!("MaxResults must be between 1 and {MAX_LOOKUP_RESULTS}"),
                )
            })? as usize;
        let start = parse_time(body.get("StartTime"))?;
        let end = parse_time(body.get("EndTime"))?;
        if start.zip(end).is_some_and(|(start, end)| start > end) {
            return Err(Error::new(
                "InvalidTimeRangeException",
                "StartTime exceeds EndTime",
            ));
        }
        let attribute = match body.get("LookupAttributes") {
            None => None,
            Some(Value::Array(items)) if items.len() == 1 => {
                let item = items[0].as_object().ok_or_else(invalid_attribute)?;
                if item.len() != 2 {
                    return Err(invalid_attribute());
                }
                let key = item
                    .get("AttributeKey")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid_attribute)?;
                let value = item
                    .get("AttributeValue")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid_attribute)?;
                if value.is_empty() || value.len() > MAX_LOOKUP_ATTRIBUTE_BYTES {
                    return Err(invalid_attribute());
                }
                match key {
                    "EventName" => Some(LookupAttribute::Name(value)),
                    "EventSource" => Some(LookupAttribute::Source(value)),
                    "EventId" => Some(LookupAttribute::Id(value)),
                    "ReadOnly" => Some(LookupAttribute::ReadOnly(
                        value.parse().map_err(|_| invalid_attribute())?,
                    )),
                    _ => {
                        return Err(Error::new(
                            "UnsupportedOperationException",
                            "Lookup attribute is unavailable",
                        ))
                    }
                }
            }
            _ => return Err(invalid_attribute()),
        };
        let mut canonical = body.clone();
        canonical.remove("NextToken");
        let query = serde_json::to_string(&canonical).map_err(|_| invalid_attribute())?;
        let scope = (request.account_id.clone(), request.region.clone());
        let now = SystemTime::now();
        let mut state = self.state.lock().map_err(|_| Error::internal())?;
        state.pages.retain(|_, page| page.expires > now);
        let (events, offset) = if let Some(token) = body.get("NextToken") {
            let token = token
                .as_str()
                .filter(|token| token.len() <= MAX_LOOKUP_TOKEN_BYTES)
                .ok_or_else(invalid_token)?;
            let page = state.pages.get(token).ok_or_else(invalid_token)?;
            if page.scope != scope || page.query != query {
                return Err(invalid_token());
            }
            (page.events.clone(), page.offset)
        } else {
            let cutoff = now.checked_sub(HISTORY_AGE).unwrap_or(UNIX_EPOCH);
            let mut events: Vec<_> = state
                .history
                .get(&scope)
                .into_iter()
                .flatten()
                .filter(|event| event.time >= cutoff)
                .filter(|event| start.is_none_or(|time| epoch(event.time) >= time))
                .filter(|event| end.is_none_or(|time| epoch(event.time) <= time))
                .filter(|event| match attribute {
                    None => true,
                    Some(LookupAttribute::Name(value)) => event.name == value,
                    Some(LookupAttribute::Source(value)) => event.source.name() == value,
                    Some(LookupAttribute::Id(value)) => event.id == value,
                    Some(LookupAttribute::ReadOnly(value)) => !value,
                })
                .cloned()
                .collect();
            events.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| b.id.cmp(&a.id)));
            (events, 0)
        };
        let end_index = offset.saturating_add(max).min(events.len());
        let rendered: Vec<Value> = events[offset..end_index].iter().map(render_event).collect();
        let mut result = json!({"Events": rendered});
        if end_index < events.len() {
            if state.pages.len() >= MAX_TOKENS {
                return Err(Error::internal());
            }
            let token = Uuid::new_v4().to_string();
            state.pages.insert(
                token.clone(),
                Page {
                    scope,
                    query,
                    events,
                    offset: end_index,
                    expires: now + TOKEN_AGE,
                },
            );
            result["NextToken"] = Value::String(token);
        }
        Ok(result)
    }
}

impl CompletionObserver for CloudTrailService {
    fn observe(&self, outcome: DispatchOutcome) {
        let Some(source) = management_operation(&outcome) else {
            return;
        };
        if outcome.account_id.len() > 64 || outcome.region.len() > 64 {
            return;
        }
        let event = AuditEvent {
            id: outcome.dispatch_id,
            request_id: outcome.request_id,
            time: outcome.completed_at,
            account: outcome.account_id.clone(),
            region: if source.is_global() {
                IAM_EVENT_REGION.into()
            } else {
                outcome.region
            },
            name: outcome.operation,
            source,
            error_code: outcome.error_code,
        };
        let scope = (outcome.account_id, event.region.clone());
        self.trails.observe(event.clone());
        // A poisoned or contended observer must never alter the originating response.
        if let Ok(mut state) = self.state.lock() {
            let events = state.history.entry(scope).or_default();
            events.push_back(event.clone());
            while events.len() > MAX_HISTORY_PER_SCOPE {
                events.pop_front();
            }
        }
    }
}

#[async_trait]
impl NativeHandler for CloudTrailService {
    async fn handle(&self, request: ServiceRequest) -> Response {
        if request.method != http::Method::POST {
            return Error::new("UnsupportedOperationException", "CloudTrail requires POST")
                .render(&request.request_id);
        }
        let target = request
            .headers
            .get("x-amz-target")
            .and_then(|value| value.to_str().ok());
        let op = match target.and_then(|target| {
            target.strip_prefix("CloudTrail_20131101.").or_else(|| {
                target.strip_prefix("com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.")
            })
        }) {
            Some(op) => op,
            None => {
                return Error::new(
                    "UnsupportedOperationException",
                    "CloudTrail operation is unavailable",
                )
                .render(&request.request_id)
            }
        };
        if request.body.len() > MAX_BODY {
            return Error::new(
                "InvalidLookupAttributesException",
                "Request exceeds supported size",
            )
            .render(&request.request_id);
        }
        let body = match serde_json::from_slice::<Value>(&request.body) {
            Ok(Value::Object(body)) => body,
            _ => {
                return Error::new("InvalidLookupAttributesException", "Invalid request body")
                    .render(&request.request_id)
            }
        };
        let result = if op == "LookupEvents" {
            self.trails
                .authorize(&request, op, "*")
                .and_then(|_| self.lookup(&request, &body))
        } else {
            self.trails.execute(op, request.clone(), body).await
        };
        match result {
            Ok(value) => Response::builder()
                .status(200)
                .header("content-type", "application/x-amz-json-1.1")
                .header("x-amzn-RequestId", request.request_id.as_str())
                .body(Body::from(value.to_string()))
                .expect("static response"),
            Err(error) => error.render(&request.request_id),
        }
    }
}

fn parse_time(value: Option<&Value>) -> Result<Option<f64>, Error> {
    match value {
        None => Ok(None),
        Some(Value::Number(number)) => number
            .as_f64()
            .filter(|value| value.is_finite() && *value >= 0.0)
            .map(Some)
            .ok_or_else(|| Error::new("InvalidTimeRangeException", "Invalid timestamp")),
        _ => Err(Error::new("InvalidTimeRangeException", "Invalid timestamp")),
    }
}

fn epoch(time: SystemTime) -> f64 {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

#[derive(Clone, Copy)]
enum EventSource {
    Iam,
    Sqs,
}

impl EventSource {
    fn name(self) -> &'static str {
        match self {
            Self::Iam => "iam.amazonaws.com",
            Self::Sqs => "sqs.amazonaws.com",
        }
    }

    fn is_global(self) -> bool {
        matches!(self, Self::Iam)
    }
}

fn management_operation(outcome: &DispatchOutcome) -> Option<EventSource> {
    match (outcome.service.as_str(), outcome.operation.as_str()) {
        (
            "sqs",
            "CreateQueue" | "DeleteQueue" | "SetQueueAttributes" | "AddPermission"
            | "RemovePermission",
        ) => Some(EventSource::Sqs),
        (
            "iam",
            "CreateUser"
            | "UpdateAccountPasswordPolicy"
            | "DeleteAccountPasswordPolicy"
            | "UpdateUser"
            | "DeleteUser"
            | "TagUser"
            | "UntagUser"
            | "CreateGroup"
            | "DeleteGroup"
            | "AddUserToGroup"
            | "RemoveUserFromGroup"
            | "CreateRole"
            | "UpdateRole"
            | "UpdateAssumeRolePolicy"
            | "DeleteRole"
            | "CreateServiceLinkedRole"
            | "TagRole"
            | "UntagRole"
            | "CreatePolicy"
            | "DeletePolicy"
            | "TagPolicy"
            | "UntagPolicy"
            | "CreatePolicyVersion"
            | "SetDefaultPolicyVersion"
            | "DeletePolicyVersion"
            | "AttachUserPolicy"
            | "DetachUserPolicy"
            | "AttachGroupPolicy"
            | "DetachGroupPolicy"
            | "AttachRolePolicy"
            | "DetachRolePolicy"
            | "PutUserPolicy"
            | "DeleteUserPolicy"
            | "PutGroupPolicy"
            | "DeleteGroupPolicy"
            | "PutRolePolicy"
            | "DeleteRolePolicy"
            | "PutUserPermissionsBoundary"
            | "DeleteUserPermissionsBoundary"
            | "PutRolePermissionsBoundary"
            | "DeleteRolePermissionsBoundary"
            | "CreateAccessKey"
            | "UpdateAccessKey"
            | "DeleteAccessKey"
            | "CreateInstanceProfile"
            | "DeleteInstanceProfile"
            | "TagInstanceProfile"
            | "UntagInstanceProfile"
            | "AddRoleToInstanceProfile"
            | "RemoveRoleFromInstanceProfile",
        ) => Some(EventSource::Iam),
        _ => None,
    }
}

fn render_event(event: &AuditEvent) -> Value {
    let date = OffsetDateTime::from(event.time)
        .format(&Rfc3339)
        .unwrap_or_default();
    let mut detail = json!({
        "eventVersion": "1.11",
        "userIdentity": { "type": "AWSAccount", "accountId": event.account },
        "eventTime": date,
        "eventSource": event.source.name(),
        "eventName": event.name,
        "awsRegion": event.region,
        "requestParameters": Value::Null,
        "responseElements": Value::Null,
        "requestID": event.request_id,
        "eventID": event.id,
        "eventType": "AwsApiCall",
        "recipientAccountId": event.account,
        "readOnly": false,
        "eventCategory": "Management",
    });
    if let Some(code) = &event.error_code {
        detail["errorCode"] = Value::String(code.clone());
    }
    json!({
        "EventId": event.id,
        "EventName": event.name,
        "EventSource": event.source.name(),
        "EventTime": epoch(event.time),
        "ReadOnly": "false",
        "Resources": [],
        "CloudTrailEvent": detail.to_string(),
    })
}

#[derive(Debug)]
struct Error {
    code: &'static str,
    message: std::borrow::Cow<'static, str>,
}
const ACCESS_DENIED: &str = "AccessDeniedException";
const UNEXPLAINED_DENIAL: &str = "CloudTrail operation is not authorized";

/// AWS explains same-account IAM denials; other refusals keep the generic message.
impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        Self {
            code: ACCESS_DENIED,
            message: refusal.message_or(UNEXPLAINED_DENIAL).into(),
        }
    }
}
impl Error {
    fn new(code: &'static str, message: impl Into<std::borrow::Cow<'static, str>>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    fn internal() -> Self {
        Self::new(
            "CloudTrailServiceException",
            "CloudTrail state is unavailable",
        )
    }
    fn render(self, request_id: &str) -> Response {
        let status = if self.code == "CloudTrailServiceException" {
            500
        } else if self.code == ACCESS_DENIED {
            403
        } else {
            400
        };
        AwsError::new(self.code, self.message, status)
            .with_request_id(request_id)
            .render(AwsProtocol::Json11)
            .into_response()
    }
}
fn invalid_attribute() -> Error {
    Error::new(
        "InvalidLookupAttributesException",
        "Invalid lookup attribute",
    )
}
fn invalid_token() -> Error {
    Error::new("InvalidNextTokenException", "Invalid pagination token")
}

#[cfg(test)]
mod tests {
    use super::*;
    use locallycloud_core::registry::Disposition;

    fn outcome(account: &str, region: &str, name: &str, code: Option<&str>) -> DispatchOutcome {
        DispatchOutcome {
            dispatch_id: Uuid::new_v4().to_string(),
            request_id: "request-id".into(),
            account_id: account.into(),
            region: region.into(),
            service: "sqs".into(),
            operation: name.into(),
            protocol: AwsProtocol::Json10,
            disposition: Disposition::Native,
            started_at: SystemTime::now(),
            completed_at: SystemTime::now(),
            http_status: if code.is_some() { 400 } else { 200 },
            error_code: code.map(str::to_string),
        }
    }

    fn request(account: &str, region: &str) -> ServiceRequest {
        ServiceRequest {
            method: http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: http::HeaderMap::new(),
            body: axum::body::Bytes::new(),
            region: region.into(),
            account_id: account.into(),
            request_id: "lookup-id".into(),
        }
    }

    #[tokio::test]
    async fn trail_delivers_gzip_to_native_s3_and_resumes_after_restart() {
        use bytes::Bytes;
        use locallycloud_core::{
            integration::InternalDispatcher,
            proxy::{LegacyHealth, ProxyConfig},
            registry::{ServiceName, ServiceRegistry},
        };
        use locallycloud_state::{StateCipher, StateDb};
        let registry = ServiceRegistry::with_known_services();
        locallycloud_s3::register(&registry);
        let dispatcher = Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "111111111111".into(),
        ));
        registry.set_internal_dispatcher(dispatcher.clone());
        let headers = http::HeaderMap::from_iter([(
            http::header::AUTHORIZATION,
            "AWS4-HMAC-SHA256 Credential=locallycloud/19700101/us-east-1/s3/aws4_request"
                .parse()
                .unwrap(),
        )]);
        let response = dispatcher
            .dispatch_scoped(
                &http::Method::PUT,
                &"/audit-test".parse().unwrap(),
                &headers,
                Bytes::new(),
                "bucket",
                "111111111111",
                "us-east-1",
            )
            .await;
        assert!(response.status().is_success());
        let (directory, db, trail_state) = tokio::task::spawn_blocking({
            let registry = Arc::downgrade(&registry);
            move || {
                let directory = std::env::temp_dir().join(format!("cloudtrail-{}", Uuid::new_v4()));
                let db = Arc::new(StateDb::open(directory.join("state.sqlite3")).unwrap());
                let trails = trails::Trails::with_cipher(
                    registry,
                    db.clone(),
                    StateCipher::with_key(&[6; 32]),
                )
                .unwrap();
                (directory, db, trails)
            }
        })
        .await
        .unwrap();
        let service = CloudTrailService {
            state: Mutex::new(State::default()),
            trails: trail_state,
        };
        let req = request("111111111111", "us-east-1");
        service
            .trails
            .execute(
                "CreateTrail",
                req.clone(),
                json!({"Name":"audit","S3BucketName":"audit-test"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .await
            .unwrap();
        let response = dispatcher
            .dispatch_scoped(
                &http::Method::GET,
                &"/audit-test?list-type=2".parse().unwrap(),
                &headers,
                Bytes::new(),
                "list",
                "111111111111",
                "us-east-1",
            )
            .await;
        let xml = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            !xml.contains("<Key>"),
            "permission preflight must not create objects"
        );
        service
            .trails
            .execute(
                "StartLogging",
                req.clone(),
                json!({"Name":"audit"}).as_object().unwrap().clone(),
            )
            .await
            .unwrap();
        let event = outcome("111111111111", "us-east-1", "CreateQueue", None);
        let id = event.dispatch_id.clone();
        service.observe(event);
        let status = service
            .trails
            .execute(
                "GetTrailStatus",
                req.clone(),
                json!({"Name":"audit"}).as_object().unwrap().clone(),
            )
            .await
            .unwrap();
        assert!(status["LatestDeliveryTime"].is_number());
        assert!(status.get("LatestDeliveryError").is_none());
        let response = dispatcher
            .dispatch_scoped(
                &http::Method::GET,
                &"/audit-test?list-type=2".parse().unwrap(),
                &headers,
                Bytes::new(),
                "list",
                "111111111111",
                "us-east-1",
            )
            .await;
        let xml = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let key = xml
            .split("<Key>")
            .nth(1)
            .unwrap()
            .split("</Key>")
            .next()
            .unwrap();
        assert!(key.contains("CloudTrail/us-east-1/"));
        let response = dispatcher
            .dispatch_scoped(
                &http::Method::GET,
                &format!("/audit-test/{key}").parse().unwrap(),
                &headers,
                Bytes::new(),
                "read",
                "111111111111",
                "us-east-1",
            )
            .await;
        let data = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let mut decoded = String::new();
        std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&data[..]), &mut decoded)
            .unwrap();
        let log: Value = serde_json::from_str(&decoded).unwrap();
        assert_eq!(log["Records"][0]["eventID"], id);
        drop(service);
        let trails = tokio::task::spawn_blocking({
            let db = db.clone();
            let registry = Arc::downgrade(&registry);
            move || {
                trails::Trails::with_cipher(registry, db, StateCipher::with_key(&[6; 32])).unwrap()
            }
        })
        .await
        .unwrap();
        let service = CloudTrailService {
            state: Mutex::new(State::default()),
            trails,
        };
        service.observe(outcome("111111111111", "us-east-1", "DeleteQueue", None));
        let status = service
            .trails
            .execute(
                "GetTrailStatus",
                req.clone(),
                json!({"Name":"audit"}).as_object().unwrap().clone(),
            )
            .await
            .unwrap();
        assert_eq!(status["IsLogging"], true);
        service
            .trails
            .execute(
                "StopLogging",
                req.clone(),
                json!({"Name":"audit"}).as_object().unwrap().clone(),
            )
            .await
            .unwrap();
        let missing = service
            .trails
            .execute(
                "CreateTrail",
                req,
                json!({"Name":"missing","S3BucketName":"missing-bucket"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(missing.code, "S3BucketDoesNotExistException");
        assert!(registry.s3_delivery_api(&ServiceName::new("s3")).is_some());
        drop(service);
        drop(db);
        tokio::task::spawn_blocking(move || std::fs::remove_dir_all(directory))
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn current_and_legacy_sdk_targets_decode_without_rewriting() {
        let handler = CloudTrailService::default();
        for target in [
            "CloudTrail_20131101.LookupEvents",
            "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents",
            "CloudTrail_20131101.Unknown",
        ] {
            let mut req = request("111111111111", "us-east-1");
            req.headers.insert("x-amz-target", target.parse().unwrap());
            req.body = "{}".into();
            let response = handler.handle(req).await;
            assert_eq!(
                response.status().as_u16(),
                if target.ends_with(".LookupEvents") {
                    200
                } else {
                    400
                }
            );
        }
    }

    #[test]
    fn scoped_history_and_redaction() {
        let service = CloudTrailService::new();
        service.observe(outcome("111111111111", "us-east-1", "CreateQueue", None));
        service.observe(outcome(
            "111111111111",
            "us-east-1",
            "DeleteQueue",
            Some("AccessDenied"),
        ));
        service.observe(outcome("222222222222", "us-east-1", "CreateQueue", None));
        service.observe(outcome("111111111111", "eu-west-1", "CreateQueue", None));
        service.observe(outcome("111111111111", "us-east-1", "SendMessage", None));
        let result = service
            .lookup(&request("111111111111", "us-east-1"), &Map::new())
            .unwrap();
        let events = result["Events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        let error = events
            .iter()
            .find(|event| event["EventName"] == "DeleteQueue")
            .unwrap();
        let detail: Value =
            serde_json::from_str(error["CloudTrailEvent"].as_str().unwrap()).unwrap();
        assert_eq!(detail["errorCode"], "AccessDenied");
        assert_eq!(detail["recipientAccountId"], "111111111111");
        assert!(detail.get("requestParameters").unwrap().is_null());
        assert!(detail.get("responseElements").unwrap().is_null());
        assert!(detail.to_string().len() < 2048);
    }

    #[test]
    fn iam_writes_are_global_and_do_not_record_request_or_response_secrets() {
        let service = CloudTrailService::new();
        let home = request("111111111111", IAM_EVENT_REGION);
        let member = request("111111111111", "eu-west-1");
        let other = request("222222222222", IAM_EVENT_REGION);
        let iam = |name, error| DispatchOutcome {
            service: "iam".into(),
            protocol: AwsProtocol::Query,
            ..outcome("111111111111", "eu-west-1", name, error)
        };
        service.observe(iam("CreateUser", None));
        service.observe(iam("CreateAccessKey", Some("AccessDenied")));
        service.observe(iam("GetUser", None));
        let selectors = json!({"LookupAttributes":[{"AttributeKey":"EventSource","AttributeValue":"iam.amazonaws.com"}]});
        let selectors = selectors.as_object().unwrap();
        let history = service.lookup(&home, selectors).unwrap();
        let events = history["Events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        let denied = events
            .iter()
            .find(|event| event["EventName"] == "CreateAccessKey")
            .unwrap();
        let detail: Value =
            serde_json::from_str(denied["CloudTrailEvent"].as_str().unwrap()).unwrap();
        assert_eq!(detail["errorCode"], "AccessDenied");
        assert_eq!(detail["awsRegion"], IAM_EVENT_REGION);
        assert_eq!(detail["requestParameters"], Value::Null);
        assert_eq!(detail["responseElements"], Value::Null);
        for scope in [&member, &other] {
            assert_eq!(
                service.lookup(scope, selectors).unwrap()["Events"],
                json!([])
            );
        }
    }

    #[test]
    fn filter_time_and_token_scope() {
        let service = CloudTrailService::new();
        for _ in 0..3 {
            service.observe(outcome("111111111111", "us-east-1", "CreateQueue", None));
        }
        let mut query = Map::new();
        query.insert("MaxResults".into(), json!(1));
        query.insert(
            "LookupAttributes".into(),
            json!([{"AttributeKey":"EventName","AttributeValue":"CreateQueue"}]),
        );
        let req = request("111111111111", "us-east-1");
        let first = service.lookup(&req, &query).unwrap();
        assert_eq!(first["Events"].as_array().unwrap().len(), 1);
        let token = first["NextToken"].as_str().unwrap();
        query.insert("NextToken".into(), json!(token));
        let second = service.lookup(&req, &query).unwrap();
        assert_ne!(
            first["Events"][0]["EventId"],
            second["Events"][0]["EventId"]
        );
        assert!(matches!(
            service.lookup(&request("222222222222", "us-east-1"), &query),
            Err(Error {
                code: "InvalidNextTokenException",
                ..
            })
        ));
        query.insert("MaxResults".into(), json!(2));
        assert!(matches!(
            service.lookup(&req, &query),
            Err(Error {
                code: "InvalidNextTokenException",
                ..
            })
        ));
    }

    #[test]
    fn invalid_lookup_does_not_mutate_history() {
        let service = CloudTrailService::new();
        service.observe(outcome("111111111111", "us-east-1", "CreateQueue", None));
        let request = request("111111111111", "us-east-1");
        for body in [
            json!({"MaxResults": 51}),
            json!({"StartTime": 100, "EndTime": 1}),
            json!({"LookupAttributes": [{"AttributeKey": "Username", "AttributeValue": "a"}]}),
            json!({"NextToken":"not-a-token"}),
        ] {
            assert!(service.lookup(&request, body.as_object().unwrap()).is_err());
        }
        assert_eq!(
            service.lookup(&request, &Map::new()).unwrap()["Events"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn observer_accepts_only_explicit_management_operations() {
        let service = CloudTrailService::new();
        service.observe(outcome("111111111111", "us-east-1", "SendMessage", None));
        service.observe(outcome("111111111111", "us-east-1", "ReceiveMessage", None));
        assert!(service
            .lookup(&request("111111111111", "us-east-1"), &Map::new())
            .unwrap()["Events"]
            .as_array()
            .unwrap()
            .is_empty());
    }
}
