use std::sync::{Arc, Weak};
#[cfg(test)]
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use http::Method;
use serde_json::{Map, Value};

use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::InternalDispatcher;
use locallycloud_core::metering::{BillableUnits, UsageResource};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};

use crate::error::{EventsError, PipesError, SchedulerError};
use crate::events::{EventsService, RequestContext};
use crate::http_client::{CurlHttpClient, HttpClient};
use crate::pipes::{PipesService, PIPE_LIST_LIMIT};
use crate::schedule::{Clock, SystemClock};
use crate::scheduler::SchedulerService;
use crate::store::EbStore;
use locallycloud_state::StateDb;

/// JSON 1.1 `X-Amz-Target` service prefix for the EventBridge (CloudWatch Events) API.
const TARGET_PREFIX: &str = "AWSEvents";
const BILLED_EVENT_BYTES: usize = 64 * 1024;
const EVENT_TIME_BYTES: usize = 14;

fn custom_event_usage(body: &Value, result: &Value) -> (u64, Option<String>) {
    let Ok(entries) = crate::events::event_entries(body) else {
        return (0, None);
    };
    let Some(results) = result["Entries"].as_array() else {
        return (0, None);
    };
    let mut units = 0;
    let mut sole_bus = None;
    for (entry, result) in entries.iter().zip(results) {
        if result["EventId"].as_str().is_none() {
            continue;
        }
        let bytes = ["Source", "DetailType", "Detail"]
            .into_iter()
            .filter_map(|key| entry[key].as_str())
            .map(str::len)
            .sum::<usize>()
            + entry["Resources"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::len)
                .sum::<usize>()
            + if entry.get("Time").is_some() {
                EVENT_TIME_BYTES
            } else {
                0
            };
        let bus = entry["EventBusName"].as_str().unwrap_or("default");
        if units == 0 {
            sole_bus = Some(bus);
        } else if sole_bus != Some(bus) {
            sole_bus = None;
        }
        units += bytes.div_ceil(BILLED_EVENT_BYTES).max(1) as u64;
    }
    (units, sole_bus.map(str::to_owned))
}

#[cfg(test)]
mod metering_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rounds_accepted_entries_independently() {
        let one_unit = json!({"Source":"x","DetailType":"y","Detail":"{}","EventBusName":"orders"});
        let two_units = json!({"Source":"x","DetailType":"y","Detail":"é".repeat(BILLED_EVENT_BYTES / 2),"EventBusName":"orders"});
        let body = json!({"Entries":[one_unit.clone(), two_units, one_unit]});
        let result = json!({"Entries":[{"EventId":"a"},{"EventId":"b"},{"ErrorCode":"Failed"}]});
        assert_eq!(
            custom_event_usage(&body, &result),
            (3, Some("orders".into()))
        );
    }
}

#[path = "classic_authorization.rs"]
mod classic_authorization;
#[path = "rest_authorization.rs"]
mod rest_authorization;

struct Services {
    registry: Weak<ServiceRegistry>,
    events: EventsService,
    scheduler: SchedulerService,
    pipes: PipesService,
}

impl Services {
    fn new(registry: Weak<ServiceRegistry>, clock: Arc<dyn Clock>) -> Self {
        Self::with_store(
            registry,
            clock,
            Arc::new(EbStore::new()),
            Arc::new(CurlHttpClient::default()),
        )
    }

    fn with_store(
        registry: Weak<ServiceRegistry>,
        clock: Arc<dyn Clock>,
        store: Arc<EbStore>,
        http: Arc<dyn HttpClient>,
    ) -> Self {
        Self {
            registry: registry.clone(),
            events: EventsService::new(
                store.clone(),
                registry.clone(),
                clock.clone(),
                http.clone(),
            ),
            scheduler: SchedulerService::new(store.clone(), registry.clone(), clock),
            pipes: PipesService::new(store, registry, http),
        }
    }
}

struct EventsHandler(Arc<Services>);
struct SchedulerHandler(Arc<Services>);
struct PipesHandler(Arc<Services>);

#[async_trait]
impl NativeHandler for EventsHandler {
    async fn global_endpoint_region(&self, host: &str) -> Option<String> {
        let hostname = host.to_ascii_lowercase();
        let id = hostname.strip_suffix(".endpoint.events.amazonaws.com")?;
        self.0.events.store.endpoints.home_for_id(id).ok().flatten()
    }
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        self.0
            .events
            .store
            .resource_regions(account, "events")
            .await
    }

    async fn handle(&self, mut request: ServiceRequest) -> Response {
        let operation = match request
            .headers
            .get("x-amz-target")
            .and_then(|value| value.to_str().ok())
            .and_then(|target| target.strip_prefix(TARGET_PREFIX))
            .and_then(|rest| rest.strip_prefix('.'))
            .filter(|operation| !operation.is_empty() && !operation.contains('.'))
        {
            Some(operation) => operation.to_string(),
            None => {
                return EventsError::UnknownOperation("missing or invalid X-Amz-Target".into())
                    .into_response(&request.request_id, None)
            }
        };
        let mut body = match parse_body(&request) {
            Ok(body) => body,
            Err(message) => {
                return EventsError::Validation(message)
                    .into_response(&request.request_id, Some(&operation))
            }
        };
        let endpoint = match crate::global_endpoints::prepare(
            &self.0.events.store,
            &self.0.registry,
            &mut request,
            &operation,
            &mut body,
        )
        .await
        {
            Ok(endpoint) => endpoint,
            Err(error) => return error.into_response(&request.request_id, Some(&operation)),
        };
        let mut authorization = match classic_authorization::check(
            &self.0.events.store,
            &self.0.registry,
            &request,
            &operation,
            &body,
        )
        .await
        {
            Ok(authorization) => authorization,
            Err(error) => return error.into_response(&request.request_id, Some(&operation)),
        };
        authorization.endpoint = endpoint;
        // Complete the state commit even if the client disconnects mid-request.
        let services = self.0.clone();
        let owned_operation = operation.to_string();
        let account = request.account_id.clone();
        let region = request.region.clone();
        let request_id = request.request_id.clone();
        let measure_custom_events = operation == "PutEvents"
            && matches!(
                authorization.producer,
                crate::events::ProducerScope::Untrusted
            )
            && authorization.endpoint.is_none()
            && authorization.forwarded_event.is_none();
        let result = tokio::spawn(async move {
            let context = RequestContext {
                account: &account,
                region: &region,
                request_id: &request_id,
            };
            let value = services
                .events
                .dispatch_with_producer(&owned_operation, &context, &body, authorization)
                .await?;
            let usage = measure_custom_events.then(|| custom_event_usage(&body, &value));
            Ok::<_, EventsError>((value, usage))
        })
        .await;
        match result {
            Ok(Ok((value, usage))) => {
                let mut response = json_response(value, "application/x-amz-json-1.1");
                if let Some((units, bus)) = usage {
                    response.extensions_mut().insert(BillableUnits(units));
                    if let Some(bus) = bus {
                        response.extensions_mut().insert(UsageResource(bus));
                    }
                }
                response
            }
            Ok(Err(error)) => error.into_response(&request.request_id, Some(&operation)),
            Err(_) => EventsError::Internal("EventBridge operation failed".into())
                .into_response(&request.request_id, Some(&operation)),
        }
    }
}

#[async_trait]
impl NativeHandler for SchedulerHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        self.0
            .events
            .store
            .resource_regions(account, "scheduler")
            .await
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let (operation, path_value) = match scheduler_route(&request.method, request.uri.path()) {
            Some(route) => route,
            None => {
                return SchedulerError::ResourceNotFound("route not found".into())
                    .into_response(&request.request_id, None)
            }
        };
        let mut body = match parse_body(&request) {
            Ok(body) => body,
            Err(message) => {
                return SchedulerError::Validation(message).into_response(&request.request_id, None)
            }
        };
        merge_query(&mut body, request.uri.query(), RestQuery::Scheduler);
        if let Err(refusal) = rest_authorization::check(
            &self.0.registry,
            &request,
            "scheduler",
            operation,
            path_value.as_deref(),
            &body,
        ) {
            return SchedulerError::from(refusal).into_response(&request.request_id, None);
        }
        // A disconnected client must not cancel an in-flight SQLite commit.
        let services = self.0.clone();
        let account = request.account_id.clone();
        let region = request.region.clone();
        let result = tokio::spawn(async move {
            services
                .scheduler
                .dispatch(operation, path_value.as_deref(), &account, &region, &body)
                .await
        })
        .await;
        match result {
            Ok(Ok(value)) => json_response(value, "application/json"),
            Ok(Err(error)) => error.into_response(&request.request_id, None),
            Err(_) => SchedulerError::Internal("Scheduler operation failed".into())
                .into_response(&request.request_id, None),
        }
    }
}

#[async_trait]
impl NativeHandler for PipesHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        self.0.events.store.resource_regions(account, "pipes").await
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let (operation, path_value) = match pipes_route(&request.method, request.uri.path()) {
            Some(route) => route,
            None => {
                return PipesError::NotFound("route not found".into())
                    .into_response(&request.request_id, None)
            }
        };
        let mut body = match parse_body(&request) {
            Ok(body) => body,
            Err(message) => {
                return PipesError::Validation(message).into_response(&request.request_id, None)
            }
        };
        let query = if operation == "ListPipes" {
            RestQuery::ListPipes
        } else {
            RestQuery::Default
        };
        merge_query(&mut body, request.uri.query(), query);
        if let Err(refusal) = rest_authorization::check(
            &self.0.registry,
            &request,
            "pipes",
            operation,
            path_value.as_deref(),
            &body,
        ) {
            return PipesError::from(refusal).into_response(&request.request_id, None);
        }
        match self
            .0
            .pipes
            .dispatch(
                operation,
                path_value.as_deref(),
                &request.account_id,
                &request.region,
                &body,
            )
            .await
        {
            Ok(value) => json_response(value, "application/json"),
            Err(error) => error.into_response(&request.request_id, None),
        }
    }
}

fn parse_body(request: &ServiceRequest) -> Result<Value, String> {
    if request.body.is_empty() {
        Ok(Value::Object(Map::new()))
    } else {
        let body: Value = serde_json::from_slice(&request.body)
            .map_err(|error| format!("invalid JSON body: {error}"))?;
        if body.is_object() {
            Ok(body)
        } else {
            Err("request body must be a JSON object".into())
        }
    }
}
fn json_response(value: Value, content_type: &str) -> Response {
    http::Response::builder()
        .status(200)
        .header("content-type", content_type)
        .body(Body::from(value.to_string()))
        .expect("valid response")
}
fn scheduler_route(method: &Method, path: &str) -> Option<(&'static str, Option<String>)> {
    if path == "/schedules" && method == Method::GET {
        return Some(("ListSchedules", None));
    }
    if let Some(name) = path.strip_prefix("/schedules/") {
        let operation = match *method {
            Method::POST => "CreateSchedule",
            Method::GET => "GetSchedule",
            Method::PUT => "UpdateSchedule",
            Method::DELETE => "DeleteSchedule",
            _ => return None,
        };
        return Some((operation, Some(percent_decode_path(name))));
    }
    if path == "/schedule-groups" && method == Method::GET {
        return Some(("ListScheduleGroups", None));
    }
    if let Some(name) = path.strip_prefix("/schedule-groups/") {
        let operation = match *method {
            Method::POST => "CreateScheduleGroup",
            Method::GET => "GetScheduleGroup",
            Method::DELETE => "DeleteScheduleGroup",
            _ => return None,
        };
        return Some((operation, Some(percent_decode_path(name))));
    }
    if let Some(arn) = path.strip_prefix("/tags/") {
        let operation = match *method {
            Method::POST => "TagResource",
            Method::DELETE => "UntagResource",
            Method::GET => "ListTagsForResource",
            _ => return None,
        };
        return Some((operation, Some(percent_decode_path(arn))));
    }
    None
}

fn pipes_route(method: &Method, path: &str) -> Option<(&'static str, Option<String>)> {
    if path == "/v1/pipes" && method == Method::GET {
        return Some(("ListPipes", None));
    }
    if let Some(rest) = path.strip_prefix("/v1/pipes/") {
        if let Some(name) = rest.strip_suffix("/start") {
            return (method == Method::POST)
                .then(|| ("StartPipe", Some(percent_decode_path(name))));
        }
        if let Some(name) = rest.strip_suffix("/stop") {
            return (method == Method::POST).then(|| ("StopPipe", Some(percent_decode_path(name))));
        }
        let operation = match *method {
            Method::POST => "CreatePipe",
            Method::GET => "DescribePipe",
            Method::PUT => "UpdatePipe",
            Method::DELETE => "DeletePipe",
            _ => return None,
        };
        return Some((operation, Some(percent_decode_path(rest))));
    }
    if let Some(arn) = path.strip_prefix("/tags/") {
        let operation = match *method {
            Method::POST => "TagResource",
            Method::DELETE => "UntagResource",
            Method::GET => "ListTagsForResource",
            _ => return None,
        };
        return Some((operation, Some(percent_decode_path(arn))));
    }
    None
}

#[derive(Clone, Copy)]
enum RestQuery {
    Scheduler,
    ListPipes,
    Default,
}

fn merge_query(body: &mut Value, query: Option<&str>, protocol: RestQuery) {
    let Some(map) = body.as_object_mut() else {
        return;
    };
    for pair in query
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
    {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_query(key);
        let member = match (protocol, key.as_str()) {
            (RestQuery::Scheduler, "MaxResults" | "NamePrefix" | "NextToken" | "State")
            | (
                RestQuery::ListPipes,
                PIPE_LIST_LIMIT | "NamePrefix" | "NextToken" | "CurrentState" | "DesiredState"
                | "SourcePrefix" | "TargetPrefix",
            ) => Some(key.clone()),
            (RestQuery::Scheduler, "ScheduleGroup") => Some("GroupName".into()),
            _ => query_member_name(&key),
        };
        let Some(member) = member else {
            continue;
        };
        let value = percent_decode_query(value);
        let value = match (protocol, member.as_str()) {
            (RestQuery::Scheduler, "MaxResults") | (RestQuery::ListPipes, PIPE_LIST_LIMIT) => value
                .parse::<u64>()
                .map_or_else(|_| Value::String(value), Value::from),
            _ => Value::String(value),
        };
        if key == "tagKeys" {
            match map
                .entry(member)
                .or_insert_with(|| Value::Array(Vec::new()))
            {
                Value::Array(values) => values.push(value),
                existing => {
                    let first = std::mem::replace(existing, Value::Null);
                    *existing = Value::Array(vec![first, value]);
                }
            }
            continue;
        }
        match map.get_mut(&member) {
            None => {
                map.insert(member, value);
            }
            Some(Value::Array(values)) => values.push(value),
            Some(existing) => {
                let first = std::mem::replace(existing, Value::Null);
                *existing = Value::Array(vec![first, value]);
            }
        }
    }
}

fn query_member_name(key: &str) -> Option<String> {
    let mut chars = key.chars();
    let first = chars.next()?;
    if !first.is_ascii_lowercase() {
        return None;
    }
    Some(first.to_ascii_uppercase().to_string() + chars.as_str())
}

fn percent_decode_path(value: &str) -> String {
    percent_decode(value, false)
}

fn percent_decode_query(value: &str) -> String {
    percent_decode(value, true)
}

fn percent_decode(value: &str, plus_as_space: bool) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                output.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        output.push(if plus_as_space && bytes[index] == b'+' {
            b' '
        } else {
            bytes[index]
        });
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod query_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn query_uses_lower_camel_names_and_merges_repeated_values() {
        let mut body = json!({});
        merge_query(
            &mut body,
            Some("nextToken=a+b&maxResults=10&tagKeys=one&tagKeys=two&NextToken=ignored"),
            RestQuery::Default,
        );
        assert_eq!(body["NextToken"], "a b");
        assert_eq!(body["MaxResults"], "10");
        assert_eq!(body["TagKeys"], json!(["one", "two"]));
    }

    #[test]
    fn scheduler_lists_decode_aws_query_names_and_preserve_invalid_limits() {
        // https://docs.aws.amazon.com/scheduler/latest/APIReference/API_ListSchedules.html
        let mut body = json!({});
        merge_query(
            &mut body,
            Some("MaxResults=1&NamePrefix=job&NextToken=2&ScheduleGroup=work&State=DISABLED"),
            RestQuery::Scheduler,
        );
        assert_eq!(
            body,
            json!({"MaxResults": 1, "NamePrefix": "job", "NextToken": "2", "GroupName": "work", "State": "DISABLED"})
        );
        let mut body = json!({});
        merge_query(&mut body, Some("maxResults=invalid"), RestQuery::Scheduler);
        assert_eq!(body, json!({"MaxResults": "invalid"}));
    }

    #[test]
    fn path_decoding_preserves_plus_while_decoding_percent_escapes() {
        let (_, name) = scheduler_route(&Method::GET, "/schedules/a+b%2Bc").unwrap();
        assert_eq!(name.as_deref(), Some("a+b+c"));
    }
}

fn register_services(registry: &Arc<ServiceRegistry>, services: Arc<Services>) {
    registry.register_native(
        ServiceName::new("events"),
        ServiceMetadata::new(AwsProtocol::Json11, Some(TARGET_PREFIX)),
        Arc::new(EventsHandler(services.clone())),
    );
    registry.register_native(
        ServiceName::new("scheduler"),
        ServiceMetadata::new(AwsProtocol::RestJson, None),
        Arc::new(SchedulerHandler(services.clone())),
    );
    registry.register_native(
        ServiceName::new("pipes"),
        ServiceMetadata::new(AwsProtocol::RestJson, None),
        Arc::new(PipesHandler(services)),
    );
}

pub fn register(registry: &Arc<ServiceRegistry>) {
    register_with_clock(registry, Arc::new(SystemClock));
}
pub fn register_with_clock(registry: &Arc<ServiceRegistry>, clock: Arc<dyn Clock>) {
    InternalDispatcher::ensure_standalone(registry);
    let services = Arc::new(Services::new(Arc::downgrade(registry), clock));
    register_services(registry, services);
}
pub fn register_with_config(
    registry: &Arc<ServiceRegistry>,
    config: crate::EventBridgeConfig,
) -> Result<(), String> {
    config.validate()?;
    let http = Arc::new(CurlHttpClient::with_config(&config, &[])?);
    InternalDispatcher::ensure_standalone(registry);
    let mut store = EbStore::new();
    store.retry_second = Some(config.retry_second());
    store.config = config;
    let services = Arc::new(Services::with_store(
        Arc::downgrade(registry),
        Arc::new(SystemClock),
        Arc::new(store),
        http,
    ));
    register_services(registry, services);
    Ok(())
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
) -> Result<(), String> {
    register_with_state_and_config(registry, state, crate::EventBridgeConfig::default())
}

pub fn register_with_state_and_config(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
    config: crate::EventBridgeConfig,
) -> Result<(), String> {
    register_with_state_config_and_network(registry, state, config, &[])
}

/// Checks `http_local_origins` against LocallyCloud's own listeners before startup.
pub fn validate_network(
    config: &crate::EventBridgeConfig,
    listeners: &[std::net::SocketAddr],
) -> Result<(), String> {
    CurlHttpClient::with_config(config, listeners).map(|_| ())
}

/// The composition root supplies its listener addresses so API destinations cannot
/// loop back into LocallyCloud.
pub fn register_with_state_config_and_network(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
    config: crate::EventBridgeConfig,
    listeners: &[std::net::SocketAddr],
) -> Result<(), String> {
    config.validate()?;
    let http = Arc::new(CurlHttpClient::with_config(&config, listeners)?);
    InternalDispatcher::ensure_standalone(registry);
    let mut store = EbStore::with_state(state)?;
    store.retry_second = Some(config.retry_second());
    store.config = config;
    let store = Arc::new(store);
    let services = Arc::new(Services::with_store(
        Arc::downgrade(registry),
        Arc::new(SystemClock),
        store,
        http,
    ));
    services.pipes.restore()?;
    register_services(registry, services.clone());
    tokio::spawn(async move {
        services.events.resume_scheduled_rules().await;
        services.events.resume_replays().await;
        services.scheduler.resume_schedules().await;
        services.pipes.resume_workers().await;
        if services
            .events
            .store
            .pending_fanouts()
            .await
            .is_ok_and(|work| !work.is_empty())
        {
            services.events.ensure_pending_worker();
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue, StatusCode};
    use locallycloud_core::registry::Disposition;
    use serde_json::json;
    fn request(method: Method, path: &str, body: Value) -> ServiceRequest {
        ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::from(body.to_string()),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "r".into(),
        }
    }
    async fn body(response: Response) -> (u16, Value) {
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
    fn json_request(prefix: &str, operation: &str, payload: Value) -> ServiceRequest {
        let mut request = request(Method::POST, "/", payload);
        request.headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("{prefix}.{operation}")).unwrap(),
        );
        request
    }
    async fn events(handler: &Arc<dyn NativeHandler>, operation: &str, payload: Value) -> Value {
        let (status, value) = body(
            handler
                .handle(json_request("AWSEvents", operation, payload))
                .await,
        )
        .await;
        assert_eq!(status, 200, "{operation}: {value}");
        value
    }
    #[test]
    fn registers_all_three_native() {
        let registry = ServiceRegistry::with_known_services();
        register(&registry);
        for service in ["events", "scheduler", "pipes"] {
            assert_eq!(
                registry.disposition(&ServiceName::new(service)),
                Disposition::Native
            );
        }
    }

    #[test]
    fn disconnected_control_plane_requests_remain_durable() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state/eventbridge.sqlite3");
        // The runtime must finish its SQLite work before the directory is removed.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(check_disconnected_control_plane_durability(path));
        drop(runtime);
        directory.close().unwrap();
    }

    async fn check_disconnected_control_plane_durability(path: std::path::PathBuf) {
        let initial_path = path.clone();
        let store = tokio::task::spawn_blocking(move || {
            let db = Arc::new(StateDb::open(initial_path).unwrap());
            Arc::new(EbStore::with_state(db).unwrap())
        })
        .await
        .unwrap();
        let registry = ServiceRegistry::with_known_services();
        let services = Arc::new(Services::with_store(
            Arc::downgrade(&registry),
            Arc::new(SystemClock),
            store.clone(),
            Arc::new(CurlHttpClient::default()),
        ));
        register_services(&registry, services);
        let cases = [
            (
                "events",
                json_request(
                    "AWSEvents",
                    "CreateEventBus",
                    json!({"Name":"disconnect-bus"}),
                ),
                json_request(
                    "AWSEvents",
                    "DescribeEventBus",
                    json!({"Name":"disconnect-bus"}),
                ),
                "disconnect-bus",
            ),
            (
                "scheduler",
                request(Method::POST, "/schedule-groups/disconnect-group", json!({})),
                request(Method::GET, "/schedule-groups/disconnect-group", json!({})),
                "disconnect-group",
            ),
        ];
        for (service, create, describe, name) in &cases {
            let handler = registry
                .native_handler(&ServiceName::new(*service))
                .unwrap();
            let scope = store.scope(&create.account_id, &create.region).await;
            let blocker = scope.read().await;
            let mut mutation = handler.handle(create.clone());
            std::future::poll_fn(|cx| {
                assert!(mutation.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            // A queued writer prevents new readers while the initial reader holds the scope.
            tokio::time::timeout(Duration::from_secs(5), async {
                while scope.try_read().is_ok() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the request should reach the mutation lock");
            drop(mutation);
            drop(blocker);

            let (status, value) = tokio::time::timeout(Duration::from_secs(5), async {
                body(handler.handle(describe.clone()).await).await
            })
            .await
            .expect("the read should see the accepted mutation");
            assert_eq!(status, 200, "{service}: {value}");
            assert_eq!(value["Name"], *name);
        }
        drop(registry);
        drop(store);

        let restored = ServiceRegistry::with_known_services();
        let registry = restored.clone();
        tokio::task::spawn_blocking(move || {
            register_with_state(&registry, Arc::new(StateDb::open(path).unwrap())).unwrap();
        })
        .await
        .unwrap();
        for (service, _, describe, name) in cases {
            let handler = restored.native_handler(&ServiceName::new(service)).unwrap();
            let (status, value) = body(handler.handle(describe).await).await;
            assert_eq!(status, 200, "{service}: {value}");
            assert_eq!(value["Name"], name);
        }
    }

    #[tokio::test]
    async fn list_pipes_applies_wire_limit_filters_and_continuation() {
        // https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_ListPipes.html
        let registry = ServiceRegistry::with_known_services();
        register(&registry);
        let pipes = registry.native_handler(&ServiceName::new("pipes")).unwrap();
        for name in ["audit-first", "audit-second", "outside"] {
            let create = request(
                Method::POST,
                &format!("/v1/pipes/{name}"),
                json!({
                    "Source": "arn:aws:sqs:us-east-1:000000000000:source",
                    "Target": "arn:aws:sqs:us-east-1:000000000000:target",
                    "RoleArn": "arn:aws:iam::000000000000:role/pipe",
                    "DesiredState": "STOPPED"
                }),
            );
            assert_eq!(pipes.handle(create).await.status(), StatusCode::OK);
        }

        let list = request(
            Method::GET,
            "/v1/pipes?Limit=1&NamePrefix=audit-",
            json!({}),
        );
        let (status, first) = body(pipes.handle(list).await).await;
        assert_eq!(status, 200);
        assert_eq!(first["Pipes"].as_array().unwrap().len(), 1);
        assert_eq!(first["Pipes"][0]["Name"], "audit-first");
        let token = first["NextToken"].as_str().unwrap();

        let next = format!("/v1/pipes?Limit=1&NamePrefix=audit-&NextToken={token}");
        let (status, last) = body(pipes.handle(request(Method::GET, &next, json!({}))).await).await;
        assert_eq!(status, 200);
        assert_eq!(last["Pipes"].as_array().unwrap().len(), 1);
        assert_eq!(last["Pipes"][0]["Name"], "audit-second");
        assert!(last.get("NextToken").is_none());

        for invalid in ["0", "101", "bad"] {
            let path = format!("/v1/pipes?Limit={invalid}");
            assert_eq!(
                pipes
                    .handle(request(Method::GET, &path, json!({})))
                    .await
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
    }

    #[tokio::test]
    async fn scheduler_and_pipes_rest_routes_round_trip() {
        let registry = ServiceRegistry::with_known_services();
        register(&registry);
        let scheduler = registry
            .native_handler(&ServiceName::new("scheduler"))
            .unwrap();
        let response = scheduler
            .handle(request(Method::POST, "/schedule-groups/team", json!({})))
            .await;
        assert_eq!(body(response).await.0, 200);
        let pipes = registry.native_handler(&ServiceName::new("pipes")).unwrap();
        let response=pipes.handle(request(Method::POST,"/v1/pipes/p",json!({"Source":"arn:aws:sqs:us-east-1:000000000000:q","Target":"arn:aws:sqs:us-east-1:000000000000:o","RoleArn":"arn:aws:iam::000000000000:role/r","DesiredState":"STOPPED"}))).await;
        let (status, value) = body(response).await;
        assert_eq!(status, 200, "{value}");
        assert_eq!(value["CurrentState"], "CREATING");
        let arn = value["Arn"].as_str().unwrap();
        let (_, tagged) = body(
            pipes
                .handle(request(
                    Method::POST,
                    &format!("/tags/{arn}"),
                    json!({"tags":{"wire":"lowercase"}}),
                ))
                .await,
        )
        .await;
        assert_eq!(tagged, json!({}));
        let (_, tags) = body(
            pipes
                .handle(request(Method::GET, &format!("/tags/{arn}"), json!({})))
                .await,
        )
        .await;
        assert_eq!(tags["tags"]["wire"], "lowercase");
        tokio::time::sleep(Duration::from_millis(10)).await;
        let response = pipes
            .handle(request(Method::GET, "/v1/pipes/p", json!({})))
            .await;
        let (_, value) = body(response).await;
        assert_eq!(value["CurrentState"], "STOPPED");
        let (_, started) = body(
            pipes
                .handle(request(Method::POST, "/v1/pipes/p/start", json!({})))
                .await,
        )
        .await;
        assert_eq!(started["CurrentState"], "STARTING");
        let (_, stopping) = body(
            pipes
                .handle(request(Method::POST, "/v1/pipes/p/stop", json!({})))
                .await,
        )
        .await;
        assert_eq!(stopping["CurrentState"], "STOPPING");
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (_, stopped) = body(
            pipes
                .handle(request(Method::GET, "/v1/pipes/p", json!({})))
                .await,
        )
        .await;
        assert_eq!(stopped["DesiredState"], "STOPPED");
        assert_eq!(stopped["CurrentState"], "STOPPED");
    }
    #[tokio::test]
    async fn put_targets_requires_same_region_standard_sqs_rule_dead_letter_queue() {
        // https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-rule-dlq.html
        let registry = ServiceRegistry::with_known_services();
        register(&registry);
        let eventbridge = registry
            .native_handler(&ServiceName::new("events"))
            .unwrap();
        events(
            &eventbridge,
            "PutRule",
            json!({"Name":"orders","EventPattern":"{\"source\":[\"app.orders\"]}"}),
        )
        .await;
        let put_target = |config: Value| {
            json!({"Rule":"orders","Targets":[{
                "Id":"queue",
                "Arn":"arn:aws:sqs:us-east-1:000000000000:target",
                "DeadLetterConfig": config,
            }]})
        };
        for config in [
            json!({"Arn":"arn:aws:sns:us-east-1:000000000000:failures"}),
            json!({"Arn":"arn:aws:sqs:us-east-1:000000000000:failures.fifo"}),
            json!({"Arn":"arn:aws:sqs:us-west-2:000000000000:failures"}),
            json!({"Arn":false}),
        ] {
            let (status, error) = body(
                eventbridge
                    .handle(json_request("AWSEvents", "PutTargets", put_target(config)))
                    .await,
            )
            .await;
            assert_eq!(status, 400, "{error}");
            assert_eq!(error["__type"], "ValidationException");
        }
        let listed = events(&eventbridge, "ListTargetsByRule", json!({"Rule":"orders"})).await;
        assert_eq!(listed["Targets"], json!([]));
        let dlq = json!({"Arn":"arn:aws:sqs:us-east-1:111111111111:failures"});
        let result = events(&eventbridge, "PutTargets", put_target(dlq.clone())).await;
        assert_eq!(result["FailedEntryCount"], 0);
        let listed = events(&eventbridge, "ListTargetsByRule", json!({"Rule":"orders"})).await;
        assert_eq!(listed["Targets"][0]["DeadLetterConfig"], dlq);
    }

    #[tokio::test]
    async fn matching_event_reaches_real_sqs_through_internal_dispatcher() {
        let registry = ServiceRegistry::with_known_services();
        locallycloud_sqs::register(&registry);
        register(&registry);
        let eventbridge = registry
            .native_handler(&ServiceName::new("events"))
            .unwrap();
        let sqs = registry.native_handler(&ServiceName::new("sqs")).unwrap();
        let create = sqs
            .handle(json_request(
                "AmazonSQS",
                "CreateQueue",
                json!({"QueueName":"eventbridge-compat"}),
            ))
            .await;
        assert_eq!(create.status(), 200);
        events(
            &eventbridge,
            "PutRule",
            json!({"Name":"orders","EventPattern":"{\"source\":[\"app.orders\"]}"}),
        )
        .await;
        events(
            &eventbridge,
            "PutTargets",
            json!({"Rule":"orders","Targets":[{"Id":"queue","Arn":"arn:aws:sqs:us-east-1:000000000000:eventbridge-compat"}]}),
        )
        .await;
        events(
            &eventbridge,
            "PutEvents",
            json!({"Entries":[{"Source":"app.orders","DetailType":"Created","Detail":"{\"id\":7}"}]}),
        )
        .await;
        let (_, received) = body(
            sqs.handle(json_request(
                "AmazonSQS",
                "ReceiveMessage",
                json!({"QueueUrl":"https://sqs.us-east-1.amazonaws.com/000000000000/eventbridge-compat","WaitTimeSeconds":1}),
            ))
            .await,
        )
        .await;
        let envelope: Value =
            serde_json::from_str(received["Messages"][0]["Body"].as_str().unwrap()).unwrap();
        assert_eq!(envelope["source"], "app.orders");
        assert_eq!(envelope["detail"]["id"], 7);
    }

    #[tokio::test]
    async fn configured_s3_put_object_routes_through_real_eventbridge() {
        let registry = ServiceRegistry::with_known_services();
        locallycloud_sqs::register(&registry);
        register(&registry);
        locallycloud_s3::register(&registry);
        let eventbridge = registry
            .native_handler(&ServiceName::new("events"))
            .unwrap();
        let sqs = registry.native_handler(&ServiceName::new("sqs")).unwrap();
        let s3 = registry.native_handler(&ServiceName::new("s3")).unwrap();

        let create = sqs
            .handle(json_request(
                "AmazonSQS",
                "CreateQueue",
                json!({"QueueName":"s3-events"}),
            ))
            .await;
        assert_eq!(create.status(), 200);
        events(
            &eventbridge,
            "PutRule",
            json!({"Name":"s3","EventPattern":"{\"source\":[\"aws.s3\"]}"}),
        )
        .await;
        events(
            &eventbridge,
            "PutTargets",
            json!({"Rule":"s3","Targets":[{"Id":"queue","Arn":"arn:aws:sqs:us-east-1:000000000000:s3-events"}]}),
        )
        .await;

        let s3_request = |method: Method, path: &str, body: &str| {
            let mut request = request(method, path, Value::Null);
            request.body = Bytes::from(body.to_string());
            request
                .headers
                .insert("host", HeaderValue::from_static("localhost:4566"));
            request
        };
        assert_eq!(
            s3.handle(s3_request(Method::PUT, "/bucket", ""))
                .await
                .status(),
            200
        );
        let notification =
            "<NotificationConfiguration><EventBridgeConfiguration/></NotificationConfiguration>";
        assert_eq!(
            s3.handle(s3_request(
                Method::PUT,
                "/bucket?notification",
                notification,
            ))
            .await
            .status(),
            200
        );
        assert_eq!(
            s3.handle(s3_request(Method::PUT, "/bucket/key.txt", "payload"))
                .await
                .status(),
            200
        );

        let received = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let (_, received) = body(
                    sqs.handle(json_request(
                        "AmazonSQS",
                        "ReceiveMessage",
                        json!({"QueueUrl":"https://sqs.us-east-1.amazonaws.com/000000000000/s3-events"}),
                    ))
                    .await,
                )
                .await;
                if received["Messages"].as_array().is_some_and(|messages| !messages.is_empty()) {
                    break received;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("S3 notification did not reach SQS");
        let envelope: Value =
            serde_json::from_str(received["Messages"][0]["Body"].as_str().unwrap()).unwrap();
        assert_eq!(envelope["source"], "aws.s3");
        assert_eq!(envelope["detail-type"], "Object Created");
        assert_eq!(envelope["detail"]["bucket"]["name"], "bucket");
        assert_eq!(envelope["detail"]["object"]["key"], "key.txt");
    }

    #[tokio::test]
    async fn transformed_events_retry_in_background_and_reach_dlq_when_age_expires() {
        use std::sync::atomic::{AtomicU32, Ordering};
        struct Unavailable(AtomicU32);
        #[async_trait]
        impl NativeHandler for Unavailable {
            async fn handle(&self, _: ServiceRequest) -> Response {
                self.0.fetch_add(1, Ordering::SeqCst);
                http::Response::builder()
                    .status(503)
                    .body(Body::empty())
                    .unwrap()
            }
        }
        let registry = ServiceRegistry::with_known_services();
        locallycloud_sqs::register(&registry);
        register(&registry);
        let unavailable = Arc::new(Unavailable(AtomicU32::new(0)));
        registry.register_native(
            ServiceName::new("states"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("AWSStepFunctions")),
            unavailable.clone(),
        );
        let mut store = EbStore::new();
        store.retry_second = Some(Duration::from_millis(2));
        let services = Arc::new(Services::with_store(
            Arc::downgrade(&registry),
            Arc::new(SystemClock),
            Arc::new(store),
            Arc::new(CurlHttpClient::default()),
        ));
        let eventbridge: Arc<dyn NativeHandler> = Arc::new(EventsHandler(services));
        let sqs = registry.native_handler(&ServiceName::new("sqs")).unwrap();
        assert_eq!(
            sqs.handle(json_request(
                "AmazonSQS",
                "CreateQueue",
                json!({"QueueName":"retry-dlq"})
            ))
            .await
            .status(),
            200
        );
        events(
            &eventbridge,
            "PutRule",
            json!({"Name":"retry-rule","EventPattern":"{\"source\":[\"retry-test\"]}"}),
        )
        .await;
        events(&eventbridge, "PutTargets", json!({"Rule":"retry-rule","Targets":[{"Id":"workflow","Arn":"arn:aws:states:us-east-1:000000000000:stateMachine:unavailable","RoleArn":"arn:aws:iam::000000000000:role/events","InputPath":"$.detail","RetryPolicy":{"MaximumEventAgeInSeconds":60},"DeadLetterConfig":{"Arn":"arn:aws:sqs:us-east-1:000000000000:retry-dlq"}}]})).await;
        let accepted = tokio::time::timeout(Duration::from_millis(100), events(&eventbridge, "PutEvents", json!({"Entries":[{"Source":"retry-test","DetailType":"Burst","Detail":"{\"id\":42}"}]}))).await.expect("PutEvents waited for target retries");
        assert_eq!(accepted["FailedEntryCount"], 0);
        let (_, received) = body(sqs.handle(json_request("AmazonSQS", "ReceiveMessage", json!({"QueueUrl":"https://sqs.us-east-1.amazonaws.com/000000000000/retry-dlq","WaitTimeSeconds":2,"MessageAttributeNames":["All"]}))).await).await;
        let messages = received["Messages"].as_array().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(
            serde_json::from_str::<Value>(messages[0]["Body"].as_str().unwrap()).unwrap(),
            json!({"id":42})
        );
        let attributes = &messages[0]["MessageAttributes"];
        assert_eq!(attributes["ERROR_CODE"]["StringValue"], "TIMEOUT");
        assert_eq!(
            attributes["ERROR_MESSAGE"]["StringValue"],
            "The target delivery exceeded the maximum event age."
        );
        assert_eq!(
            attributes["RULE_ARN"]["StringValue"],
            "arn:aws:events:us-east-1:000000000000:rule/retry-rule"
        );
        assert_eq!(
            attributes["TARGET_ARN"]["StringValue"],
            "arn:aws:states:us-east-1:000000000000:stateMachine:unavailable"
        );
        assert_eq!(
            attributes["EXHAUSTED_RETRY_CONDITION"]["StringValue"],
            "MaximumEventAgeInSeconds"
        );
        let attempts = unavailable.0.load(Ordering::SeqCst);
        assert!(attempts > 1);
        assert!(attempts <= 186);
        assert_eq!(
            attributes["RETRY_ATTEMPTS"]["StringValue"],
            (attempts - 1).to_string()
        );
    }

    #[tokio::test]
    async fn events_requires_json11_target() {
        let registry = ServiceRegistry::with_known_services();
        register(&registry);
        let events = registry
            .native_handler(&ServiceName::new("events"))
            .unwrap();
        let mut request = request(Method::POST, "/", json!({}));
        request
            .headers
            .insert("x-amz-target", HeaderValue::from_static("Wrong.ListRules"));
        let (response_status, value) = body(events.handle(request).await).await;
        assert_eq!(response_status, 400);
        assert_eq!(value["__type"], "UnknownOperationException");
    }
}
