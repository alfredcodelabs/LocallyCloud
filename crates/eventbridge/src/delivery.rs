use std::sync::atomic::{AtomicU32, Ordering};

use axum::body::to_bytes;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Uri};
use locallycloud_core::integration::arn::Arn;
use locallycloud_core::integration::authorization::ServiceRoleAuthorizationRequest;
use locallycloud_core::integration::correlation::CorrelationContext;
use locallycloud_core::integration::delivery::{
    AsyncDeliveryPolicy, CrossServiceCall, DeliveryEngine, RetryBackoff,
};
use locallycloud_core::integration::identity::CallerIdentity;
use locallycloud_core::integration::logs::{
    LogScope, ProducerContext, ProducerGroupSpec, ProducerLogEvent, ProducerStreamSpec, SinkError,
};
use locallycloud_core::integration::pattern::IntegrationPatternId;
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::model::{RetryPolicy, Target};

mod failure;
use failure::{FailureKind, TargetFailure};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryFailure;

// The counter outlives the timed delivery future, including when it is dropped.
#[derive(Default)]
struct AttemptCounter(AtomicU32);

impl AttemptCounter {
    fn start(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    fn retries(&self) -> u32 {
        self.0.load(Ordering::Relaxed).saturating_sub(1)
    }
}

/// One second of the retry clock when no `retry_time_scale` shortens it.
pub(crate) const UNSCALED_RETRY_SECOND: std::time::Duration = std::time::Duration::from_secs(1);
/// Longest retry backoff, in retry-clock seconds.
const MAX_BACKOFF_RETRY_SECONDS: u32 = 3600;
pub(crate) const EVENT_BUS_FORWARDING_HEADER: &str = "x-locallycloud-eventbridge-forwarding";
pub(crate) const FORWARDED_EVENT_FIELD: &str = "LocallyCloudForwardedEvent";
const MAX_EVENT_BUS_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_SQS_QUEUE_NAME_BYTES: usize = 80;
/// Fixed backoff for deliveries without a retry clock (internal re-dispatch).
const UNCLOCKED_BACKOFF_INITIAL: std::time::Duration = std::time::Duration::from_millis(25);
const UNCLOCKED_BACKOFF_MAXIMUM: std::time::Duration = std::time::Duration::from_millis(800);

#[derive(Debug, Clone)]
pub struct DeliveryRequest {
    pub source_service: &'static str,
    pub source_arn: Option<String>,
    pub arn: String,
    pub payload: String,
    pub role_arn: Option<String>,
    pub sqs_parameters: Option<Value>,
    pub target_parameters: Option<Value>,
    pub retry: RetryPolicy,
    pub dead_letter_arn: Option<String>,
    pub scheduled_at: Option<OffsetDateTime>,
    pub retry_second: Option<std::time::Duration>,
}

impl DeliveryRequest {
    /// One second of this request's retry clock.
    pub(crate) fn retry_clock_second(&self) -> std::time::Duration {
        self.retry_second.unwrap_or(UNSCALED_RETRY_SECOND)
    }

    pub(crate) fn dead_letter_request(&self, region: &str) -> Option<Self> {
        let arn = self.dead_letter_arn.as_deref()?;
        let rule = self.source_service == "events";
        if rule && !valid_rule_dead_letter_arn(arn, region) {
            return None;
        }
        Some(Self {
            source_service: self.source_service,
            source_arn: self.source_arn.clone(),
            arn: arn.into(),
            payload: self.payload.clone(),
            // A rule's DLQ grants SendMessage to events.amazonaws.com separately
            // from the permissions used for the original invocation.
            role_arn: if rule { None } else { self.role_arn.clone() },
            sqs_parameters: None,
            target_parameters: None,
            retry: RetryPolicy {
                maximum_attempts: 0,
                maximum_age_seconds: None,
            },
            dead_letter_arn: None,
            scheduled_at: None,
            retry_second: None,
        })
    }
}

pub(crate) fn valid_rule_dead_letter_arn(value: &str, region: &str) -> bool {
    Arn::parse(value).is_ok_and(|arn| {
        arn.service == "sqs"
            && arn.region == region
            && arn.has_valid_account()
            && !arn.resource.is_empty()
            && arn.resource.len() <= MAX_SQS_QUEUE_NAME_BYTES
            && arn
                .resource
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            && arn.to_arn_string() == value
    })
}

impl From<(&Target, String)> for DeliveryRequest {
    fn from((target, payload): (&Target, String)) -> Self {
        Self {
            source_service: "events",
            source_arn: None,
            arn: target.arn.clone(),
            payload,
            role_arn: target.role_arn.clone(),
            sqs_parameters: target.sqs_parameters.clone(),
            target_parameters: Some(target.extra.clone()),
            retry: target.retry.clone(),
            dead_letter_arn: target.dead_letter_arn.clone(),
            scheduled_at: None,
            retry_second: Some(UNSCALED_RETRY_SECOND),
        }
    }
}

pub(crate) fn authorize_role_execution(
    registry: &ServiceRegistry,
    role_arn: Option<&str>,
    source_service: &str,
    source_arn: Option<&str>,
    action: &str,
    resource: &str,
    scope: (&str, &str),
) -> bool {
    let (account, execution_region) = scope;
    let Some(evaluator) = registry.authorization_evaluator(&ServiceName::new("iam")) else {
        return true;
    };
    if !evaluator.strict_sigv4_required() {
        return true;
    }
    let Some(role_arn) = role_arn else {
        return source_service == "events"
            && matches!(
                action,
                "lambda:InvokeFunction" | "sqs:SendMessage" | "sns:Publish"
            );
    };
    let request = ServiceRoleAuthorizationRequest {
        execution_region: Some(execution_region.into()),
        delegated_caller: None,
        caller_context: Default::default(),
        source_arn: source_arn.map(str::to_string),
        caller: RequestIdentity {
            account_id: account.into(),
            access_key_id: None,
            arn: None,
        },
        role_arn: role_arn.into(),
        service_principal: format!("{source_service}.amazonaws.com"),
        action: action.into(),
        resource: resource.into(),
    };
    match action {
        "lambda:InvokeFunction" | "sqs:SendMessage" | "events:PutEvents" => {
            evaluator.authorize_service_role_trust(request)
        }
        _ => evaluator.authorize_service_role_execution(request),
    }
    .is_ok()
}

fn authorize_target(
    registry: &ServiceRegistry,
    request: &DeliveryRequest,
    mode: InvocationMode,
    account: &str,
    execution_region: &str,
) -> bool {
    let action = match (arn_service(&request.arn), mode) {
        (Some("lambda"), _) => "lambda:InvokeFunction",
        (Some("sqs"), _) => "sqs:SendMessage",
        (Some("states"), InvocationMode::AsyncTarget) => "states:StartExecution",
        (Some("states"), InvocationMode::SyncEnrichment) => "states:StartSyncExecution",
        (Some("sns"), _) => "sns:Publish",
        (Some("kinesis"), _) => "kinesis:PutRecord",
        (Some("firehose"), _) => "firehose:PutRecord",
        (Some("logs"), _) => "logs:PutLogEvents",
        (Some("events"), _) => "events:PutEvents",
        _ => return false,
    };
    authorize_role_execution(
        registry,
        request.role_arn.as_deref(),
        request.source_service,
        request.source_arn.as_deref(),
        action,
        &request.arn,
        (account, execution_region),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InvocationMode {
    AsyncTarget,
    SyncEnrichment,
}

pub(crate) fn log_group_name(arn: &str, region: &str, account: &str) -> Option<String> {
    let mut parts = arn.splitn(6, ':');
    if parts.next()? != "arn" || parts.next()?.is_empty() || parts.next()? != "logs" {
        return None;
    }
    if parts.next()? != region || parts.next()? != account {
        return None;
    }
    let resource = parts.next()?.strip_prefix("log-group:")?;
    let name = resource.strip_suffix(":*").unwrap_or(resource);
    (!name.is_empty() && !name.contains(":log-stream:")).then(|| name.to_string())
}

pub(crate) async fn deliver_logs(
    registry: &ServiceRegistry,
    request: &DeliveryRequest,
    region: &str,
    account: &str,
    rule_name: &str,
    correlation: CorrelationContext,
) -> Result<(), ()> {
    if request.role_arn.is_some()
        && !authorize_target(
            registry,
            request,
            InvocationMode::AsyncTarget,
            account,
            region,
        )
    {
        return Err(());
    }
    let group_name = log_group_name(&request.arn, region, account).ok_or(())?;
    let scope = LogScope::new(account, region);
    let identity = request.role_arn.as_ref().map_or(
        CallerIdentity::ServicePrincipal {
            service: request.source_service.into(),
        },
        |role| CallerIdentity::AssumedRole {
            role_arn: role.clone(),
            session_name: "eventbridge".into(),
        },
    );
    let context = ProducerContext {
        source_arn: None,
        source_service: request.source_service.into(),
        identity,
        correlation,
        loop_depth: 0,
    };
    let attempts = request.retry.maximum_attempts.saturating_add(1);
    let observed = AttemptCounter::default();
    let mut delivered = false;
    if !event_expired(request, OffsetDateTime::now_utc()) {
        for attempt in 0..attempts {
            let remaining = remaining_age_or_max(request);
            if remaining.is_zero() {
                break;
            }
            let result = tokio::time::timeout(remaining, async {
                if !authorize_target(
                    registry,
                    request,
                    InvocationMode::AsyncTarget,
                    account,
                    region,
                ) {
                    return Err(SinkError::Rejected("execution role denied".into()));
                }
                let sink = registry
                    .log_sink(&ServiceName::new("logs"))
                    .ok_or(SinkError::Unavailable)?;
                observed.start();
                let group = sink
                    .resolve_group(
                        scope.clone(),
                        ProducerGroupSpec {
                            name: group_name.clone(),
                        },
                        context.clone(),
                    )
                    .await?;
                let stream = sink
                    .ensure_stream(
                        scope.clone(),
                        group,
                        ProducerStreamSpec {
                            name: format!("events/{rule_name}"),
                        },
                        context.clone(),
                    )
                    .await?;
                let outcome = sink
                    .append(
                        scope.clone(),
                        stream,
                        vec![ProducerLogEvent {
                            timestamp_ms: (OffsetDateTime::now_utc().unix_timestamp_nanos()
                                / 1_000_000) as i64,
                            message: request.payload.clone(),
                        }],
                        context.clone(),
                    )
                    .await?;
                if outcome.stored_events != 1 {
                    return Err(SinkError::Rejected("partial producer commit".into()));
                }
                Ok::<(), SinkError>(())
            })
            .await
            .unwrap_or(Err(SinkError::Unavailable));
            match result {
                Ok(()) => {
                    delivered = true;
                    break;
                }
                Err(error) if retriable_sink_error(&error) && attempt + 1 < attempts => {
                    let delay = retry_backoff(request)
                        .delay(attempt + 1)
                        .min(remaining_age_or_max(request));
                    tokio::time::sleep(delay).await;
                    if event_expired(request, OffsetDateTime::now_utc()) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
    if delivered {
        return Ok(());
    }
    if let Some(dispatcher) = registry.internal_dispatcher() {
        let engine = DeliveryEngine::new(dispatcher).with_source_arn(request.source_arn.as_deref());
        let failure = if event_expired(request, OffsetDateTime::now_utc()) {
            TargetFailure::expired(observed.retries())
        } else {
            TargetFailure::new(FailureKind::Rejected, observed.retries())
        };
        let _ =
            deliver_dead_letter(&engine, registry, request, (account, region), None, failure).await;
    }
    Err(())
}

fn retriable_sink_error(error: &SinkError) -> bool {
    matches!(
        error,
        SinkError::Unavailable | SinkError::Backpressure | SinkError::Internal(_)
    )
}

pub async fn deliver(
    registry: &ServiceRegistry,
    request: &DeliveryRequest,
    region: &str,
    account: &str,
) -> Result<(), DeliveryFailure> {
    if request.source_service == "pipes"
        && matches!(arn_service(&request.arn), Some("states" | "lambda"))
        && request
            .target_parameters
            .as_ref()
            .and_then(|parameters| crate::pipes::find_string(parameters, "InvocationType"))
            .unwrap_or("REQUEST_RESPONSE")
            == "REQUEST_RESPONSE"
    {
        return deliver_sync(registry, request, region, account)
            .await
            .map(|_| ());
    }
    let dispatcher = registry.internal_dispatcher().ok_or(DeliveryFailure)?;
    let engine = DeliveryEngine::new(dispatcher).with_source_arn(request.source_arn.as_deref());
    let observed = AttemptCounter::default();
    let mut correlation = None;
    let result = if event_expired(request, OffsetDateTime::now_utc()) {
        Err(TargetFailure::expired(0))
    } else {
        let call = target_call(request, region, account, InvocationMode::AsyncTarget);
        if request.dead_letter_arn.is_some() {
            correlation = call.as_ref().ok().map(|call| call.correlation.clone());
        }
        match call {
            Ok(call) if arn_service(&request.arn) == Some("events") => {
                let delivery =
                    deliver_event_bus(&engine, registry, request, region, account, call, &observed);
                tokio::time::timeout(remaining_age_or_max(request), delivery)
                    .await
                    .map_err(|_| TargetFailure::expired(observed.retries()))
                    .and_then(|result| {
                        result.map_err(|_| {
                            TargetFailure::new(FailureKind::Rejected, observed.retries())
                        })
                    })
            }
            Ok(call) => {
                let policy = delivery_policy(request);
                let delivery = engine.deliver_async_checked_with_backoff(
                    call,
                    &policy,
                    || {
                        let allowed = authorize_target(
                            registry,
                            request,
                            InvocationMode::AsyncTarget,
                            account,
                            region,
                        );
                        if allowed {
                            observed.start();
                        }
                        allowed
                    },
                    retry_backoff(request),
                );
                if let Some(remaining) = remaining_age(request) {
                    tokio::time::timeout(remaining, delivery)
                        .await
                        .map_err(|_| TargetFailure::expired(observed.retries()))
                        .and_then(|result| {
                            result.map_err(|error| {
                                TargetFailure::from_delivery(&error, observed.retries())
                            })
                        })
                } else {
                    delivery
                        .await
                        .map_err(|error| TargetFailure::from_delivery(&error, observed.retries()))
                }
            }
            Err(()) => Err(TargetFailure::new(FailureKind::InvalidTarget, 0)),
        }
    };
    match result {
        Ok(()) => Ok(()),
        Err(failure) => {
            deliver_dead_letter(
                &engine,
                registry,
                request,
                (account, region),
                correlation,
                failure,
            )
            .await
        }
    }
}

async fn deliver_dead_letter(
    engine: &DeliveryEngine,
    registry: &ServiceRegistry,
    request: &DeliveryRequest,
    scope: (&str, &str),
    correlation: Option<CorrelationContext>,
    failure: TargetFailure,
) -> Result<(), DeliveryFailure> {
    let (account, region) = scope;
    // DeliveryEngine only reports the failure; EventBridge owns one explicit DLQ attempt.
    if let Some(dlq_request) = request.dead_letter_request(region) {
        let attributes = (request.source_service == "events").then(|| failure.attributes(request));
        let mut call = target_call_with_attributes(
            &dlq_request,
            region,
            account,
            InvocationMode::AsyncTarget,
            attributes,
        )
        .map_err(|_| DeliveryFailure)?;
        if let Some(correlation) = correlation {
            call.correlation = correlation.child();
        }
        let flow_id = call.correlation.flow_id.clone();
        let result = engine
            .deliver_async_checked(
                call,
                &AsyncDeliveryPolicy {
                    max_attempts: 1,
                    on_failure: None,
                },
                || {
                    authorize_target(
                        registry,
                        &dlq_request,
                        InvocationMode::AsyncTarget,
                        account,
                        region,
                    )
                },
            )
            .await;
        match result {
            Ok(()) => {
                tracing::info!(
                    service = request.source_service,
                    %flow_id,
                    cause_code = "dead_letter_delivered",
                    "Failed target invocation delivered to its dead-letter queue"
                );
                return Ok(());
            }
            Err(error) => {
                tracing::warn!(
                    service = request.source_service,
                    %flow_id,
                    cause_code = "dead_letter_delivery_failed",
                    status = error.last_status,
                    "Failed target invocation could not be delivered to its dead-letter queue"
                );
            }
        }
    }
    Err(DeliveryFailure)
}

fn delivery_policy(request: &DeliveryRequest) -> AsyncDeliveryPolicy {
    AsyncDeliveryPolicy {
        max_attempts: request.retry.maximum_attempts.saturating_add(1),
        on_failure: None,
    }
}

pub(crate) fn retry_backoff(request: &DeliveryRequest) -> RetryBackoff {
    match request.retry_second {
        Some(second) => RetryBackoff {
            initial: second,
            maximum: second.saturating_mul(MAX_BACKOFF_RETRY_SECONDS),
            jitter: true,
        },
        None => RetryBackoff {
            initial: UNCLOCKED_BACKOFF_INITIAL,
            maximum: UNCLOCKED_BACKOFF_MAXIMUM,
            jitter: false,
        },
    }
}

/// Remaining event age, or the AWS maximum event age when the request has no age limit.
pub(crate) fn remaining_age_or_max(request: &DeliveryRequest) -> std::time::Duration {
    remaining_age(request).unwrap_or(std::time::Duration::from_secs(
        RetryPolicy::MAX_EVENT_AGE_SECS,
    ))
}

pub(crate) fn remaining_age(request: &DeliveryRequest) -> Option<std::time::Duration> {
    let accepted = request.scheduled_at?;
    let age = request.retry_clock_second().mul_f64(
        request
            .retry
            .maximum_age_seconds?
            .min(RetryPolicy::MAX_EVENT_AGE_SECS) as f64,
    );
    let elapsed = (OffsetDateTime::now_utc() - accepted)
        .as_seconds_f64()
        .max(0.0);
    Some(age.saturating_sub(std::time::Duration::from_secs_f64(elapsed)))
}

pub async fn deliver_sync(
    registry: &ServiceRegistry,
    request: &DeliveryRequest,
    region: &str,
    account: &str,
) -> Result<Value, DeliveryFailure> {
    let dispatcher = registry.internal_dispatcher().ok_or(DeliveryFailure)?;
    if !authorize_target(
        registry,
        request,
        InvocationMode::SyncEnrichment,
        account,
        region,
    ) {
        return Err(DeliveryFailure);
    }
    let response = DeliveryEngine::new(dispatcher)
        .with_source_arn(request.source_arn.as_deref())
        .deliver_sync(
            target_call(request, region, account, InvocationMode::SyncEnrichment)
                .map_err(|_| DeliveryFailure)?,
        )
        .await;
    if !response.status().is_success() || response.headers().contains_key("x-amz-function-error") {
        return Err(DeliveryFailure);
    }
    let bytes = to_bytes(response.into_body(), 6 * 1024 * 1024)
        .await
        .map_err(|_| DeliveryFailure)?;
    sync_output(request, &bytes).map_err(|_| DeliveryFailure)
}

#[derive(Debug, PartialEq, Eq)]
enum EventBusOutcome {
    Delivered,
    Retry,
    Rejected,
}

fn event_bus_outcome(status: u16, bytes: &[u8]) -> EventBusOutcome {
    if status == 429 || (500..600).contains(&status) {
        return EventBusOutcome::Retry;
    }
    if !(200..300).contains(&status) {
        return EventBusOutcome::Rejected;
    }
    let Ok(body) = serde_json::from_slice::<Value>(bytes) else {
        return EventBusOutcome::Rejected;
    };
    if body.get("FailedEntryCount").and_then(Value::as_u64) == Some(0) {
        return EventBusOutcome::Delivered;
    }
    match body
        .get("Entries")
        .and_then(Value::as_array)
        .and_then(|entries| entries.first())
        .and_then(|entry| entry.get("ErrorCode"))
        .and_then(Value::as_str)
    {
        Some("InternalFailure" | "ThrottlingException") => EventBusOutcome::Retry,
        _ => EventBusOutcome::Rejected,
    }
}

async fn deliver_event_bus(
    engine: &DeliveryEngine,
    registry: &ServiceRegistry,
    request: &DeliveryRequest,
    region: &str,
    account: &str,
    initial: CrossServiceCall,
    observed: &AttemptCounter,
) -> Result<(), ()> {
    let mut call = Some(initial);
    let attempts = request.retry.maximum_attempts.saturating_add(1);
    for attempt in 0..attempts {
        if !authorize_target(
            registry,
            request,
            InvocationMode::AsyncTarget,
            account,
            region,
        ) {
            return Err(());
        }
        let next = match call.take() {
            Some(call) => call,
            None => target_call(request, region, account, InvocationMode::AsyncTarget)?,
        };
        observed.start();
        let response = engine.deliver_sync(next).await;
        let status = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), MAX_EVENT_BUS_RESPONSE_BYTES)
            .await
            .map_err(|_| ())?;
        match event_bus_outcome(status, &bytes) {
            EventBusOutcome::Delivered => return Ok(()),
            EventBusOutcome::Rejected => return Err(()),
            EventBusOutcome::Retry if attempt + 1 < attempts => {
                tokio::time::sleep(retry_backoff(request).delay(attempt + 1)).await
            }
            EventBusOutcome::Retry => return Err(()),
        }
    }
    Err(())
}

fn sync_output(request: &DeliveryRequest, bytes: &[u8]) -> Result<Value, ()> {
    if bytes.is_empty() {
        return Ok(Value::Null);
    }
    let value =
        serde_json::from_slice(bytes).unwrap_or_else(|_| json!(String::from_utf8_lossy(bytes)));
    if arn_service(&request.arn) != Some("states") {
        return Ok(value);
    }
    if value.get("status").and_then(Value::as_str) != Some("SUCCEEDED") {
        return Err(());
    }
    let Some(output) = value.get("output").and_then(Value::as_str) else {
        return Ok(Value::Null);
    };
    Ok(serde_json::from_str(output).unwrap_or_else(|_| json!(output)))
}

fn event_expired(request: &DeliveryRequest, now: OffsetDateTime) -> bool {
    let Some(maximum_age) = request.retry.maximum_age_seconds else {
        return false;
    };
    let timestamp = request.scheduled_at.or_else(|| {
        serde_json::from_str::<Value>(&request.payload)
            .ok()
            .and_then(|value| {
                value
                    .get("time")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .and_then(|value| OffsetDateTime::parse(&value, &Rfc3339).ok())
    });
    let Some(timestamp) = timestamp else {
        return false;
    };
    let age = request
        .retry_clock_second()
        .mul_f64(maximum_age.min(RetryPolicy::MAX_EVENT_AGE_SECS) as f64);
    (now - timestamp).as_seconds_f64() >= age.as_secs_f64()
}

fn arn_service(arn: &str) -> Option<&str> {
    arn.split(':').nth(2)
}

fn target_call(
    request: &DeliveryRequest,
    region: &str,
    account: &str,
    mode: InvocationMode,
) -> Result<CrossServiceCall, ()> {
    target_call_with_attributes(request, region, account, mode, None)
}

fn target_call_with_attributes(
    request: &DeliveryRequest,
    region: &str,
    account: &str,
    mode: InvocationMode,
    attributes: Option<Value>,
) -> Result<CrossServiceCall, ()> {
    let parts: Vec<&str> = request.arn.split(':').collect();
    let service = *parts.get(2).ok_or(())?;
    let resource = parts.get(5..).ok_or(())?.join(":");
    let (method, uri, mut headers, body, target_service) = match service {
        "lambda" => {
            let name = resource.strip_prefix("function:").unwrap_or(&resource);
            let mut headers = HeaderMap::new();
            let invocation_type = match mode {
                InvocationMode::AsyncTarget => HeaderValue::from_static("Event"),
                InvocationMode::SyncEnrichment => HeaderValue::from_static("RequestResponse"),
            };
            headers.insert("x-amz-invocation-type", invocation_type);
            (
                Method::POST,
                uri(&format!("/2015-03-31/functions/{name}/invocations"))?,
                headers,
                Bytes::from(request.payload.clone()),
                "lambda",
            )
        }
        "sqs" => {
            let name = resource.rsplit(':').next().unwrap_or(&resource);
            let queue_region = parts.get(3).copied().unwrap_or(region);
            let queue_account = parts.get(4).copied().unwrap_or(account);
            let mut value = json!({
                "QueueUrl": format!("https://sqs.{queue_region}.amazonaws.com/{queue_account}/{name}"),
                "MessageBody": request.payload,
            });
            if let Some(attributes) = attributes {
                value["MessageAttributes"] = attributes;
            }
            if let Some(group) = request
                .sqs_parameters
                .as_ref()
                .and_then(|v| v.get("MessageGroupId"))
            {
                value["MessageGroupId"] = group.clone();
            }
            json_call(
                "AmazonSQS.SendMessage",
                value,
                "application/x-amz-json-1.0",
                "sqs",
            )?
        }
        "sns" => {
            let body = format!(
                "Action=Publish&TopicArn={}&Message={}",
                percent(&request.arn),
                percent(&request.payload)
            );
            let mut headers = HeaderMap::new();
            headers.insert(
                "content-type",
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            );
            (Method::POST, uri("/")?, headers, Bytes::from(body), "sns")
        }
        "states" => json_call(
            match mode {
                InvocationMode::AsyncTarget => "AWSStepFunctions.StartExecution",
                InvocationMode::SyncEnrichment => "AWSStepFunctions.StartSyncExecution",
            },
            json!({"stateMachineArn": request.arn, "input": request.payload}),
            "application/x-amz-json-1.0",
            "states",
        )?,
        "kinesis" => {
            let partition_key =
                kinesis_partition_key(request).unwrap_or_else(|| "locallycloud".into());
            let stream = resource.strip_prefix("stream/").unwrap_or(&resource);
            json_call(
                "Kinesis_20131202.PutRecord",
                json!({"StreamName": stream, "Data": base64(request.payload.as_bytes()), "PartitionKey": partition_key}),
                "application/x-amz-json-1.1",
                "kinesis",
            )?
        }
        "firehose" => {
            let stream = resource
                .strip_prefix("deliverystream/")
                .unwrap_or(&resource);
            json_call(
                "Firehose_20150804.PutRecord",
                json!({"DeliveryStreamName": stream, "Record": {"Data": base64(request.payload.as_bytes())}}),
                "application/x-amz-json-1.1",
                "firehose",
            )?
        }
        "logs" => {
            let group = resource
                .strip_prefix("log-group:")
                .unwrap_or(&resource)
                .split(":log-stream:")
                .next()
                .unwrap_or(&resource);
            json_call(
                "Logs_20140328.PutLogEvents",
                json!({"logGroupName": group, "logStreamName": "eventbridge", "logEvents": [{"timestamp": OffsetDateTime::now_utc().unix_timestamp() * 1000, "message": request.payload}]}),
                "application/x-amz-json-1.1",
                "logs",
            )?
        }
        "events" => {
            if parts.get(3).copied() != Some(region)
                || (request.source_service != "events" && parts.get(4).copied() != Some(account))
            {
                return Err(());
            }
            resource.strip_prefix("event-bus/").ok_or(())?;
            let mut body = json!({"Entries": [event_bus_entry(request, &request.arn)?]});
            if request.source_service == "events" {
                if request.source_arn.is_none()
                    || (parts.get(4).copied() != Some(account) && request.role_arn.is_none())
                {
                    return Err(());
                }
                body[FORWARDED_EVENT_FIELD] =
                    serde_json::from_str::<Value>(&request.payload).map_err(|_| ())?;
            }
            let (method, uri, mut headers, body, service) = json_call(
                "AWSEvents.PutEvents",
                body,
                "application/x-amz-json-1.1",
                "events",
            )?;
            if request.source_service == "events" {
                headers.insert(EVENT_BUS_FORWARDING_HEADER, HeaderValue::from_static("1"));
                headers.insert(
                    "x-locallycloud-source-arn",
                    HeaderValue::from_str(request.source_arn.as_deref().ok_or(())?)
                        .map_err(|_| ())?,
                );
                headers.insert(
                    "x-locallycloud-source-account",
                    HeaderValue::from_str(account).map_err(|_| ())?,
                );
            }
            (method, uri, headers, body, service)
        }
        _ => return Err(()),
    };
    if request.source_service == "events" && target_service == "sqs" {
        if let Some(source_arn) = request.source_arn.as_deref() {
            headers.insert(
                "x-locallycloud-source-arn",
                HeaderValue::from_str(source_arn).map_err(|_| ())?,
            );
            headers.insert(
                "x-locallycloud-source-account",
                HeaderValue::from_str(account).map_err(|_| ())?,
            );
        }
    }
    headers.insert("authorization", authorization(region, target_service)?);
    let identity = request.role_arn.as_ref().map_or(
        CallerIdentity::ServicePrincipal {
            service: request.source_service.into(),
        },
        |role| CallerIdentity::AssumedRole {
            role_arn: role.clone(),
            session_name: "eventbridge".into(),
        },
    );
    let pattern = match request.source_service {
        "scheduler" => "scheduler->target",
        "pipes" => "pipes->target",
        _ => "eventbridge->target",
    };
    Ok(CrossServiceCall {
        source_service: ServiceName::new(request.source_service),
        account_id: account.to_string(),
        region: region.to_string(),
        method,
        uri,
        headers,
        body,
        identity,
        correlation: CorrelationContext::root(),
        pattern: Some(IntegrationPatternId(pattern)),
    })
}

fn event_bus_entry(request: &DeliveryRequest, bus: &str) -> Result<Value, ()> {
    let envelope: Value = serde_json::from_str(&request.payload).map_err(|_| ())?;
    let source = envelope.get("source").and_then(Value::as_str).ok_or(())?;
    let detail_type = envelope
        .get("detail-type")
        .and_then(Value::as_str)
        .ok_or(())?;
    let detail = envelope.get("detail").ok_or(())?.to_string();
    let resources = envelope
        .get("resources")
        .cloned()
        .unwrap_or_else(|| json!([]));
    let time = envelope.get("time").cloned().ok_or(())?;
    Ok(json!({
        "Source": source,
        "DetailType": detail_type,
        "Detail": detail,
        "Resources": resources,
        "Time": time,
        "EventBusName": bus,
    }))
}

fn kinesis_partition_key(request: &DeliveryRequest) -> Option<String> {
    let parameters = request.target_parameters.as_ref()?;
    if let Some(key) = nested_string(parameters, "KinesisStreamParameters", "PartitionKey") {
        return Some(key.to_string());
    }
    let path = nested_string(parameters, "KinesisParameters", "PartitionKeyPath")?;
    let payload: Value = serde_json::from_str(&request.payload).ok()?;
    match crate::transform::extract(&payload, path) {
        Value::String(value) => Some(value),
        Value::Null => None,
        value => Some(value.to_string()),
    }
}

fn base64(value: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(value.len().div_ceil(3) * 4);
    for chunk in value.chunks(3) {
        let encoded = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        output.push(char::from(TABLE[((encoded >> 18) & 63) as usize]));
        output.push(char::from(TABLE[((encoded >> 12) & 63) as usize]));
        output.push(if chunk.len() > 1 {
            char::from(TABLE[((encoded >> 6) & 63) as usize])
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            char::from(TABLE[(encoded & 63) as usize])
        } else {
            '='
        });
    }
    output
}

fn nested_string<'a>(value: &'a Value, container: &str, key: &str) -> Option<&'a str> {
    value
        .get(container)
        .unwrap_or(value)
        .get(key)
        .and_then(Value::as_str)
}

fn json_call(
    target: &str,
    body: Value,
    content_type: &'static str,
    service: &'static str,
) -> Result<(Method, Uri, HeaderMap, Bytes, &'static str), ()> {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-amz-target",
        HeaderValue::from_str(target).map_err(|_| ())?,
    );
    headers.insert("content-type", HeaderValue::from_static(content_type));
    Ok((
        Method::POST,
        uri("/")?,
        headers,
        Bytes::from(body.to_string()),
        service,
    ))
}

fn authorization(region: &str, service: &str) -> Result<HeaderValue, ()> {
    HeaderValue::from_str(&format!(
        "AWS4-HMAC-SHA256 Credential=locallycloud/19700101/{region}/{service}/aws4_request"
    ))
    .map_err(|_| ())
}

fn uri(value: &str) -> Result<Uri, ()> {
    value.parse().map_err(|_| ())
}

fn percent(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn event_bus_entry_errors_are_not_http_successes() {
        assert_eq!(
            event_bus_outcome(200, br#"{"FailedEntryCount":0}"#),
            EventBusOutcome::Delivered
        );
        for (code, expected) in [
            ("AccessDeniedException", EventBusOutcome::Rejected),
            ("NotAuthorizedForSourceException", EventBusOutcome::Rejected),
            ("InternalFailure", EventBusOutcome::Retry),
            ("ThrottlingException", EventBusOutcome::Retry),
        ] {
            let body = json!({"FailedEntryCount":1,"Entries":[{"ErrorCode":code}]}).to_string();
            assert_eq!(event_bus_outcome(200, body.as_bytes()), expected);
        }
        assert_eq!(event_bus_outcome(503, b""), EventBusOutcome::Retry);
        assert_eq!(event_bus_outcome(200, b"{}"), EventBusOutcome::Rejected);
    }

    fn request(arn: &str, payload: Value) -> DeliveryRequest {
        DeliveryRequest {
            source_service: "events",
            source_arn: None,
            arn: arn.into(),
            payload: payload.to_string(),
            role_arn: None,
            sqs_parameters: None,
            target_parameters: None,
            retry: RetryPolicy {
                maximum_attempts: 2,
                maximum_age_seconds: None,
            },
            dead_letter_arn: Some("arn:aws:sqs:us-east-1:000000000000:dlq".into()),
            scheduled_at: None,
            retry_second: None,
        }
    }

    #[test]
    fn legacy_invalid_rule_dead_letter_arn_is_never_dispatched() {
        let mut request = request(
            "arn:aws:sqs:us-east-1:000000000000:ingestion",
            json!({"ledgerId":"one"}),
        );
        for invalid in [
            "arn:aws:sns:us-east-1:000000000000:failures",
            "arn:aws:sqs:us-west-2:000000000000:failures",
            "arn:aws:sqs:us-east-1:000000000000:failures.fifo",
        ] {
            request.dead_letter_arn = Some(invalid.into());
            assert!(request.dead_letter_request("us-east-1").is_none());
        }
        let valid_cross_account = "arn:aws:sqs:us-east-1:111111111111:failures";
        request.dead_letter_arn = Some(valid_cross_account.into());
        assert_eq!(
            request.dead_letter_request("us-east-1").unwrap().arn,
            valid_cross_account
        );
    }

    #[tokio::test]
    async fn failed_rule_target_and_dead_letter_delivery_share_the_same_flow() {
        use locallycloud_core::handler::{NativeHandler, ServiceRequest};
        use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct QueueRecorder(Mutex<Vec<(String, String)>>);

        #[async_trait::async_trait]
        impl NativeHandler for QueueRecorder {
            async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let url = body["QueueUrl"].as_str().unwrap();
                self.0
                    .lock()
                    .unwrap()
                    .push((url.into(), request.request_id));
                let status = if url.ends_with("/dlq") { 200 } else { 400 };
                http::Response::builder()
                    .status(status)
                    .body(axum::body::Body::empty())
                    .unwrap()
            }
        }

        let registry = ServiceRegistry::with_known_services();
        let recorder = Arc::new(QueueRecorder::default());
        registry.register_native(
            ServiceName::new("sqs"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("AmazonSQS")),
            recorder.clone(),
        );
        crate::register(&registry);
        let request = request("arn:aws:sqs:us-east-1:000000000000:ingestion", json!({}));
        assert!(deliver(&registry, &request, "us-east-1", "000000000000")
            .await
            .is_ok());
        let calls = recorder.0.lock().unwrap();
        let [(target, target_flow), (dlq, dlq_flow)] = calls.as_slice() else {
            panic!("expected one target attempt and one dead-letter attempt: {calls:?}");
        };
        assert!(target.ends_with("/ingestion"));
        assert!(dlq.ends_with("/dlq"));
        assert_eq!(target_flow, dlq_flow);
    }

    #[test]
    fn sqs_rule_delivery_carries_trusted_source_context() {
        let mut req = request(
            "arn:aws:sqs:us-east-1:000000000000:ingestion",
            json!({"ledgerId":"one"}),
        );
        let source = "arn:aws:events:us-east-1:000000000000:rule/orders/ledger";
        req.source_arn = Some(source.into());
        let call = target_call(
            &req,
            "us-east-1",
            "000000000000",
            InvocationMode::AsyncTarget,
        )
        .unwrap();
        assert_eq!(call.headers["x-locallycloud-source-arn"], source);
        assert_eq!(
            call.headers["x-locallycloud-source-account"],
            "000000000000"
        );
        req.source_service = "pipes";
        let call = target_call(
            &req,
            "us-east-1",
            "000000000000",
            InvocationMode::AsyncTarget,
        )
        .unwrap();
        assert!(!call.headers.contains_key("x-locallycloud-source-arn"));
    }

    struct StrictIam;

    impl locallycloud_core::integration::authorization::AuthorizationEvaluator for StrictIam {
        fn strict_sigv4_required(&self) -> bool {
            true
        }

        fn authorize(
            &self,
            _request: locallycloud_core::integration::authorization::AuthorizationRequest,
        ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
            Ok(())
        }
    }

    struct NoopHandler;

    #[async_trait::async_trait]
    impl locallycloud_core::handler::NativeHandler for NoopHandler {
        async fn handle(
            &self,
            _request: locallycloud_core::handler::ServiceRequest,
        ) -> axum::response::Response {
            axum::response::Response::new(axum::body::Body::empty())
        }
    }

    #[test]
    fn strict_mode_rejects_roleless_classic_targets_without_resource_policy_path() {
        use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};

        let registry = ServiceRegistry::with_known_services();
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            std::sync::Arc::new(NoopHandler),
            std::sync::Arc::new(StrictIam),
        );
        for arn in [
            "arn:aws:lambda:us-east-1:000000000000:function:f",
            "arn:aws:sqs:us-east-1:000000000000:q",
            "arn:aws:sns:us-east-1:000000000000:t",
        ] {
            assert!(authorize_target(
                &registry,
                &request(arn, json!({})),
                InvocationMode::AsyncTarget,
                "000000000000",
                "us-east-1",
            ));
        }
        for arn in [
            "arn:aws:states:us-east-1:000000000000:stateMachine:s",
            "arn:aws:kinesis:us-east-1:000000000000:stream/k",
            "arn:aws:firehose:us-east-1:000000000000:deliverystream/f",
            "arn:aws:events:us-east-1:000000000000:event-bus/b",
            "arn:aws:logs:us-east-1:000000000000:log-group:g",
        ] {
            assert!(!authorize_target(
                &registry,
                &request(arn, json!({})),
                InvocationMode::AsyncTarget,
                "000000000000",
                "us-east-1",
            ));
        }
        let mut scheduler = request("arn:aws:sqs:us-east-1:000000000000:q", json!({}));
        scheduler.source_service = "scheduler";
        assert!(!authorize_target(
            &registry,
            &scheduler,
            InvocationMode::AsyncTarget,
            "000000000000",
            "us-east-1",
        ));
    }

    #[test]
    fn invocation_mode_selects_lambda_and_step_functions_operations() {
        let lambda = request(
            "arn:aws:lambda:us-east-1:000000000000:function:f",
            json!({}),
        );
        let async_call = target_call(
            &lambda,
            "us-east-1",
            "000000000000",
            InvocationMode::AsyncTarget,
        )
        .unwrap();
        assert_eq!(async_call.headers["x-amz-invocation-type"], "Event");
        let sync_call = target_call(
            &lambda,
            "us-east-1",
            "000000000000",
            InvocationMode::SyncEnrichment,
        )
        .unwrap();
        assert_eq!(
            sync_call.headers["x-amz-invocation-type"],
            "RequestResponse"
        );

        let states = request(
            "arn:aws:states:us-east-1:000000000000:stateMachine:s",
            json!({}),
        );
        let async_call = target_call(
            &states,
            "us-east-1",
            "000000000000",
            InvocationMode::AsyncTarget,
        )
        .unwrap();
        assert_eq!(
            async_call.headers["x-amz-target"],
            "AWSStepFunctions.StartExecution"
        );
        let sync_call = target_call(
            &states,
            "us-east-1",
            "000000000000",
            InvocationMode::SyncEnrichment,
        )
        .unwrap();
        assert_eq!(
            sync_call.headers["x-amz-target"],
            "AWSStepFunctions.StartSyncExecution"
        );
    }

    #[test]
    fn step_functions_enrichment_returns_parsed_output() {
        let states = request(
            "arn:aws:states:us-east-1:000000000000:stateMachine:s",
            json!({}),
        );
        let response = br#"{"status":"SUCCEEDED","output":"{\"answer\":42}"}"#;
        assert_eq!(
            sync_output(&states, response).unwrap(),
            json!({"answer": 42})
        );
    }

    #[test]
    fn event_bus_target_preserves_canonical_event_fields() {
        let envelope = json!({
            "source": "app.orders",
            "detail-type": "Created",
            "detail": {"id": 7},
            "resources": ["arn:one"],
            "time": "2024-01-02T03:04:05Z",
            "id": "ignored"
        });
        let mut request = request(
            "arn:aws:events:us-east-1:000000000000:event-bus/downstream",
            envelope.clone(),
        );
        request.source_arn = Some("arn:aws:events:us-east-1:000000000000:rule/upstream".into());
        request.role_arn = Some("arn:aws:iam::000000000000:role/events".into());
        let call = target_call(
            &request,
            "us-east-1",
            "000000000000",
            InvocationMode::AsyncTarget,
        )
        .unwrap();
        let body: Value = serde_json::from_slice(&call.body).unwrap();
        let entry = &body["Entries"][0];
        assert_eq!(body[FORWARDED_EVENT_FIELD], envelope);
        assert_eq!(entry["EventBusName"], request.arn);
        assert_eq!(call.headers[EVENT_BUS_FORWARDING_HEADER], "1");
        assert_eq!(entry["Source"], "app.orders");
        assert_eq!(entry["DetailType"], "Created");
        assert_eq!(
            serde_json::from_str::<Value>(entry["Detail"].as_str().unwrap()).unwrap(),
            json!({"id": 7})
        );
        assert_eq!(entry["Resources"], json!(["arn:one"]));
        assert_eq!(entry["Time"], "2024-01-02T03:04:05Z");
    }

    #[test]
    fn unsupported_foreign_bus_targets_cannot_resolve_to_a_local_same_name_bus() {
        for arn in [
            "arn:aws:events:us-east-1:222222222222:event-bus/shared",
            "arn:aws:events:us-west-2:111111111111:event-bus/shared",
        ] {
            let request = request(
                arn,
                json!({
                    "source":"app.orders", "detail-type":"created", "detail":{},
                    "resources":[], "time":"2024-01-02T03:04:05Z"
                }),
            );
            assert!(target_call(
                &request,
                "us-east-1",
                "111111111111",
                InvocationMode::AsyncTarget
            )
            .is_err());
        }
    }

    #[test]
    fn stream_targets_use_partition_path_and_base64_blob_shapes() {
        let mut kinesis = request(
            "arn:aws:kinesis:us-east-1:000000000000:stream/orders",
            json!({"detail":{"tenant":"acme"}}),
        );
        kinesis.target_parameters = Some(json!({
            "KinesisParameters":{"PartitionKeyPath":"$.detail.tenant"}
        }));
        let call = target_call(
            &kinesis,
            "us-east-1",
            "000000000000",
            InvocationMode::AsyncTarget,
        )
        .unwrap();
        let body: Value = serde_json::from_slice(&call.body).unwrap();
        assert_eq!(body["StreamName"], "orders");
        assert_eq!(body["PartitionKey"], "acme");
        assert_eq!(body["Data"], base64(kinesis.payload.as_bytes()));

        let firehose = request(
            "arn:aws:firehose:us-east-1:000000000000:deliverystream/audit",
            json!({"ok":true}),
        );
        let call = target_call(
            &firehose,
            "us-east-1",
            "000000000000",
            InvocationMode::AsyncTarget,
        )
        .unwrap();
        let body: Value = serde_json::from_slice(&call.body).unwrap();
        assert_eq!(body["DeliveryStreamName"], "audit");
        assert_eq!(body["Record"]["Data"], base64(firehose.payload.as_bytes()));
    }

    #[test]
    fn scheduler_age_uses_due_time_not_user_input() {
        let mut request = request(
            "arn:aws:sqs:us-east-1:000000000000:q",
            json!({"time":"2000-01-01T00:00:00Z"}),
        );
        request.source_service = "scheduler";
        request.retry.maximum_age_seconds = Some(60);
        let due = OffsetDateTime::parse("2026-09-27T00:00:00Z", &Rfc3339).unwrap();
        request.scheduled_at = Some(due);
        assert!(!event_expired(&request, due + time::Duration::seconds(1)));
        assert!(event_expired(&request, due + time::Duration::seconds(61)));
    }

    #[test]
    fn maximum_event_age_is_enforced_for_canonical_envelopes() {
        let mut request = request(
            "arn:aws:sqs:us-east-1:000000000000:q",
            json!({"time": "2024-01-02T03:04:05Z"}),
        );
        request.retry.maximum_age_seconds = Some(60);
        let now = OffsetDateTime::parse("2024-01-02T03:05:06Z", &Rfc3339).unwrap();
        assert!(event_expired(&request, now));
        assert!(delivery_policy(&request).on_failure.is_none());
    }
}
