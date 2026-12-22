//! REST API v1 and HTTP API v2 execute paths.

use std::collections::BTreeMap;
use std::sync::{OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{HeaderMap, Method, Uri};
use regex::Regex;
use serde_json::{json, Map, Value};
use tokio::time::timeout;

use locallycloud_core::integration::authorization::{
    ResourcePolicyDecision, ServiceRoleAuthorizationRequest,
};
use locallycloud_core::integration::identity::{CallerIdentity, IdentityPropagator};
use locallycloud_core::integration::lambda::MAX_TRACE_HEADER_LEN;
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::ServiceRegistry;
use locallycloud_wafv2::{WafDecision, WafEvaluator, WafRequest};

use crate::error::{AuthorizerFailure, InvokeFailure, RestGatewayError};
use crate::integration_timeout;

use crate::auth::{
    policy_allows, policy_decision, valid_rest_authorizer_policy, AuthOutcome, JwtConfig,
    JwtValidator,
};
use crate::logging::{
    emit as emit_logs, http_stage_logging, request_user_agent, rest_stage_logging,
    RequestLogValues, StageLogging,
};
use crate::proxy_event::{
    build_event, interpret_response, percent_decode, EventInput, ProxyResponse,
};
use crate::store::{cache_now_secs as now_secs, ApiGwStore};
use crate::vtl::{ContextBinding, InputBinding, UtilBinding, VtlContext, VtlEngine, VtlError};
use crate::xray::{CallOutcome, Sampler, StageTrace, TracedStage};

/// REST API default for `authorizerResultTtlInSeconds` when an authorizer omits it.
pub(crate) const DEFAULT_AUTHORIZER_TTL_SECONDS: u64 = 300;

#[derive(Clone)]
pub struct ExecuteCtx<'a> {
    pub store: &'a ApiGwStore,
    pub(crate) private_ingress: Option<&'a locallycloud_core::handler::PrivateApiIngress>,
    pub original_request: Option<&'a locallycloud_core::handler::ServiceRequest>,
    pub validator: &'a JwtValidator,
    pub(crate) http: &'a crate::http_integration::HttpIntegrationClient,
    pub registry: &'a Weak<ServiceRegistry>,
    pub account: &'a str,
    pub region: &'a str,
    pub request_id: &'a str,
    pub waf: Option<std::sync::Arc<dyn WafEvaluator>>,
    pub policy_context: &'a BTreeMap<String, Vec<String>>,
    pub trusted_peer_ip: Option<&'a str>,
    /// Client `X-Amzn-Trace-Id`, forwarded to Lambda integrations so the trace continues.
    pub trace_header: Option<&'a http::HeaderValue>,
    /// X-Ray's default sampling rule for REST stages with `tracingEnabled`.
    pub(crate) trace_sampler: &'a Sampler,
    /// The trace of the current request when its REST stage has `tracingEnabled`; replaces
    /// `trace_header` for Lambda calls.
    pub(crate) stage_trace: Option<&'a StageTrace>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiKind {
    Rest,
    Http,
}

#[derive(Debug)]
struct InvokeTarget<'a> {
    api_id: &'a str,
    stage: Option<&'a str>,
    path: String,
    kind: Option<ApiKind>,
    vpce_alias: bool,
}

struct IncomingRequest<'a> {
    method: &'a Method,
    host: &'a str,
    uri: &'a Uri,
    headers: &'a HeaderMap,
    body: Bytes,
}

struct InvocationLogContext {
    request_time: time::OffsetDateTime,
    settings: StageLogging,
    stage: String,
    path: String,
    resource_path: Option<String>,
    route_key: Option<String>,
    method: String,
    domain_name: String,
    source_ip: Option<String>,
    user_agent: Option<String>,
    cors: Option<Value>,
    request_headers: HeaderMap,
    is_http: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct RouteMatch {
    pub(crate) template: String,
    pub(crate) resource_id: String,
    pub(crate) params: BTreeMap<String, String>,
    pub(crate) value: Value,
}

#[derive(Debug)]
struct LambdaOutput {
    status: u16,
    headers: HeaderMap,
    function_error: bool,
    body: Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AwsIntegrationOperation<'a> {
    Lambda,
    Action(&'a str),
    Path(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AwsIntegrationUri<'a> {
    region: &'a str,
    service: &'a str,
    operation: AwsIntegrationOperation<'a>,
}

#[derive(Debug, Default)]
struct AuthContext {
    iam: Option<Value>,
    jwt: Option<(Value, Vec<String>)>,
    lambda: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ValidationFailure {
    Parameters(Vec<String>),
    Body,
}

impl ValidationFailure {
    fn response_type(&self) -> &'static str {
        match self {
            Self::Parameters(_) => "BAD_REQUEST_PARAMETERS",
            Self::Body => "BAD_REQUEST_BODY",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::Parameters(names) => {
                format!(
                    "Missing required request parameters: [{}]",
                    names.join(", ")
                )
            }
            Self::Body => "Invalid request body".to_string(),
        }
    }
}

fn safe_response(builder: http::response::Builder, body: Body) -> Response {
    builder.body(body).unwrap_or_else(|_| {
        let mut response = Response::new(Body::from(
            json!({ "message": "Internal server error" }).to_string(),
        ));
        *response.status_mut() = http::StatusCode::INTERNAL_SERVER_ERROR;
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        response
    })
}

fn plain(status: u16, message: &str) -> Response {
    safe_response(
        http::Response::builder()
            .status(status)
            .header("content-type", "application/json"),
        Body::from(json!({ "message": message }).to_string()),
    )
}

fn api_id_from_host(host: &str) -> Option<&str> {
    let host = host.split(':').next().unwrap_or(host);
    let lower = host.to_ascii_lowercase();
    let idx = lower.find(".execute-api.")?;
    let label = &host[..idx];
    (!label.is_empty()).then_some(label)
}

fn invocation_target<'a>(host: &'a str, path: &'a str) -> Option<InvokeTarget<'a>> {
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    if segments.first() == Some(&"restapis") && segments.len() >= 3 {
        let offset = if segments.get(3) == Some(&"_user_request_") {
            4
        } else {
            3
        };
        return Some(InvokeTarget {
            api_id: segments[1],
            stage: Some(segments[2]),
            path: resource_path(&segments[offset..]),
            kind: Some(ApiKind::Rest),
            vpce_alias: false,
        });
    }
    if segments.first() == Some(&"execute-api") && segments.len() >= 3 {
        return Some(InvokeTarget {
            api_id: segments[1],
            stage: Some(segments[2]),
            path: resource_path(&segments[3..]),
            kind: Some(ApiKind::Http),
            vpce_alias: false,
        });
    }
    api_id_from_host(host).map(|api_id| InvokeTarget {
        api_id,
        stage: None,
        path: path.to_string(),
        kind: None,
        vpce_alias: false,
    })
}

fn private_invocation_target<'a>(
    ingress: &locallycloud_core::handler::PrivateApiIngress,
    host: &'a str,
    path: &'a str,
    headers: &'a HeaderMap,
) -> Option<InvokeTarget<'a>> {
    if let Some((_, suffix)) = host.split_once(".execute-api.") {
        let region = suffix.split('.').next()?;
        if region != "localhost" && region != ingress.endpoint_region {
            return None;
        }
    }
    let label = api_id_from_host(host);
    if host.to_ascii_lowercase().contains(".vpce.") {
        let suffix = label?.strip_prefix(&ingress.vpce_id)?;
        if !suffix.is_empty() && !suffix.starts_with('-') {
            return None;
        }
        let api_id = headers.get("x-apigw-api-id")?.to_str().ok()?;
        if api_id.is_empty()
            || api_id.len() > 128
            || !api_id.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return None;
        }
        return Some(InvokeTarget {
            api_id,
            stage: None,
            path: path.into(),
            kind: Some(ApiKind::Rest),
            vpce_alias: false,
        });
    }
    if let Some(api_id) =
        label.and_then(|label| label.strip_suffix(&format!("-{}", ingress.vpce_id)))
    {
        if api_id.is_empty() {
            return None;
        }
        return Some(InvokeTarget {
            api_id,
            stage: None,
            path: path.into(),
            kind: Some(ApiKind::Rest),
            vpce_alias: true,
        });
    }
    invocation_target(host, path)
}

pub(crate) fn invocation_api_id<'a>(host: &'a str, path: &'a str) -> Option<&'a str> {
    invocation_target(host, path).map(|target| target.api_id)
}

fn resource_path(segments: &[&str]) -> String {
    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

fn stage_vars(stage: &Value) -> BTreeMap<String, String> {
    stage
        .get("variables")
        .or_else(|| stage.get("stageVariables"))
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| value.as_str().map(|value| (key.clone(), value.to_string())))
        .collect()
}

fn split_stage<'a>(
    target: &InvokeTarget<'a>,
    stages: &'a BTreeMap<String, Value>,
) -> Option<(String, String, &'a Value)> {
    if let Some(stage) = target.stage {
        return stages
            .get(stage)
            .map(|value| (stage.to_string(), target.path.clone(), value));
    }
    let parts: Vec<&str> = target
        .path
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    if let Some(first) = parts.first().filter(|name| stages.contains_key(**name)) {
        let value = stages.get(*first)?;
        return Some((first.to_string(), resource_path(&parts[1..]), value));
    }
    stages
        .get("$default")
        .map(|value| ("$default".to_string(), target.path.clone(), value))
}

fn match_template(template: &str, path: &str) -> Option<(Vec<u8>, BTreeMap<String, String>)> {
    let wanted: Vec<&str> = template
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    let actual: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let mut score = Vec::with_capacity(wanted.len());
    let mut params = BTreeMap::new();
    let mut index = 0;
    for part in wanted {
        if let Some(name) = part
            .strip_prefix('{')
            .and_then(|part| part.strip_suffix("+}"))
        {
            if index >= actual.len() {
                return None;
            }
            params.insert(name.to_string(), actual[index..].join("/"));
            score.push(1);
            index = actual.len();
            break;
        }
        let current = actual.get(index)?;
        if let Some(name) = part
            .strip_prefix('{')
            .and_then(|part| part.strip_suffix('}'))
        {
            params.insert(name.to_string(), (*current).to_string());
            score.push(2);
        } else if part == *current {
            score.push(3);
        } else {
            return None;
        }
        index += 1;
    }
    (index == actual.len()).then_some((score, params))
}

pub(crate) fn best_match<'a, I>(entries: I, path: &str) -> Option<RouteMatch>
where
    I: Iterator<Item = (&'a str, &'a Value)>,
{
    entries
        .filter_map(|(template, value)| {
            match_template(template, path)
                .map(|(score, params)| (score, template.to_string(), params, value))
        })
        .max_by(|left, right| left.0.cmp(&right.0).then(left.1.len().cmp(&right.1.len())))
        .map(|(_, template, params, value)| {
            let resource_id = value
                .get("id")
                .or_else(|| value.get("routeId"))
                .and_then(Value::as_str)
                .unwrap_or(&template)
                .to_string();
            RouteMatch {
                template,
                resource_id,
                params,
                value: value.clone(),
            }
        })
}

fn rest_route(
    resources: &BTreeMap<String, Value>,
    method: &Method,
    path: &str,
) -> Option<RouteMatch> {
    let mut matched = best_match(
        resources
            .values()
            .filter_map(|resource| Some((resource.get("path")?.as_str()?, resource))),
        path,
    )?;
    let methods = matched.value.get("resourceMethods")?.as_object()?;
    let selected = methods
        .get(method.as_str())
        .or_else(|| methods.get("ANY"))?
        .clone();
    matched.value = selected;
    Some(matched)
}

pub(crate) fn http_route(
    routes: &BTreeMap<String, Value>,
    method: &Method,
    path: &str,
) -> Option<RouteMatch> {
    routes
        .values()
        .filter_map(|route| {
            let key = route.get("routeKey")?.as_str()?;
            let (route_method, template) = key.split_once(' ')?;
            if route_method != method.as_str() && route_method != "ANY" {
                return None;
            }
            let (score, params) = match_template(template, path)?;
            Some((
                score,
                route_method == method.as_str(),
                template.to_string(),
                params,
                route,
            ))
        })
        .max_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then(left.1.cmp(&right.1))
                .then(left.2.len().cmp(&right.2.len()))
        })
        .map(|(_, _, template, params, route)| RouteMatch {
            resource_id: route
                .get("routeId")
                .and_then(Value::as_str)
                .unwrap_or(&template)
                .to_string(),
            template,
            params,
            value: route.clone(),
        })
        .or_else(|| {
            routes.values().find_map(|route| {
                (route.get("routeKey").and_then(Value::as_str) == Some("$default")).then(|| {
                    RouteMatch {
                        resource_id: route
                            .get("routeId")
                            .and_then(Value::as_str)
                            .unwrap_or("$default")
                            .to_string(),
                        template: "$default".to_string(),
                        params: BTreeMap::new(),
                        value: route.clone(),
                    }
                })
            })
        })
}

pub async fn invoke(
    ctx: &ExecuteCtx<'_>,
    method: &Method,
    host: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: Bytes,
    custom_domain: bool,
) -> Response {
    let mut response = invoke_inner(ctx, method, host, uri, headers, body, custom_domain).await;
    if let Ok(request_id) = http::HeaderValue::from_str(ctx.request_id) {
        response
            .headers_mut()
            .entry("x-amzn-requestid")
            .or_insert(request_id);
    }
    response
}

async fn invoke_inner(
    ctx: &ExecuteCtx<'_>,
    method: &Method,
    host: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: Bytes,
    custom_domain: bool,
) -> Response {
    let target = match ctx.private_ingress {
        Some(ingress) => private_invocation_target(ingress, host, uri.path(), headers),
        None => invocation_target(host, uri.path()),
    };
    let target = match target {
        Some(target) => target,
        None => return plain(404, "Not Found"),
    };
    let Some(owner) = ctx.store.invocation_owner(ctx.region, target.api_id) else {
        return plain(404, "Not Found");
    };
    let same_account = owner == ctx.account;
    let mut owner_ctx = ctx.clone();
    owner_ctx.account = &owner;
    let ctx = &owner_ctx;
    let incoming = IncomingRequest {
        method,
        host,
        uri,
        headers,
        body,
    };
    if target.kind != Some(ApiKind::Http) {
        if let Some(record) = ctx.store.rest(ctx.account, ctx.region, target.api_id) {
            let response = invoke_rest(ctx, &target, record, incoming, custom_domain).await;
            return measure_api_call(response, same_account, target.api_id, ApiKind::Rest, 1);
        }
    }
    if target.kind != Some(ApiKind::Rest) && ctx.private_ingress.is_none() {
        if let Some(record) = ctx.store.v2(ctx.account, ctx.region, target.api_id) {
            let billable = same_account && record.read().await.api["protocolType"] == "HTTP";
            let units = incoming
                .body
                .len()
                .div_ceil(HTTP_BILLED_REQUEST_BYTES)
                .max(1) as u64;
            let response = invoke_http(ctx, &target, record, incoming, custom_domain).await;
            return measure_api_call(response, billable, target.api_id, ApiKind::Http, units);
        }
    }
    plain(404, "Not Found")
}

const HTTP_BILLED_REQUEST_BYTES: usize = 512 * 1024;

fn measure_api_call(
    mut response: Response,
    same_account: bool,
    api: &str,
    kind: ApiKind,
    units: u64,
) -> Response {
    use locallycloud_core::metering::{BillableUnits, UsageOperation, UsageResource};
    if same_account && response.status().is_success() {
        let operation = match kind {
            ApiKind::Rest => "InvokeRestApi",
            ApiKind::Http => "InvokeHttpApi",
        };
        response.extensions_mut().insert(UsageOperation(operation));
        response
            .extensions_mut()
            .insert(UsageResource(api.to_owned()));
        response.extensions_mut().insert(BillableUnits(units));
    }
    response
}

async fn finish_logging(
    ctx: &ExecuteCtx<'_>,
    response: Response,
    logging: InvocationLogContext,
) -> Response {
    if !logging.settings.enabled() {
        return response;
    }
    let status = response.status().as_u16();
    let (parts, body) = response.into_parts();
    let body = match axum::body::to_bytes(body, crate::http_integration::MAX_RESPONSE_BYTES).await {
        Ok(body) => body,
        Err(_) => {
            locallycloud_core::observability::log_service_error(
                "apigateway",
                None,
                ctx.request_id,
                "log_response_buffer_failed",
                500,
            );
            return logging_failure(&logging);
        }
    };
    let values = RequestLogValues {
        request_time: logging.request_time,
        request_id: ctx.request_id,
        status,
        method: &logging.method,
        path: &logging.path,
        resource_path: logging.resource_path.as_deref(),
        route_key: logging.route_key.as_deref(),
        stage: &logging.stage,
        protocol: "HTTP/1.1",
        domain_name: &logging.domain_name,
        source_ip: logging.source_ip.as_deref(),
        user_agent: logging.user_agent.as_deref(),
        response_length: body.len(),
        integration_status: logging.resource_path.as_ref().map(|_| status),
    };
    if emit_logs(
        ctx.registry,
        ctx.store,
        ctx.account,
        ctx.region,
        &logging.settings,
        &values,
    )
    .await
    .is_err()
    {
        locallycloud_core::observability::log_service_error(
            "apigateway",
            None,
            ctx.request_id,
            "log_delivery_failed",
            500,
        );
        return logging_failure(&logging);
    }
    Response::from_parts(parts, Body::from(body))
}

fn logging_failure(logging: &InvocationLogContext) -> Response {
    let response = plain(500, "Internal Server Error");
    if logging.is_http {
        with_cors(response, logging.cors.as_ref(), &logging.request_headers)
    } else {
        response
    }
}

async fn invoke_rest(
    ctx: &ExecuteCtx<'_>,
    target: &InvokeTarget<'_>,
    record: std::sync::Arc<tokio::sync::RwLock<crate::store::RestApiRecord>>,
    incoming: IncomingRequest<'_>,
    custom_domain: bool,
) -> Response {
    let logging = {
        let guard = record.read().await;
        split_stage(target, &guard.stages).map(|(stage, path, stage_value)| {
            let settings =
                rest_stage_logging(stage_value, ctx.account, ctx.region, target.api_id, &stage)?;
            let snapshot = stage_value
                .get("deploymentId")
                .and_then(Value::as_str)
                .and_then(|deployment_id| guard.deployment_snapshots.get(deployment_id).cloned())
                .or_else(|| {
                    stage_value
                        .get("deploymentId")
                        .is_none()
                        .then(|| guard.snapshot())
                });
            let route = snapshot
                .as_ref()
                .and_then(|snapshot| rest_route(&snapshot.resources, incoming.method, &path));
            Ok::<_, crate::error::ApiGwError>(InvocationLogContext {
                request_time: time::OffsetDateTime::now_utc(),
                settings,
                stage,
                path,
                resource_path: route.as_ref().map(|route| route.template.clone()),
                route_key: route
                    .as_ref()
                    .map(|route| format!("{} {}", incoming.method.as_str(), route.template)),
                method: incoming.method.as_str().to_string(),
                domain_name: incoming
                    .host
                    .split(':')
                    .next()
                    .unwrap_or(incoming.host)
                    .to_string(),
                source_ip: Some(source_ip(ctx)).filter(|ip| !ip.is_empty()),
                user_agent: request_user_agent(incoming.headers).map(str::to_string),
                cors: None,
                request_headers: incoming.headers.clone(),
                is_http: false,
            })
        })
    };
    let logging = match logging.transpose() {
        Ok(logging) => logging,
        Err(_) => {
            locallycloud_core::observability::log_service_error(
                "apigateway",
                None,
                ctx.request_id,
                "invalid_stage_logging_configuration",
                500,
            );
            return plain(500, "Internal Server Error");
        }
    };
    let traced_stage = {
        let guard = record.read().await;
        split_stage(target, &guard.stages)
            .filter(|(_, _, stage)| {
                stage.get("tracingEnabled").and_then(Value::as_bool) == Some(true)
            })
            .map(|(stage, _, _)| TracedStage {
                api_id: target.api_id.to_string(),
                api_name: guard
                    .api
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                stage,
            })
    };
    let Some(traced_stage) = traced_stage else {
        let response = invoke_rest_inner(ctx, target, record, incoming, custom_domain).await;
        return match logging {
            Some(logging) => finish_logging(ctx, response, logging).await,
            None => response,
        };
    };
    let trace = StageTrace::begin(
        ctx.trace_header,
        ctx.trace_sampler,
        &format!("{}/{}", ctx.account, ctx.region),
    );
    let traced = ExecuteCtx {
        waf: ctx.waf.clone(),
        stage_trace: Some(&trace),
        ..*ctx
    };
    let method = incoming.method.clone();
    let url = format!("http://{}{}", incoming.host, incoming.uri);
    let response = invoke_rest_inner(&traced, target, record, incoming, custom_domain).await;
    let response = match logging {
        Some(logging) => finish_logging(&traced, response, logging).await,
        None => response,
    };
    if let Some(segment) = trace.segment(
        &traced_stage,
        ctx.account,
        ctx.region,
        ctx.request_id,
        (&method, &url),
        response.status().as_u16(),
    ) {
        crate::xray::put_trace_segments(
            ctx.registry,
            ctx.account,
            ctx.region,
            vec![segment.to_string()],
        );
    }
    response
}

async fn invoke_rest_inner(
    ctx: &ExecuteCtx<'_>,
    target: &InvokeTarget<'_>,
    record: std::sync::Arc<tokio::sync::RwLock<crate::store::RestApiRecord>>,
    incoming: IncomingRequest<'_>,
    custom_domain: bool,
) -> Response {
    let IncomingRequest {
        method,
        host,
        uri,
        headers,
        body,
    } = incoming;
    let guard = record.read().await;
    if !custom_domain
        && guard
            .api
            .get("disableExecuteApiEndpoint")
            .and_then(Value::as_bool)
            == Some(true)
    {
        return plain(403, "Forbidden");
    }
    if target.vpce_alias
        && ctx.private_ingress.is_none_or(|ingress| {
            !guard
                .api
                .get("endpointConfiguration")
                .and_then(|configuration| configuration.get("vpcEndpointIds"))
                .and_then(Value::as_array)
                .is_some_and(|ids| {
                    ids.iter()
                        .any(|id| id.as_str() == Some(ingress.vpce_id.as_str()))
                })
        })
    {
        return plain(403, "Forbidden");
    }
    let (stage, path, stage_value) = match split_stage(target, &guard.stages) {
        Some(value) => value,
        None => {
            return rest_error(
                &guard.gateway_responses,
                "MISSING_AUTHENTICATION_TOKEN",
                403,
                "Missing Authentication Token",
            )
        }
    };
    let variables = stage_vars(stage_value);
    let snapshot = match stage_value.get("deploymentId").and_then(Value::as_str) {
        Some(deployment_id) => match guard.deployment_snapshots.get(deployment_id) {
            Some(snapshot) => snapshot.clone(),
            None => return plain(500, "Internal server error"),
        },
        None => guard.snapshot(),
    };
    drop(guard);
    let endpoint_identity = match (
        crate::endpoint::is_private(&snapshot.endpoint_configuration),
        ctx.private_ingress,
    ) {
        (Ok(true), Some(ingress)) => {
            let Some(original) = ctx.original_request else {
                return plain(403, "Forbidden");
            };
            let resource = format!(
                "arn:aws:execute-api:{}:{}:{}/{}/{}{}",
                ctx.region, ctx.account, target.api_id, stage, method, path
            );
            if !snapshot.policy.is_string() {
                return plain(403, "Forbidden");
            }
            match crate::auth::authorize_private_endpoint(
                ctx.registry,
                original,
                ingress,
                resource,
                ctx.policy_context,
            ) {
                Ok(identity) => identity,
                Err(_) => return plain(403, "Forbidden"),
            }
        }
        (Ok(false), None) => None,
        _ => return plain(403, "Forbidden"),
    };
    if let Some(waf) = ctx.waf.as_ref() {
        let resource_arn = format!(
            "arn:aws:apigateway:{}::/restapis/{}/stages/{}",
            ctx.region, target.api_id, stage
        );
        let decision = waf.evaluate(&WafRequest {
            account_id: ctx.account,
            region: ctx.region,
            resource_arn: &resource_arn,
            source_ip: ctx.trusted_peer_ip.unwrap_or(""),
            method: method.as_str(),
            uri_path: &path,
            headers,
        });
        if !matches!(decision, Ok(WafDecision::Unassociated | WafDecision::Allow)) {
            return plain(403, "Forbidden");
        }
    }
    let route = match rest_route(&snapshot.resources, method, &path) {
        Some(route) => route,
        None => {
            return rest_error(
                &snapshot.gateway_responses,
                "MISSING_AUTHENTICATION_TOKEN",
                403,
                "Missing Authentication Token",
            )
        }
    };
    let gateway_responses = snapshot.gateway_responses.clone();
    let resource_decision = if route.value.get("authorizationType").and_then(Value::as_str)
        == Some("AWS_IAM")
    {
        None
    } else {
        let resource = format!(
            "arn:aws:execute-api:{}:{}:{}/{}/{}{}",
            ctx.region, ctx.account, target.api_id, stage, method, path
        );
        let evaluation = if ctx.private_ingress.is_some() {
            crate::resource_policy::evaluate_private(
                ctx.registry,
                &snapshot.policy,
                resource,
                ctx.policy_context,
                endpoint_identity,
            )
        } else {
            crate::resource_policy::evaluate(
                ctx.registry,
                &snapshot.policy,
                resource,
                ctx.policy_context,
            )
        };
        match evaluation {
            Ok(decision) => decision,
            Err(()) => return rest_error(&gateway_responses, "ACCESS_DENIED", 403, "Forbidden"),
        }
    };
    use locallycloud_core::integration::authorization::ResourcePolicyDecision;
    if resource_decision == Some(ResourcePolicyDecision::ExplicitDeny) {
        return rest_error(&gateway_responses, "ACCESS_DENIED", 403, "Forbidden");
    }
    if route
        .value
        .get("apiKeyRequired")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && !valid_api_key(ctx, target.api_id, &stage, headers).await
    {
        return rest_error(&gateway_responses, "INVALID_API_KEY", 403, "Forbidden");
    }
    if let Err(failure) = validate_request(
        &snapshot.request_validators,
        &snapshot.models,
        &route.value,
        &route.params,
        uri,
        headers,
        &body,
    ) {
        return rest_error(
            &gateway_responses,
            failure.response_type(),
            400,
            &failure.message(),
        );
    }
    let integration = match route.value.get("methodIntegration").cloned() {
        Some(value) => value,
        None => {
            return rest_error(
                &gateway_responses,
                "API_CONFIGURATION_ERROR",
                500,
                "Internal server error",
            )
        }
    };
    let authorizer = route
        .value
        .get("authorizerId")
        .and_then(Value::as_str)
        .and_then(|id| {
            snapshot
                .authorizers
                .get(id)
                .map(|value| (id.to_string(), value.clone()))
        });

    let auth_type = route
        .value
        .get("authorizationType")
        .and_then(Value::as_str)
        .unwrap_or("NONE");
    if !matches!(auth_type, "NONE" | "CUSTOM" | "AWS_IAM") {
        return rest_error(&gateway_responses, "ACCESS_DENIED", 403, "Forbidden");
    }
    if auth_type == "NONE"
        && resource_decision.is_some_and(|decision| decision != ResourcePolicyDecision::Allow)
    {
        return rest_error(&gateway_responses, "ACCESS_DENIED", 403, "Forbidden");
    }
    let auth = if auth_type == "AWS_IAM" {
        let Some(original) = ctx.original_request else {
            return rest_error(
                &gateway_responses,
                "AUTHORIZER_CONFIGURATION_ERROR",
                500,
                "Original invocation request is unavailable",
            );
        };
        let arn = format!(
            "arn:aws:execute-api:{}:{}:{}/{}/{}{}",
            ctx.region, ctx.account, target.api_id, stage, method, path
        );
        let document = match &snapshot.policy {
            Value::Null => None,
            Value::String(document) => Some(document.as_str()),
            _ => return rest_error(&gateway_responses, "ACCESS_DENIED", 403, "Forbidden"),
        };
        let identity = match crate::auth::authorize_iam_invoke(
            ctx.registry,
            original,
            arn,
            document,
            ctx.account,
            ctx.policy_context,
        ) {
            Ok(identity) => identity,
            Err(error) => {
                let status = match error { locallycloud_core::integration::authorization::AuthorizationError::Denied | locallycloud_core::integration::authorization::AuthorizationError::InvalidRequest => 403, _ => 500 };
                return rest_error(&gateway_responses, "ACCESS_DENIED", status, "Forbidden");
            }
        };
        AuthContext {
            iam: identity,
            ..AuthContext::default()
        }
    } else if auth_type == "CUSTOM" {
        let result = match authorizer {
            Some((id, authorizer)) => {
                lambda_authorize(
                    ctx,
                    ApiKind::Rest,
                    target.api_id,
                    &id,
                    &authorizer,
                    method,
                    host,
                    &stage,
                    &path,
                    uri,
                    headers,
                    &body,
                    &route,
                    &variables,
                    resource_decision.unwrap_or(ResourcePolicyDecision::ImplicitDeny),
                )
                .await
            }
            None => Err(AuthorizerFailure::Configuration),
        };
        match result {
            Ok(auth) => auth,
            Err(error) => {
                return render_rest_error(&gateway_responses, error.rest_response());
            }
        }
    } else {
        AuthContext::default()
    };

    let request = IntegrationRequest {
        method,
        host,
        uri,
        headers,
        rest_authorization_type: Some(auth_type),
        body,
        api_id: target.api_id,
        stage: &stage,
        path: &path,
        route_template: &route.template,
        route_key: None,
        resource_id: &route.resource_id,
        path_params: &route.params,
        variables: &variables,
        auth,
    };
    execute_rest_integration(ctx, &integration, &gateway_responses, request).await
}

struct IntegrationRequest<'a> {
    method: &'a Method,
    host: &'a str,
    uri: &'a Uri,
    headers: &'a HeaderMap,
    rest_authorization_type: Option<&'a str>,
    body: Bytes,
    api_id: &'a str,
    stage: &'a str,
    path: &'a str,
    route_template: &'a str,
    route_key: Option<&'a str>,
    resource_id: &'a str,
    path_params: &'a BTreeMap<String, String>,
    variables: &'a BTreeMap<String, String>,
    auth: AuthContext,
}

fn rest_error(
    responses: &BTreeMap<String, Value>,
    response_type: &str,
    default_status: u16,
    default_message: &str,
) -> Response {
    render_rest_error(
        responses,
        RestGatewayError::new(response_type, default_status, default_message),
    )
}

fn render_rest_error(responses: &BTreeMap<String, Value>, error: RestGatewayError<'_>) -> Response {
    let RestGatewayError {
        response_type,
        status: default_status,
        message: default_message,
        message_key,
        error_type,
    } = error;
    let configured = responses.get(response_type).or_else(|| {
        responses.get(if default_status >= 500 {
            "DEFAULT_5XX"
        } else {
            "DEFAULT_4XX"
        })
    });
    let status = configured
        .and_then(|value| value.get("statusCode"))
        .and_then(|value| {
            value
                .as_str()
                .and_then(|value| value.parse().ok())
                .or_else(|| value.as_u64().map(|value| value as u16))
        })
        .unwrap_or(default_status);
    let template = configured
        .and_then(|value| value.get("responseTemplates"))
        .and_then(Value::as_object)
        .and_then(|templates| templates.get("application/json"))
        .and_then(Value::as_str);
    let body = template
        .map(|template| {
            template
                .replace(
                    "$context.error.messageString",
                    &json!(default_message).to_string(),
                )
                .replace("$context.error.message", default_message)
        })
        .unwrap_or_else(|| json!({ (message_key): default_message }).to_string());
    let mut builder = http::Response::builder()
        .status(status)
        .header("content-type", "application/json");
    if let Some(parameters) = configured
        .and_then(|value| value.get("responseParameters"))
        .and_then(Value::as_object)
    {
        for (name, value) in parameters {
            if let (Some(name), Some(value)) = (
                name.strip_prefix("gatewayresponse.header."),
                value.as_str().map(unquote),
            ) {
                builder = builder.header(name, value);
            }
        }
    }
    const ERROR_TYPE_HEADER: &str = "x-amzn-errortype";
    if let Some(error_type) = error_type.filter(|_| {
        builder
            .headers_ref()
            .is_some_and(|headers| !headers.contains_key(ERROR_TYPE_HEADER))
    }) {
        builder = builder.header(ERROR_TYPE_HEADER, error_type);
    }
    safe_response(builder, Body::from(body))
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''))
        .unwrap_or(value)
}

pub(crate) fn validate_request(
    request_validators: &BTreeMap<String, Value>,
    models: &BTreeMap<String, Value>,
    method: &Value,
    path: &BTreeMap<String, String>,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), ValidationFailure> {
    let validator = match method
        .get("requestValidatorId")
        .and_then(Value::as_str)
        .and_then(|id| request_validators.get(id))
    {
        Some(value) => value,
        None => return Ok(()),
    };
    if validator
        .get("validateRequestParameters")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let query = query_map(uri.query().unwrap_or(""));
        let mut missing = Vec::new();
        for (name, required) in method
            .get("requestParameters")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if !required.as_bool().unwrap_or(false) {
                continue;
            }
            let present = name
                .strip_prefix("method.request.header.")
                .is_some_and(|name| headers.get(name).is_some())
                || name
                    .strip_prefix("method.request.querystring.")
                    .is_some_and(|name| query.contains_key(name))
                || name
                    .strip_prefix("method.request.path.")
                    .is_some_and(|name| path.contains_key(name));
            if !present {
                missing.push(name.clone());
            }
        }
        if !missing.is_empty() {
            missing.sort();
            return Err(ValidationFailure::Parameters(missing));
        }
    }
    if validator
        .get("validateRequestBody")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let request_models = method.get("requestModels").and_then(Value::as_object);
        let content_type = content_type(headers).unwrap_or("application/json");
        let model_name = request_models.and_then(|request_models| {
            request_models
                .get(content_type)
                .or_else(|| request_models.get("application/json"))
                .and_then(Value::as_str)
        });
        if let Some(model) = model_name.and_then(|name| models.get(name)) {
            let schema = model.get("schema").unwrap_or(model);
            let schema: Value = match schema {
                Value::String(schema) => {
                    serde_json::from_str(schema).map_err(|_| ValidationFailure::Body)?
                }
                schema => schema.clone(),
            };
            let instance: Value =
                serde_json::from_slice(body).map_err(|_| ValidationFailure::Body)?;
            let validator =
                jsonschema::validator_for(&schema).map_err(|_| ValidationFailure::Body)?;
            if !validator.is_valid(&instance) {
                return Err(ValidationFailure::Body);
            }
        }
    }
    Ok(())
}

pub(crate) async fn valid_api_key(
    ctx: &ExecuteCtx<'_>,
    api_id: &str,
    stage: &str,
    headers: &HeaderMap,
) -> bool {
    let supplied = match headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
    {
        Some(value) if !value.is_empty() => value,
        _ => return false,
    };
    let shared = ctx.store.shared(ctx.account, ctx.region);
    let guard = shared.read().await;
    let key = guard.api_keys.values().find(|key| {
        key.get("enabled").and_then(Value::as_bool).unwrap_or(true)
            && key.get("value").and_then(Value::as_str) == Some(supplied)
    });
    let key = match key {
        Some(key) => key,
        None => return false,
    };
    let key_id = key.get("id").and_then(Value::as_str).unwrap_or(supplied);
    guard.usage_plans.iter().any(|(plan_id, plan)| {
        let associated_in_control_plane = plan
            .get("__keys")
            .and_then(Value::as_object)
            .is_some_and(|keys| keys.contains_key(key_id));
        plan_covers(plan, api_id, stage)
            && (associated_in_control_plane
                || value_list_contains(plan.get("keys"), key_id)
                || value_list_contains(plan.get("apiKeys"), key_id)
                || value_list_contains(plan.get("usagePlanKeys"), key_id)
                || value_list_contains(key.get("usagePlanIds"), plan_id)
                || plan.get("keyId").and_then(Value::as_str) == Some(key_id))
    })
}

fn plan_covers(plan: &Value, api_id: &str, stage: &str) -> bool {
    plan.get("apiStages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|entry| {
            entry.get("apiId").and_then(Value::as_str) == Some(api_id)
                && entry
                    .get("stage")
                    .and_then(Value::as_str)
                    .is_none_or(|configured| configured == stage)
        })
}

fn value_list_contains(value: Option<&Value>, wanted: &str) -> bool {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|value| {
            value.as_str() == Some(wanted)
                || value.get("id").and_then(Value::as_str) == Some(wanted)
                || value.get("keyId").and_then(Value::as_str) == Some(wanted)
        })
}

async fn invoke_http(
    ctx: &ExecuteCtx<'_>,
    target: &InvokeTarget<'_>,
    record: std::sync::Arc<tokio::sync::RwLock<crate::store::ApiV2Record>>,
    incoming: IncomingRequest<'_>,
    custom_domain: bool,
) -> Response {
    let logging = {
        let guard = record.read().await;
        split_stage(target, &guard.stages).map(|(stage, path, stage_value)| {
            let settings = http_stage_logging(
                stage_value,
                ctx.account,
                ctx.region,
                guard
                    .api
                    .get("protocolType")
                    .and_then(Value::as_str)
                    .unwrap_or("HTTP"),
            )?;
            let snapshot = stage_value
                .get("deploymentId")
                .and_then(Value::as_str)
                .and_then(|deployment_id| guard.deployment_snapshots.get(deployment_id).cloned())
                .or_else(|| {
                    stage_value
                        .get("deploymentId")
                        .is_none()
                        .then(|| guard.snapshot())
                });
            let cors = snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.api.get("corsConfiguration").cloned());
            let route = snapshot
                .as_ref()
                .and_then(|snapshot| http_route(&snapshot.routes, incoming.method, &path));
            Ok::<_, crate::error::ApiGwError>(InvocationLogContext {
                request_time: time::OffsetDateTime::now_utc(),
                settings,
                stage,
                path,
                resource_path: route.as_ref().map(|route| route.template.clone()),
                route_key: route.as_ref().and_then(|route| {
                    route
                        .value
                        .get("routeKey")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                }),
                method: incoming.method.as_str().to_string(),
                domain_name: incoming
                    .host
                    .split(':')
                    .next()
                    .unwrap_or(incoming.host)
                    .to_string(),
                source_ip: Some(source_ip(ctx)).filter(|ip| !ip.is_empty()),
                user_agent: request_user_agent(incoming.headers).map(str::to_string),
                cors,
                request_headers: incoming.headers.clone(),
                is_http: true,
            })
        })
    };
    let logging = match logging.transpose() {
        Ok(logging) => logging,
        Err(_) => {
            locallycloud_core::observability::log_service_error(
                "apigateway",
                None,
                ctx.request_id,
                "invalid_stage_logging_configuration",
                500,
            );
            return plain(500, "Internal Server Error");
        }
    };
    let response = invoke_http_inner(ctx, target, record, incoming, custom_domain).await;
    match logging {
        Some(logging) => finish_logging(ctx, response, logging).await,
        None => response,
    }
}

async fn invoke_http_inner(
    ctx: &ExecuteCtx<'_>,
    target: &InvokeTarget<'_>,
    record: std::sync::Arc<tokio::sync::RwLock<crate::store::ApiV2Record>>,
    incoming: IncomingRequest<'_>,
    custom_domain: bool,
) -> Response {
    let IncomingRequest {
        method,
        host,
        uri,
        headers,
        body,
    } = incoming;
    let guard = record.read().await;
    if !custom_domain
        && guard
            .api
            .get("disableExecuteApiEndpoint")
            .and_then(Value::as_bool)
            == Some(true)
    {
        return plain(403, "Forbidden");
    }
    let (stage, path, stage_value) = match split_stage(target, &guard.stages) {
        Some(value) => value,
        None => return plain(404, "Not Found"),
    };
    let variables = stage_vars(stage_value);
    let snapshot = match stage_value.get("deploymentId").and_then(Value::as_str) {
        Some(deployment_id) => match guard.deployment_snapshots.get(deployment_id) {
            Some(snapshot) => snapshot.clone(),
            None => return plain(500, "Internal Server Error"),
        },
        None => guard.snapshot(),
    };
    drop(guard);
    let cors = snapshot.api.get("corsConfiguration").cloned();
    let preflight = method == Method::OPTIONS
        && headers.contains_key(http::header::ORIGIN)
        && headers.contains_key(http::header::ACCESS_CONTROL_REQUEST_METHOD);
    let route = http_route(&snapshot.routes, method, &path);
    if preflight
        && route.as_ref().is_none_or(|route| {
            route
                .value
                .get("authorizationType")
                .and_then(Value::as_str)
                .unwrap_or("NONE")
                == "NONE"
        })
    {
        if let Some(cors) = cors.as_ref() {
            return cors_preflight(cors, headers);
        }
    }
    let route = match route {
        Some(route) => route,
        None => return with_cors(plain(404, "Not Found"), cors.as_ref(), headers),
    };
    if route
        .value
        .get("apiKeyRequired")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && !valid_api_key(ctx, target.api_id, &stage, headers).await
    {
        return with_cors(plain(403, "Forbidden"), cors.as_ref(), headers);
    }
    let authorizer = route
        .value
        .get("authorizerId")
        .and_then(Value::as_str)
        .and_then(|id| {
            snapshot
                .authorizers
                .get(id)
                .map(|value| (id.to_string(), value.clone()))
        });
    let auth_type = route
        .value
        .get("authorizationType")
        .and_then(Value::as_str)
        .unwrap_or("NONE");
    let auth = match auth_type {
        "AWS_IAM" => {
            let Some(original) = ctx.original_request else {
                return with_cors(plain(500, "Internal Server Error"), cors.as_ref(), headers);
            };
            let resource = invocation_arn(
                ctx,
                target.api_id,
                &stage,
                method,
                &path,
                route.value.get("routeKey").and_then(Value::as_str),
            );
            match crate::auth::authorize_iam_invoke(
                ctx.registry,
                original,
                resource,
                None,
                ctx.account,
                ctx.policy_context,
            ) {
                Ok(iam) => AuthContext {
                    iam,
                    ..AuthContext::default()
                },
                Err(error) => {
                    use locallycloud_core::integration::authorization::AuthorizationError;
                    let status = match error {
                        AuthorizationError::Denied | AuthorizationError::InvalidRequest => 403,
                        _ => 500,
                    };
                    return with_cors(
                        plain(
                            status,
                            if status == 403 {
                                "Forbidden"
                            } else {
                                "Internal Server Error"
                            },
                        ),
                        cors.as_ref(),
                        headers,
                    );
                }
            }
        }
        "JWT" => match authorizer {
            Some((_, authorizer)) => {
                match jwt_authorize(ctx, &route.value, &authorizer, headers).await {
                    Ok(auth) => auth,
                    Err(status) => {
                        return with_cors(
                            plain(
                                status,
                                if status == 401 {
                                    "Unauthorized"
                                } else {
                                    "Internal Server Error"
                                },
                            ),
                            cors.as_ref(),
                            headers,
                        )
                    }
                }
            }
            None => return with_cors(plain(500, "Internal Server Error"), cors.as_ref(), headers),
        },
        "CUSTOM" => match authorizer {
            Some((id, authorizer)) => match lambda_authorize(
                ctx,
                ApiKind::Http,
                target.api_id,
                &id,
                &authorizer,
                method,
                host,
                &stage,
                &path,
                uri,
                headers,
                &body,
                &route,
                &variables,
                ResourcePolicyDecision::ImplicitDeny,
            )
            .await
            {
                Ok(auth) => auth,
                Err(error) => {
                    let status = error.status();
                    return with_cors(
                        plain(
                            status,
                            if status == 401 {
                                "Unauthorized"
                            } else {
                                "Forbidden"
                            },
                        ),
                        cors.as_ref(),
                        headers,
                    );
                }
            },
            None => return with_cors(plain(500, "Internal Server Error"), cors.as_ref(), headers),
        },
        "NONE" => AuthContext::default(),
        _ => return with_cors(plain(403, "Forbidden"), cors.as_ref(), headers),
    };

    if preflight {
        if let Some(cors) = cors.as_ref() {
            return cors_preflight(cors, headers);
        }
    }
    let target_name = route
        .value
        .get("target")
        .and_then(Value::as_str)
        .unwrap_or("");
    let integration_id = target_name.strip_prefix("integrations/").unwrap_or("");
    let integration = match snapshot.integrations.get(integration_id) {
        Some(value) => value.clone(),
        None => return with_cors(plain(500, "Internal Server Error"), cors.as_ref(), headers),
    };

    let request = IntegrationRequest {
        method,
        host,
        uri,
        headers,
        rest_authorization_type: None,
        body,
        api_id: target.api_id,
        stage: &stage,
        path: &path,
        route_template: &route.template,
        route_key: route.value.get("routeKey").and_then(Value::as_str),
        resource_id: &route.resource_id,
        path_params: &route.params,
        variables: &variables,
        auth,
    };
    let response = execute_http_integration(ctx, &integration, request).await;
    with_cors(response, cors.as_ref(), headers)
}

async fn jwt_authorize(
    ctx: &ExecuteCtx<'_>,
    route: &Value,
    authorizer: &Value,
    headers: &HeaderMap,
) -> Result<AuthContext, u16> {
    let cfg = jwt_config(authorizer).ok_or(500u16)?;
    let token = identity_token(authorizer, headers).ok_or(401u16)?;
    let scopes: Vec<String> = route
        .get("authorizationScopes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    match ctx
        .validator
        .authorize_scoped(ctx.http, &token, &cfg, &scopes, ctx.account, ctx.region)
        .await
    {
        AuthOutcome::Allow { claims, scopes } => Ok(AuthContext {
            iam: None,
            jwt: Some((claims, scopes)),
            lambda: None,
        }),
        AuthOutcome::Deny(_) => {
            locallycloud_core::observability::log_service_error(
                "apigateway",
                None,
                ctx.request_id,
                "jwt_authorizer_denied",
                401,
            );
            Err(401)
        }
        AuthOutcome::Error(_) => {
            locallycloud_core::observability::log_service_error(
                "apigateway",
                None,
                ctx.request_id,
                "jwt_authorizer_failed",
                500,
            );
            Err(500)
        }
    }
}

fn jwt_config(authorizer: &Value) -> Option<JwtConfig> {
    let cfg = authorizer.get("jwtConfiguration")?;
    Some(JwtConfig {
        issuer: cfg.get("issuer")?.as_str()?.to_string(),
        audiences: cfg
            .get("audience")?
            .as_array()?
            .iter()
            .filter_map(|value| value.as_str().map(str::to_string))
            .collect(),
    })
}

fn identity_token(authorizer: &Value, headers: &HeaderMap) -> Option<String> {
    identity_values(
        ApiKind::Http,
        authorizer,
        None,
        headers,
        &BTreeMap::new(),
        |_| None,
    )
    .into_iter()
    .next()
    .filter(|value| !value.is_empty())
}

fn cors_preflight(cors: &Value, headers: &HeaderMap) -> Response {
    let origin = headers.get("origin").and_then(|value| value.to_str().ok());
    let requested_method = headers
        .get("access-control-request-method")
        .and_then(|value| value.to_str().ok());
    if !cors_origin(cors, origin) || !cors_allows(cors, "allowMethods", requested_method) {
        return plain(403, "Forbidden");
    }
    with_cors(
        safe_response(http::Response::builder().status(204), Body::empty()),
        Some(cors),
        headers,
    )
}

fn with_cors(
    mut response: Response,
    cors: Option<&Value>,
    request_headers: &HeaderMap,
) -> Response {
    let Some(cors) = cors else { return response };
    let origin = request_headers
        .get("origin")
        .and_then(|value| value.to_str().ok());
    if !cors_origin(cors, origin) {
        return response;
    }
    let allow_origin = if value_array(cors.get("allowOrigins"))
        .iter()
        .any(|value| value == "*")
    {
        "*"
    } else {
        origin.unwrap_or("")
    };
    set_header(&mut response, "access-control-allow-origin", allow_origin);
    for (field, header) in [
        ("allowMethods", "access-control-allow-methods"),
        ("allowHeaders", "access-control-allow-headers"),
        ("exposeHeaders", "access-control-expose-headers"),
    ] {
        let values = value_array(cors.get(field));
        if !values.is_empty() {
            set_header(&mut response, header, &values.join(","));
        }
    }
    if cors.get("allowCredentials").and_then(Value::as_bool) == Some(true) {
        set_header(&mut response, "access-control-allow-credentials", "true");
    }
    if let Some(age) = cors.get("maxAge").and_then(Value::as_u64) {
        set_header(&mut response, "access-control-max-age", &age.to_string());
    }
    response
}

fn set_header(response: &mut Response, name: &str, value: &str) {
    if let (Ok(name), Ok(value)) = (
        http::header::HeaderName::from_bytes(name.as_bytes()),
        http::HeaderValue::from_str(value),
    ) {
        response.headers_mut().insert(name, value);
    }
}

fn cors_origin(cors: &Value, origin: Option<&str>) -> bool {
    let allowed = value_array(cors.get("allowOrigins"));
    allowed.iter().any(|value| value == "*")
        || origin.is_some_and(|origin| allowed.iter().any(|value| value == origin))
}

fn cors_allows(cors: &Value, field: &str, requested: Option<&str>) -> bool {
    let allowed = value_array(cors.get(field));
    requested.is_none_or(|requested| {
        allowed
            .iter()
            .any(|value| value == "*" || value.eq_ignore_ascii_case(requested))
    })
}

fn value_array(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn lambda_authorize(
    ctx: &ExecuteCtx<'_>,
    kind: ApiKind,
    api_id: &str,
    authorizer_id: &str,
    authorizer: &Value,
    method: &Method,
    host: &str,
    stage: &str,
    path: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
    route: &RouteMatch,
    stage_variables: &BTreeMap<String, String>,
    resource_decision: ResourcePolicyDecision,
) -> Result<AuthContext, AuthorizerFailure> {
    let query = query_map(uri.query().unwrap_or(""));
    let route_template = route.template.as_str();
    let path_params = &route.params;
    let route_key = match kind {
        ApiKind::Http => route
            .value
            .get("routeKey")
            .and_then(Value::as_str)
            .ok_or(AuthorizerFailure::Configuration)?
            .to_owned(),
        ApiKind::Rest => format!("{} {}", method, route_template),
    };
    let rest_type = authorizer.get("type").and_then(Value::as_str);
    let context_path =
        (kind == ApiKind::Rest && rest_type == Some("REQUEST")).then(|| format!("/{stage}{path}"));
    let identities = identity_values(
        kind,
        authorizer,
        Some(&query),
        headers,
        path_params,
        |source| match (kind, rest_type, source) {
            (ApiKind::Http, _, "$context.routeKey") => Some(route_key.as_str()),
            (ApiKind::Rest, Some("REQUEST"), "context.httpMethod") => Some(method.as_str()),
            (ApiKind::Rest, Some("REQUEST"), "context.path") => context_path.as_deref(),
            (ApiKind::Rest, Some("REQUEST"), source) => source
                .strip_prefix("stageVariables.")
                .and_then(|name| stage_variables.get(name))
                .map(String::as_str),
            _ => None,
        },
    );
    if (kind == ApiKind::Rest && identities.is_empty()) || identities.iter().any(String::is_empty) {
        return Err(AuthorizerFailure::Unauthorized);
    }
    let method_arn = format!(
        "arn:aws:execute-api:{}:{}:{}/{}/{}{}",
        ctx.region, ctx.account, api_id, stage, method, path
    );
    let cache_scope = match kind {
        ApiKind::Http => format!("{api_id}:{stage}"),
        ApiKind::Rest => method_arn.clone(),
    };
    let cache_key =
        serde_json::to_string(&(kind_name(kind), authorizer_id, cache_scope, &identities))
            .map_err(|_| AuthorizerFailure::Execution)?;
    let ttl = match kind {
        ApiKind::Http => crate::v2::http_authorizer_ttl(authorizer),
        ApiKind::Rest => authorizer
            .get("authorizerResultTtlInSeconds")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_AUTHORIZER_TTL_SECONDS),
    };
    if ttl > 0 {
        let cached = ctx
            .store
            .cached_authorizer(ctx.account, ctx.region, &cache_key)
            .await;
        if let Some(result) = cached {
            return interpret_authorizer(kind, authorizer, &result, &method_arn, resource_decision);
        }
    }

    let format = authorizer
        .get("authorizerPayloadFormatVersion")
        .and_then(Value::as_str)
        .unwrap_or("2.0");
    let event = if kind == ApiKind::Rest && rest_type == Some("TOKEN") {
        json!({
            "type": "TOKEN",
            "authorizationToken": identities[0],
            "methodArn": method_arn,
        })
    } else if kind == ApiKind::Rest {
        json!({
            "type": "REQUEST",
            "methodArn": method_arn,
            "resource": route_template,
            "path": path,
            "httpMethod": method.as_str(),
            "headers": headers_object(headers),
            "multiValueHeaders": multi_headers_object(headers),
            "queryStringParameters": string_object(&query),
            "multiValueQueryStringParameters": multi_query_object(uri.query().unwrap_or("")),
            "pathParameters": string_object(path_params),
            "stageVariables": string_object(stage_variables),
            "requestContext": {
                "accountId": ctx.account,
                "apiId": api_id,
                "httpMethod": method.as_str(),
                "identity": { "sourceIp": source_ip(ctx) },
                "path": path,
                "requestId": ctx.request_id,
                "resourcePath": route_template,
                "stage": stage,
            }
        })
    } else {
        let mut event = build_event(
            format,
            &EventInput {
                method: method.as_str(),
                host,
                stage,
                raw_path: path,
                resource_path: path,
                raw_query: uri.query().unwrap_or(""),
                route_key: &route_key,
                headers,
                body,
                account: ctx.account,
                api_id,
                request_id: ctx.request_id,
                source_ip: &source_ip(ctx),
                jwt: None,
            },
        );
        event["type"] = Value::String("REQUEST".into());
        event["stageVariables"] = string_object(stage_variables);
        event["routeKey"] = Value::String(route_key.clone());
        event["requestContext"]["routeKey"] = Value::String(route_key);
        event["routeArn"] = Value::String(method_arn.clone());
        event["methodArn"] = Value::String(method_arn.clone());
        event["identitySource"] = if identities.is_empty() {
            Value::Null
        } else {
            json!(identities)
        };
        event
    };
    let function = authorizer
        .get("authorizerUri")
        .or_else(|| authorizer.get("authorizerURI"))
        .and_then(Value::as_str)
        .ok_or(AuthorizerFailure::Configuration)?;
    let source_arn = format!(
        "arn:aws:execute-api:{}:{}:{api_id}/authorizers/{authorizer_id}",
        ctx.region, ctx.account
    );
    let output = invoke_lambda(
        ctx,
        function,
        Bytes::from(event.to_string()),
        integration_timeout::LAMBDA_AUTHORIZER_MS,
        &source_arn,
        authorizer
            .get("authorizerCredentials")
            .or_else(|| authorizer.get("authorizerCredentialsArn"))
            .and_then(Value::as_str),
    )
    .await?;
    let result = authorizer_result(kind, &output)?;
    let interpreted =
        interpret_authorizer(kind, authorizer, &result, &method_arn, resource_decision)?;
    if ttl > 0 {
        ctx.store
            .cache_authorizer(
                ctx.account,
                ctx.region,
                cache_key,
                json!({ "expiresAt": now_secs() + ttl, "result": result }),
            )
            .await;
    }
    Ok(interpreted)
}

fn authorizer_result(kind: ApiKind, output: &LambdaOutput) -> Result<Value, AuthorizerFailure> {
    let result: Value =
        serde_json::from_slice(&output.body).map_err(|_| AuthorizerFailure::Execution)?;
    match (
        output.function_error,
        kind,
        result.get("errorMessage").and_then(Value::as_str),
    ) {
        (true, _, Some("Unauthorized")) | (false, ApiKind::Http, Some("Unauthorized")) => {
            Err(AuthorizerFailure::Unauthorized)
        }
        (true, _, _) => Err(AuthorizerFailure::Execution),
        (false, _, _) => Ok(result),
    }
}

fn kind_name(kind: ApiKind) -> &'static str {
    match kind {
        ApiKind::Rest => "v1",
        ApiKind::Http => "v2",
    }
}

fn interpret_authorizer(
    kind: ApiKind,
    authorizer: &Value,
    result: &Value,
    route_arn: &str,
    resource_decision: ResourcePolicyDecision,
) -> Result<AuthContext, AuthorizerFailure> {
    if kind == ApiKind::Http
        && authorizer
            .get("enableSimpleResponses")
            .and_then(Value::as_bool)
            == Some(true)
    {
        if result.get("isAuthorized").and_then(Value::as_bool) != Some(true) {
            return Err(AuthorizerFailure::Denied);
        }
        return Ok(AuthContext {
            iam: None,
            jwt: None,
            lambda: Some(result.get("context").cloned().unwrap_or_else(|| json!({}))),
        });
    }
    if kind == ApiKind::Rest {
        if !valid_rest_authorizer_policy(result) {
            return Err(AuthorizerFailure::Execution);
        }
        match (policy_decision(result, route_arn), resource_decision) {
            (_, ResourcePolicyDecision::ExplicitDeny) => return Err(AuthorizerFailure::Denied),
            (ResourcePolicyDecision::ExplicitDeny, _) => {
                return Err(AuthorizerFailure::ExplicitDeny)
            }
            (ResourcePolicyDecision::Allow, _) | (_, ResourcePolicyDecision::Allow) => {}
            (ResourcePolicyDecision::ImplicitDeny, ResourcePolicyDecision::ImplicitDeny) => {
                return Err(AuthorizerFailure::Denied);
            }
        }
    } else if !policy_allows(result, route_arn) {
        return Err(AuthorizerFailure::Denied);
    }
    let mut context = result
        .get("context")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if let Some(principal_id) = result.get("principalId") {
        context.insert("principalId".into(), principal_id.clone());
    }
    Ok(AuthContext {
        iam: None,
        jwt: None,
        lambda: Some(Value::Object(context)),
    })
}

/// REST API authorizers default to the `Authorization` header; on HTTP API a missing
/// `identitySource` means the authorizer has no identity sources.
fn identity_values<'a>(
    kind: ApiKind,
    authorizer: &Value,
    query: Option<&'a BTreeMap<String, String>>,
    headers: &'a HeaderMap,
    path: &'a BTreeMap<String, String>,
    runtime_value: impl Fn(&str) -> Option<&'a str>,
) -> Vec<String> {
    let sources: Vec<&str> = match (authorizer.get("identitySource"), kind) {
        (Some(Value::Array(values)), _) => values.iter().filter_map(Value::as_str).collect(),
        (Some(Value::String(value)), _) => value.split(',').map(str::trim).collect(),
        (_, ApiKind::Rest) => vec!["method.request.header.Authorization"],
        (_, ApiKind::Http) => Vec::new(),
    };
    sources
        .into_iter()
        .map(|source| {
            source
                .strip_prefix("$request.header.")
                .or_else(|| source.strip_prefix("method.request.header."))
                .and_then(|name| headers.get(name))
                .and_then(|value| value.to_str().ok())
                .or_else(|| {
                    source
                        .strip_prefix("$request.querystring.")
                        .or_else(|| source.strip_prefix("method.request.querystring."))
                        .and_then(|name| query.and_then(|query| query.get(name)))
                        .map(String::as_str)
                })
                .or_else(|| {
                    source
                        .strip_prefix("$request.path.")
                        .or_else(|| source.strip_prefix("method.request.path."))
                        .and_then(|name| path.get(name))
                        .map(String::as_str)
                })
                .or_else(|| runtime_value(source))
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

fn query_map(raw: &str) -> BTreeMap<String, String> {
    raw.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(key, value)| (percent_decode(key), percent_decode(value)))
        .collect()
}

fn headers_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.to_string(), value.to_string()))
        })
        .collect()
}

fn headers_object(headers: &HeaderMap) -> Value {
    Value::Object(
        headers_map(headers)
            .into_iter()
            .map(|(key, value)| (key, Value::String(value)))
            .collect(),
    )
}

fn multi_headers_object(headers: &HeaderMap) -> Value {
    let mut object = Map::new();
    for name in headers.keys() {
        let values = headers
            .get_all(name)
            .iter()
            .map(|value| Value::String(String::from_utf8_lossy(value.as_bytes()).into_owned()))
            .collect();
        object.insert(name.to_string(), Value::Array(values));
    }
    if object.is_empty() {
        Value::Null
    } else {
        Value::Object(object)
    }
}

fn multi_query_object(raw: &str) -> Value {
    let mut object = Map::new();
    for pair in raw.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(key);
        if key.is_empty() {
            continue;
        }
        if let Some(values) = object
            .entry(key)
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
        {
            values.push(Value::String(percent_decode(value)));
        }
    }
    if object.is_empty() {
        Value::Null
    } else {
        Value::Object(object)
    }
}

fn string_object(values: &BTreeMap<String, String>) -> Value {
    if values.is_empty() {
        Value::Null
    } else {
        Value::Object(
            values
                .iter()
                .map(|(key, value)| (key.clone(), Value::String(value.clone())))
                .collect(),
        )
    }
}

fn source_ip(ctx: &ExecuteCtx<'_>) -> String {
    ctx.trusted_peer_ip
        .map(str::to_string)
        .or_else(|| {
            ctx.private_ingress
                .map(|ingress| ingress.endpoint_ip.to_string())
        })
        .unwrap_or_default()
}

fn integration_event(
    ctx: &ExecuteCtx<'_>,
    request: &IntegrationRequest<'_>,
    format: &str,
) -> Value {
    let route_key = request
        .route_key
        .map(std::borrow::Cow::Borrowed)
        .unwrap_or_else(|| {
            std::borrow::Cow::Owned(format!("{} {}", request.method, request.route_template))
        });
    let mut event = build_event(
        format,
        &EventInput {
            method: request.method.as_str(),
            host: request.host,
            stage: request.stage,
            raw_path: request.path,
            resource_path: request.route_template,
            raw_query: request.uri.query().unwrap_or(""),
            route_key: &route_key,
            headers: request.headers,
            body: &request.body,
            account: ctx.account,
            api_id: request.api_id,
            request_id: ctx.request_id,
            source_ip: &source_ip(ctx),
            jwt: request.auth.jwt.clone(),
        },
    );
    if format == "1.0" {
        event["requestContext"]["resourceId"] = Value::String(request.resource_id.to_string());
    }
    if let Some(identity) = request.auth.iam.as_ref().and_then(Value::as_object) {
        if format == "1.0" {
            if let Some(target) = event["requestContext"]["identity"].as_object_mut() {
                target.extend(identity.clone());
            }
        } else {
            event["requestContext"]["authorizer"]["iam"] = json!({
                "accountId": identity.get("accountId"),
                "accessKey": identity.get("accessKey"),
                "callerId": identity.get("caller"),
                "userId": identity.get("user"),
                "userArn": identity.get("userArn"),
            });
        }
    }
    event["stageVariables"] = string_object(request.variables);
    if let Some(lambda) = &request.auth.lambda {
        if format == "1.0" {
            event["requestContext"]["authorizer"] = lambda.clone();
        } else {
            event["requestContext"]["authorizer"]["lambda"] = lambda.clone();
        }
    }
    event
}

async fn execute_http_integration(
    ctx: &ExecuteCtx<'_>,
    integration: &Value,
    request: IntegrationRequest<'_>,
) -> Response {
    match integration
        .get("integrationType")
        .and_then(Value::as_str)
        .unwrap_or("")
    {
        "AWS_PROXY" => {
            let format = integration
                .get("payloadFormatVersion")
                .and_then(Value::as_str)
                .unwrap_or("2.0");
            let event = integration_event(ctx, &request, format);
            let function = substitute_uri(
                integration
                    .get("integrationUri")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                request.variables,
                request.path_params,
            );
            match invoke_lambda(
                ctx,
                &function,
                Bytes::from(event.to_string()),
                integration_timeout::HTTP.of(integration),
                &integration_source_arn(ctx, &request),
                integration
                    .get("credentials")
                    .or_else(|| integration.get("credentialsArn"))
                    .and_then(Value::as_str),
            )
            .await
            {
                Ok(output) => render_proxy(interpret_response(
                    format,
                    output.function_error,
                    &output.body,
                )),
                Err(error) => integration_error(ctx, error, None),
            }
        }
        "HTTP_PROXY" => {
            let uri = substitute_uri(
                integration
                    .get("integrationUri")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                request.variables,
                request.path_params,
            );
            forward_http(ctx, integration, &request, &uri, request.body.clone()).await
        }
        _ => plain(500, "Internal Server Error"),
    }
}

async fn execute_rest_integration(
    ctx: &ExecuteCtx<'_>,
    integration: &Value,
    gateway_responses: &BTreeMap<String, Value>,
    request: IntegrationRequest<'_>,
) -> Response {
    match integration
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
    {
        "AWS_PROXY" => {
            let event = integration_event(ctx, &request, "1.0");
            let function = substitute_uri(
                integration.get("uri").and_then(Value::as_str).unwrap_or(""),
                request.variables,
                request.path_params,
            );
            match invoke_lambda(
                ctx,
                &function,
                Bytes::from(event.to_string()),
                timeout_ms(integration),
                &integration_source_arn(ctx, &request),
                integration
                    .get("credentials")
                    .or_else(|| integration.get("credentialsArn"))
                    .and_then(Value::as_str),
            )
            .await
            {
                Ok(output) => render_proxy(interpret_response(
                    "1.0",
                    output.function_error,
                    &output.body,
                )),
                Err(error) => integration_error(ctx, error, Some(gateway_responses)),
            }
        }
        "AWS" => {
            let mapped = match map_request(ctx, integration, &request) {
                Ok(body) => body,
                Err(415) => {
                    return rest_error(
                        gateway_responses,
                        "UNSUPPORTED_MEDIA_TYPE",
                        415,
                        "Unsupported Media Type",
                    )
                }
                Err(_) => {
                    return rest_error(
                        gateway_responses,
                        "API_CONFIGURATION_ERROR",
                        500,
                        "Internal server error",
                    )
                }
            };
            let uri = substitute_uri(
                integration.get("uri").and_then(Value::as_str).unwrap_or(""),
                request.variables,
                request.path_params,
            );
            let target = match parse_aws_integration_uri(&uri) {
                Some(target) => target,
                None => {
                    return rest_error(
                        gateway_responses,
                        "API_CONFIGURATION_ERROR",
                        500,
                        "Internal server error",
                    )
                }
            };
            let response = match target.operation {
                AwsIntegrationOperation::Lambda => invoke_lambda(
                    ctx,
                    &uri,
                    mapped,
                    timeout_ms(integration),
                    &integration_source_arn(ctx, &request),
                    integration.get("credentials").and_then(Value::as_str),
                )
                .await
                .map(|output| {
                    let selection = if output.function_error {
                        String::from_utf8_lossy(&output.body).into_owned()
                    } else {
                        output.status.to_string()
                    };
                    RawIntegrationResponse {
                        status: output.status,
                        headers: output.headers,
                        body: output.body,
                        selection,
                    }
                }),
                AwsIntegrationOperation::Action(_) | AwsIntegrationOperation::Path(_) => {
                    invoke_aws_native(ctx, integration, &request, target, mapped).await
                }
            };
            match response {
                Ok(response) => map_integration_response(ctx, integration, response, &request),
                Err(error) => integration_error(ctx, error, Some(gateway_responses)),
            }
        }
        "HTTP_PROXY" => {
            let uri = substitute_uri(
                integration.get("uri").and_then(Value::as_str).unwrap_or(""),
                request.variables,
                request.path_params,
            );
            match forward_http_raw(ctx, integration, &request, &uri, request.body.clone()).await {
                Ok(response) => render_http_response(response),
                Err(error) => integration_error(ctx, error, Some(gateway_responses)),
            }
        }
        "HTTP" => {
            let mapped = match map_request(ctx, integration, &request) {
                Ok(body) => body,
                Err(415) => {
                    return rest_error(
                        gateway_responses,
                        "UNSUPPORTED_MEDIA_TYPE",
                        415,
                        "Unsupported Media Type",
                    )
                }
                Err(_) => {
                    return rest_error(
                        gateway_responses,
                        "API_CONFIGURATION_ERROR",
                        500,
                        "Internal server error",
                    )
                }
            };
            let uri = substitute_uri(
                integration.get("uri").and_then(Value::as_str).unwrap_or(""),
                request.variables,
                request.path_params,
            );
            let response = forward_http_raw(ctx, integration, &request, &uri, mapped).await;
            match response {
                Ok(response) => map_integration_response(ctx, integration, response, &request),
                Err(error) => integration_error(ctx, error, Some(gateway_responses)),
            }
        }
        "MOCK" => {
            let mapped = match map_request(ctx, integration, &request) {
                Ok(body) => body,
                Err(415) => {
                    return rest_error(
                        gateway_responses,
                        "UNSUPPORTED_MEDIA_TYPE",
                        415,
                        "Unsupported Media Type",
                    )
                }
                Err(_) => {
                    return rest_error(
                        gateway_responses,
                        "API_CONFIGURATION_ERROR",
                        500,
                        "Internal server error",
                    )
                }
            };
            let status = serde_json::from_slice::<Value>(&mapped)
                .ok()
                .and_then(|value| value.get("statusCode").and_then(Value::as_u64))
                .unwrap_or(200) as u16;
            map_integration_response(
                ctx,
                integration,
                RawIntegrationResponse {
                    status,
                    headers: HeaderMap::new(),
                    body: mapped,
                    selection: status.to_string(),
                },
                &request,
            )
        }
        _ => rest_error(
            gateway_responses,
            "API_CONFIGURATION_ERROR",
            500,
            "Internal server error",
        ),
    }
}

fn parse_aws_integration_uri(uri: &str) -> Option<AwsIntegrationUri<'_>> {
    let mut parts = uri.splitn(6, ':');
    if parts.next()? != "arn" || parts.next()? != "aws" || parts.next()? != "apigateway" {
        return None;
    }
    let region = parts.next()?;
    let service = parts.next()?;
    let resource = parts.next()?;
    if region.is_empty() || service.is_empty() {
        return None;
    }
    let operation = if service == "lambda" && resource.starts_with("path/") {
        AwsIntegrationOperation::Lambda
    } else if let Some(operation) = resource.strip_prefix("action/") {
        if operation.is_empty() {
            return None;
        }
        AwsIntegrationOperation::Action(operation)
    } else {
        let path = resource.strip_prefix("path/")?;
        AwsIntegrationOperation::Path(path)
    };
    Some(AwsIntegrationUri {
        region,
        service,
        operation,
    })
}

fn action_target(service: &str, operation: &str) -> String {
    let prefix = match service {
        "dynamodb" => "DynamoDB_20120810",
        "sqs" => "AmazonSQS",
        "sns" => "AmazonSNS",
        "events" => "AWSEvents",
        "states" => "AWSStepFunctions",
        _ => service,
    };
    format!("{prefix}.{operation}")
}

async fn invoke_aws_native(
    ctx: &ExecuteCtx<'_>,
    integration: &Value,
    request: &IntegrationRequest<'_>,
    target: AwsIntegrationUri<'_>,
    body: Bytes,
) -> Result<RawIntegrationResponse, InvokeFailure> {
    let registry = ctx.registry.upgrade().ok_or(InvokeFailure::Configuration)?;
    let dispatcher = registry
        .internal_dispatcher()
        .ok_or(InvokeFailure::Configuration)?;
    let method = integration
        .get("httpMethod")
        .and_then(Value::as_str)
        .and_then(|value| Method::from_bytes(value.as_bytes()).ok())
        .unwrap_or_else(|| request.method.clone());
    let mut headers = request.headers.clone();
    headers.remove(http::header::HOST);
    headers.remove("x-amz-target");
    let action = match target.operation {
        AwsIntegrationOperation::Action(operation) => format!("{}:{operation}", target.service),
        AwsIntegrationOperation::Path(_) => format!("{}:{}", target.service, method),
        AwsIntegrationOperation::Lambda => return Err(InvokeFailure::Configuration),
    };
    let attested = integration_headers(
        &registry,
        ctx.account,
        target.region,
        target.service,
        &action,
        "*",
        &integration_source_arn(ctx, request),
        integration.get("credentials").and_then(Value::as_str),
    )
    .map_err(|_| InvokeFailure::Configuration)?;
    headers.extend(attested);
    let uri = match target.operation {
        AwsIntegrationOperation::Action(operation) => {
            headers.insert(
                "x-amz-target",
                http::HeaderValue::from_str(&action_target(target.service, operation))
                    .map_err(|_| InvokeFailure::Configuration)?,
            );
            Uri::from_static("/")
        }
        AwsIntegrationOperation::Path(path) => {
            let path = if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{path}")
            };
            path.parse().map_err(|_| InvokeFailure::Configuration)?
        }
        AwsIntegrationOperation::Lambda => return Err(InvokeFailure::Configuration),
    };
    let response = timeout(
        Duration::from_millis(timeout_ms(integration)),
        dispatcher.dispatch_scoped(
            &method,
            &uri,
            &headers,
            body,
            ctx.request_id,
            ctx.account,
            target.region,
        ),
    )
    .await
    .map_err(|_| InvokeFailure::Timeout)?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(
        response.into_body(),
        crate::http_integration::MAX_RESPONSE_BYTES,
    )
    .await
    .map_err(|_| InvokeFailure::Dispatch)?;
    Ok(RawIntegrationResponse {
        status,
        headers,
        body,
        selection: status.to_string(),
    })
}

/// Stored integrations always carry `timeoutInMillis`; the REST default covers rows written
/// before it was persisted.
fn timeout_ms(integration: &Value) -> u64 {
    integration_timeout::REST.of(integration)
}

struct RawIntegrationResponse {
    status: u16,
    headers: HeaderMap,
    body: Bytes,
    selection: String,
}

fn integration_error(
    ctx: &ExecuteCtx<'_>,
    error: InvokeFailure,
    gateway_responses: Option<&BTreeMap<String, Value>>,
) -> Response {
    let failure = error.gateway_failure();
    let status = if gateway_responses.is_some() {
        failure.status()
    } else {
        error.http_api_status()
    };
    locallycloud_core::observability::log_service_error(
        "apigateway",
        None,
        ctx.request_id,
        error.cause_code(),
        status,
    );
    match gateway_responses {
        Some(responses) => rest_error(
            responses,
            failure.response_type(),
            status,
            failure.message(),
        ),
        None => plain(
            status,
            if status == 500 {
                "Internal Server Error"
            } else {
                failure.message()
            },
        ),
    }
}

async fn forward_http(
    ctx: &ExecuteCtx<'_>,
    integration: &Value,
    request: &IntegrationRequest<'_>,
    uri: &str,
    body: Bytes,
) -> Response {
    match forward_http_raw(ctx, integration, request, uri, body).await {
        Ok(response) => render_http_response(response),
        Err(error) => integration_error(ctx, error, None),
    }
}

fn render_http_response(response: RawIntegrationResponse) -> Response {
    let mut builder = http::Response::builder().status(response.status);
    for (name, value) in response.headers.iter() {
        builder = builder.header(name, value);
    }
    safe_response(builder, Body::from(response.body))
}

async fn forward_http_raw(
    ctx: &ExecuteCtx<'_>,
    integration: &Value,
    request: &IntegrationRequest<'_>,
    uri: &str,
    body: Bytes,
) -> Result<RawIntegrationResponse, InvokeFailure> {
    if uri.is_empty() {
        return Err(InvokeFailure::Configuration);
    }
    let uri = append_query(uri, request.uri.query());
    let method = integration
        .get("httpMethod")
        .or_else(|| integration.get("integrationMethod"))
        .and_then(Value::as_str)
        .and_then(|value| Method::from_bytes(value.as_bytes()).ok())
        .unwrap_or_else(|| request.method.clone());
    let mut builder = ctx
        .http
        .request(method, &uri)
        .map_err(InvokeFailure::Http)?
        .timeout(Duration::from_millis(timeout_ms(integration)));
    let drop_authorization = match request.rest_authorization_type {
        Some("AWS_IAM") => true,
        Some(_) => request
            .headers
            .get(http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_ascii_whitespace().next())
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("AWS4-HMAC-SHA256")),
        None => false,
    };
    for (name, value) in request.headers.iter() {
        if name == http::header::HOST
            || name.as_str().starts_with("x-locallycloud-")
            || name == http::header::CONTENT_LENGTH
            || (drop_authorization && name == http::header::AUTHORIZATION)
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    let response = builder.body(body).send().await.map_err(|error| {
        InvokeFailure::Http(crate::http_integration::HttpIntegrationError::from_request(
            &error,
        ))
    })?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = crate::http_integration::read_response(response)
        .await
        .map_err(|error| match error {
            crate::http_integration::BodyError::Timeout => InvokeFailure::Timeout,
            crate::http_integration::BodyError::TooLarge => InvokeFailure::ResponseTooLarge,
            crate::http_integration::BodyError::Read => InvokeFailure::ResponseRead,
        })?;
    Ok(RawIntegrationResponse {
        status,
        headers,
        body,
        selection: status.to_string(),
    })
}

fn append_query(uri: &str, query: Option<&str>) -> String {
    match query.filter(|query| !query.is_empty()) {
        Some(query) if !uri.contains('?') => format!("{uri}?{query}"),
        _ => uri.to_string(),
    }
}

fn map_request(
    ctx: &ExecuteCtx<'_>,
    integration: &Value,
    request: &IntegrationRequest<'_>,
) -> Result<Bytes, u16> {
    let templates = string_map(integration.get("requestTemplates"));
    let engine = VtlEngine::new();
    let selected = engine.select_template(&templates, content_type(request.headers));
    let passthrough = integration
        .get("passthroughBehavior")
        .and_then(Value::as_str)
        .unwrap_or("WHEN_NO_MATCH");
    let Some(template) = selected else {
        return match passthrough {
            "NEVER" => Err(415),
            "WHEN_NO_TEMPLATES" if !templates.is_empty() => Err(415),
            _ => Ok(request.body.clone()),
        };
    };
    let body = String::from_utf8_lossy(&request.body);
    evaluate_vtl(ctx, request, template, &body)
        .map(|mapped| Bytes::from(mapped.0))
        .map_err(|error| {
            log_vtl_error(&error, "request");
            500
        })
}

fn string_map(value: Option<&Value>) -> BTreeMap<String, String> {
    value
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| value.as_str().map(|value| (key.clone(), value.to_string())))
        .collect()
}

fn content_type(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
}

type EvaluatedVtl = (String, Option<u16>, BTreeMap<String, String>);

fn evaluate_vtl(
    ctx: &ExecuteCtx<'_>,
    request: &IntegrationRequest<'_>,
    template: &str,
    body: &str,
) -> Result<EvaluatedVtl, VtlError> {
    let query = query_map(request.uri.query().unwrap_or(""));
    let header = headers_map(request.headers);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut authorizer = request
        .auth
        .lambda
        .clone()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    if let Some((claims, _)) = &request.auth.jwt {
        authorizer["claims"] = claims.clone();
    }
    let values = BTreeMap::from([
        ("accountId".into(), json!(ctx.account)),
        ("apiId".into(), json!(request.api_id)),
        ("requestId".into(), json!(ctx.request_id)),
        ("resourceId".into(), json!(request.resource_id)),
        ("requestTimeEpoch".into(), json!(now.as_millis() as u64)),
        ("authorizer".into(), authorizer),
        ("identity".into(), {
            let mut identity = json!({
                "sourceIp": source_ip(ctx),
                "userAgent": request_user_agent(request.headers).unwrap_or_default(),
            });
            if let (Some(target), Some(fields)) = (
                identity.as_object_mut(),
                request.auth.iam.as_ref().and_then(Value::as_object),
            ) {
                target.extend(fields.clone());
            }
            identity
        }),
        (
            "httpMethod".to_string(),
            Value::String(request.method.to_string()),
        ),
        ("path".to_string(), Value::String(request.path.to_string())),
        (
            "resourcePath".to_string(),
            Value::String(request.route_template.to_string()),
        ),
        (
            "stage".to_string(),
            Value::String(request.stage.to_string()),
        ),
    ]);
    let context = VtlContext {
        input: InputBinding {
            body,
            querystring: &query,
            path: request.path_params,
            header: &header,
        },
        util: UtilBinding,
        context: ContextBinding { values: &values },
        stage_variables: request.variables,
    };
    VtlEngine::new().evaluate(template, &context).map(|mapped| {
        (
            mapped.output,
            mapped.status_override,
            mapped.header_overrides,
        )
    })
}

fn log_vtl_error(error: &VtlError, phase: &'static str) {
    let error_kind = match error {
        VtlError::Parse(_) => "parse",
        VtlError::Evaluation(_) => "evaluation",
        VtlError::Unsupported(_) => "unsupported",
    };
    // Error details may contain request bodies or credentials interpolated by the template.
    tracing::warn!(phase, error_kind, "API Gateway mapping template failed");
}

fn map_integration_response(
    ctx: &ExecuteCtx<'_>,
    integration: &Value,
    raw: RawIntegrationResponse,
    request: &IntegrationRequest<'_>,
) -> Response {
    let responses = integration
        .get("integrationResponses")
        .and_then(Value::as_object);
    let selected = responses
        .and_then(|responses| select_integration_response(responses, raw.status, &raw.selection));
    let Some(selected) = selected else {
        return plain(500, "Internal server error");
    };
    let mut status = selected
        .get("statusCode")
        .and_then(|value| {
            value
                .as_str()
                .and_then(|value| value.parse().ok())
                .or_else(|| value.as_u64().map(|value| value as u16))
        })
        .unwrap_or(raw.status);
    let templates = string_map(selected.get("responseTemplates"));
    let mut body = raw.body.clone();
    let mut overrides = BTreeMap::new();
    if !templates.is_empty() {
        let engine = VtlEngine::new();
        let selected_template = engine.select_template(
            &templates,
            raw.headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
        );
        if let Some(template) = selected_template {
            let text = String::from_utf8_lossy(&raw.body);
            match evaluate_vtl(ctx, request, template, &text) {
                Ok((output, status_override, header_overrides)) => {
                    body = Bytes::from(output);
                    if let Some(override_status) = status_override {
                        status = override_status;
                    }
                    overrides = header_overrides;
                }
                Err(error) => {
                    log_vtl_error(&error, "response");
                    return plain(500, "Internal server error");
                }
            }
        }
    }
    let mut builder = http::Response::builder().status(status);
    if let Some(parameters) = selected
        .get("responseParameters")
        .and_then(Value::as_object)
    {
        for (target, source) in parameters {
            let Some(name) = target.strip_prefix("method.response.header.") else {
                continue;
            };
            let value = source.as_str().and_then(|source| {
                source
                    .strip_prefix("integration.response.header.")
                    .and_then(|header| raw.headers.get(header))
                    .and_then(|value| value.to_str().ok())
                    .or_else(|| Some(unquote(source)))
            });
            if let Some(value) = value {
                builder = builder.header(name, value);
            }
        }
    }
    for (name, value) in overrides {
        builder = builder.header(name, value);
    }
    safe_response(builder, Body::from(body))
}

pub(crate) fn select_integration_response<'a>(
    responses: &'a Map<String, Value>,
    status: u16,
    selection: &str,
) -> Option<&'a Value> {
    let mut patterned: Vec<(&String, &Value)> = responses
        .iter()
        .filter(|(_, response)| {
            response
                .get("selectionPattern")
                .and_then(Value::as_str)
                .is_some()
        })
        .collect();
    patterned.sort_by(|left, right| left.0.cmp(right.0));
    for (_, response) in patterned {
        let pattern = response.get("selectionPattern").and_then(Value::as_str)?;
        let anchored = format!("^(?:{pattern})$");
        if Regex::new(&anchored)
            .ok()
            .is_some_and(|regex| regex.is_match(selection))
        {
            return Some(response);
        }
    }
    responses.get(&status.to_string()).or_else(|| {
        responses
            .iter()
            .filter(|(_, response)| response.get("selectionPattern").is_none_or(Value::is_null))
            .min_by(|left, right| left.0.cmp(right.0))
            .map(|(_, response)| response)
    })
}

pub(crate) fn substitute_uri(
    uri: &str,
    variables: &BTreeMap<String, String>,
    path: &BTreeMap<String, String>,
) -> String {
    static STAGE_VARIABLE: OnceLock<Regex> = OnceLock::new();
    let stage_variable = STAGE_VARIABLE.get_or_init(|| {
        Regex::new(r"\$\{stageVariables\.([A-Za-z0-9_]+)\}")
            .expect("stage-variable pattern is valid")
    });
    let mut output = stage_variable
        .replace_all(uri, |captures: &regex::Captures<'_>| {
            variables
                .get(&captures[1])
                .map(String::as_str)
                .unwrap_or("")
        })
        .into_owned();
    for (name, value) in path {
        output = output.replace(&format!("{{{name}}}"), value);
    }
    output
}

fn set_dispatch_authorization(
    headers: &mut HeaderMap,
    region: &str,
    service: &str,
) -> Result<(), InvokeFailure> {
    let value = format!(
        "AWS4-HMAC-SHA256 Credential=locallycloud/19700101/{region}/{service}/aws4_request"
    );
    headers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&value).map_err(|_| InvokeFailure::Configuration)?,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn integration_headers(
    registry: &ServiceRegistry,
    account: &str,
    region: &str,
    service: &str,
    action: &str,
    resource: &str,
    source_arn: &str,
    credentials: Option<&str>,
) -> Result<HeaderMap, ()> {
    let mut headers = HeaderMap::new();
    set_dispatch_authorization(&mut headers, region, service).map_err(|_| ())?;
    headers.insert(
        "x-locallycloud-source-arn",
        source_arn.parse().map_err(|_| ())?,
    );
    headers.insert(
        "x-locallycloud-source-account",
        account.parse().map_err(|_| ())?,
    );
    let identity = match credentials {
        Some(role) => {
            if !role.starts_with(&format!("arn:aws:iam::{account}:role/")) {
                return Err(());
            }
            if let Some(evaluator) = registry
                .authorization_evaluator(&locallycloud_core::registry::ServiceName::new("iam"))
            {
                if evaluator.strict_sigv4_required() {
                    evaluator
                        .authorize_service_role_trust(ServiceRoleAuthorizationRequest {
                            execution_region: Some(region.into()),
                            delegated_caller: None,
                            caller_context: Default::default(),
                            caller: RequestIdentity {
                                account_id: account.into(),
                                access_key_id: None,
                                arn: None,
                            },
                            role_arn: role.into(),
                            service_principal: "apigateway.amazonaws.com".into(),
                            source_arn: Some(source_arn.into()),
                            action: action.into(),
                            resource: resource.into(),
                        })
                        .map_err(|_| ())?;
                }
            }
            CallerIdentity::AssumedRole {
                role_arn: role.into(),
                session_name: "apigateway".into(),
            }
        }
        None => CallerIdentity::ServicePrincipal {
            service: "apigateway".into(),
        },
    };
    IdentityPropagator::attach(&mut headers, &identity);
    Ok(headers)
}

fn invocation_arn(
    ctx: &ExecuteCtx<'_>,
    api_id: &str,
    stage: &str,
    method: &Method,
    path: &str,
    route_key: Option<&str>,
) -> String {
    match route_key {
        Some("$default") => format!(
            "arn:aws:execute-api:{}:{}:{api_id}/{stage}/$default",
            ctx.region, ctx.account
        ),
        _ => format!(
            "arn:aws:execute-api:{}:{}:{api_id}/{stage}/{method}{path}",
            ctx.region, ctx.account
        ),
    }
}

fn integration_source_arn(ctx: &ExecuteCtx<'_>, request: &IntegrationRequest<'_>) -> String {
    invocation_arn(
        ctx,
        request.api_id,
        request.stage,
        request.method,
        request.path,
        request.route_key,
    )
}

async fn invoke_lambda(
    ctx: &ExecuteCtx<'_>,
    integration_uri: &str,
    body: Bytes,
    timeout_millis: u64,
    source_arn: &str,
    credentials: Option<&str>,
) -> Result<LambdaOutput, InvokeFailure> {
    let registry = ctx.registry.upgrade().ok_or(InvokeFailure::Configuration)?;
    let dispatcher = registry
        .internal_dispatcher()
        .ok_or(InvokeFailure::Configuration)?;
    let function = function_from_uri(integration_uri).ok_or(InvokeFailure::Configuration)?;
    let uri: Uri = format!("/2015-03-31/functions/{function}/invocations")
        .parse()
        .map_err(|_| InvokeFailure::Configuration)?;
    let region = parse_aws_integration_uri(integration_uri)
        .map(|target| target.region)
        .unwrap_or(ctx.region);
    let mut headers = integration_headers(
        &registry,
        ctx.account,
        region,
        "lambda",
        "lambda:InvokeFunction",
        function,
        source_arn,
        credentials,
    )
    .map_err(|_| InvokeFailure::Configuration)?;
    // A traced stage hands Lambda its own context; otherwise the client's header passes.
    let mut subsegment = None;
    if let Some(trace) = ctx.stage_trace {
        let (header, id) = trace.downstream();
        headers.insert("x-amzn-trace-id", header);
        subsegment = id.map(|id| (trace, id, SystemTime::now()));
    } else if let Some(trace) = ctx
        .trace_header
        .filter(|trace| trace.len() <= MAX_TRACE_HEADER_LEN)
    {
        headers.insert("x-amzn-trace-id", trace.clone());
    }
    let response = timeout(
        Duration::from_millis(timeout_millis),
        dispatcher.dispatch_scoped(
            &Method::POST,
            &uri,
            &headers,
            body,
            ctx.request_id,
            ctx.account,
            region,
        ),
    )
    .await;
    if let Some((trace, id, start)) = subsegment {
        let outcome = match &response {
            Ok(response) => CallOutcome::Status(response.status().as_u16()),
            Err(_) => CallOutcome::TimedOut,
        };
        trace.record_lambda(id, start, function, region, outcome);
    }
    let response = response.map_err(|_| InvokeFailure::Timeout)?;
    if !response.status().is_success() {
        return Err(InvokeFailure::LambdaRejected(response.status()));
    }
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let function_error = headers.contains_key("x-amz-function-error");
    let body = axum::body::to_bytes(
        response.into_body(),
        crate::http_integration::MAX_RESPONSE_BYTES,
    )
    .await
    .map_err(|_| InvokeFailure::Dispatch)?;
    Ok(LambdaOutput {
        status,
        headers,
        function_error,
        body,
    })
}

fn function_from_uri(uri: &str) -> Option<&str> {
    if let Some(value) = uri.split("/functions/").nth(1) {
        return value
            .split("/invocations")
            .next()
            .filter(|value| !value.is_empty());
    }
    (!uri.is_empty()).then_some(uri)
}

fn render_proxy(response: ProxyResponse) -> Response {
    let mut builder = http::Response::builder().status(response.status);
    for (name, value) in response.headers {
        builder = builder.header(name, value);
    }
    safe_response(builder, Body::from(response.body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use locallycloud_core::handler::{NativeHandler, ServiceRequest};
    use locallycloud_core::integration::InternalDispatcher;
    use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
    use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName};

    fn install_dispatcher(registry: &Arc<ServiceRegistry>) {
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(true),
            "us-east-1".into(),
            "000000000000".into(),
        )));
    }

    #[derive(Default)]
    struct Recorder {
        request: Mutex<Option<ServiceRequest>>,
    }

    #[async_trait]
    impl NativeHandler for Recorder {
        async fn handle(&self, request: ServiceRequest) -> Response {
            *self.request.lock().expect("recorder lock") = Some(request);
            http::Response::builder()
                .status(202)
                .header("x-backend", "captured")
                .body(Body::from(r#"{"backend":true}"#))
                .expect("recorder response")
        }
    }

    #[test]
    fn invocation_paths_and_host_are_recognized() {
        let target =
            invocation_target("execute-api", "/restapis/a/prod/_user_request_/x/y").unwrap();
        assert_eq!(target.api_id, "a");
        assert_eq!(target.stage, Some("prod"));
        assert_eq!(target.path, "/x/y");
        assert_eq!(target.kind, Some(ApiKind::Rest));

        let target = invocation_target("execute-api", "/execute-api/b/dev/items").unwrap();
        assert_eq!(target.api_id, "b");
        assert_eq!(target.path, "/items");
        assert_eq!(target.kind, Some(ApiKind::Http));

        let target = invocation_target("abc.execute-api.localhost:4566", "/prod/items").unwrap();
        assert_eq!(target.api_id, "abc");
        assert_eq!(target.stage, None);
    }

    #[test]
    fn route_precedence_is_literal_param_then_greedy() {
        let values = [
            ("/{proxy+}", json!("greedy")),
            ("/items/{id}", json!("param")),
            ("/items/special", json!("literal")),
        ];
        let found = best_match(
            values.iter().map(|(key, value)| (*key, value)),
            "/items/special",
        )
        .unwrap();
        assert_eq!(found.value, "literal");
        let found =
            best_match(values.iter().map(|(key, value)| (*key, value)), "/items/42").unwrap();
        assert_eq!(found.value, "param");
        assert_eq!(found.params.get("id").map(String::as_str), Some("42"));
        let found = best_match(
            values.iter().map(|(key, value)| (*key, value)),
            "/other/path",
        )
        .unwrap();
        assert_eq!(found.value, "greedy");
    }

    #[test]
    fn substitution_replaces_stage_and_path_values() {
        let variables = BTreeMap::from([("host".into(), "backend.test".into())]);
        let path = BTreeMap::from([("id".into(), "42".into())]);
        assert_eq!(
            substitute_uri(
                "https://${stageVariables.host}/items/{id}",
                &variables,
                &path
            ),
            "https://backend.test/items/42"
        );
    }

    #[test]
    fn selection_pattern_wins_then_default_is_used() {
        let responses: Map<String, Value> = [
            ("200".into(), json!({ "statusCode": "200" })),
            (
                "500".into(),
                json!({ "statusCode": "502", "selectionPattern": "5\\d\\d" }),
            ),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            select_integration_response(&responses, 500, "503").unwrap()["statusCode"],
            "502"
        );
        assert_eq!(
            select_integration_response(&responses, 200, "200").unwrap()["statusCode"],
            "200"
        );
    }

    #[test]
    fn aws_integration_uri_and_action_targets_are_parsed() {
        assert_eq!(
            parse_aws_integration_uri(
                "arn:aws:apigateway:eu-west-1:lambda:path/2015-03-31/functions/f/invocations"
            ),
            Some(AwsIntegrationUri {
                region: "eu-west-1",
                service: "lambda",
                operation: AwsIntegrationOperation::Lambda,
            })
        );
        assert_eq!(
            parse_aws_integration_uri("arn:aws:apigateway:us-east-2:dynamodb:action/PutItem"),
            Some(AwsIntegrationUri {
                region: "us-east-2",
                service: "dynamodb",
                operation: AwsIntegrationOperation::Action("PutItem"),
            })
        );
        assert_eq!(
            parse_aws_integration_uri("arn:aws:apigateway:us-west-2:s3:path/bucket/key"),
            Some(AwsIntegrationUri {
                region: "us-west-2",
                service: "s3",
                operation: AwsIntegrationOperation::Path("bucket/key"),
            })
        );
        assert!(parse_aws_integration_uri("arn:aws:lambda:us-east-1:x").is_none());

        for (service, prefix) in [
            ("dynamodb", "DynamoDB_20120810"),
            ("sqs", "AmazonSQS"),
            ("sns", "AmazonSNS"),
            ("events", "AWSEvents"),
            ("states", "AWSStepFunctions"),
            ("custom", "custom"),
        ] {
            assert_eq!(
                action_target(service, "DoThing"),
                format!("{prefix}.DoThing")
            );
        }
    }

    #[tokio::test]
    async fn aws_action_maps_and_dispatches_to_native_handler() {
        let recorder = Arc::new(Recorder::default());
        let registry = Arc::new(ServiceRegistry::new());
        registry.register_native(
            ServiceName::new("dynamodb"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("DynamoDB_20120810")),
            recorder.clone(),
        );
        install_dispatcher(&registry);
        let weak = Arc::downgrade(&registry);
        let store = ApiGwStore::new();
        let validator = JwtValidator::new();
        let http = crate::http_integration::HttpIntegrationClient::new(&[], &[]).unwrap();
        let ctx = ExecuteCtx {
            original_request: None,
            private_ingress: None,
            store: &store,
            validator: &validator,
            http: &http,
            registry: &weak,
            account: "000000000000",
            region: "us-east-1",
            request_id: "rid",
            waf: None,
            policy_context: &BTreeMap::new(),
            trusted_peer_ip: None,
            trace_header: None,
            trace_sampler: &Sampler::default(),
            stage_trace: None,
        };
        let method = Method::POST;
        let uri: Uri = "/source".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        let path_params = BTreeMap::new();
        let variables = BTreeMap::new();
        let request = IntegrationRequest {
            method: &method,
            host: "api.example",
            uri: &uri,
            headers: &headers,
            rest_authorization_type: None,
            body: Bytes::from_static(br#"{"original":true}"#),
            api_id: "api",
            stage: "prod",
            path: "/source",
            route_template: "/source",
            route_key: None,
            resource_id: "resource",
            path_params: &path_params,
            variables: &variables,
            auth: AuthContext {
                iam: Some(
                    json!({"userArn":"arn:aws:sts::000000000000:assumed-role/worker/session","user":"AROA:session","caller":"AROA:session","accessKey":"ASIAFIXTURE","accountId":"000000000000"}),
                ),
                ..AuthContext::default()
            },
        };
        let event = integration_event(&ctx, &request, "1.0");
        assert_eq!(
            event["requestContext"]["identity"]["userArn"],
            "arn:aws:sts::000000000000:assumed-role/worker/session"
        );
        assert_eq!(
            event["requestContext"]["identity"]["caller"],
            "AROA:session"
        );
        assert_eq!(
            event["requestContext"]["identity"]["accessKey"],
            "ASIAFIXTURE"
        );
        let mapped = evaluate_vtl(
            &ctx,
            &request,
            "$context.identity.userArn|$context.identity.user|$context.identity.accessKey",
            "",
        )
        .unwrap();
        assert_eq!(
            mapped.0,
            "arn:aws:sts::000000000000:assumed-role/worker/session|AROA:session|ASIAFIXTURE"
        );
        let integration = json!({
            "type": "AWS",
            "uri": "arn:aws:apigateway:eu-west-1:dynamodb:action/PutItem",
            "httpMethod": "PUT",
            "requestTemplates": {
                "application/json": "{\"mapped\":true}"
            },
            "integrationResponses": {
                "202": {
                    "statusCode": "201",
                    "responseParameters": {
                        "method.response.header.X-Captured": "integration.response.header.x-backend"
                    }
                }
            }
        });

        let response =
            execute_rest_integration(&ctx, &integration, &BTreeMap::new(), request).await;
        assert_eq!(response.status(), 201);
        assert_eq!(response.headers().get("x-captured").unwrap(), "captured");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body, Bytes::from_static(br#"{"backend":true}"#));

        let recorded = recorder.request.lock().expect("recorder lock");
        let recorded = recorded.as_ref().expect("native request");
        assert_eq!(recorded.method, Method::PUT);
        assert_eq!(recorded.uri, Uri::from_static("/"));
        assert_eq!(recorded.region, "eu-west-1");
        assert_eq!(recorded.body, Bytes::from_static(br#"{"mapped":true}"#));
        assert_eq!(
            recorded.headers.get("x-amz-target").unwrap(),
            "DynamoDB_20120810.PutItem"
        );
    }

    #[tokio::test]
    async fn native_and_lambda_response_buffers_enforce_the_shared_buffered_limit() {
        struct SizedResponse(Bytes);
        #[async_trait]
        impl NativeHandler for SizedResponse {
            async fn handle(&self, _: ServiceRequest) -> Response {
                http::Response::builder()
                    .status(200)
                    .body(Body::from(self.0.clone()))
                    .unwrap()
            }
        }
        let limit = crate::http_integration::MAX_RESPONSE_BYTES;
        for size in [limit, limit + 1] {
            let handler = Arc::new(SizedResponse(Bytes::from(vec![b'x'; size])));
            let registry = Arc::new(ServiceRegistry::new());
            registry.register_native(
                ServiceName::new("dynamodb"),
                ServiceMetadata::new(AwsProtocol::Json10, Some("DynamoDB_20120810")),
                handler.clone(),
            );
            registry.register_native(
                ServiceName::new("lambda"),
                ServiceMetadata::new(AwsProtocol::RestJson, None),
                handler,
            );
            install_dispatcher(&registry);
            let weak = Arc::downgrade(&registry);
            let store = ApiGwStore::new();
            let validator = JwtValidator::new();
            let http = crate::http_integration::HttpIntegrationClient::new(&[], &[]).unwrap();
            let ctx = ExecuteCtx {
                original_request: None,
                private_ingress: None,
                store: &store,
                validator: &validator,
                http: &http,
                registry: &weak,
                account: "000000000000",
                region: "us-east-1",
                request_id: "bounded-owned-response",
                waf: None,
                policy_context: &BTreeMap::new(),
                trusted_peer_ip: None,
                trace_header: None,
                trace_sampler: &Sampler::default(),
                stage_trace: None,
            };
            let method = Method::POST;
            let uri = Uri::from_static("/source");
            let headers = HeaderMap::new();
            let params = BTreeMap::new();
            let request = IntegrationRequest {
                method: &method,
                host: "owned.example",
                uri: &uri,
                headers: &headers,
                rest_authorization_type: None,
                body: Bytes::new(),
                api_id: "api",
                stage: "prod",
                path: "/source",
                route_template: "/source",
                route_key: None,
                resource_id: "resource",
                path_params: &params,
                variables: &params,
                auth: AuthContext::default(),
            };
            let integration = json!({"httpMethod":"POST"});
            let target =
                parse_aws_integration_uri("arn:aws:apigateway:us-east-1:dynamodb:action/GetItem")
                    .unwrap();
            let native =
                invoke_aws_native(&ctx, &integration, &request, target, Bytes::new()).await;
            let lambda = invoke_lambda(
                &ctx,
                "owned",
                Bytes::new(),
                1000,
                "arn:aws:execute-api:us-east-1:000000000000:api/prod/POST/source",
                None,
            )
            .await;
            if size == limit {
                assert_eq!(native.unwrap().body.len(), limit);
                assert_eq!(lambda.unwrap().body.len(), limit);
            } else {
                assert!(matches!(native, Err(InvokeFailure::Dispatch)));
                assert!(matches!(lambda, Err(InvokeFailure::Dispatch)));
            }
        }
    }

    #[tokio::test]
    async fn valid_api_key_accepts_v1_control_plane_keys_association() {
        let store = ApiGwStore::new();
        let shared = store.shared("000000000000", "us-east-1");
        {
            let mut guard = shared.write().await;
            guard.api_keys.insert(
                "key-id".into(),
                json!({ "id": "key-id", "value": "secret", "enabled": true }),
            );
            guard.usage_plans.insert(
                "plan-id".into(),
                json!({
                    "apiStages": [{ "apiId": "api-id", "stage": "prod" }],
                    "__keys": {
                        "key-id": { "id": "key-id", "type": "API_KEY", "value": "secret" }
                    }
                }),
            );
        }
        let registry = Arc::new(ServiceRegistry::new());
        let weak = Arc::downgrade(&registry);
        let validator = JwtValidator::new();
        let http = crate::http_integration::HttpIntegrationClient::new(&[], &[]).unwrap();
        let ctx = ExecuteCtx {
            original_request: None,
            private_ingress: None,
            store: &store,
            validator: &validator,
            http: &http,
            registry: &weak,
            account: "000000000000",
            region: "us-east-1",
            request_id: "rid",
            waf: None,
            policy_context: &BTreeMap::new(),
            trusted_peer_ip: None,
            trace_header: None,
            trace_sampler: &Sampler::default(),
            stage_trace: None,
        };
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", http::HeaderValue::from_static("secret"));

        assert!(valid_api_key(&ctx, "api-id", "prod", &headers).await);
    }

    #[test]
    fn exact_method_precedes_any_for_rest() {
        let resources = BTreeMap::from([(
            "r".into(),
            json!({
                "path": "/x",
                "resourceMethods": {
                    "ANY": { "httpMethod": "ANY" },
                    "GET": { "httpMethod": "GET" }
                }
            }),
        )]);
        let route = rest_route(&resources, &Method::GET, "/x").unwrap();
        assert_eq!(route.value["httpMethod"], "GET");
    }
}

#[cfg(test)]
#[path = "execute/http_header_tests.rs"]
mod http_header_tests;

#[cfg(test)]
#[path = "execute/rest_authorizer_policy_tests.rs"]
mod rest_authorizer_policy_tests;
