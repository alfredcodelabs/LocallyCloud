use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::AuthorizationRequest;
use locallycloud_core::integration::identity::trusted_role;
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::{AwsProtocol, ServiceName, ServiceRegistry};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use crate::clock::{Clock, SystemClock};
use crate::error::{LogsError, RegistrationError};
use crate::metric_delivery::MetricDeliveryWorker;
use crate::model::{GroupKey, ScopeKey};
use crate::pagination::{DescribePaginator, EventPaginator, StreamDescribePaginator};
use crate::protocol::Operation;
use crate::query_worker::QueryWorker;
use crate::retention::RetentionWorker;
use crate::store::{FilterWrite, LogsStore};
use crate::subscription_delivery::SubscriptionDeliveryWorker;
use crate::{events, groups, insights, metric_filters, protocol, streams, subscriptions};

pub struct LogsHandler {
    api: Arc<LogsApi>,
    retention_worker: RetentionWorker,
    metric_delivery_worker: MetricDeliveryWorker,
    subscription_delivery_worker: SubscriptionDeliveryWorker,
    query_worker: QueryWorker,
}

struct LogsApi {
    registry: Weak<ServiceRegistry>,
    store: Arc<LogsStore>,
    clock: Arc<dyn Clock>,
    insights_paginator: insights::InsightsPaginator,
    paginator: DescribePaginator,
    stream_paginator: StreamDescribePaginator,
    event_paginator: EventPaginator,
}

impl LogsHandler {
    pub(crate) fn new(registry: Weak<ServiceRegistry>) -> Result<Self, RegistrationError> {
        Self::with_clock(registry, Arc::new(SystemClock))
    }

    fn with_clock(
        registry: Weak<ServiceRegistry>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, RegistrationError> {
        Self::with_store(
            registry,
            clock,
            Arc::new(LogsStore::default()),
            crate::LogsConfig::default(),
        )
    }

    pub(crate) fn with_state(
        registry: Weak<ServiceRegistry>,
        state: Arc<locallycloud_state::StateDb>,
    ) -> Result<Self, RegistrationError> {
        Self::with_state_and_config(registry, state, crate::LogsConfig::default())
    }

    pub(crate) fn with_state_and_config(
        registry: Weak<ServiceRegistry>,
        state: Arc<locallycloud_state::StateDb>,
        config: crate::LogsConfig,
    ) -> Result<Self, RegistrationError> {
        config
            .validate()
            .map_err(|_| RegistrationError::InvalidConfiguration)?;
        let cipher = locallycloud_state::StateCipher::from_env()
            .map_err(|_| RegistrationError::StateUnavailable)?;
        let store = Arc::new(
            LogsStore::durable(state, cipher).map_err(|_| RegistrationError::StateUnavailable)?,
        );
        Self::with_store(registry, Arc::new(SystemClock), store, config)
    }

    fn with_store(
        registry: Weak<ServiceRegistry>,
        clock: Arc<dyn Clock>,
        store: Arc<LogsStore>,
        config: crate::LogsConfig,
    ) -> Result<Self, RegistrationError> {
        registry
            .upgrade()
            .ok_or(RegistrationError::RegistryUnavailable)?;
        let retention_worker = RetentionWorker::with_delay(
            store.clone(),
            clock.clone(),
            std::time::Duration::from_millis(config.retention_reclaim_delay_ms),
        );
        let metric_delivery_worker = MetricDeliveryWorker::with_retry_interval(
            store.clone(),
            registry.clone(),
            std::time::Duration::from_millis(config.delivery_retry_interval_ms),
        );
        let subscription_delivery_worker = SubscriptionDeliveryWorker::with_retry_interval(
            store.clone(),
            registry.clone(),
            std::time::Duration::from_millis(config.delivery_retry_interval_ms),
        );
        let query_worker = QueryWorker::new(
            store.clone(),
            clock.clone(),
            std::time::Duration::from_millis(config.query_start_delay_ms),
        );
        let (retention_pending, metrics_pending, subscriptions_pending, queries_pending) = store
            .background_work()
            .map_err(|_| RegistrationError::StateUnavailable)?;
        let persistence = store.persistence();
        let api = Arc::new(LogsApi {
            registry,
            store,
            clock,
            insights_paginator: insights::InsightsPaginator::with_persistence(persistence.clone())
                .map_err(|_| RegistrationError::StateUnavailable)?,
            paginator: DescribePaginator::with_persistence(persistence.clone())
                .map_err(|_| RegistrationError::StateUnavailable)?,
            stream_paginator: StreamDescribePaginator::with_persistence(persistence.clone())
                .map_err(|_| RegistrationError::StateUnavailable)?,
            event_paginator: EventPaginator::with_persistence(persistence)
                .map_err(|_| RegistrationError::StateUnavailable)?,
        });
        let handler = Self {
            api,
            retention_worker,
            metric_delivery_worker,
            subscription_delivery_worker,
            query_worker,
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            if retention_pending {
                handler.retention_worker.wake();
            }
            if metrics_pending {
                handler.metric_delivery_worker.wake();
            }
            if subscriptions_pending {
                handler.subscription_delivery_worker.wake();
            }
            if queries_pending {
                handler.query_worker.wake();
            }
        }
        Ok(handler)
    }
}

impl LogsApi {
    async fn process(
        &self,
        request: &ServiceRequest,
    ) -> Result<(Value, Operation, Option<(String, u64)>), LogsError> {
        if request.method != http::Method::POST {
            return Err(LogsError::UnknownOperation(
                "CloudWatch Logs JSON operations require POST".into(),
            ));
        }
        if request.uri.path() != "/" || request.uri.query().is_some() {
            return Err(LogsError::InvalidParameter(
                "CloudWatch Logs JSON operations require the exact path /".into(),
            ));
        }
        protocol::validate_content_type(&request.headers)?;
        let operation = protocol::operation(&request.headers)?;
        if request.body.len() > protocol::MAX_REQUEST_BODY_BYTES {
            return Err(LogsError::InvalidParameter(
                "request body exceeds the CloudWatch Logs safety limit".into(),
            ));
        }
        let body: Value = serde_json::from_slice(&request.body).map_err(|_| {
            LogsError::Serialization("request body must be a valid JSON object".into())
        })?;
        if !body.is_object() {
            return Err(LogsError::Serialization(
                "request body must be a valid JSON object".into(),
            ));
        }
        let scope = ScopeKey::new(&request.account_id, &request.region);
        self.authorize(request, operation, &body, &scope)?;
        self.dispatch(operation, body, scope, request)
            .await
            .map(|(value, usage)| (value, operation, usage))
    }

    fn authorize(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        body: &Value,
        scope: &ScopeKey,
    ) -> Result<(), LogsError> {
        let Some(evaluator) = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
        else {
            return Ok(());
        };
        if !evaluator.strict_sigv4_required() {
            return Ok(());
        }
        if ![
            "x-locallycloud-verified-external-sigv4",
            "x-locallycloud-verified-internal-scope",
        ]
        .iter()
        .any(|header| request.headers.get(*header) == Some(&http::HeaderValue::from_static("1")))
        {
            return Err(LogsError::AccessDenied(
                "Verified caller identity is required".into(),
            ));
        }
        let resources = self.authorization_resources(operation, body, scope)?;
        for resource in resources {
            let mut context = BTreeMap::new();
            let group_prefix = format!(
                "arn:aws:logs:{}:{}:log-group:",
                scope.region, scope.account_id
            );
            if let Some(group) = resource.strip_prefix(&group_prefix) {
                let name = group.split(':').next().unwrap_or_default();
                match self.store.list_tags(&GroupKey {
                    scope: scope.clone(),
                    name: name.into(),
                }) {
                    Ok(tags) => {
                        for (key, value) in tags {
                            context.insert(
                                format!("aws:resourcetag/{}", key.to_ascii_lowercase()),
                                vec![value],
                            );
                        }
                    }
                    Err(LogsError::ResourceNotFound(_)) => {}
                    Err(error) => return Err(error),
                }
            }
            if let Some(tags) = body.get("tags").and_then(Value::as_object) {
                context.insert("aws:tagkeys".into(), tags.keys().cloned().collect());
                for (key, value) in tags {
                    if let Some(value) = value.as_str() {
                        context.insert(
                            format!("aws:requesttag/{}", key.to_ascii_lowercase()),
                            vec![value.into()],
                        );
                    }
                }
            }
            if let Some(keys) = body.get("tagKeys").and_then(Value::as_array) {
                context.insert(
                    "aws:tagkeys".into(),
                    keys.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                );
            }
            let mut delegated_identity = trusted_role(request);
            if request
                .headers
                .get("x-locallycloud-verified-internal-scope")
                == Some(&http::HeaderValue::from_static("1"))
            {
                if let Some(principal) = request
                    .headers
                    .get("x-locallycloud-caller-principal")
                    .and_then(|v| v.to_str().ok())
                    .filter(|p| p.ends_with(".amazonaws.com"))
                {
                    delegated_identity=Some(locallycloud_core::integration::identity::CallerIdentity::ServicePrincipal{service:principal.into()});
                    for (header, key) in [
                        ("x-locallycloud-source-arn", "aws:sourcearn"),
                        ("x-locallycloud-source-account", "aws:sourceaccount"),
                    ] {
                        if let Some(value) =
                            request.headers.get(header).and_then(|v| v.to_str().ok())
                        {
                            context.insert(key.into(), vec![value.into()]);
                        }
                    }
                }
            }
            let authorization = AuthorizationRequest {
                request_identity: RequestIdentity {
                    account_id: request.account_id.clone(),
                    access_key_id: request
                        .headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .and_then(RequestIdentity::access_key_from_authorization),
                    arn: None,
                },
                delegated_identity,
                source_service: "logs".into(),
                action: format!("logs:{operation}"),
                resource: resource.clone(),
                context,
            };
            let result = if matches!(
                operation,
                Operation::CreateLogStream | Operation::PutLogEvents
            ) && matches!(
                authorization.delegated_identity,
                Some(
                    locallycloud_core::integration::identity::CallerIdentity::ServicePrincipal { .. }
                )
            ) {
                let document = self.store.delivery_policy(scope, &resource)?;
                evaluator.authorize_resource_policy_explained(
                    authorization,
                    document.as_deref(),
                    &scope.account_id,
                )
            } else {
                evaluator.authorize_explained(authorization)
            };
            result.map_err(LogsError::from)?;
        }
        Ok(())
    }

    fn authorization_resources(
        &self,
        operation: Operation,
        body: &Value,
        scope: &ScopeKey,
    ) -> Result<Vec<String>, LogsError> {
        let required = |field: &str| {
            body.get(field)
                .and_then(Value::as_str)
                .ok_or_else(|| LogsError::InvalidParameter(format!("{field} is required")))
        };
        let prefix = format!("arn:aws:logs:{}:{}:", scope.region, scope.account_id);
        let group_arn = |name: &str| {
            groups::validate_group_name(name)?;
            Ok::<_, LogsError>(format!("{prefix}log-group:{name}:*"))
        };
        let group_name = || {
            streams::resolve_group_name(
                body.get("logGroupName").and_then(Value::as_str),
                body.get("logGroupIdentifier").and_then(Value::as_str),
                scope,
            )
        };
        let resource = match operation {
            Operation::CreateLogStream
            | Operation::DeleteLogStream
            | Operation::PutLogEvents
            | Operation::GetLogEvents => {
                let group = group_name()?;
                let stream = required("logStreamName")?;
                streams::validate_stream_name(stream)?;
                format!("{prefix}log-group:{group}:log-stream:{stream}")
            }
            Operation::CreateLogGroup
            | Operation::DeleteLogGroup
            | Operation::PutRetentionPolicy
            | Operation::DeleteRetentionPolicy
            | Operation::DescribeLogStreams
            | Operation::FilterLogEvents
            | Operation::PutMetricFilter
            | Operation::DeleteMetricFilter
            | Operation::PutSubscriptionFilter
            | Operation::DescribeSubscriptionFilters
            | Operation::DeleteSubscriptionFilter
            | Operation::TagLogGroup
            | Operation::UntagLogGroup
            | Operation::ListTagsLogGroup => group_arn(&group_name()?)?,
            Operation::DescribeMetricFilters => {
                match body.get("logGroupName").and_then(Value::as_str) {
                    Some(name) => group_arn(name)?,
                    None => "*".into(),
                }
            }
            Operation::PutDestination
            | Operation::PutDestinationPolicy
            | Operation::DeleteDestination => {
                format!("{prefix}destination:{}", required("destinationName")?)
            }
            Operation::TagResource | Operation::UntagResource | Operation::ListTagsForResource => {
                required("resourceArn")?.into()
            }
            Operation::GetQueryResults => {
                let query = self.store.get_query(scope, required("queryId")?)?;
                return query
                    .group_names
                    .iter()
                    .map(|name| group_arn(name))
                    .collect();
            }
            Operation::StartQuery => {
                let mut names = Vec::new();
                if let Some(name) = body.get("logGroupName").and_then(Value::as_str) {
                    names.push(name.to_owned());
                }
                for field in ["logGroupNames", "logGroupIdentifiers"] {
                    if let Some(values) = body.get(field).and_then(Value::as_array) {
                        if values.len() > 50 {
                            return Err(LogsError::InvalidParameter(
                                "At most 50 source groups are allowed".into(),
                            ));
                        }
                        for value in values {
                            let name = value.as_str().ok_or_else(|| {
                                LogsError::InvalidParameter(
                                    "Log group source must be a string".into(),
                                )
                            })?;
                            let name = if field == "logGroupIdentifiers" && name.starts_with("arn:")
                            {
                                name.strip_prefix(&format!("{prefix}log-group:"))
                                    .ok_or_else(|| {
                                        LogsError::AccessDenied(
                                            "Log group must belong to this account and region"
                                                .into(),
                                        )
                                    })?
                            } else {
                                name
                            };
                            names.push(name.to_owned());
                        }
                    }
                }
                if names.is_empty() {
                    return Err(LogsError::InvalidParameter(
                        "A log group source is required".into(),
                    ));
                }
                return names.iter().map(|name| group_arn(name)).collect();
            }
            Operation::DescribeLogGroups
            | Operation::PutResourcePolicy
            | Operation::DeleteResourcePolicy
            | Operation::DescribeResourcePolicies
            | Operation::DescribeDestinations
            | Operation::DescribeQueries
            | Operation::TestMetricFilter
            | Operation::StopQuery => "*".into(),
        };
        Ok(vec![resource])
    }

    async fn dispatch(
        &self,
        operation: Operation,
        body: Value,
        scope: ScopeKey,
        request: &ServiceRequest,
    ) -> Result<(Value, Option<(String, u64)>), LogsError> {
        let headers = &request.headers;
        let value = match operation {
            Operation::PutResourcePolicy => {
                let input: crate::resource_policies::Put = decode(body)?;
                if let Some(evaluator) = self
                    .registry
                    .upgrade()
                    .and_then(|r| r.authorization_evaluator(&ServiceName::new("iam")))
                {
                    evaluator
                        .validate_resource_policy(&input.policy_document)
                        .map_err(|_| {
                            LogsError::InvalidParameter(
                                "Invalid or unsupported resource policy".into(),
                            )
                        })?;
                }
                let policy = self
                    .store
                    .put_resource_policy(scope, input, self.clock.now_ms())?;
                Ok(json!({"revisionId":policy.revision_id,"resourcePolicy":policy}))
            }
            Operation::DeleteResourcePolicy => {
                self.store.delete_resource_policy(scope, decode(body)?)?;
                Ok(json!({}))
            }
            Operation::DescribeResourcePolicies => crate::resource_policies::describe(
                &self.store,
                scope,
                decode(body)?,
                self.clock.now_ms(),
            ),
            Operation::CreateLogGroup => {
                groups::create(&self.store, decode(body)?, scope, self.clock.now_ms())?;
                Ok(json!({}))
            }
            Operation::DescribeLogGroups => serde_json::to_value(groups::describe(
                &self.store,
                &self.paginator,
                decode(body)?,
                scope,
                self.clock.now_ms(),
            )?)
            .map_err(|_| LogsError::ServiceUnavailable("response serialization failed".into())),
            Operation::DeleteLogGroup => {
                groups::delete(&self.store, decode(body)?, scope)?;
                Ok(json!({}))
            }
            Operation::PutRetentionPolicy => {
                groups::put_retention(&self.store, decode(body)?, scope)?;
                Ok(json!({}))
            }
            Operation::DeleteRetentionPolicy => {
                groups::delete_retention(&self.store, decode(body)?, scope)?;
                Ok(json!({}))
            }
            Operation::CreateLogStream => {
                streams::create(&self.store, decode(body)?, scope, self.clock.now_ms())?;
                Ok(json!({}))
            }
            Operation::DescribeLogStreams => serde_json::to_value(streams::describe(
                &self.store,
                &self.stream_paginator,
                decode(body)?,
                scope,
                self.clock.now_ms(),
            )?)
            .map_err(|_| LogsError::ServiceUnavailable("response serialization failed".into())),
            Operation::DeleteLogStream => {
                streams::delete(&self.store, decode(body)?, scope)?;
                Ok(json!({}))
            }
            Operation::PutLogEvents => {
                let input: protocol::PutLogEventsRequest = decode(body)?;
                let group = input.log_group_name.clone();
                let (result, bytes) = events::put(&self.store, input, scope, self.clock.now_ms())?;
                let value = serde_json::to_value(result).map_err(|_| {
                    LogsError::ServiceUnavailable("response serialization failed".into())
                })?;
                return Ok((value, Some((group, bytes))));
            }
            Operation::GetLogEvents => serde_json::to_value(events::get(
                &self.store,
                &self.event_paginator,
                decode(body)?,
                scope,
                self.clock.now_ms(),
            )?)
            .map_err(|_| LogsError::ServiceUnavailable("response serialization failed".into())),
            Operation::FilterLogEvents => serde_json::to_value(events::filter(
                &self.store,
                &self.event_paginator,
                decode(body)?,
                scope,
                self.clock.now_ms(),
            )?)
            .map_err(|_| LogsError::ServiceUnavailable("response serialization failed".into())),
            Operation::PutMetricFilter => {
                let registry = self.registry.upgrade().ok_or_else(|| {
                    LogsError::OperationUnavailable("Monitoring is unavailable".into())
                })?;
                if registry
                    .metric_sink(&ServiceName::new("monitoring"))
                    .is_none()
                {
                    return Err(LogsError::OperationUnavailable(
                        "a concrete Monitoring metric receiver is required".into(),
                    ));
                }
                metric_filters::put(
                    &self.store,
                    decode(body)?,
                    scope,
                    self.clock.now_ms(),
                    filter_write_mode(headers),
                )?;
                Ok(json!({}))
            }
            Operation::DescribeMetricFilters => {
                serde_json::to_value(metric_filters::describe(&self.store, decode(body)?, scope)?)
                    .map_err(|_| {
                        LogsError::ServiceUnavailable("response serialization failed".into())
                    })
            }
            Operation::DeleteMetricFilter => {
                metric_filters::delete(&self.store, decode(body)?, scope)?;
                Ok(json!({}))
            }
            Operation::TestMetricFilter => {
                serde_json::to_value(metric_filters::test(decode(body)?)?).map_err(|_| {
                    LogsError::ServiceUnavailable("response serialization failed".into())
                })
            }
            Operation::PutSubscriptionFilter => {
                let registry = self.registry.upgrade().ok_or_else(|| {
                    LogsError::OperationUnavailable(
                        "subscription destination is unavailable".into(),
                    )
                })?;
                subscriptions::put(
                    &self.store,
                    &registry,
                    decode(body)?,
                    scope,
                    self.clock.now_ms(),
                    filter_write_mode(headers),
                    request,
                )
                .await?;
                Ok(json!({}))
            }
            Operation::DescribeSubscriptionFilters => {
                serde_json::to_value(subscriptions::describe(&self.store, decode(body)?, scope)?)
                    .map_err(|_| {
                        LogsError::ServiceUnavailable("response serialization failed".into())
                    })
            }
            Operation::DeleteSubscriptionFilter => {
                subscriptions::delete(&self.store, decode(body)?, scope)?;
                Ok(json!({}))
            }
            Operation::PutDestination | Operation::PutDestinationPolicy => {
                let registry = self.registry.upgrade().ok_or_else(|| {
                    LogsError::OperationUnavailable("destination policy is unavailable".into())
                })?;
                if operation == Operation::PutDestination {
                    crate::destinations::put(
                        &self.store,
                        &registry,
                        scope,
                        decode(body)?,
                        request,
                        self.clock.now_ms(),
                    )
                } else {
                    crate::destinations::put_policy(&self.store, &registry, scope, decode(body)?)
                }
            }
            Operation::DescribeDestinations => {
                crate::destinations::describe(&self.store, scope, decode(body)?)
            }
            Operation::DeleteDestination => {
                crate::destinations::delete(&self.store, scope, decode(body)?)
            }
            Operation::StartQuery => serde_json::to_value(insights::start(
                &self.store,
                decode(body)?,
                scope,
                self.clock.now_ms(),
            )?)
            .map_err(|_| LogsError::ServiceUnavailable("response serialization failed".into())),
            Operation::GetQueryResults => serde_json::to_value(insights::get(
                &self.store,
                &self.insights_paginator,
                decode(body)?,
                scope,
                self.clock.now_ms(),
            )?)
            .map_err(|_| LogsError::ServiceUnavailable("response serialization failed".into())),
            Operation::StopQuery => serde_json::to_value(insights::stop(
                &self.store,
                decode(body)?,
                scope,
                self.clock.now_ms(),
            )?)
            .map_err(|_| LogsError::ServiceUnavailable("response serialization failed".into())),
            Operation::DescribeQueries => serde_json::to_value(insights::describe(
                &self.store,
                &self.insights_paginator,
                decode(body)?,
                scope,
                self.clock.now_ms(),
            )?)
            .map_err(|_| LogsError::ServiceUnavailable("response serialization failed".into())),
            Operation::TagResource => {
                groups::tag_resource(&self.store, decode(body)?, scope)?;
                Ok(json!({}))
            }
            Operation::UntagResource => {
                groups::untag_resource(&self.store, decode(body)?, scope)?;
                Ok(json!({}))
            }
            Operation::ListTagsForResource => serde_json::to_value(groups::list_tags_for_resource(
                &self.store,
                decode(body)?,
                scope,
            )?)
            .map_err(|_| LogsError::ServiceUnavailable("response serialization failed".into())),
            Operation::TagLogGroup => {
                groups::tag_log_group(&self.store, decode(body)?, scope)?;
                Ok(json!({}))
            }
            Operation::UntagLogGroup => {
                groups::untag_log_group(&self.store, decode(body)?, scope)?;
                Ok(json!({}))
            }
            Operation::ListTagsLogGroup => serde_json::to_value(groups::list_tags_log_group(
                &self.store,
                decode(body)?,
                scope,
            )?)
            .map_err(|_| LogsError::ServiceUnavailable("response serialization failed".into())),
        }?;
        Ok((value, None))
    }
}

fn decode<T: DeserializeOwned>(body: Value) -> Result<T, LogsError> {
    serde_json::from_value(body)
        .map_err(|_| LogsError::InvalidParameter("request parameters are invalid".into()))
}

fn filter_write_mode(headers: &http::HeaderMap) -> FilterWrite {
    if headers
        .get("x-locallycloud-verified-internal-scope")
        .is_some_and(|value| value == "1")
        && headers
            .get(http::header::IF_NONE_MATCH)
            .is_some_and(|value| value == "*")
    {
        FilterWrite::CreateOnly
    } else {
        FilterWrite::Upsert
    }
}

#[async_trait]
impl NativeHandler for LogsHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        self.api.store.resource_regions(account)
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let api = self.api.clone();
        let owned = request.clone();
        let runtime = tokio::runtime::Handle::current();
        let result = tokio::task::spawn_blocking(move || runtime.block_on(api.process(&owned)))
            .await
            .unwrap_or_else(|_| {
                Err(LogsError::ServiceUnavailable(
                    "CloudWatch Logs operation failed".into(),
                ))
            });
        if let Ok((_, operation, _)) = &result {
            if matches!(
                operation,
                Operation::PutRetentionPolicy
                    | Operation::DeleteRetentionPolicy
                    | Operation::DeleteLogGroup
                    | Operation::DeleteLogStream
                    | Operation::PutLogEvents
            ) {
                self.retention_worker.wake();
            }
            if *operation == Operation::PutLogEvents {
                self.metric_delivery_worker.wake();
            }
            if *operation == Operation::PutLogEvents {
                self.subscription_delivery_worker.wake();
            }
            if *operation == Operation::StartQuery {
                self.query_worker.wake();
            }
        }
        match result {
            Ok((value, _, usage)) => {
                let mut response = Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_TYPE, protocol::CONTENT_TYPE)
                    .header("x-amzn-RequestId", &request.request_id)
                    .body(Body::from(value.to_string()))
                    .expect("CloudWatch Logs JSON response is valid");
                if let Some((group, bytes)) = usage {
                    response
                        .extensions_mut()
                        .insert(locallycloud_core::metering::UsageResource(group));
                    response
                        .extensions_mut()
                        .insert(locallycloud_core::metering::BillableUnits(bytes));
                }
                response
            }
            Err(error) => {
                let operation = protocol::operation(&request.headers)
                    .ok()
                    .map(Operation::name);
                let error = locallycloud_core::error_mapping::AwsError::from(error);
                locallycloud_core::observability::log_service_error(
                    "logs",
                    operation,
                    &request.request_id,
                    &error.code,
                    error.http_status,
                );
                error
                    .with_request_id(request.request_id)
                    .render(AwsProtocol::Json11)
                    .into_response()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use http::{HeaderMap, HeaderValue, Method};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicI64, Ordering};

    struct TestClock(AtomicI64);

    impl TestClock {
        fn new(now_ms: i64) -> Self {
            Self(AtomicI64::new(now_ms))
        }

        fn set(&self, now_ms: i64) {
            self.0.store(now_ms, Ordering::SeqCst);
        }
    }

    impl Clock for TestClock {
        fn now_ms(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn handler() -> LogsHandler {
        handler_at(1_700_000_000_000).0
    }

    fn handler_at(now_ms: i64) -> (LogsHandler, Arc<TestClock>) {
        let registry = ServiceRegistry::with_known_services();
        let clock = Arc::new(TestClock::new(now_ms));
        let handler = LogsHandler::with_clock(Arc::downgrade(&registry), clock.clone()).unwrap();
        (handler, clock)
    }

    fn request(operation: &str, body: Value) -> ServiceRequest {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(protocol::CONTENT_TYPE),
        );
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("{}.{operation}", protocol::TARGET_PREFIX)).unwrap(),
        );
        ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers,
            body: body.to_string().into(),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "request-123".into(),
        }
    }

    async fn response_with(
        handler: &LogsHandler,
        request: ServiceRequest,
    ) -> (u16, HeaderMap, Value) {
        let response = handler.handle(request).await;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = serde_json::from_slice(&bytes).unwrap();
        (status, headers, body)
    }

    async fn response(request: ServiceRequest) -> (u16, HeaderMap, Value) {
        response_with(&handler(), request).await
    }

    fn assert_error(body: &Value, code: &str) {
        assert_eq!(body["__type"], code, "{body}");
    }

    async fn create(handler: &LogsHandler, name: &str) {
        let (status, _, body) = response_with(
            handler,
            request("CreateLogGroup", json!({ "logGroupName": name })),
        )
        .await;
        assert_eq!(status, 200, "{body}");
    }

    #[tokio::test]
    async fn empty_registration_and_reads_do_not_start_background_workers() {
        let handler = handler();
        assert!(!handler.retention_worker.started());
        assert!(!handler.metric_delivery_worker.started());
        assert!(!handler.subscription_delivery_worker.started());
        assert!(!handler.query_worker.started());
        let response = handler
            .handle(request("DescribeLogGroups", json!({})))
            .await;
        assert!(response.status().is_success());
        assert!(!handler.retention_worker.started());
        assert!(!handler.metric_delivery_worker.started());
        assert!(!handler.subscription_delivery_worker.started());
        assert!(!handler.query_worker.started());
    }

    #[tokio::test]
    async fn rejects_invalid_method_path_and_content_type() {
        let mut invalid_method = request("CreateLogGroup", json!({}));
        invalid_method.method = Method::GET;
        let (status, _, body) = response(invalid_method).await;
        assert_eq!(status, 400);
        assert_error(&body, "UnknownOperationException");

        let mut invalid_path = request("CreateLogGroup", json!({}));
        invalid_path.uri = "/logs".parse().unwrap();
        let (_, _, body) = response(invalid_path).await;
        assert_error(&body, "InvalidParameterException");

        let mut invalid_content_type = request("CreateLogGroup", json!({}));
        invalid_content_type.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let (_, _, body) = response(invalid_content_type).await;
        assert_error(&body, "InvalidParameterException");
    }

    #[tokio::test]
    async fn rejects_invalid_target_and_body_before_dispatch() {
        let mut invalid_target = request("CreateLogGroup", json!({}));
        invalid_target.headers.insert(
            "x-amz-target",
            HeaderValue::from_static("Wrong.CreateLogGroup"),
        );
        let (_, _, body) = response(invalid_target).await;
        assert_error(&body, "UnknownOperationException");

        let mut invalid_json = request("CreateLogGroup", json!({}));
        invalid_json.body = "{".into();
        let (_, _, body) = response(invalid_json).await;
        assert_error(&body, "SerializationException");

        let mut non_object = request("CreateLogGroup", json!({}));
        non_object.body = "[]".into();
        let (_, _, body) = response(non_object).await;
        assert_error(&body, "SerializationException");
    }

    #[tokio::test]
    async fn unknown_and_recognized_operations_fail_closed() {
        let (_, _, body) = response(request("FutureOperation", json!({}))).await;
        assert_error(&body, "UnknownOperationException");

        let (status, headers, body) = response(request("CreateLogStream", json!({}))).await;
        assert_eq!(status, 400);
        assert_error(&body, "InvalidParameterException");
        assert_eq!(headers.get("x-amzn-requestid").unwrap(), "request-123");
        assert_eq!(
            headers.get(http::header::CONTENT_TYPE).unwrap(),
            protocol::CONTENT_TYPE
        );
    }

    #[tokio::test]
    async fn enforces_direct_handler_body_bound() {
        let mut oversized = request("PutLogEvents", json!({}));
        oversized.body = vec![b' '; protocol::MAX_REQUEST_BODY_BYTES + 1].into();
        let (_, _, body) = response(oversized).await;
        assert_error(&body, "InvalidParameterException");
    }

    #[tokio::test]
    async fn create_and_delete_log_group_are_atomic() {
        let handler = handler();
        let create = request("CreateLogGroup", json!({ "logGroupName": "group/a" }));
        let (status, headers, body) = response_with(&handler, create.clone()).await;
        assert_eq!(status, 200);
        assert_eq!(body, json!({}));
        assert_eq!(headers.get("x-amzn-requestid").unwrap(), "request-123");

        let (_, _, body) = response_with(&handler, create).await;
        assert_error(&body, "ResourceAlreadyExistsException");

        let delete = request("DeleteLogGroup", json!({ "logGroupName": "group/a" }));
        let (status, _, body) = response_with(&handler, delete.clone()).await;
        assert_eq!(status, 200);
        assert_eq!(body, json!({}));
        let (_, _, body) = response_with(&handler, delete).await;
        assert_error(&body, "ResourceNotFoundException");
    }

    #[tokio::test]
    async fn unsupported_create_fields_and_names_fail_before_mutation() {
        let handler = handler();
        for body in [
            json!({ "logGroupName": "kms", "kmsKeyId": "alias/key" }),
            json!({ "logGroupName": "protected", "deletionProtectionEnabled": false }),
            json!({ "logGroupName": "class", "logGroupClass": "INFREQUENT_ACCESS" }),
            json!({ "logGroupName": "unknown", "futureField": true }),
            json!({ "logGroupName": "aws/reserved" }),
        ] {
            let name = body["logGroupName"].as_str().unwrap().to_owned();
            let (_, _, error) = response_with(&handler, request("CreateLogGroup", body)).await;
            assert_error(&error, "InvalidParameterException");
            if !name.starts_with("aws/") {
                let (status, _, _) = response_with(
                    &handler,
                    request("CreateLogGroup", json!({ "logGroupName": name })),
                )
                .await;
                assert_eq!(status, 200);
            }
        }
    }

    #[tokio::test]
    async fn create_and_describe_preserve_foreign_kms_key_configuration() {
        let handler = handler();
        let arn = "arn:aws:kms:us-east-1:111111111111:key/external";
        let (status, _, body) = response_with(
            &handler,
            request(
                "CreateLogGroup",
                json!({"logGroupName":"encrypted", "kmsKeyId":arn}),
            ),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let (status, _, body) = response_with(
            &handler,
            request(
                "DescribeLogGroups",
                json!({"logGroupNamePrefix":"encrypted"}),
            ),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["logGroups"][0]["kmsKeyId"], arn);
    }

    #[tokio::test]
    async fn scope_comes_only_from_service_request() {
        let handler = handler();
        let mut first = request("CreateLogGroup", json!({ "logGroupName": "shared" }));
        first.account_id = "account-a".into();
        first.region = "region-a".into();
        assert_eq!(response_with(&handler, first).await.0, 200);

        let mut second = request("CreateLogGroup", json!({ "logGroupName": "shared" }));
        second.account_id = "account-b".into();
        second.region = "region-a".into();
        assert_eq!(response_with(&handler, second.clone()).await.0, 200);
        let (_, _, duplicate) = response_with(&handler, second).await;
        assert_error(&duplicate, "ResourceAlreadyExistsException");
    }

    #[tokio::test]
    async fn describe_orders_filters_and_serializes_current_group_fields() {
        let (handler, _) = handler_at(123_456);
        create(&handler, "z-last").await;
        create(&handler, "a-first").await;
        create(&handler, "other").await;
        let (status, _, body) = response_with(
            &handler,
            request(
                "PutRetentionPolicy",
                json!({ "logGroupName": "a-first", "retentionInDays": 30 }),
            ),
        )
        .await;
        assert_eq!(status, 200, "{body}");

        let (status, headers, body) = response_with(
            &handler,
            request("DescribeLogGroups", json!({ "logGroupNamePrefix": "a" })),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(headers.get("x-amzn-requestid").unwrap(), "request-123");
        assert_eq!(body["logGroups"].as_array().unwrap().len(), 1);
        let group = &body["logGroups"][0];
        assert_eq!(group["logGroupName"], "a-first");
        assert_eq!(group["creationTime"], 123_456);
        assert_eq!(group["retentionInDays"], 30);
        assert_eq!(group["logGroupClass"], "STANDARD");
        assert_eq!(group["metricFilterCount"], 0);
        assert_eq!(group["storedBytes"], 0);
        assert_eq!(
            group["logGroupArn"],
            "arn:aws:logs:us-east-1:000000000000:log-group:a-first"
        );
        assert_eq!(
            group["arn"],
            "arn:aws:logs:us-east-1:000000000000:log-group:a-first:*"
        );
        assert!(body.get("nextToken").is_none());

        let (_, _, all) = response_with(&handler, request("DescribeLogGroups", json!({}))).await;
        let names: Vec<_> = all["logGroups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|group| group["logGroupName"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["a-first", "other", "z-last"]);
    }

    #[tokio::test]
    async fn describe_tokens_are_stable_bound_and_tamper_evident() {
        let handler = handler();
        for name in ["alpha", "beta", "gamma"] {
            create(&handler, name).await;
        }
        let (_, _, first) = response_with(
            &handler,
            request("DescribeLogGroups", json!({ "limit": 1 })),
        )
        .await;
        assert_eq!(first["logGroups"][0]["logGroupName"], "alpha");
        let token = first["nextToken"].as_str().unwrap().to_owned();

        create(&handler, "aardvark").await;

        let mut wrong_scope = request(
            "DescribeLogGroups",
            json!({ "limit": 1, "nextToken": token }),
        );
        wrong_scope.account_id = "other-account".into();
        let (_, _, error) = response_with(&handler, wrong_scope).await;
        assert_error(&error, "InvalidParameterException");

        let (_, _, second) = response_with(
            &handler,
            request(
                "DescribeLogGroups",
                json!({ "limit": 1, "nextToken": first["nextToken"] }),
            ),
        )
        .await;
        assert_eq!(second["logGroups"][0]["logGroupName"], "beta");

        let (_, _, mismatch) = response_with(
            &handler,
            request(
                "DescribeLogGroups",
                json!({ "limit": 2, "nextToken": second["nextToken"] }),
            ),
        )
        .await;
        assert_error(&mismatch, "InvalidParameterException");

        let mut tampered = second["nextToken"].as_str().unwrap().to_owned();
        tampered.push('x');
        let (_, _, error) = response_with(
            &handler,
            request(
                "DescribeLogGroups",
                json!({ "limit": 1, "nextToken": tampered }),
            ),
        )
        .await;
        assert_error(&error, "InvalidParameterException");

        let (_, _, third) = response_with(
            &handler,
            request(
                "DescribeLogGroups",
                json!({ "limit": 1, "nextToken": second["nextToken"] }),
            ),
        )
        .await;
        assert_eq!(third["logGroups"][0]["logGroupName"], "gamma");
        assert!(third.get("nextToken").is_none());
    }

    #[tokio::test]
    async fn describe_token_expires_at_24_hours() {
        let (handler, clock) = handler_at(10_000);
        create(&handler, "a").await;
        create(&handler, "b").await;
        let (_, _, first) = response_with(
            &handler,
            request("DescribeLogGroups", json!({ "limit": 1 })),
        )
        .await;
        clock.set(10_000 + 24 * 60 * 60 * 1_000);
        let (_, _, body) = response_with(
            &handler,
            request(
                "DescribeLogGroups",
                json!({ "limit": 1, "nextToken": first["nextToken"] }),
            ),
        )
        .await;
        assert_error(&body, "InvalidParameterException");
    }

    #[tokio::test]
    async fn retention_policy_validates_updates_and_restores_indefinite_retention() {
        let handler = handler();
        create(&handler, "retained").await;

        for days in [0, 2, 3654] {
            let (_, _, body) = response_with(
                &handler,
                request(
                    "PutRetentionPolicy",
                    json!({ "logGroupName": "retained", "retentionInDays": days }),
                ),
            )
            .await;
            assert_error(&body, "InvalidParameterException");
        }

        let (status, _, body) = response_with(
            &handler,
            request(
                "PutRetentionPolicy",
                json!({ "logGroupName": "retained", "retentionInDays": 3653 }),
            ),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let (_, _, described) =
            response_with(&handler, request("DescribeLogGroups", json!({}))).await;
        assert_eq!(described["logGroups"][0]["retentionInDays"], 3653);

        let (status, _, body) = response_with(
            &handler,
            request(
                "DeleteRetentionPolicy",
                json!({ "logGroupName": "retained" }),
            ),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let (_, _, described) =
            response_with(&handler, request("DescribeLogGroups", json!({}))).await;
        assert!(described["logGroups"][0].get("retentionInDays").is_none());

        for operation in ["PutRetentionPolicy", "DeleteRetentionPolicy"] {
            let body = if operation == "PutRetentionPolicy" {
                json!({ "logGroupName": "missing", "retentionInDays": 30 })
            } else {
                json!({ "logGroupName": "missing" })
            };
            let (_, _, error) = response_with(&handler, request(operation, body)).await;
            assert_error(&error, "ResourceNotFoundException");
        }
    }

    #[tokio::test]
    async fn describe_rejects_unsupported_filters_and_invalid_limits() {
        let handler = handler();
        for body in [
            json!({ "limit": 0 }),
            json!({ "limit": 51 }),
            json!({ "includeLinkedAccounts": false }),
            json!({ "logGroupClass": "STANDARD" }),
            json!({ "logGroupNamePattern": "group" }),
            json!({ "futureField": true }),
        ] {
            let (_, _, error) = response_with(&handler, request("DescribeLogGroups", body)).await;
            assert_error(&error, "InvalidParameterException");
        }
    }

    #[tokio::test]
    async fn describe_tokens_remain_reusable_after_the_final_page() {
        let handler = handler();
        create(&handler, "a").await;
        create(&handler, "b").await;
        let (_, _, first) = response_with(
            &handler,
            request("DescribeLogGroups", json!({ "limit": 1 })),
        )
        .await;
        let token = first["nextToken"].clone();

        for _ in 0..2 {
            let (status, _, final_page) = response_with(
                &handler,
                request(
                    "DescribeLogGroups",
                    json!({ "limit": 1, "nextToken": token }),
                ),
            )
            .await;
            assert_eq!(status, 200, "{final_page}");
            assert_eq!(final_page["logGroups"][0]["logGroupName"], "b");
            assert!(final_page.get("nextToken").is_none());
        }
    }

    #[tokio::test]
    async fn pagination_capacity_never_revokes_an_active_token() {
        let handler = handler();
        create(&handler, "a").await;
        create(&handler, "b").await;
        let mut first_token = None;
        for index in 0..1_024 {
            let (status, _, page) = response_with(
                &handler,
                request("DescribeLogGroups", json!({ "limit": 1 })),
            )
            .await;
            assert_eq!(status, 200, "snapshot {index}: {page}");
            first_token.get_or_insert_with(|| page["nextToken"].clone());
        }

        let (status, _, capacity_error) = response_with(
            &handler,
            request("DescribeLogGroups", json!({ "limit": 1 })),
        )
        .await;
        assert_eq!(status, 500);
        assert_error(&capacity_error, "ServiceUnavailableException");

        let (status, _, page) = response_with(
            &handler,
            request(
                "DescribeLogGroups",
                json!({ "limit": 1, "nextToken": first_token.unwrap() }),
            ),
        )
        .await;
        assert_eq!(status, 200, "{page}");
        assert_eq!(page["logGroups"][0]["logGroupName"], "b");
    }
}
