use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};
use tracing::{error, warn};

use http::Method;
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use uuid::Uuid;

use locallycloud_core::integration::correlation::CorrelationContext;
use locallycloud_core::integration::identity::CallerIdentity;
use locallycloud_core::integration::logs::{
    LogScope, ProducerContext, ProducerGroupSpec, SinkError,
};
use locallycloud_core::registry::{ServiceName, ServiceRegistry};

use crate::arn::EbArn;
use crate::delivery::{self, DeliveryRequest};
use crate::error::EventsError;
use crate::http_client::{form_encode, HttpClient, HttpError, HttpRequest};
use crate::model::{
    ApiDestination, Archive, ArchivedEvent, Connection, EventBus, Replay, RetryPolicy, Rule,
    Target, SECONDS_PER_DAY,
};
use crate::pattern;
use crate::schedule::{self, Clock};
use crate::schemas;
use crate::store::{EbStore, PendingFanout};
use crate::transform::{self, Context, InputMode};

// https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-api-destinations.html
const API_DESTINATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Clone, Copy, Default)]
pub(crate) enum ProducerScope {
    #[default]
    Untrusted,
    S3,
    Lambda,
}

#[derive(Default)]
pub(crate) struct RequestAuthorization {
    pub endpoint: Option<crate::global_endpoints::Endpoint>,
    pub producer: ProducerScope,
    pub entry_results: Option<Vec<Result<(), EventsError>>>,
    pub forwarded_event: Option<Value>,
}

impl ProducerScope {
    pub(crate) fn service(self) -> &'static str {
        match self {
            Self::Untrusted => "",
            Self::S3 => "s3",
            Self::Lambda => "lambda",
        }
    }

    pub(crate) fn source(self) -> &'static str {
        match self {
            Self::Untrusted => "",
            Self::S3 => "aws.s3",
            Self::Lambda => "aws.lambda",
        }
    }
}

pub(crate) fn event_entries(body: &Value) -> Result<&[Value], EventsError> {
    let entries = body
        .get("Entries")
        .and_then(Value::as_array)
        .ok_or_else(|| EventsError::Validation("Entries is required".into()))?;
    if !(1..=10).contains(&entries.len()) {
        return Err(EventsError::Validation(
            "Entries must contain between 1 and 10 events".into(),
        ));
    }
    Ok(entries)
}

#[derive(Clone)]
pub struct RequestContext<'a> {
    pub account: &'a str,
    pub region: &'a str,
    pub request_id: &'a str,
}

pub struct EventsService {
    pub store: Arc<EbStore>,
    registry: Weak<ServiceRegistry>,
    clock: Arc<dyn Clock>,
    http: Arc<dyn HttpClient>,
    workers: Arc<Mutex<HashMap<String, JoinHandle<()>>>>,
    active_fanouts: Arc<Mutex<HashSet<String>>>,
    control_plane_gate: tokio::sync::RwLock<()>,
}

struct ActiveFanout {
    id: String,
    active: Arc<Mutex<HashSet<String>>>,
}

impl Drop for ActiveFanout {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.lock() {
            active.remove(&self.id);
        }
    }
}

impl EventsService {
    pub fn new(
        store: Arc<EbStore>,
        registry: Weak<ServiceRegistry>,
        clock: Arc<dyn Clock>,
        http: Arc<dyn HttpClient>,
    ) -> Self {
        Self {
            store,
            registry,
            clock,
            http,
            workers: Arc::new(Mutex::new(HashMap::new())),
            active_fanouts: Arc::new(Mutex::new(HashSet::new())),
            control_plane_gate: tokio::sync::RwLock::new(()),
        }
    }

    pub async fn dispatch(
        &self,
        operation: &str,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        self.dispatch_with_producer(operation, ctx, body, RequestAuthorization::default())
            .await
    }

    pub(crate) async fn dispatch_with_producer(
        &self,
        operation: &str,
        ctx: &RequestContext<'_>,
        body: &Value,
        authorization: RequestAuthorization,
    ) -> Result<Value, EventsError> {
        if let Some(endpoint_operation) = crate::global_endpoints::Operation::parse(operation) {
            let _admission = self.control_plane_gate.write().await;
            return crate::global_endpoints::control(
                &self.store,
                &self.registry,
                endpoint_operation,
                ctx,
                body,
            )
            .await;
        }
        let mutation = durable_bus_mutation(operation);
        let _write = if mutation {
            Some(self.control_plane_gate.write().await)
        } else {
            None
        };
        let _read = if !mutation {
            Some(self.control_plane_gate.read().await)
        } else {
            None
        };
        self.reap_finished_workers();
        if !self.store.healthy() {
            return Err(EventsError::Internal(
                "durable EventBridge state is unavailable".into(),
            ));
        }
        if operation == "DeleteEventBus"
            && !self
                .store
                .endpoints
                .managed_rules(ctx.account, ctx.region, required(body, "Name")?)?
                .is_empty()
        {
            return Err(EventsError::ConcurrentModification(
                "Delete the endpoint's managed replication rules before deleting its event bus"
                    .into(),
            ));
        }
        if matches!(
            operation,
            "PutRule"
                | "DeleteRule"
                | "EnableRule"
                | "DisableRule"
                | "PutTargets"
                | "RemoveTargets"
        ) {
            let name = required(
                body,
                if matches!(operation, "PutTargets" | "RemoveTargets") {
                    "Rule"
                } else {
                    "Name"
                },
            )?;
            if self
                .store
                .endpoints
                .managed_rule(ctx.account, ctx.region, &bus_name(body), name)?
                .is_some()
            {
                if body.get("Force").is_some_and(|force| force == true) {
                    return Err(EventsError::NotImplemented("Force changes to endpoint-managed rules are unsupported; update or delete the endpoint".into()));
                }
                return Err(EventsError::ManagedRule(
                    "This rule is managed by an EventBridge global endpoint".into(),
                ));
            }
        }
        let snapshot = if mutation {
            Some(self.store.bus_snapshot(ctx.account, ctx.region).await)
        } else {
            None
        };
        let result = match operation {
            "CreateEventBus" => self.create_event_bus(ctx, body).await,
            "DeleteEventBus" => self.delete_event_bus(ctx, body).await,
            "DescribeEventBus" => self.describe_event_bus(ctx, body).await,
            "UpdateEventBus" => self.update_event_bus(ctx, body).await,
            "ListEventBuses" => self.list_event_buses(ctx, body).await,
            "PutPermission" => self.put_permission(ctx, body).await,
            "RemovePermission" => self.remove_permission(ctx, body).await,
            "PutRule" => self.put_rule(ctx, body).await,
            "DeleteRule" => self.delete_rule(ctx, body).await,
            "DescribeRule" => self.describe_rule(ctx, body).await,
            "ListRules" => self.list_rules(ctx, body).await,
            "ListRuleNamesByTarget" => self.list_rule_names_by_target(ctx, body).await,
            "EnableRule" => self.set_rule_state(ctx, body, "ENABLED").await,
            "DisableRule" => self.set_rule_state(ctx, body, "DISABLED").await,
            "PutTargets" => self.put_targets(ctx, body).await,
            "RemoveTargets" => self.remove_targets(ctx, body).await,
            "ListTargetsByRule" => self.list_targets(ctx, body).await,
            "PutEvents" => self.put_events(ctx, body, false, authorization).await,
            "PutPartnerEvents" => self.put_events(ctx, body, true, authorization).await,
            "TestEventPattern" => test_event_pattern(body),
            "TagResource" => self.tag_resource(ctx, body).await,
            "UntagResource" => self.untag_resource(ctx, body).await,
            "ListTagsForResource" => self.list_tags(ctx, body).await,
            "CreateArchive" => self.create_archive(ctx, body).await,
            "DescribeArchive" => self.describe_archive(ctx, body).await,
            "UpdateArchive" => self.update_archive(ctx, body).await,
            "DeleteArchive" => self.delete_archive(ctx, body).await,
            "ListArchives" => self.list_archives(ctx, body).await,
            "StartReplay" => self.start_replay(ctx, body).await,
            "DescribeReplay" => self.describe_replay(ctx, body).await,
            "CancelReplay" => self.cancel_replay(ctx, body).await,
            "ListReplays" => self.list_replays(ctx, body).await,
            "CreateConnection" => self.create_connection(ctx, body).await,
            "UpdateConnection" => self.update_connection(ctx, body).await,
            "ListConnections" => self.list_connections(ctx, body).await,
            "DescribeConnection" => self.describe_connection(ctx, body).await,
            "DeleteConnection" => self.delete_connection(ctx, body).await,
            "CreateApiDestination" => self.create_api_destination(ctx, body).await,
            "UpdateApiDestination" => self.update_api_destination(ctx, body).await,
            "ListApiDestinations" => self.list_api_destinations(ctx, body).await,
            "DescribeApiDestination" => self.describe_api_destination(ctx, body).await,
            "DeleteApiDestination" => self.delete_api_destination(ctx, body).await,
            other => Err(EventsError::UnknownOperation(format!(
                "unsupported operation {other}"
            ))),
        }?;
        if let Some(snapshot) = snapshot {
            if let Err(error) = self
                .store
                .persist_buses_at(ctx.account, ctx.region, self.clock.now())
                .await
            {
                tracing::warn!(operation, %error, "EventBridge commit failed; mutation rolled back");
                self.store
                    .restore_bus_snapshot(ctx.account, ctx.region, snapshot)
                    .await;
                return Err(EventsError::Internal(
                    "EventBridge state could not be saved; retry the request".into(),
                ));
            }
        }
        self.reconcile_worker(operation, ctx, body).await;
        self.reap_finished_workers();
        Ok(result)
    }
}

fn durable_bus_mutation(operation: &str) -> bool {
    matches!(
        operation,
        "CreateEventBus"
            | "DeleteEventBus"
            | "UpdateEventBus"
            | "PutPermission"
            | "RemovePermission"
            | "PutRule"
            | "DeleteRule"
            | "EnableRule"
            | "DisableRule"
            | "PutTargets"
            | "RemoveTargets"
            | "TagResource"
            | "UntagResource"
            | "CreateConnection"
            | "UpdateConnection"
            | "DeleteConnection"
            | "CreateApiDestination"
            | "UpdateApiDestination"
            | "DeleteApiDestination"
            | "CreateArchive"
            | "UpdateArchive"
            | "DeleteArchive"
            | "StartReplay"
            | "CancelReplay"
    )
}

impl Drop for EventsService {
    fn drop(&mut self) {
        if let Ok(mut workers) = self.workers.lock() {
            for (_, worker) in workers.drain() {
                worker.abort();
            }
        }
    }
}

fn required<'a>(body: &'a Value, key: &str) -> Result<&'a str, EventsError> {
    body.get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| EventsError::Validation(format!("{key} is required")))
}

fn optional(body: &Value, key: &str) -> Option<String> {
    body.get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

fn event_bus_name_or_arn(value: &str) -> &str {
    value
        .split_once(":event-bus/")
        .map(|(_, name)| name)
        .unwrap_or(value)
}

fn bus_name(body: &Value) -> String {
    optional(body, "EventBusName")
        .map(|value| event_bus_name_or_arn(&value).to_string())
        .unwrap_or_else(|| "default".into())
}

fn tags(body: &Value) -> BTreeMap<String, String> {
    body.get("Tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|tag| {
            Some((
                tag.get("Key")?.as_str()?.to_string(),
                tag.get("Value")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

fn retention_days(body: &Value) -> Result<Option<i64>, EventsError> {
    let Some(value) = body.get("RetentionDays") else {
        return Ok(None);
    };
    let days = value
        .as_i64()
        .ok_or_else(|| EventsError::Validation("RetentionDays must be an integer".into()))?;
    if days < 0 {
        return Err(EventsError::Validation(
            "RetentionDays must be greater than or equal to 0".into(),
        ));
    }
    Ok(Some(days))
}

fn prune_archive(archive: &mut Archive, now: OffsetDateTime) {
    if archive.retention_days == 0 {
        return;
    }
    let retention = time::Duration::seconds(archive.retention_days.saturating_mul(SECONDS_PER_DAY));
    let Some(cutoff) = now.checked_sub(retention) else {
        return;
    };
    archive.events.retain(|event| event.time >= cutoff);
}

fn paginated_response(
    body: &Value,
    result_key: &str,
    values: Vec<Value>,
    limit_key: &str,
) -> Result<Value, EventsError> {
    let start = match body.get("NextToken") {
        None => 0,
        Some(Value::String(token)) if !token.is_empty() => token
            .parse::<usize>()
            .map_err(|_| EventsError::Validation("NextToken is invalid".into()))?,
        _ => return Err(EventsError::Validation("NextToken is invalid".into())),
    };
    let limit = match body.get(limit_key) {
        None => 100,
        Some(value) => {
            let value = value
                .as_u64()
                .filter(|value| (1..=100).contains(value))
                .ok_or_else(|| {
                    EventsError::Validation(format!("{limit_key} must be between 1 and 100"))
                })?;
            value as usize
        }
    };
    let total = values.len();
    if start > total {
        return Err(EventsError::Validation("NextToken is invalid".into()));
    }
    let end = start.saturating_add(limit).min(total);
    let page = values.into_iter().skip(start).take(end - start).collect();
    let mut response = serde_json::Map::new();
    response.insert(result_key.into(), Value::Array(page));
    if end < total {
        response.insert("NextToken".into(), Value::String(end.to_string()));
    }
    Ok(Value::Object(response))
}
impl EventsService {
    async fn create_event_bus(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let requested = required(body, "Name")?;
        let name = requested.to_string();
        let source = optional(body, "EventSourceName");
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        if state.buses.contains_key(&name) {
            return Err(EventsError::ResourceAlreadyExists(format!(
                "Event bus {name} already exists"
            )));
        }
        let arn = EbArn::EventBus {
            region: ctx.region.into(),
            account: ctx.account.into(),
            name: name.clone(),
        }
        .to_string();
        state.buses.insert(
            name.clone(),
            EventBus {
                name,
                arn: arn.clone(),
                description: optional(body, "Description"),
                event_source_name: source,
                policy: None,
                kms_key_identifier: optional(body, "KmsKeyIdentifier"),
                dead_letter_config: body.get("DeadLetterConfig").cloned(),
                log_config: body.get("LogConfig").cloned(),
                rules: BTreeMap::new(),
                tags: tags(body),
            },
        );
        Ok(json!({"EventBusArn": arn}))
    }

    async fn delete_event_bus(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = event_bus_name_or_arn(required(body, "Name")?);
        if name == "default" {
            return Err(EventsError::Validation(
                "the default event bus cannot be deleted".into(),
            ));
        }
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let bus = state.buses.get(name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Event bus {name} does not exist"))
        })?;
        let arn = bus.arn.clone();
        if state
            .archives
            .values()
            .any(|archive| archive.source_arn == arn)
            || state.replays.values().any(|replay| {
                replay.state == "RUNNING"
                    && replay.destination.get("Arn").and_then(Value::as_str) == Some(arn.as_str())
            })
        {
            return Err(EventsError::ConcurrentModification(
                "delete dependent archives and finish replays before deleting the event bus".into(),
            ));
        }
        state.buses.remove(name);
        drop(state);
        self.abort_prefix(&format!("{}:{}:{name}:", ctx.account, ctx.region));
        Ok(json!({}))
    }

    async fn describe_event_bus(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = optional(body, "Name").unwrap_or_else(|| "default".into());
        let name = event_bus_name_or_arn(&name);
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let bus = state.buses.get(name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Event bus {name} does not exist"))
        })?;
        let mut out = json!({"Name": bus.name, "Arn": bus.arn});
        insert_opt(
            &mut out,
            "Description",
            bus.description.clone().map(Value::String),
        );
        insert_opt(
            &mut out,
            "Policy",
            bus.policy.as_ref().map(Value::to_string).map(Value::String),
        );
        insert_opt(
            &mut out,
            "KmsKeyIdentifier",
            bus.kms_key_identifier.clone().map(Value::String),
        );
        insert_opt(&mut out, "DeadLetterConfig", bus.dead_letter_config.clone());
        insert_opt(&mut out, "LogConfig", bus.log_config.clone());
        Ok(out)
    }

    async fn update_event_bus(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = optional(body, "Name").unwrap_or_else(|| "default".into());
        let name = event_bus_name_or_arn(&name);
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let bus = state.buses.get_mut(name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Event bus {name} does not exist"))
        })?;
        if body.get("Description").is_some() {
            bus.description = optional(body, "Description");
        }
        if body.get("KmsKeyIdentifier").is_some() {
            bus.kms_key_identifier = optional(body, "KmsKeyIdentifier");
        }
        if body.get("DeadLetterConfig").is_some() {
            bus.dead_letter_config = body
                .get("DeadLetterConfig")
                .filter(|value| !value.is_null())
                .cloned();
        }
        if body.get("LogConfig").is_some() {
            bus.log_config = body
                .get("LogConfig")
                .filter(|value| !value.is_null())
                .cloned();
        }
        Ok(json!({"Arn": bus.arn, "Name": bus.name}))
    }

    async fn list_event_buses(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let prefix = optional(body, "NamePrefix").unwrap_or_default();
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let buses: Vec<_> = state
            .buses
            .values()
            .filter(|bus| bus.name.starts_with(&prefix))
            .map(|bus| json!({"Name":bus.name,"Arn":bus.arn,"Description":bus.description}))
            .collect();
        paginated_response(body, "EventBuses", buses, "Limit")
    }

    async fn put_permission(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = bus_name(body);
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let bus = state.buses.get_mut(&name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Event bus {name} does not exist"))
        })?;
        let policy = if let Some(raw) = optional(body, "Policy") {
            if ["StatementId", "Action", "Principal", "Condition"]
                .iter()
                .any(|field| body.get(field).is_some())
            {
                return Err(EventsError::Validation(
                    "Policy cannot be combined with StatementId, Action, Principal or Condition"
                        .into(),
                ));
            }
            let policy: Value = serde_json::from_str(&raw)
                .map_err(|_| EventsError::Validation("Policy must be valid JSON".into()))?;
            if policy.get("Statement").is_none() && policy.get("Sid").is_some() {
                upsert_bus_policy_statement(bus.policy.as_ref(), policy)?
            } else {
                policy
            }
        } else {
            if body.get("Condition").is_some() {
                return Err(EventsError::Validation(
                    "PutPermission.Condition is not supported; use a supported policy condition"
                        .into(),
                ));
            }
            let sid = required(body, "StatementId")?;
            let action = required(body, "Action")?;
            let principal = required(body, "Principal")?;
            upsert_bus_policy_statement(
                bus.policy.as_ref(),
                json!({"Sid":sid,"Effect":"Allow","Principal":{"AWS":principal},"Action":action,"Resource":bus.arn}),
            )?
        };
        let document = policy.to_string();
        if document.len() > 10 * 1024 {
            return Err(EventsError::LimitExceeded(
                "Event bus policy exceeds 10 KB".into(),
            ));
        }
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .ok_or_else(|| {
                EventsError::Validation("Resource policy validation is unavailable".into())
            })?;
        evaluator
            .validate_resource_policy(&document)
            .map_err(|error| EventsError::Validation(error.to_string()))?;
        bus.policy = Some(policy);
        Ok(json!({}))
    }

    async fn remove_permission(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = bus_name(body);
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let bus = state.buses.get_mut(&name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Event bus {name} does not exist"))
        })?;
        if body
            .get("RemoveAllPermissions")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            bus.policy = None;
            return Ok(json!({}));
        }
        let sid = required(body, "StatementId")?;
        let statements = bus
            .policy
            .as_mut()
            .and_then(|p| p.get_mut("Statement"))
            .and_then(Value::as_array_mut)
            .ok_or_else(|| {
                EventsError::ResourceNotFound(format!("Statement {sid} does not exist"))
            })?;
        let before = statements.len();
        statements.retain(|statement| statement.get("Sid").and_then(Value::as_str) != Some(sid));
        if statements.len() == before {
            return Err(EventsError::ResourceNotFound(format!(
                "Statement {sid} does not exist"
            )));
        }
        if statements.is_empty() {
            bus.policy = None;
        }
        Ok(json!({}))
    }
}

fn upsert_bus_policy_statement(
    current: Option<&Value>,
    statement: Value,
) -> Result<Value, EventsError> {
    let sid = required(&statement, "Sid")?;
    let mut policy = current
        .cloned()
        .unwrap_or_else(|| json!({"Version":"2012-10-17","Statement":[]}));
    let statements = policy
        .get_mut("Statement")
        .ok_or_else(|| EventsError::Validation("stored policy is invalid".into()))?;
    if statements.is_object() {
        *statements = Value::Array(vec![statements.clone()]);
    }
    let statements = statements
        .as_array_mut()
        .ok_or_else(|| EventsError::Validation("stored policy is invalid".into()))?;
    statements.retain(|existing| existing.get("Sid").and_then(Value::as_str) != Some(sid));
    statements.push(statement);
    Ok(policy)
}

fn insert_opt(out: &mut Value, key: &str, value: Option<Value>) {
    if let (Some(map), Some(value)) = (out.as_object_mut(), value) {
        map.insert(key.into(), value);
    }
}
impl EventsService {
    async fn put_rule(&self, ctx: &RequestContext<'_>, body: &Value) -> Result<Value, EventsError> {
        let name = required(body, "Name")?.to_string();
        let bus_name = bus_name(body);
        let event_pattern = optional(body, "EventPattern")
            .map(|raw| {
                let parsed: Value = serde_json::from_str(&raw).map_err(|_| {
                    EventsError::InvalidEventPattern("EventPattern is not valid JSON".into())
                })?;
                pattern::compile(&parsed)
            })
            .transpose()?;
        let expression = optional(body, "ScheduleExpression");
        if event_pattern.is_none() && expression.is_none() {
            return Err(EventsError::Validation(
                "EventPattern or ScheduleExpression is required".into(),
            ));
        }
        if expression.is_some() && bus_name != "default" {
            return Err(EventsError::Validation(
                "scheduled rules are supported only on the default event bus".into(),
            ));
        }
        if let Some(expression) = &expression {
            schedule::parse(expression, false).map_err(EventsError::Validation)?;
        }
        let state_name = optional(body, "State").unwrap_or_else(|| "ENABLED".into());
        if !matches!(
            state_name.as_str(),
            "ENABLED" | "DISABLED" | "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
        ) {
            return Err(EventsError::Validation("invalid rule State".into()));
        }
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let bus = state.buses.get_mut(&bus_name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Event bus {bus_name} does not exist"))
        })?;
        let arn = EbArn::Rule {
            region: ctx.region.into(),
            account: ctx.account.into(),
            bus: bus_name,
            name: name.clone(),
        }
        .to_string();
        let existing = bus.rules.get(&name);
        let targets = existing
            .map(|rule| rule.targets.clone())
            .unwrap_or_default();
        let existing_tags = existing.map(|rule| rule.tags.clone()).unwrap_or_default();
        let generation = existing
            .map(|rule| rule.generation + 1)
            .unwrap_or_else(|| Uuid::new_v4().as_u128() as u64);
        bus.rules.insert(
            name.clone(),
            Rule {
                name,
                arn: arn.clone(),
                state: state_name,
                event_pattern,
                schedule_expression: expression,
                description: optional(body, "Description"),
                role_arn: optional(body, "RoleArn"),
                targets,
                tags: if existing_tags.is_empty() {
                    tags(body)
                } else {
                    existing_tags
                },
                generation,
            },
        );
        Ok(json!({"RuleArn": arn}))
    }

    async fn describe_rule(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Name")?;
        let bus_name = bus_name(body);
        if let Some(rule) =
            self.store
                .endpoints
                .managed_rule(ctx.account, ctx.region, &bus_name, name)?
        {
            let mut output = rule_json(&rule, Some(&bus_name));
            output["ManagedBy"] = json!("events.amazonaws.com");
            return Ok(output);
        }
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let rule = state
            .buses
            .get(&bus_name)
            .and_then(|bus| bus.rules.get(name))
            .ok_or_else(|| EventsError::ResourceNotFound(format!("Rule {name} does not exist")))?;
        Ok(rule_json(rule, Some(&bus_name)))
    }

    async fn list_rules(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let bus_name = bus_name(body);
        let prefix = optional(body, "NamePrefix").unwrap_or_default();
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let bus = state.buses.get(&bus_name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Event bus {bus_name} does not exist"))
        })?;
        let mut rules: BTreeMap<String, Value> = bus
            .rules
            .values()
            .filter(|rule| rule.name.starts_with(&prefix))
            .map(|rule| (rule.name.clone(), rule_json(rule, None)))
            .collect();
        for rule in self
            .store
            .endpoints
            .managed_rules(ctx.account, ctx.region, &bus_name)?
        {
            if rule.name.starts_with(&prefix) {
                let mut value = rule_json(&rule, None);
                value["ManagedBy"] = json!("events.amazonaws.com");
                rules.insert(rule.name, value);
            }
        }
        let rules = rules.into_values().collect();
        paginated_response(body, "Rules", rules, "Limit")
    }

    async fn list_rule_names_by_target(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let arn = required(body, "TargetArn")?;
        let selector = body
            .get("EventBusName")
            .map(|value| {
                value.as_str().ok_or_else(|| {
                    EventsError::Validation("EventBusName must identify an event bus".into())
                })
            })
            .transpose()?
            .unwrap_or("default");
        let bus = EbArn::event_bus(selector, ctx.account, ctx.region)?;
        let EbArn::EventBus {
            account,
            region,
            name,
        } = bus
        else {
            return Err(EventsError::Internal("Expected an event bus".into()));
        };
        let not_found =
            || EventsError::ResourceNotFound(format!("Event bus {name} does not exist"));
        if account != ctx.account || region != ctx.region {
            return Err(not_found());
        }
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let bus = state.buses.get(&name).ok_or_else(not_found)?;
        let managed = self
            .store
            .endpoints
            .managed_rules(ctx.account, ctx.region, &name)?;
        let mut names: Vec<_> = bus
            .rules
            .values()
            .chain(&managed)
            .filter(|rule| rule.targets.iter().any(|target| target.arn == arn))
            .map(|rule| Value::String(rule.name.clone()))
            .collect();
        names.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
        paginated_response(body, "RuleNames", names, "Limit")
    }

    async fn set_rule_state(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
        new_state: &str,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Name")?;
        let bus_name = bus_name(body);
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let rule = state
            .buses
            .get_mut(&bus_name)
            .and_then(|bus| bus.rules.get_mut(name))
            .ok_or_else(|| EventsError::ResourceNotFound(format!("Rule {name} does not exist")))?;
        rule.state = new_state.into();
        rule.generation += 1;
        Ok(json!({}))
    }

    async fn delete_rule(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Name")?;
        let bus_name = bus_name(body);
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let bus = state.buses.get_mut(&bus_name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Event bus {bus_name} does not exist"))
        })?;
        let Some(rule) = bus.rules.get(name) else {
            return Ok(json!({}));
        };
        if !rule.targets.is_empty() {
            return Err(EventsError::Validation(
                "Rule can't be deleted since it has targets".into(),
            ));
        }
        bus.rules.remove(name);
        Ok(json!({}))
    }

    async fn put_targets(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Rule")?;
        let entries = body
            .get("Targets")
            .and_then(Value::as_array)
            .ok_or_else(|| EventsError::Validation("Targets is required".into()))?;
        let parsed: Result<Vec<_>, _> = entries.iter().map(parse_target).collect();
        let mut parsed = parsed?;
        if parsed.iter().any(|target| {
            target
                .dead_letter_arn
                .as_deref()
                .is_some_and(|arn| !delivery::valid_rule_dead_letter_arn(arn, ctx.region))
        }) {
            return Err(EventsError::Validation(
                "DeadLetterConfig.Arn must identify a standard SQS queue in the rule's Region"
                    .into(),
            ));
        }
        let bus_name = bus_name(body);
        let scope = self
            .store
            .scope_if_present(ctx.account, ctx.region)
            .ok_or_else(|| EventsError::ResourceNotFound(format!("Rule {name} does not exist")))?;
        {
            let state = scope.read().await;
            let rule = state
                .buses
                .get(&bus_name)
                .and_then(|bus| bus.rules.get(name))
                .ok_or_else(|| {
                    EventsError::ResourceNotFound(format!("Rule {name} does not exist"))
                })?;
            for target in &mut parsed {
                if matches!(EbArn::parse(&target.arn), Ok(EbArn::EventBus { .. }))
                    && target.role_arn.is_none()
                {
                    target.role_arn = rule
                        .targets
                        .iter()
                        .find(|old| old.id == target.id && old.arn == target.arn)
                        .and_then(|old| old.role_arn.clone())
                        .or_else(|| rule.role_arn.clone());
                }
            }
        }
        for target in &parsed {
            if let Ok(EbArn::EventBus {
                account, region, ..
            }) = EbArn::parse(&target.arn)
            {
                if region != ctx.region {
                    return Err(EventsError::NotImplemented(
                        "Cross-region event bus targets are not implemented".into(),
                    ));
                }
                if account != ctx.account
                    && (target.input.is_some()
                        || target.input_path.is_some()
                        || target.input_transformer.is_some())
                {
                    return Err(EventsError::Validation("Input, InputPath and InputTransformer are not supported for cross-account event bus targets".into()));
                }
                if account == ctx.account
                    && (target.input.is_some()
                        || target.input_path.is_some()
                        || target.input_transformer.is_some())
                {
                    return Err(EventsError::NotImplemented("Input, InputPath and InputTransformer for same-account event bus targets are not implemented".into()));
                }
                if account != ctx.account && target.role_arn.is_none() {
                    return Err(EventsError::Validation(
                        "RoleArn is required for cross-account event bus targets".into(),
                    ));
                }
            }
        }

        let registry = self.registry.upgrade();
        let mut accepted = Vec::with_capacity(parsed.len());
        let mut failed = Vec::new();
        for target in parsed {
            if target.arn.split(':').nth(2) == Some("logs") {
                let Some(group_name) =
                    delivery::log_group_name(&target.arn, ctx.region, ctx.account)
                else {
                    failed.push(json!({
                        "TargetId": target.id,
                        "ErrorCode": "ValidationException",
                        "ErrorMessage": "CloudWatch Logs target ARN must identify a same-scope log group"
                    }));
                    continue;
                };
                let identity = target.role_arn.as_ref().map_or(
                    CallerIdentity::ServicePrincipal {
                        service: "events".into(),
                    },
                    |role| CallerIdentity::AssumedRole {
                        role_arn: role.clone(),
                        session_name: "eventbridge".into(),
                    },
                );
                let context = ProducerContext {
                    source_arn: None,
                    source_service: "events".into(),
                    identity,
                    correlation: CorrelationContext {
                        flow_id: ctx.request_id.to_string(),
                        span_id: Uuid::new_v4().to_string(),
                    },
                    loop_depth: 0,
                };
                let result = match registry.as_ref() {
                    Some(registry) => match registry.log_sink(&ServiceName::new("logs")) {
                        Some(sink) => {
                            sink.resolve_group(
                                LogScope::new(ctx.account, ctx.region),
                                ProducerGroupSpec { name: group_name },
                                context,
                            )
                            .await
                        }
                        None => Err(SinkError::Unavailable),
                    },
                    None => Err(SinkError::Unavailable),
                };
                if let Err(error) = result {
                    let code = if matches!(error, SinkError::NotFound(_)) {
                        "ResourceNotFoundException"
                    } else {
                        "ValidationException"
                    };
                    failed.push(json!({
                        "TargetId": target.id,
                        "ErrorCode": code,
                        "ErrorMessage": error.to_string()
                    }));
                    continue;
                }
            }
            accepted.push(target);
        }

        let mut state = scope.write().await;
        let rule = state
            .buses
            .get_mut(&bus_name)
            .and_then(|bus| bus.rules.get_mut(name))
            .ok_or_else(|| EventsError::ResourceNotFound(format!("Rule {name} does not exist")))?;
        for target in accepted {
            if let Some(position) = rule
                .targets
                .iter()
                .position(|current| current.id == target.id)
            {
                rule.targets[position] = target;
            } else {
                rule.targets.push(target);
            }
        }
        Ok(json!({"FailedEntryCount":failed.len(),"FailedEntries":failed}))
    }

    async fn remove_targets(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Rule")?;
        let ids: Vec<&str> = body
            .get("Ids")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let bus_name = bus_name(body);
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let rule = state
            .buses
            .get_mut(&bus_name)
            .and_then(|bus| bus.rules.get_mut(name))
            .ok_or_else(|| EventsError::ResourceNotFound(format!("Rule {name} does not exist")))?;
        let existing: Vec<String> = rule
            .targets
            .iter()
            .map(|target| target.id.clone())
            .collect();
        rule.targets
            .retain(|target| !ids.contains(&target.id.as_str()));
        let failed: Vec<_> = ids.into_iter().filter(|id| !existing.iter().any(|existing| existing == id)).map(|id| json!({"TargetId":id,"ErrorCode":"ResourceNotFoundException","ErrorMessage":"Target does not exist"})).collect();
        Ok(json!({"FailedEntryCount":failed.len(),"FailedEntries":failed}))
    }

    async fn list_targets(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Rule")?;
        let bus_name = bus_name(body);
        if let Some(rule) =
            self.store
                .endpoints
                .managed_rule(ctx.account, ctx.region, &bus_name, name)?
        {
            return paginated_response(
                body,
                "Targets",
                rule.targets.iter().map(target_json).collect(),
                "Limit",
            );
        }
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let rule = state
            .buses
            .get(&bus_name)
            .and_then(|bus| bus.rules.get(name))
            .ok_or_else(|| EventsError::ResourceNotFound(format!("Rule {name} does not exist")))?;
        let mut targets: Vec<_> = rule.targets.iter().collect();
        targets.sort_by(|left, right| left.id.cmp(&right.id));
        let targets = targets.into_iter().map(target_json).collect();
        paginated_response(body, "Targets", targets, "Limit")
    }
}
fn rule_json(rule: &Rule, bus: Option<&str>) -> Value {
    let mut value = json!({"Name":rule.name,"Arn":rule.arn,"State":rule.state});
    insert_opt(
        &mut value,
        "EventBusName",
        bus.map(|v| Value::String(v.into())),
    );
    insert_opt(
        &mut value,
        "EventPattern",
        rule.event_pattern
            .as_ref()
            .map(Value::to_string)
            .map(Value::String),
    );
    insert_opt(
        &mut value,
        "ScheduleExpression",
        rule.schedule_expression.clone().map(Value::String),
    );
    insert_opt(
        &mut value,
        "Description",
        rule.description.clone().map(Value::String),
    );
    insert_opt(
        &mut value,
        "RoleArn",
        rule.role_arn.clone().map(Value::String),
    );
    value
}

fn parse_target(value: &Value) -> Result<Target, EventsError> {
    let id = required(value, "Id")?.to_string();
    let arn = required(value, "Arn")?.to_string();
    let input = optional(value, "Input");
    let input_path = optional(value, "InputPath");
    let input_transformer = value
        .get("InputTransformer")
        .map(|input| {
            let paths = input
                .get("InputPathsMap")
                .map_or(Ok(BTreeMap::new()), |raw| {
                    let map = raw.as_object().ok_or_else(|| {
                        EventsError::Validation(
                            "InputTransformer.InputPathsMap must be an object".into(),
                        )
                    })?;
                    if map.len() > 100 {
                        return Err(EventsError::Validation(
                            "InputTransformer.InputPathsMap exceeds 100 entries".into(),
                        ));
                    }
                    map.iter()
                        .map(|(key, value)| {
                            let path = value.as_str().ok_or_else(|| {
                                EventsError::Validation(
                                    "InputPathsMap values must be JSON paths".into(),
                                )
                            })?;
                            if key.is_empty()
                                || key.len() > 256
                                || !key.bytes().all(|ch| {
                                    ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'-'
                                })
                                || key.to_ascii_uppercase().starts_with("AWS.")
                                || path.len() > 256
                                || !path.starts_with("$.")
                            {
                                return Err(EventsError::Validation(
                                    "invalid InputPathsMap entry".into(),
                                ));
                            }
                            Ok((key.clone(), path.to_string()))
                        })
                        .collect()
                })?;
            let template = input
                .get("InputTemplate")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    EventsError::Validation("InputTransformer.InputTemplate is required".into())
                })?
                .to_string();
            if template.is_empty() || template.len() > 8192 {
                return Err(EventsError::Validation(
                    "InputTemplate must contain 1 to 8192 characters".into(),
                ));
            }
            Ok::<_, EventsError>((paths, template))
        })
        .transpose()?;
    if [
        input.is_some(),
        input_path.is_some(),
        input_transformer.is_some(),
    ]
    .into_iter()
    .filter(|set| *set)
    .count()
        > 1
    {
        return Err(EventsError::Validation(format!(
            "target {id} specifies more than one input mode"
        )));
    }
    let retry_value = value.get("RetryPolicy").unwrap_or(&Value::Null);
    if let Some(policy) = value.get("RetryPolicy") {
        let object = policy
            .as_object()
            .ok_or_else(|| EventsError::Validation("RetryPolicy must be an object".into()))?;
        for (field, minimum, maximum) in [
            (
                "MaximumRetryAttempts",
                0,
                u64::from(RetryPolicy::MAX_RETRY_ATTEMPTS),
            ),
            (
                "MaximumEventAgeInSeconds",
                RetryPolicy::MIN_EVENT_AGE_SECS,
                RetryPolicy::MAX_EVENT_AGE_SECS,
            ),
        ] {
            if object.get(field).is_some_and(|value| {
                value
                    .as_u64()
                    .is_none_or(|value| !(minimum..=maximum).contains(&value))
            }) {
                return Err(EventsError::Validation(format!(
                    "{field} must be an integer from {minimum} to {maximum}"
                )));
            }
        }
        if object.keys().any(|field| {
            !matches!(
                field.as_str(),
                "MaximumRetryAttempts" | "MaximumEventAgeInSeconds"
            )
        }) {
            return Err(EventsError::Validation(
                "unsupported RetryPolicy field".into(),
            ));
        }
    }
    let maximum_attempts = retry_value
        .get("MaximumRetryAttempts")
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(RetryPolicy::MAX_RETRY_ATTEMPTS))
        .min(u64::from(u32::MAX)) as u32;
    Ok(Target {
        id,
        arn,
        role_arn: optional(value, "RoleArn"),
        input,
        input_path,
        input_transformer,
        sqs_parameters: value.get("SqsParameters").cloned(),
        retry: RetryPolicy {
            maximum_attempts,
            maximum_age_seconds: retry_value
                .get("MaximumEventAgeInSeconds")
                .and_then(Value::as_u64)
                .or(Some(RetryPolicy::MAX_EVENT_AGE_SECS)),
        },
        dead_letter_arn: match value.get("DeadLetterConfig") {
            None => None,
            Some(Value::Object(config)) => config
                .get("Arn")
                .map(|arn| {
                    arn.as_str().map(str::to_owned).ok_or_else(|| {
                        EventsError::Validation("DeadLetterConfig.Arn must be a string".into())
                    })
                })
                .transpose()?,
            Some(_) => {
                return Err(EventsError::Validation(
                    "DeadLetterConfig must be an object".into(),
                ))
            }
        },
        extra: value.clone(),
    })
}

fn target_json(target: &Target) -> Value {
    let mut value = json!({"Id":target.id,"Arn":target.arn});
    insert_opt(
        &mut value,
        "RoleArn",
        target.role_arn.clone().map(Value::String),
    );
    insert_opt(&mut value, "Input", target.input.clone().map(Value::String));
    insert_opt(
        &mut value,
        "InputPath",
        target.input_path.clone().map(Value::String),
    );
    if let Some((paths, template)) = &target.input_transformer {
        value["InputTransformer"] = json!({"InputPathsMap":paths,"InputTemplate":template});
    }
    insert_opt(&mut value, "SqsParameters", target.sqs_parameters.clone());
    if let Some(arn) = &target.dead_letter_arn {
        value["DeadLetterConfig"] = json!({"Arn":arn});
    }
    for field in ["RetryPolicy", "KinesisParameters"] {
        if let Some(parameters) = target.extra.get(field) {
            value[field] = parameters.clone();
        }
    }
    value
}

fn test_event_pattern(body: &Value) -> Result<Value, EventsError> {
    let pattern_raw = required(body, "EventPattern")?;
    let event_raw = required(body, "Event")?;
    let pattern_value: Value = serde_json::from_str(pattern_raw)
        .map_err(|_| EventsError::InvalidEventPattern("EventPattern is not valid JSON".into()))?;
    let compiled = pattern::compile(&pattern_value)?;
    let event: Value = serde_json::from_str(event_raw)
        .map_err(|_| EventsError::InvalidEventPattern("Event is not valid JSON".into()))?;
    if !event.is_object() {
        return Err(EventsError::InvalidEventPattern(
            "Event must be a JSON object".into(),
        ));
    }
    Ok(json!({"Result":pattern::matches(&compiled, &event)}))
}
impl EventsService {
    async fn put_events(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
        partner: bool,
        authorization: RequestAuthorization,
    ) -> Result<Value, EventsError> {
        let entries = event_entries(body)?;
        if !partner
            && entries.iter().any(|entry| {
                entry
                    .get("EventBusName")
                    .is_some_and(|value| !value.is_string())
            })
        {
            return Err(EventsError::Validation(
                "EventBusName must be a string".into(),
            ));
        }
        let producer = authorization.producer;
        let decisions = authorization
            .entry_results
            .unwrap_or_else(|| vec![Ok(()); entries.len()]);
        if decisions.len() != entries.len() {
            return Err(EventsError::Internal(
                "Event authorization result count mismatch".into(),
            ));
        }
        let mut output = Vec::with_capacity(entries.len());
        let mut failed = 0usize;
        for (entry, decision) in entries.iter().zip(decisions) {
            if let Err(error) = decision {
                failed += 1;
                output.push(json!({"ErrorCode":error.code(),"ErrorMessage":error.to_string()}));
                continue;
            }
            let source = entry.get("Source").and_then(Value::as_str).unwrap_or("");
            if source.starts_with("aws.")
                && authorization.forwarded_event.is_none()
                && (source != producer.source() || matches!(producer, ProducerScope::Untrusted))
                && !(partner && source.starts_with("aws.partner/"))
            {
                failed += 1;
                output.push(json!({"ErrorCode":"NotAuthorizedForSourceException","ErrorMessage":"The aws. source prefix is reserved for AWS service producers"}));
                continue;
            }
            match self
                .process_entry(
                    ctx,
                    entry,
                    partner,
                    authorization.forwarded_event.as_ref(),
                    authorization.endpoint.as_ref(),
                )
                .await
            {
                Ok(id) => output.push(json!({"EventId":id})),
                Err(error) => {
                    failed += 1;
                    output.push(json!({"ErrorCode":error.code(),"ErrorMessage":error.to_string()}));
                }
            }
        }
        Ok(json!({"FailedEntryCount":failed,"Entries":output}))
    }

    async fn process_entry(
        &self,
        ctx: &RequestContext<'_>,
        entry: &Value,
        partner: bool,
        forwarded_event: Option<&Value>,
        endpoint: Option<&crate::global_endpoints::Endpoint>,
    ) -> Result<String, EventsError> {
        let source = required(entry, "Source")?;
        let detail_type = required(entry, "DetailType")?;
        let detail = optional(entry, "Detail").unwrap_or_else(|| "{}".into());
        let detail: Value = serde_json::from_str(&detail)
            .map_err(|_| EventsError::MalformedDetail("Detail must be valid JSON".into()))?;
        if !detail.is_object() {
            return Err(EventsError::Validation(
                "Detail must be a JSON object".into(),
            ));
        }
        let id = Uuid::new_v4().to_string();
        let timestamp = match entry.get("Time") {
            Some(value) => event_time(Some(value))?,
            None => self.clock.now(),
        };
        let mut resources: Vec<String> = entry
            .get("Resources")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        if let Some(endpoint) = endpoint {
            if !resources.contains(&endpoint.arn) {
                resources.push(endpoint.arn.clone());
            }
        }
        let event = forwarded_event.cloned().unwrap_or_else(|| {
            json!({
                "version":"0","id":id,"detail-type":detail_type,"source":source,
                "account":ctx.account,"time":timestamp.format(&Rfc3339).unwrap_or_default(),
                "region":ctx.region,"resources":resources,"detail":detail,
            })
        });
        let selected_bus = if partner {
            let source = source.strip_prefix("aws.partner/").unwrap_or(source);
            format!("aws.partner/{source}")
        } else {
            optional(entry, "EventBusName").unwrap_or_else(|| "default".into())
        };
        let destination = EbArn::event_bus(&selected_bus, ctx.account, ctx.region)?;
        let EbArn::EventBus {
            name: selected_bus, ..
        } = &destination
        else {
            return Err(EventsError::Validation(
                "EventBusName must identify an event bus".into(),
            ));
        };
        let scope = match self
            .store
            .scope_if_present(destination.account(), destination.region())
        {
            Some(scope) => scope,
            None if destination.account() == ctx.account
                && destination.region() == ctx.region
                && selected_bus == "default" =>
            {
                self.store.scope(ctx.account, ctx.region).await
            }
            None => return Ok(id),
        };
        let (rules, archived) = {
            let mut state = scope.write().await;
            let Some(bus) = state.buses.get(selected_bus) else {
                return Ok(id);
            };
            let bus_arn = bus.arn.clone();
            let mut rules: Vec<Rule> = bus.rules.values().cloned().collect();
            rules.extend(self.store.endpoints.managed_rules(
                destination.account(),
                destination.region(),
                selected_bus,
            )?);
            let now = self.clock.now();
            let mut archived = Vec::new();
            for archive in state
                .archives
                .values_mut()
                .filter(|archive| archive.source_arn == bus_arn)
            {
                prune_archive(archive, now);
                if archive
                    .event_pattern
                    .as_ref()
                    .is_none_or(|pattern| pattern::matches(pattern, &event))
                {
                    archived.push((
                        archive.name.clone(),
                        ArchivedEvent {
                            forwarded: Some(forwarded_event.is_some()),
                            event: event.clone(),
                            time: timestamp,
                        },
                    ));
                }
            }
            (rules, archived)
        };
        let active = self
            .claim_fanout(&id)
            .ok_or_else(|| EventsError::Internal("fanout already active".into()))?;
        self.store
            .accept_event(
                PendingFanout {
                    forwarded: Some(forwarded_event.is_some()),
                    accepted_at: Some(OffsetDateTime::now_utc()),
                    id: id.clone(),
                    account: destination.account().to_string(),
                    region: destination.region().to_string(),
                    event: event.clone(),
                    rules: rules.clone(),
                },
                archived.clone(),
            )
            .await
            .map_err(EventsError::Internal)?;
        if self.store.state_db().is_none() {
            let mut state = scope.write().await;
            for (name, item) in archived {
                if let Some(archive) = state.archives.get_mut(&name) {
                    archive.events.push(item);
                }
            }
        }
        if let Some(state) = self.store.state_db() {
            let account = destination.account().to_string();
            let region = destination.region().to_string();
            let bus = selected_bus.clone();
            let original = event.clone();
            match tokio::task::spawn_blocking(move || {
                schemas::discovery::on_event(&state, &account, &region, &bus, &original)
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    warn!(service = "events", cause_code = "schema_discovery_failed")
                }
                Err(_) => warn!(
                    service = "events",
                    cause_code = "schema_discovery_task_failed"
                ),
            }
        }
        drop(active);
        self.ensure_pending_worker();
        self.store.notify_pending();
        Ok(id)
    }

    fn claim_fanout(&self, id: &str) -> Option<ActiveFanout> {
        let mut active = self.active_fanouts.lock().ok()?;
        if !active.insert(id.to_string()) {
            return None;
        }
        Some(ActiveFanout {
            id: id.to_string(),
            active: self.active_fanouts.clone(),
        })
    }

    #[cfg(test)]
    pub async fn resume_pending(&self) -> bool {
        let pending = match self.store.pending_fanouts().await {
            Ok(pending) => pending,
            Err(_) => {
                error!(
                    service = "events",
                    cause_code = "pending_fanout_load_failed"
                );
                return true;
            }
        };
        let mut failed = false;
        for work in pending {
            let Some(_active) = self.claim_fanout(&work.id) else {
                continue;
            };
            let ctx = RequestContext {
                account: &work.account,
                region: &work.region,
                request_id: &work.id,
            };
            if self.fanout(&ctx, &work).await {
                if self.store.complete_fanout(&work.id).await.is_err() {
                    error!(service = "events", cause_code = "fanout_completion_failed");
                    failed = true;
                }
            } else {
                failed = true;
            }
        }
        failed
    }

    pub(crate) fn ensure_pending_worker(&self) {
        let Ok(mut workers) = self.workers.lock() else {
            return;
        };
        let key = "pending-event-delivery".to_string();
        if workers
            .get(&key)
            .is_some_and(|worker| !worker.is_finished())
        {
            return;
        }
        let store = self.store.clone();
        let registry = self.registry.clone();
        let http = self.http.clone();
        let active = self.active_fanouts.clone();
        workers.insert(
            key,
            tokio::spawn(async move {
                let notify = store.pending_notify();
                loop {
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    let pending = match store.pending_fanouts().await {
                        Ok(work) => work,
                        Err(_) => {
                            error!(service = "events", cause_code = "pending_queue_unavailable");
                            return;
                        }
                    };
                    if pending.is_empty() {
                        notified.await;
                        continue;
                    }
                    let mut deliveries = tokio::task::JoinSet::new();
                    for work in pending {
                        let claimed = active
                            .lock()
                            .map(|mut active| active.insert(work.id.clone()))
                            .unwrap_or(false);
                        if !claimed {
                            continue;
                        }
                        let guard = ActiveFanout {
                            id: work.id.clone(),
                            active: active.clone(),
                        };
                        let store = store.clone();
                        let registry = registry.clone();
                        let http = http.clone();
                        deliveries.spawn(async move {
                            let _guard = guard;
                            let Some(registry) = registry.upgrade() else {
                                return;
                            };
                            let complete = fanout_rules(
                                FanoutContext {
                                    forwarded: work.forwarded,
                                    registry: &registry,
                                    store: &store,
                                    http: http.as_ref(),
                                    account: &work.account,
                                    region: &work.region,
                                    correlation: CorrelationContext::root(),
                                    accepted_at: work
                                        .accepted_at
                                        .unwrap_or_else(OffsetDateTime::now_utc),
                                },
                                &work.rules,
                                &work.event,
                                None,
                            )
                            .await;
                            if complete && store.complete_fanout(&work.id).await.is_err() {
                                error!(service = "events", cause_code = "fanout_commit_failed");
                            }
                        });
                    }
                    while deliveries.join_next().await.is_some() {}
                    tokio::time::sleep(std::time::Duration::from_millis(
                        store.config.pending_retry_poll_interval_ms,
                    ))
                    .await;
                }
            }),
        );
    }

    pub async fn resume_scheduled_rules(&self) {
        for (account, region) in self.store.bus_scope_keys() {
            let scope = self.store.scope(&account, &region).await;
            let rules = {
                let state = scope.read().await;
                state
                    .buses
                    .values()
                    .flat_map(|bus| {
                        bus.rules.values().map(|rule| {
                            (
                                bus.name.clone(),
                                rule.name.clone(),
                                rule.arn.clone(),
                                rule.enabled() && rule.schedule_expression.is_some(),
                            )
                        })
                    })
                    .collect::<Vec<_>>()
            };
            for (bus, name, arn, enabled) in rules {
                if !enabled
                    && self
                        .store
                        .pending_firings("rule", &arn)
                        .is_ok_and(|rows| rows.is_empty())
                {
                    continue;
                }
                let ctx = RequestContext {
                    account: &account,
                    region: &region,
                    request_id: "restart",
                };
                self.reconcile_worker("PutRule", &ctx, &json!({"Name": name, "EventBusName": bus}))
                    .await;
            }
        }
    }

    #[cfg(test)]
    async fn fanout(&self, ctx: &RequestContext<'_>, work: &PendingFanout) -> bool {
        let Some(registry) = self.registry.upgrade() else {
            return false;
        };
        fanout_rules(
            FanoutContext {
                forwarded: work.forwarded,
                registry: &registry,
                store: &self.store,
                http: self.http.as_ref(),
                region: ctx.region,
                account: ctx.account,
                accepted_at: work.accepted_at.unwrap_or_else(OffsetDateTime::now_utc),
                correlation: CorrelationContext {
                    flow_id: ctx.request_id.to_string(),
                    span_id: Uuid::new_v4().to_string(),
                },
            },
            &work.rules,
            &work.event,
            None,
        )
        .await
    }
}

struct FanoutContext<'a> {
    forwarded: Option<bool>,
    registry: &'a ServiceRegistry,
    store: &'a EbStore,
    http: &'a dyn HttpClient,
    region: &'a str,
    account: &'a str,
    correlation: CorrelationContext,
    accepted_at: OffsetDateTime,
}

async fn fanout_rules(
    context: FanoutContext<'_>,
    rules: &[Rule],
    event: &Value,
    selected_rule_arns: Option<&[String]>,
) -> bool {
    let mut delivered = true;
    let event_json = event.to_string();
    let ingestion = event
        .get("time")
        .and_then(Value::as_str)
        .unwrap_or_default();
    for rule in rules {
        if !rule.enabled() || selected_rule_arns.is_some_and(|arns| !arns.contains(&rule.arn)) {
            continue;
        }
        let Some(pattern_value) = &rule.event_pattern else {
            continue;
        };
        if !pattern::matches(pattern_value, event) {
            continue;
        }
        for target in &rule.targets {
            let mut effective_target = target.clone();
            if effective_target.role_arn.is_none() {
                effective_target.role_arn = rule.role_arn.clone();
            }
            let mode = target_mode(target);
            let transform_context = Context {
                rule_arn: &rule.arn,
                rule_name: &rule.name,
                event_json: &event_json,
                ingestion_time: ingestion,
            };
            let payload = if matches!(EbArn::parse(&target.arn), Ok(EbArn::EventBus { .. })) {
                event_json.clone()
            } else {
                transform::apply(&mode, event, &transform_context)
            };
            delivered &= deliver_event_target(
                FanoutContext {
                    forwarded: context.forwarded,
                    registry: context.registry,
                    store: context.store,
                    http: context.http,
                    region: context.region,
                    account: context.account,
                    accepted_at: context.accepted_at,
                    correlation: context.correlation.child(),
                },
                &effective_target,
                payload,
                &rule.arn,
                &rule.name,
            )
            .await;
        }
    }
    delivered
}

fn target_mode(target: &Target) -> InputMode {
    if let Some(input) = &target.input {
        InputMode::Constant(input.clone())
    } else if let Some(path) = &target.input_path {
        InputMode::Path(path.clone())
    } else if let Some((paths, template)) = &target.input_transformer {
        InputMode::Transformer {
            paths: paths.clone(),
            template: template.clone(),
        }
    } else {
        InputMode::None
    }
}

fn event_time(value: Option<&Value>) -> Result<OffsetDateTime, EventsError> {
    match value {
        None => Ok(OffsetDateTime::now_utc()),
        Some(Value::Number(number)) => OffsetDateTime::from_unix_timestamp(
            number
                .as_i64()
                .or_else(|| number.as_f64().map(|value| value as i64))
                .ok_or_else(|| EventsError::Validation("Time is invalid".into()))?,
        )
        .map_err(|_| EventsError::Validation("Time is invalid".into())),
        Some(Value::String(value)) => OffsetDateTime::parse(value, &Rfc3339)
            .map_err(|_| EventsError::Validation("Time is invalid".into())),
        _ => Err(EventsError::Validation("Time is invalid".into())),
    }
}
impl EventsService {
    async fn create_archive(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "ArchiveName")?.to_string();
        let source_arn = required(body, "EventSourceArn")?.to_string();
        let event_pattern = optional(body, "EventPattern")
            .map(|raw| {
                let parsed: Value = serde_json::from_str(&raw).map_err(|_| {
                    EventsError::InvalidEventPattern("EventPattern is not valid JSON".into())
                })?;
                pattern::compile(&parsed)
            })
            .transpose()?;
        let retention_days = retention_days(body)?.unwrap_or(0);
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        if !state.buses.values().any(|bus| bus.arn == source_arn) {
            return Err(EventsError::ResourceNotFound(
                "source event bus does not exist".into(),
            ));
        }
        if state.archives.contains_key(&name) {
            return Err(EventsError::ResourceAlreadyExists(format!(
                "Archive {name} already exists"
            )));
        }
        let arn = EbArn::Archive {
            region: ctx.region.into(),
            account: ctx.account.into(),
            name: name.clone(),
        }
        .to_string();
        state.archives.insert(
            name.clone(),
            Archive {
                name: name.clone(),
                arn: arn.clone(),
                source_arn,
                description: optional(body, "Description"),
                event_pattern,
                retention_days,
                tags: tags(body),
                events: Vec::new(),
            },
        );
        drop(state);
        self.store
            .persist_archive(ctx.account, ctx.region, &name)
            .await
            .map_err(EventsError::Internal)?;
        Ok(json!({"ArchiveArn":arn,"State":"ENABLED"}))
    }

    async fn describe_archive(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "ArchiveName")?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let archive = state.archives.get_mut(name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Archive {name} does not exist"))
        })?;
        let now = self.clock.now();
        prune_archive(archive, now);
        let mut value = archive_json(archive);
        drop(state);
        if self.store.state_db().is_some() {
            value["EventCount"] = json!(self
                .store
                .archive_count(ctx.account, ctx.region, name, now)
                .await
                .map_err(EventsError::Internal)?);
        }
        Ok(value)
    }

    async fn update_archive(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "ArchiveName")?;
        let compiled = optional(body, "EventPattern")
            .map(|raw| {
                serde_json::from_str::<Value>(&raw)
                    .map_err(|_| {
                        EventsError::InvalidEventPattern("EventPattern is not valid JSON".into())
                    })
                    .and_then(|value| pattern::compile(&value))
            })
            .transpose()?;
        let retention_days = retention_days(body)?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let archive = state.archives.get_mut(name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Archive {name} does not exist"))
        })?;
        if body.get("Description").is_some() {
            archive.description = optional(body, "Description");
        }
        if body.get("EventPattern").is_some() {
            archive.event_pattern = compiled;
        }
        if let Some(days) = retention_days {
            archive.retention_days = days;
        }
        prune_archive(archive, self.clock.now());
        let arn = archive.arn.clone();
        drop(state);
        self.store
            .persist_archive(ctx.account, ctx.region, name)
            .await
            .map_err(EventsError::Internal)?;
        Ok(json!({"ArchiveArn":arn,"State":"ENABLED"}))
    }

    async fn delete_archive(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "ArchiveName")?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        if scope.write().await.archives.remove(name).is_none() {
            return Err(EventsError::ResourceNotFound(format!(
                "Archive {name} does not exist"
            )));
        }
        self.store
            .delete_persisted_archive(ctx.account, ctx.region, name)
            .await
            .map_err(EventsError::Internal)?;
        Ok(json!({}))
    }

    async fn list_archives(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let prefix = optional(body, "NamePrefix").unwrap_or_default();
        let source = optional(body, "EventSourceArn");
        let requested_state = optional(body, "State");
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let now = self.clock.now();
        for archive in state.archives.values_mut() {
            prune_archive(archive, now);
        }
        let selected: Vec<Archive> = state
            .archives
            .values()
            .filter(|archive| {
                archive.name.starts_with(&prefix)
                    && source
                        .as_ref()
                        .is_none_or(|value| value == &archive.source_arn)
                    && requested_state
                        .as_ref()
                        .is_none_or(|value| value == "ENABLED")
            })
            .cloned()
            .collect();
        drop(state);
        let mut archives = Vec::with_capacity(selected.len());
        for archive in selected {
            let mut value = archive_json(&archive);
            if self.store.state_db().is_some() {
                value["EventCount"] = json!(self
                    .store
                    .archive_count(ctx.account, ctx.region, &archive.name, now,)
                    .await
                    .map_err(EventsError::Internal)?);
            }
            archives.push(value);
        }
        paginated_response(body, "Archives", archives, "Limit")
    }

    async fn start_replay(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "ReplayName")?.to_string();
        let source_arn = required(body, "EventSourceArn")?.to_string();
        let start =
            event_time(Some(body.get("EventStartTime").ok_or_else(|| {
                EventsError::Validation("EventStartTime is required".into())
            })?))?;
        let end =
            event_time(Some(body.get("EventEndTime").ok_or_else(|| {
                EventsError::Validation("EventEndTime is required".into())
            })?))?;
        if start > end {
            return Err(EventsError::Validation(
                "EventStartTime must not be after EventEndTime".into(),
            ));
        }
        let destination = body
            .get("Destination")
            .cloned()
            .ok_or_else(|| EventsError::Validation("Destination is required".into()))?;
        let destination_arn = destination
            .get("Arn")
            .and_then(Value::as_str)
            .ok_or_else(|| EventsError::Validation("Destination.Arn is required".into()))?;
        let destination_bus = match EbArn::parse(destination_arn)? {
            EbArn::EventBus {
                region,
                account,
                name,
            } if region == ctx.region && account == ctx.account => name,
            _ => {
                return Err(EventsError::ResourceNotFound(
                    "destination event bus does not exist".into(),
                ))
            }
        };
        let durable = self.store.state_db().is_some();
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let (events, replay) = {
            let mut state = scope.write().await;
            if state.replays.contains_key(&name) {
                return Err(EventsError::ResourceAlreadyExists(format!(
                    "Replay {name} already exists"
                )));
            }
            if !state.buses.contains_key(&destination_bus) {
                return Err(EventsError::ResourceNotFound(
                    "destination event bus does not exist".into(),
                ));
            }
            let archive = state
                .archives
                .values_mut()
                .find(|archive| archive.arn == source_arn)
                .ok_or_else(|| EventsError::ResourceNotFound("Archive does not exist".into()))?;
            if archive.source_arn != destination_arn {
                return Err(EventsError::Validation(
                    "Replay destination must be the archive source bus".into(),
                ));
            }
            prune_archive(archive, self.clock.now());
            let events: Vec<_> = if durable {
                Vec::new()
            } else {
                archive
                    .events
                    .iter()
                    .filter(|event| event.time >= start && event.time <= end)
                    .map(|archived| {
                        let mut archived = archived.clone();
                        archived.event["replay-name"] = json!(name);
                        archived
                    })
                    .collect()
            };
            let arn = format!(
                "arn:aws:events:{}:{}:replay/{}",
                ctx.region, ctx.account, name
            );
            let replay = Replay {
                name: name.clone(),
                arn,
                source_arn: source_arn.clone(),
                destination: destination.clone(),
                start,
                end,
                state: "RUNNING".into(),
            };
            state.replays.insert(name.clone(), replay.clone());
            (events, replay)
        };
        let (events, total) = if durable {
            let total = self
                .store
                .snapshot_replay(ctx.account, ctx.region, &replay)
                .await
                .map_err(|error| EventsError::Internal(format!("snapshot replay: {error}")))?;
            (None, total)
        } else {
            let total = events.len();
            (Some(events), total)
        };
        self.spawn_replay_worker(
            ctx.account.to_string(),
            ctx.region.to_string(),
            replay.clone(),
            events,
            0,
            total,
        );
        Ok(json!({"ReplayArn":replay.arn,"ReplayStartTime":self.clock.now().unix_timestamp()}))
    }

    fn spawn_replay_worker(
        &self,
        account: String,
        region: String,
        replay: Replay,
        events: Option<Vec<ArchivedEvent>>,
        cursor: usize,
        total: usize,
    ) {
        let key = replay_worker_key(&account, &region, &replay.name);
        self.abort_worker(&key);
        let registry = self.registry.clone();
        let store = self.store.clone();
        let http = self.http.clone();
        let workers = self.workers.clone();
        let completion_key = key.clone();
        let (registered_tx, registered_rx) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(async move {
            let _ = registered_rx.await;
            let destination = replay
                .destination
                .get("Arn")
                .and_then(Value::as_str)
                .map(event_bus_name_or_arn)
                .unwrap_or_default()
                .to_string();
            let selected: Option<Vec<String>> = replay
                .destination
                .get("FilterArns")
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                });
            for index in cursor..total {
                let event = if let Some(events) = &events {
                    events.get(index).cloned()
                } else {
                    match store
                        .load_replay_item(&account, &region, &replay.name, index)
                        .await
                    {
                        Ok(item) => item,
                        Err(_) => {
                            error!(service = "events", cause_code = "replay_item_load_failed");
                            return;
                        }
                    }
                };
                let Some(event) = event else {
                    error!(
                        service = "events",
                        cause_code = "replay_snapshot_incomplete",
                        index
                    );
                    return;
                };
                loop {
                    let scope = store.scope(&account, &region).await;
                    let rules = {
                        let state = scope.read().await;
                        if state
                            .replays
                            .get(&replay.name)
                            .is_none_or(|item| item.state != "RUNNING")
                        {
                            return;
                        }
                        state.buses.get(&destination).and_then(|bus| {
                            let mut rules = bus.rules.values().cloned().collect::<Vec<_>>();
                            rules.extend(
                                store
                                    .endpoints
                                    .managed_rules(&account, &region, &destination)
                                    .ok()?,
                            );
                            Some(rules)
                        })
                    };
                    let delivered =
                        if let (Some(rules), Some(registry)) = (rules, registry.upgrade()) {
                            fanout_rules(
                                FanoutContext {
                                    forwarded: event.forwarded,
                                    registry: &registry,
                                    store: &store,
                                    http: http.as_ref(),
                                    region: &region,
                                    account: &account,
                                    accepted_at: OffsetDateTime::now_utc(),
                                    correlation: CorrelationContext::root(),
                                },
                                &rules,
                                &event.event,
                                selected.as_deref(),
                            )
                            .await
                        } else {
                            false
                        };
                    if delivered {
                        match store
                            .advance_replay(&account, &region, &replay.name, "RUNNING", index + 1)
                            .await
                        {
                            Ok(true) => break,
                            Ok(false) => return,
                            Err(_) => {
                                error!(
                                    service = "events",
                                    cause_code = "replay_progress_commit_failed"
                                );
                                return;
                            }
                        }
                    }
                    tokio::time::sleep(store.config.pending_delivery_retry_interval()).await;
                }
            }
            match store
                .advance_replay(&account, &region, &replay.name, "COMPLETED", total)
                .await
            {
                Ok(true) => {
                    let scope = store.scope(&account, &region).await;
                    let mut guard = scope.write().await;
                    if let Some(item) = guard.replays.get_mut(&replay.name) {
                        if item.state == "RUNNING" {
                            item.state = "COMPLETED".into();
                        }
                    }
                }
                Ok(false) => {}
                Err(_) => {
                    error!(service = "events", cause_code = "replay_completion_failed")
                }
            }
            if let Ok(mut workers) = workers.lock() {
                workers.remove(&completion_key);
            }
        });
        if let Ok(mut workers) = self.workers.lock() {
            workers.insert(key, worker);
        }
        let _ = registered_tx.send(());
    }

    pub async fn resume_replays(&self) {
        match self.store.pending_replays().await {
            Ok(pending) => {
                for (account, region, replay, cursor, total) in pending {
                    self.spawn_replay_worker(account, region, replay, None, cursor, total);
                }
            }
            Err(_) => error!(service = "events", cause_code = "replay_load_failed"),
        }
    }

    async fn describe_replay(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "ReplayName")?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let replay = state.replays.get(name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Replay {name} does not exist"))
        })?;
        Ok(replay_json(replay))
    }

    async fn cancel_replay(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "ReplayName")?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let arn = {
            let mut state = scope.write().await;
            let replay = state.replays.get_mut(name).ok_or_else(|| {
                EventsError::ResourceNotFound(format!("Replay {name} does not exist"))
            })?;
            if replay.state != "RUNNING" {
                return Err(EventsError::Validation(format!(
                    "Replay {name} is not running"
                )));
            }
            replay.arn.clone()
        };
        let cancelled = self
            .store
            .set_replay_state(ctx.account, ctx.region, name, "CANCELLED")
            .await
            .map_err(EventsError::Internal)?;
        if !cancelled {
            return Err(EventsError::Validation(format!(
                "Replay {name} is not running"
            )));
        }
        if let Some(replay) = scope.write().await.replays.get_mut(name) {
            replay.state = "CANCELLED".into();
        }
        self.abort_worker(&replay_worker_key(ctx.account, ctx.region, name));
        Ok(json!({"ReplayArn":arn,"State":"CANCELLED"}))
    }

    async fn list_replays(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let prefix = optional(body, "NamePrefix").unwrap_or_default();
        let source = optional(body, "EventSourceArn");
        let requested_state = optional(body, "State");
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let replays: Vec<_> = state
            .replays
            .values()
            .filter(|replay| {
                replay.name.starts_with(&prefix)
                    && source
                        .as_ref()
                        .is_none_or(|value| value == &replay.source_arn)
                    && requested_state
                        .as_ref()
                        .is_none_or(|value| value == &replay.state)
            })
            .map(replay_json)
            .collect();
        paginated_response(body, "Replays", replays, "Limit")
    }
}

fn archive_json(archive: &Archive) -> Value {
    json!({"ArchiveName":archive.name,"ArchiveArn":archive.arn,"EventSourceArn":archive.source_arn,"Description":archive.description,"EventPattern":archive.event_pattern.as_ref().map(Value::to_string),"RetentionDays":archive.retention_days,"State":"ENABLED","EventCount":archive.events.len()})
}

fn replay_json(replay: &Replay) -> Value {
    json!({"ReplayName":replay.name,"ReplayArn":replay.arn,"State":replay.state,"EventSourceArn":replay.source_arn,"Destination":replay.destination,"EventStartTime":replay.start.unix_timestamp(),"EventEndTime":replay.end.unix_timestamp()})
}
impl EventsService {
    async fn tag_resource(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let arn = body
            .get("ResourceARN")
            .or_else(|| body.get("ResourceArn"))
            .and_then(Value::as_str)
            .ok_or_else(|| EventsError::Validation("ResourceARN is required".into()))?;
        self.mutate_tags(ctx, arn, |current| current.extend(tags(body)))
            .await?;
        Ok(json!({}))
    }

    async fn untag_resource(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let arn = body
            .get("ResourceARN")
            .or_else(|| body.get("ResourceArn"))
            .and_then(Value::as_str)
            .ok_or_else(|| EventsError::Validation("ResourceARN is required".into()))?;
        let keys: Vec<String> = body
            .get("TagKeys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        self.mutate_tags(ctx, arn, |current| {
            current.retain(|key, _| !keys.contains(key))
        })
        .await?;
        Ok(json!({}))
    }

    async fn list_tags(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let arn = body
            .get("ResourceARN")
            .or_else(|| body.get("ResourceArn"))
            .and_then(Value::as_str)
            .ok_or_else(|| EventsError::Validation("ResourceARN is required".into()))?;
        let parsed = EbArn::parse(arn)?;
        if parsed.account() != ctx.account || parsed.region() != ctx.region {
            return Err(EventsError::ResourceNotFound(format!(
                "resource {arn} does not exist"
            )));
        }
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let values = match parsed {
            EbArn::EventBus { name, .. } => state.buses.get(&name).map(|resource| &resource.tags),
            EbArn::Rule { bus, name, .. } => state
                .buses
                .get(&bus)
                .and_then(|resource| resource.rules.get(&name))
                .map(|resource| &resource.tags),
            EbArn::Archive { name, .. } => state.archives.get(&name).map(|resource| &resource.tags),
            EbArn::Connection { name, .. } => {
                state.connections.get(&name).map(|resource| &resource.tags)
            }
            EbArn::ApiDestination { name, .. } => state
                .api_destinations
                .get(&name)
                .map(|resource| &resource.tags),
            _ => None,
        }
        .ok_or_else(|| EventsError::ResourceNotFound(format!("resource {arn} does not exist")))?;
        Ok(
            json!({"Tags":values.iter().map(|(key,value)| json!({"Key":key,"Value":value})).collect::<Vec<_>>() }),
        )
    }

    async fn mutate_tags(
        &self,
        ctx: &RequestContext<'_>,
        arn: &str,
        mutation: impl FnOnce(&mut BTreeMap<String, String>),
    ) -> Result<(), EventsError> {
        let parsed = EbArn::parse(arn)?;
        if parsed.account() != ctx.account || parsed.region() != ctx.region {
            return Err(EventsError::ResourceNotFound(format!(
                "resource {arn} does not exist"
            )));
        }
        let archive_name = match &parsed {
            EbArn::Archive { name, .. } => Some(name.clone()),
            _ => None,
        };
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let target = match parsed {
            EbArn::EventBus { name, .. } => state
                .buses
                .get_mut(&name)
                .map(|resource| &mut resource.tags),
            EbArn::Rule { bus, name, .. } => state
                .buses
                .get_mut(&bus)
                .and_then(|resource| resource.rules.get_mut(&name))
                .map(|resource| &mut resource.tags),
            EbArn::Archive { name, .. } => state
                .archives
                .get_mut(&name)
                .map(|resource| &mut resource.tags),
            EbArn::Connection { name, .. } => state
                .connections
                .get_mut(&name)
                .map(|resource| &mut resource.tags),
            EbArn::ApiDestination { name, .. } => state
                .api_destinations
                .get_mut(&name)
                .map(|resource| &mut resource.tags),
            _ => None,
        }
        .ok_or_else(|| EventsError::ResourceNotFound(format!("resource {arn} does not exist")))?;
        mutation(target);
        drop(state);
        if let Some(name) = archive_name {
            self.store
                .persist_archive(ctx.account, ctx.region, &name)
                .await
                .map_err(EventsError::Internal)?;
        }
        Ok(())
    }

    async fn create_connection(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Name")?.to_string();
        let auth_type = required(body, "AuthorizationType")?.to_string();
        let parameters = body
            .get("AuthParameters")
            .cloned()
            .ok_or_else(|| EventsError::Validation("AuthParameters is required".into()))?;
        validate_connection_auth(&auth_type, &parameters)?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        if state.connections.contains_key(&name) {
            return Err(EventsError::ResourceAlreadyExists(format!(
                "Connection {name} already exists"
            )));
        }
        let arn = EbArn::Connection {
            region: ctx.region.into(),
            account: ctx.account.into(),
            name: name.clone(),
        }
        .to_string();
        state.connections.insert(
            name.clone(),
            Connection {
                name,
                arn: arn.clone(),
                auth_type: auth_type.clone(),
                auth_parameters: parameters,
                tags: tags(body),
            },
        );
        Ok(
            json!({"ConnectionArn":arn,"ConnectionState":"AUTHORIZED","AuthorizationType":auth_type}),
        )
    }

    async fn describe_connection(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Name")?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let connection = state.connections.get(name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Connection {name} does not exist"))
        })?;
        Ok(
            json!({"Name":connection.name,"ConnectionArn":connection.arn,"AuthorizationType":connection.auth_type,"ConnectionState":"AUTHORIZED"}),
        )
    }

    async fn delete_connection(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Name")?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        if scope.write().await.connections.remove(name).is_none() {
            return Err(EventsError::ResourceNotFound(format!(
                "Connection {name} does not exist"
            )));
        }
        Ok(
            json!({"ConnectionArn":format!("arn:aws:events:{}:{}:connection/{name}",ctx.region,ctx.account),"ConnectionState":"DELETING"}),
        )
    }
    async fn create_api_destination(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Name")?.to_string();
        let connection_arn = required(body, "ConnectionArn")?.to_string();
        let endpoint = required(body, "InvocationEndpoint")?.to_string();
        if !endpoint.starts_with("https://") {
            return Err(EventsError::Validation(
                "InvocationEndpoint must use HTTPS".into(),
            ));
        }
        let method = required(body, "HttpMethod")?.to_string();
        validate_api_method(&method)?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        if !state
            .connections
            .values()
            .any(|connection| connection.arn == connection_arn)
        {
            return Err(EventsError::ResourceNotFound(
                "Connection does not exist".into(),
            ));
        }
        if state.api_destinations.contains_key(&name) {
            return Err(EventsError::ResourceAlreadyExists(format!(
                "API destination {name} already exists"
            )));
        }
        let arn = EbArn::ApiDestination {
            region: ctx.region.into(),
            account: ctx.account.into(),
            name: name.clone(),
        }
        .to_string();
        state.api_destinations.insert(
            name.clone(),
            ApiDestination {
                name,
                arn: arn.clone(),
                connection_arn: connection_arn.clone(),
                endpoint: endpoint.clone(),
                method: method.clone(),
                rate_limit: body
                    .get("InvocationRateLimitPerSecond")
                    .and_then(Value::as_i64),
                tags: tags(body),
            },
        );
        Ok(
            json!({"ApiDestinationArn":arn,"ApiDestinationState":"ACTIVE","ConnectionArn":connection_arn,"InvocationEndpoint":endpoint,"HttpMethod":method}),
        )
    }

    async fn describe_api_destination(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Name")?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let destination = state.api_destinations.get(name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("API destination {name} does not exist"))
        })?;
        Ok(
            json!({"Name":destination.name,"ApiDestinationArn":destination.arn,"ApiDestinationState":"ACTIVE","ConnectionArn":destination.connection_arn,"InvocationEndpoint":destination.endpoint,"HttpMethod":destination.method,"InvocationRateLimitPerSecond":destination.rate_limit}),
        )
    }

    async fn delete_api_destination(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Name")?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let removed = scope
            .write()
            .await
            .api_destinations
            .remove(name)
            .ok_or_else(|| {
                EventsError::ResourceNotFound(format!("API destination {name} does not exist"))
            })?;
        Ok(json!({"ApiDestinationArn":removed.arn,"ApiDestinationState":"INACTIVE"}))
    }
}
impl EventsService {
    async fn update_connection(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Name")?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        let connection = state.connections.get_mut(name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("Connection {name} does not exist"))
        })?;
        let auth_type =
            optional(body, "AuthorizationType").unwrap_or_else(|| connection.auth_type.clone());
        let auth_parameters = body
            .get("AuthParameters")
            .cloned()
            .unwrap_or_else(|| connection.auth_parameters.clone());
        validate_connection_auth(&auth_type, &auth_parameters)?;
        connection.auth_type = auth_type;
        connection.auth_parameters = auth_parameters;
        Ok(
            json!({"ConnectionArn":connection.arn,"ConnectionState":"AUTHORIZED","AuthorizationType":connection.auth_type}),
        )
    }

    async fn list_connections(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let prefix = optional(body, "NamePrefix").unwrap_or_default();
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let connections: Vec<_> = state
            .connections
            .values()
            .filter(|connection| connection.name.starts_with(&prefix))
            .map(|connection| json!({"Name":connection.name,"ConnectionArn":connection.arn,"ConnectionState":"AUTHORIZED","AuthorizationType":connection.auth_type}))
            .collect();
        paginated_response(body, "Connections", connections, "Limit")
    }

    async fn update_api_destination(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let name = required(body, "Name")?;
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let mut state = scope.write().await;
        if let Some(connection_arn) = optional(body, "ConnectionArn") {
            if !state
                .connections
                .values()
                .any(|connection| connection.arn == connection_arn)
            {
                return Err(EventsError::ResourceNotFound(
                    "Connection does not exist".into(),
                ));
            }
        }
        let destination = state.api_destinations.get_mut(name).ok_or_else(|| {
            EventsError::ResourceNotFound(format!("API destination {name} does not exist"))
        })?;
        if let Some(value) = optional(body, "ConnectionArn") {
            destination.connection_arn = value;
        }
        if let Some(value) = optional(body, "InvocationEndpoint") {
            if !value.starts_with("https://") {
                return Err(EventsError::Validation(
                    "InvocationEndpoint must use HTTPS".into(),
                ));
            }
            destination.endpoint = value;
        }
        if let Some(value) = optional(body, "HttpMethod") {
            validate_api_method(&value)?;
            destination.method = value;
        }
        if let Some(value) = body
            .get("InvocationRateLimitPerSecond")
            .and_then(Value::as_i64)
        {
            destination.rate_limit = Some(value);
        }
        Ok(json!({"ApiDestinationArn":destination.arn,"ApiDestinationState":"ACTIVE"}))
    }

    async fn list_api_destinations(
        &self,
        ctx: &RequestContext<'_>,
        body: &Value,
    ) -> Result<Value, EventsError> {
        let prefix = optional(body, "NamePrefix").unwrap_or_default();
        let connection = optional(body, "ConnectionArn");
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let state = scope.read().await;
        let destinations: Vec<_> = state.api_destinations.values()
            .filter(|destination| destination.name.starts_with(&prefix) && connection.as_ref().is_none_or(|arn| arn == &destination.connection_arn))
            .map(|destination| json!({"Name":destination.name,"ApiDestinationArn":destination.arn,"ApiDestinationState":"ACTIVE","ConnectionArn":destination.connection_arn,"InvocationEndpoint":destination.endpoint,"HttpMethod":destination.method,"InvocationRateLimitPerSecond":destination.rate_limit}))
            .collect();
        paginated_response(body, "ApiDestinations", destinations, "Limit")
    }
}

impl EventsService {
    async fn reconcile_worker(&self, operation: &str, ctx: &RequestContext<'_>, body: &Value) {
        if !matches!(
            operation,
            "PutRule" | "EnableRule" | "DisableRule" | "DeleteRule"
        ) {
            return;
        }
        let Some(name) = body.get("Name").and_then(Value::as_str) else {
            return;
        };
        let bus = bus_name(body);
        let key = format!("{}:{}:{bus}:{name}", ctx.account, ctx.region);
        if let Ok(mut workers) = self.workers.lock() {
            if let Some(worker) = workers.remove(&key) {
                worker.abort();
            }
        }
        if operation == "DeleteRule" {
            return;
        }
        let scope = self.store.scope(ctx.account, ctx.region).await;
        let rule = {
            scope
                .read()
                .await
                .buses
                .get(&bus)
                .and_then(|bus| bus.rules.get(name))
                .cloned()
        };
        let Some(rule) = rule else {
            return;
        };
        let has_pending = self
            .store
            .pending_firings("rule", &rule.arn)
            .is_ok_and(|rows| !rows.is_empty());
        if !(has_pending || (rule.enabled() && rule.schedule_expression.is_some())) {
            return;
        }
        let expression = rule
            .schedule_expression
            .as_deref()
            .and_then(|value| schedule::parse(value, false).ok());
        let registry = self.registry.clone();
        let store = self.store.clone();
        let clock = self.clock.clone();
        let http = self.http.clone();
        let account = ctx.account.to_string();
        let region = ctx.region.to_string();
        let name = name.to_string();
        let generation = rule.generation;
        let worker = tokio::spawn(async move {
            let now = clock.now();
            let (saved_cursor, saved_anchor) = match store.firing_cursor(
                "rule",
                &rule.arn,
                generation,
                now.unix_timestamp_nanos() as i64,
                now.unix_timestamp_nanos() as i64,
            ) {
                Ok(value) => value,
                Err(_) => {
                    error!(service = "events", cause_code = "rule_cursor_unavailable");
                    return;
                }
            };
            let mut cursor =
                OffsetDateTime::from_unix_timestamp_nanos(saved_cursor as i128).unwrap_or(now);
            let anchor =
                OffsetDateTime::from_unix_timestamp_nanos(saved_anchor as i128).unwrap_or(now);
            loop {
                if !deliver_pending_rule(&store, &registry, http.as_ref(), &account, &region, &rule)
                    .await
                {
                    tokio::time::sleep(store.config.pending_delivery_retry_interval()).await;
                    continue;
                }
                if !rule.enabled() {
                    break;
                }
                let Some(expression) = expression.as_ref() else {
                    break;
                };
                let Some(due) = schedule::next_after_anchored(expression, cursor, "UTC", anchor)
                    .ok()
                    .flatten()
                else {
                    break;
                };
                schedule::sleep_until(clock.as_ref(), due).await;
                let scope = store.scope(&account, &region).await;
                let guard = scope.read().await;
                let current = guard
                    .buses
                    .get("default")
                    .and_then(|bus| bus.rules.get(&name))
                    .filter(|current| current.enabled() && current.generation == generation)
                    .cloned();
                let Some(current) = current else {
                    break;
                };
                let event = json!({"version":"0","id":Uuid::new_v4().to_string(),
                    "detail-type":"Scheduled Event","source":"aws.events","account":account,
                    "time":due.format(&Rfc3339).unwrap_or_default(),"region":region,"resources":[],"detail":{}});
                let payload = json!({"rule":current,"event":event});
                if store
                    .enqueue_firing(
                        "rule",
                        &rule.arn,
                        generation,
                        due.unix_timestamp_nanos() as i64,
                        &payload,
                    )
                    .is_err()
                {
                    error!(
                        service = "events",
                        cause_code = "rule_firing_journal_unavailable"
                    );
                    break;
                }
                drop(guard);
                if store.state_db().is_none() {
                    if let Some(registry) = registry.upgrade() {
                        let _ = deliver_rule_targets(
                            &registry,
                            &store,
                            http.as_ref(),
                            &current,
                            &event,
                            &region,
                            &account,
                        )
                        .await;
                    }
                }
                cursor = due;
            }
        });
        if let Ok(mut workers) = self.workers.lock() {
            workers.insert(key, worker);
        }
    }

    fn reap_finished_workers(&self) {
        if let Ok(mut workers) = self.workers.lock() {
            workers.retain(|_, worker| !worker.is_finished());
        }
    }

    fn abort_worker(&self, key: &str) {
        if let Ok(mut workers) = self.workers.lock() {
            if let Some(worker) = workers.remove(key) {
                worker.abort();
            }
        }
    }

    fn abort_prefix(&self, prefix: &str) {
        if let Ok(mut workers) = self.workers.lock() {
            let keys: Vec<_> = workers
                .keys()
                .filter(|key| key.starts_with(prefix))
                .cloned()
                .collect();
            for key in keys {
                if let Some(worker) = workers.remove(&key) {
                    worker.abort();
                }
            }
        }
    }
}

fn replay_worker_key(account: &str, region: &str, name: &str) -> String {
    format!("replay:{account}:{region}:{name}")
}

async fn deliver_pending_rule(
    store: &EbStore,
    registry: &Weak<ServiceRegistry>,
    http: &dyn HttpClient,
    account: &str,
    region: &str,
    rule: &Rule,
) -> bool {
    let pending = match store.pending_firings("rule", &rule.arn) {
        Ok(rows) => rows,
        Err(_) => {
            error!(
                service = "events",
                cause_code = "rule_pending_firings_unavailable"
            );
            return false;
        }
    };
    for (due_ns, payload) in pending {
        let Some((snapshot, event)) = payload
            .get("rule")
            .and_then(|value| serde_json::from_value::<Rule>(value.clone()).ok())
            .zip(payload.get("event").cloned())
        else {
            error!(service = "events", cause_code = "rule_snapshot_invalid");
            return false;
        };
        match store.firing_ready(
            "rule",
            &rule.arn,
            due_ns,
            OffsetDateTime::now_utc().unix_timestamp_nanos() as i64,
        ) {
            Ok(true) => {}
            Ok(false) => return false,
            Err(_) => {
                error!(
                    service = "events",
                    cause_code = "rule_retry_metadata_unavailable"
                );
                return false;
            }
        }
        let Some(registry) = registry.upgrade() else {
            let _ = store.defer_firing(
                "rule",
                &rule.arn,
                due_ns,
                OffsetDateTime::now_utc().unix_timestamp_nanos() as i64,
            );
            return false;
        };
        if !deliver_rule_targets(&registry, store, http, &snapshot, &event, region, account).await {
            let max_age = snapshot
                .targets
                .iter()
                .map(|target| target.retry.effective_max_age_secs())
                .max()
                .unwrap_or(RetryPolicy::MAX_EVENT_AGE_SECS);
            let outer_limit = snapshot
                .targets
                .iter()
                .map(|target| {
                    if target
                        .extra
                        .get("RetryPolicy")
                        .and_then(|value| value.get("MaximumRetryAttempts"))
                        .is_some()
                    {
                        1
                    } else {
                        RetryPolicy::MAX_RETRY_ATTEMPTS
                    }
                })
                .max()
                .unwrap_or(RetryPolicy::MAX_RETRY_ATTEMPTS);
            let now_ns = OffsetDateTime::now_utc().unix_timestamp_nanos() as i64;
            let attempts = store
                .firing_attempts("rule", &rule.arn, due_ns)
                .unwrap_or(0);
            let exhausted = attempts + 1 >= i64::from(outer_limit)
                || now_ns.saturating_sub(due_ns) >= (max_age as i64).saturating_mul(1_000_000_000);
            let result = if exhausted {
                store.terminal_firing("rule", &rule.arn, due_ns, "retry policy exhausted")
            } else {
                store.defer_firing("rule", &rule.arn, due_ns, now_ns)
            };
            if result.is_err() {
                error!(
                    service = "events",
                    cause_code = "rule_retry_metadata_unavailable"
                );
            }
            return false;
        }
        if store.complete_firing("rule", &rule.arn, due_ns).is_err() {
            error!(
                service = "events",
                cause_code = "rule_completion_unavailable"
            );
            return false;
        }
    }
    true
}

async fn deliver_rule_targets(
    registry: &ServiceRegistry,
    store: &EbStore,
    http: &dyn HttpClient,
    rule: &Rule,
    event: &Value,
    region: &str,
    account: &str,
) -> bool {
    let event_json = event.to_string();
    let ingestion = event
        .get("time")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let correlation = CorrelationContext::root();
    let mut all_delivered = true;
    for target in &rule.targets {
        let mut effective_target = target.clone();
        if effective_target.role_arn.is_none() {
            effective_target.role_arn = rule.role_arn.clone();
        }
        let context = Context {
            rule_arn: &rule.arn,
            rule_name: &rule.name,
            event_json: &event_json,
            ingestion_time: ingestion,
        };
        let payload = if matches!(EbArn::parse(&target.arn), Ok(EbArn::EventBus { .. })) {
            event_json.clone()
        } else {
            transform::apply(&target_mode(target), event, &context)
        };
        all_delivered &= deliver_event_target(
            FanoutContext {
                forwarded: Some(false),
                registry,
                store,
                http,
                region,
                account,
                accepted_at: event
                    .get("time")
                    .and_then(Value::as_str)
                    .and_then(|value| OffsetDateTime::parse(value, &Rfc3339).ok())
                    .unwrap_or_else(OffsetDateTime::now_utc),
                correlation: correlation.child(),
            },
            &effective_target,
            payload,
            &rule.arn,
            &rule.name,
        )
        .await;
    }
    all_delivered
}

async fn deliver_event_target(
    context: FanoutContext<'_>,
    target: &Target,
    payload: String,
    rule_arn: &str,
    rule_name: &str,
) -> bool {
    let FanoutContext {
        forwarded,
        registry,
        store,
        http,
        region,
        account,
        correlation,
        accepted_at,
    } = context;
    if matches!(EbArn::parse(&target.arn), Ok(EbArn::EventBus { .. })) && forwarded != Some(false) {
        return true;
    }
    let mut request = DeliveryRequest::from((target, payload.clone()));
    request.source_arn = Some(rule_arn.into());
    request.scheduled_at = Some(accepted_at);
    request.retry_second = Some(
        store
            .retry_second
            .unwrap_or(delivery::UNSCALED_RETRY_SECOND),
    );
    let request_id = correlation.flow_id.clone();
    if target.arn.split(':').nth(2) == Some("logs") {
        let result =
            delivery::deliver_logs(registry, &request, region, account, rule_name, correlation)
                .await;
        if result.is_err() {
            warn!(
                service = "events",
                operation = "PutEvents",
                request_id = %request_id,
                cause_code = "log_target_delivery_terminal",
                "Log target exhausted its delivery policy"
            );
        }
        return true;
    }
    if let Ok(EbArn::ApiDestination {
        name,
        region: arn_region,
        account: arn_account,
    }) = EbArn::parse(&target.arn)
    {
        let authorized = delivery::authorize_role_execution(
            registry,
            target.role_arn.as_deref(),
            "events",
            Some(rule_arn),
            "events:InvokeApiDestination",
            &target.arn,
            (account, region),
        );
        let scope = store.scope(account, region).await;
        let configuration = if arn_region == region && arn_account == account {
            let state = scope.read().await;
            state.api_destinations.get(&name).and_then(|destination| {
                state
                    .connections
                    .values()
                    .find(|connection| connection.arn == destination.connection_arn)
                    .map(|connection| (destination.clone(), connection.clone()))
            })
        } else {
            None
        };
        let mut delivered = false;
        if let Some((destination, connection)) = configuration.filter(|_| authorized) {
            for attempt in 0..=target.retry.maximum_attempts {
                let remaining = delivery::remaining_age_or_max(&request);
                if remaining.is_zero() {
                    break;
                }
                let outcome = tokio::time::timeout(
                    remaining,
                    invoke_api_destination_for_status(http, &destination, &connection, &payload),
                )
                .await
                .unwrap_or(ApiDelivery::RetriableFailure);
                match outcome {
                    ApiDelivery::Success(_) => {
                        delivered = true;
                        break;
                    }
                    ApiDelivery::TerminalFailure => break,
                    ApiDelivery::RetriableFailure | ApiDelivery::RetryAfter(_)
                        if attempt < target.retry.maximum_attempts =>
                    {
                        let delay = api_retry_delay(&request, attempt + 1, &outcome)
                            .min(delivery::remaining_age_or_max(&request));
                        tokio::time::sleep(delay).await;
                    }
                    ApiDelivery::RetriableFailure | ApiDelivery::RetryAfter(_) => break,
                }
            }
        }
        if !delivered {
            if let Some(request) = request.dead_letter_request(region) {
                // Exhausted target/DLQ outcomes must not reopen the original fanout.
                let _ = delivery::deliver(registry, &request, region, account).await;
                return true;
            }
        }
        if !delivered {
            warn!(
                service = "events",
                operation = "PutEvents",
                request_id = %request_id,
                cause_code = "api_target_delivery_terminal",
                "API destination exhausted its delivery policy"
            );
        }
        return true;
    }
    if registry.internal_dispatcher().is_none() {
        return false;
    }
    let target_region = match EbArn::parse(rule_arn) {
        Ok(EbArn::Rule {
            region: source_region,
            account: owner,
            bus,
            name,
        }) if source_region == region && owner == account => {
            match store.endpoints.managed_rule(account, region, &bus, &name) {
                Ok(Some(rule))
                    if rule.targets.iter().any(|configured| {
                        configured.arn == request.arn && configured.role_arn == request.role_arn
                    }) =>
                {
                    match EbArn::parse(&request.arn) {
                        Ok(destination) => Some(destination.region().to_string()),
                        Err(_) => return true,
                    }
                }
                Ok(Some(_)) | Err(_) => return true,
                Ok(None) => None,
            }
        }
        _ => None,
    };
    let result = delivery::deliver(
        registry,
        &request,
        target_region.as_deref().unwrap_or(region),
        account,
    )
    .await;
    if result.is_err() && matches!(EbArn::parse(&target.arn), Ok(EbArn::EventBus { .. })) {
        warn!(
            service = "events",
            operation = "PutEvents",
            request_id = %request_id,
            cause_code = "event_bus_delivery_terminal",
            "Event bus target exhausted its delivery policy"
        );
    }
    true
}

/// Event buses wait for the longer of the retry policy backoff and `Retry-After`.
/// The header is capped at the 24-hour maximum event age and scaled like other retry time.
fn api_retry_delay(
    request: &DeliveryRequest,
    attempt: u32,
    outcome: &ApiDelivery,
) -> std::time::Duration {
    let backoff = delivery::retry_backoff(request).delay(attempt);
    let ApiDelivery::RetryAfter(seconds) = outcome else {
        return backoff;
    };
    let retry_after = (*seconds).min(RetryPolicy::MAX_EVENT_AGE_SECS);
    let requested = request
        .retry_clock_second()
        .saturating_mul(u32::try_from(retry_after).unwrap_or(u32::MAX));
    backoff.max(requested)
}

fn validate_connection_auth(auth_type: &str, parameters: &Value) -> Result<(), EventsError> {
    let required_string = |value: &Value, key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .ok_or_else(|| EventsError::Validation(format!("AuthParameters.{key} is required")))
    };
    match auth_type {
        "API_KEY" => {
            let values = parameters.get("ApiKeyAuthParameters").unwrap_or(parameters);
            required_string(values, "ApiKeyName")?;
            required_string(values, "ApiKeyValue")?;
        }
        "BASIC" => {
            let values = parameters.get("BasicAuthParameters").unwrap_or(parameters);
            required_string(values, "Username")?;
            required_string(values, "Password")?;
        }
        "OAUTH_CLIENT_CREDENTIALS" => {
            let values = parameters.get("OAuthParameters").unwrap_or(parameters);
            let endpoint = required_string(values, "AuthorizationEndpoint")?;
            if !endpoint.starts_with("https://") {
                return Err(EventsError::Validation(
                    "OAuth AuthorizationEndpoint must use HTTPS".into(),
                ));
            }
            let clients = values.get("ClientParameters").ok_or_else(|| {
                EventsError::Validation("OAuth ClientParameters is required".into())
            })?;
            required_string(clients, "ClientID")?;
            required_string(clients, "ClientSecret")?;
            validate_api_method(
                values
                    .get("HttpMethod")
                    .and_then(Value::as_str)
                    .unwrap_or("POST"),
            )?;
        }
        _ => {
            return Err(EventsError::Validation(
                "AuthorizationType must be API_KEY, BASIC, or OAUTH_CLIENT_CREDENTIALS".into(),
            ))
        }
    }
    Ok(())
}

fn validate_api_method(method: &str) -> Result<(), EventsError> {
    let parsed = Method::from_bytes(method.as_bytes())
        .map_err(|_| EventsError::Validation("invalid HttpMethod".into()))?;
    if matches!(
        parsed,
        Method::GET
            | Method::POST
            | Method::PUT
            | Method::PATCH
            | Method::DELETE
            | Method::HEAD
            | Method::OPTIONS
    ) {
        Ok(())
    } else {
        Err(EventsError::Validation("invalid HttpMethod".into()))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ApiDelivery {
    Success(Value),
    RetriableFailure,
    /// A retriable response whose `Retry-After` asks for at least this many seconds.
    RetryAfter(u64),
    TerminalFailure,
}

#[derive(Clone, Copy)]
enum ResponseMode {
    Body,
    StatusOnly,
}

pub(crate) async fn invoke_api_destination(
    http: &dyn HttpClient,
    destination: &ApiDestination,
    connection: &Connection,
    payload: &str,
) -> ApiDelivery {
    invoke_api_destination_with_response(http, destination, connection, payload, ResponseMode::Body)
        .await
}

pub(crate) async fn invoke_api_destination_for_status(
    http: &dyn HttpClient,
    destination: &ApiDestination,
    connection: &Connection,
    payload: &str,
) -> ApiDelivery {
    invoke_api_destination_with_response(
        http,
        destination,
        connection,
        payload,
        ResponseMode::StatusOnly,
    )
    .await
}

async fn invoke_api_destination_with_response(
    http: &dyn HttpClient,
    destination: &ApiDestination,
    connection: &Connection,
    payload: &str,
    response_mode: ResponseMode,
) -> ApiDelivery {
    let Ok(method) = Method::from_bytes(destination.method.as_bytes()) else {
        return ApiDelivery::TerminalFailure;
    };
    let mut request = HttpRequest::new(method, destination.endpoint.clone());
    if apply_http_parameters(
        &mut request,
        connection.auth_parameters.get("InvocationHttpParameters"),
    )
    .is_err()
    {
        return ApiDelivery::TerminalFailure;
    }
    let auth_result = match connection.auth_type.as_str() {
        "API_KEY" => {
            let values = connection
                .auth_parameters
                .get("ApiKeyAuthParameters")
                .unwrap_or(&connection.auth_parameters);
            match (
                values.get("ApiKeyName").and_then(Value::as_str),
                values.get("ApiKeyValue").and_then(Value::as_str),
            ) {
                (Some(name), Some(value)) => request.header(name, value),
                _ => Err(HttpError::Transport),
            }
        }
        "BASIC" => {
            let values = connection
                .auth_parameters
                .get("BasicAuthParameters")
                .unwrap_or(&connection.auth_parameters);
            match (
                values.get("Username").and_then(Value::as_str),
                values.get("Password").and_then(Value::as_str),
            ) {
                (Some(username), Some(password)) => request.header(
                    "authorization",
                    &format!("Basic {}", base64(&format!("{username}:{password}"))),
                ),
                _ => Err(HttpError::Transport),
            }
        }
        "OAUTH_CLIENT_CREDENTIALS" => match oauth_token(http, &connection.auth_parameters).await {
            Ok(token) => request.header("authorization", &format!("Bearer {token}")),
            Err(error) => return api_http_failure(error),
        },
        _ => return ApiDelivery::TerminalFailure,
    };
    if auth_result.is_err() {
        return ApiDelivery::TerminalFailure;
    }
    request.body = payload.to_string();
    let delivery = match response_mode {
        ResponseMode::Body => http.send(request),
        ResponseMode::StatusOnly => http.send_for_status(request),
    };
    match tokio::time::timeout(API_DESTINATION_TIMEOUT, delivery)
        .await
        .unwrap_or(Err(HttpError::Transport))
    {
        Ok(response) if (200..300).contains(&response.status) => {
            let value = if response.body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&response.body).unwrap_or_else(|_| {
                    Value::String(String::from_utf8_lossy(&response.body).into_owned())
                })
            };
            ApiDelivery::Success(value)
        }
        // https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-api-destinations.html
        // documents the retried statuses and that a negative Retry-After stops retrying.
        Ok(response) if matches!(response.status, 401 | 407 | 409 | 429 | 500..=599) => {
            match response.retry_after {
                Some(seconds) if seconds < 0 => ApiDelivery::TerminalFailure,
                Some(seconds) => ApiDelivery::RetryAfter(seconds.unsigned_abs()),
                None => ApiDelivery::RetriableFailure,
            }
        }
        Ok(_) => ApiDelivery::TerminalFailure,
        Err(error) => api_http_failure(error),
    }
}

fn api_http_failure(error: HttpError) -> ApiDelivery {
    match error {
        // A local policy denial cannot succeed on retry; the event goes to the DLQ.
        HttpError::DestinationDenied | HttpError::InvalidRequest => ApiDelivery::TerminalFailure,
        HttpError::Transport | HttpError::ResponseTooLarge => ApiDelivery::RetriableFailure,
    }
}

fn apply_http_parameters(
    request: &mut HttpRequest,
    parameters: Option<&Value>,
) -> Result<(), HttpError> {
    let Some(parameters) = parameters else {
        return Ok(());
    };
    if let Some(headers) = parameters.get("HeaderParameters").and_then(Value::as_array) {
        for header in headers {
            if let (Some(key), Some(value)) = (
                header.get("Key").and_then(Value::as_str),
                header.get("Value").and_then(Value::as_str),
            ) {
                request.header(key, value)?;
            }
        }
    }
    if let Some(query) = parameters
        .get("QueryStringParameters")
        .and_then(Value::as_array)
    {
        append_query(
            &mut request.url,
            query.iter().filter_map(|parameter| {
                Some((
                    parameter.get("Key")?.as_str()?,
                    parameter.get("Value")?.as_str()?,
                ))
            }),
        );
    }
    Ok(())
}

async fn oauth_token(http: &dyn HttpClient, parameters: &Value) -> Result<String, HttpError> {
    let oauth = parameters.get("OAuthParameters").unwrap_or(parameters);
    let endpoint = oauth
        .get("AuthorizationEndpoint")
        .and_then(Value::as_str)
        .ok_or(HttpError::InvalidRequest)?;
    if !endpoint.starts_with("https://") {
        return Err(HttpError::InvalidRequest);
    }
    let clients = oauth
        .get("ClientParameters")
        .ok_or(HttpError::InvalidRequest)?;
    let client_id = clients
        .get("ClientID")
        .and_then(Value::as_str)
        .ok_or(HttpError::InvalidRequest)?;
    let client_secret = clients
        .get("ClientSecret")
        .and_then(Value::as_str)
        .ok_or(HttpError::InvalidRequest)?;
    let method = Method::from_bytes(
        oauth
            .get("HttpMethod")
            .and_then(Value::as_str)
            .unwrap_or("POST")
            .as_bytes(),
    )
    .map_err(|_| HttpError::InvalidRequest)?;
    let http_parameters = oauth.get("OAuthHttpParameters");
    let mut request = HttpRequest::new(method.clone(), endpoint);
    apply_http_parameters(&mut request, http_parameters)?;
    let mut form = vec![
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("client_secret", client_secret),
    ];
    if let Some(body_parameters) = http_parameters
        .and_then(|value| value.get("BodyParameters"))
        .and_then(Value::as_array)
    {
        form.extend(body_parameters.iter().filter_map(|parameter| {
            Some((
                parameter.get("Key")?.as_str()?,
                parameter.get("Value")?.as_str()?,
            ))
        }));
    }
    if method == Method::GET {
        append_query(&mut request.url, form);
    } else {
        request.body = form_body(form);
        request.header("content-type", "application/x-www-form-urlencoded")?;
    }
    let response = http.send(request).await?;
    if !(200..300).contains(&response.status) {
        return Err(HttpError::Transport);
    }
    serde_json::from_slice::<Value>(&response.body)
        .ok()
        .and_then(|value| value.get("access_token")?.as_str().map(str::to_string))
        .ok_or(HttpError::Transport)
}

fn append_query<'a>(url: &mut String, values: impl IntoIterator<Item = (&'a str, &'a str)>) {
    for (key, value) in values {
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(&form_encode(key));
        url.push('=');
        url.push_str(&form_encode(value));
    }
}

fn form_body<'a>(values: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    values
        .into_iter()
        .map(|(key, value)| format!("{}={}", form_encode(key), form_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn base64(value: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = value.as_bytes();
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        output.push(char::from(TABLE[((value >> 18) & 63) as usize]));
        output.push(char::from(TABLE[((value >> 12) & 63) as usize]));
        output.push(if chunk.len() > 1 {
            char::from(TABLE[((value >> 6) & 63) as usize])
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            char::from(TABLE[(value & 63) as usize])
        } else {
            '='
        });
    }
    output
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn forwarding_provenance_blocks_same_account_third_bus() {
        let registry = ServiceRegistry::with_known_services();
        let store = EbStore::new();
        let http = crate::http_client::CurlHttpClient::default();
        let target = parse_target(&json!({"Id":"third", "Arn":"arn:aws:events:us-east-1:111111111111:event-bus/third", "RoleArn":"arn:aws:iam::111111111111:role/events", "DeadLetterConfig":{"Arn":"arn:aws:sqs:us-east-1:111111111111:dlq"}})).unwrap();
        for forwarded in [Some(true), None, Some(false)] {
            let complete = deliver_event_target(
                FanoutContext {
                    forwarded,
                    registry: &registry,
                    store: &store,
                    http: &http,
                    region: "us-east-1",
                    account: "111111111111",
                    correlation: CorrelationContext::root(),
                    accepted_at: OffsetDateTime::now_utc(),
                },
                &target,
                "{}".into(),
                "arn:aws:events:us-east-1:111111111111:rule/source",
                "source",
            )
            .await;
            assert_eq!(complete, forwarded != Some(false));
        }
    }

    use super::*;

    #[test]
    fn event_bus_policy_statement_update_preserves_other_permissions() {
        let first = json!({"Sid":"First","Effect":"Allow"});
        let second = json!({"Sid":"Second","Effect":"Deny"});
        let initial = json!({"Version":"2012-10-17","Statement":first});
        let merged = upsert_bus_policy_statement(Some(&initial), second.clone()).unwrap();
        assert_eq!(merged["Statement"], json!([first, second]));
        let updated = json!({"Sid":"First","Effect":"Deny"});
        let replaced = upsert_bus_policy_statement(Some(&merged), updated.clone()).unwrap();
        assert_eq!(replaced["Statement"], json!([second, updated]));
    }

    #[test]
    fn detail_validation_preserves_nested_json() {
        let raw: Value = serde_json::from_str("{\"nested\":{\"n\":1},\"a\":[true,null]}").unwrap();
        assert!(raw.is_object());
        assert_eq!(raw["nested"]["n"], 1);
    }

    #[test]
    fn oauth_connection_parameters_are_validated_without_external_processes() {
        let valid = json!({
            "OAuthParameters": {
                "AuthorizationEndpoint": "https://auth.example/token",
                "HttpMethod": "POST",
                "ClientParameters": {"ClientID":"client","ClientSecret":"secret"}
            }
        });
        assert!(validate_connection_auth("OAUTH_CLIENT_CREDENTIALS", &valid).is_ok());
        assert!(validate_connection_auth(
            "OAUTH_CLIENT_CREDENTIALS",
            &json!({"OAuthParameters":{"AuthorizationEndpoint":"https://auth.example/token"}})
        )
        .is_err());
        assert!(validate_api_method("TRACE").is_err());
    }

    #[tokio::test]
    async fn api_destination_deadline_cancels_pending_request_after_five_seconds() {
        use crate::http_client::HttpResponse;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        struct Pending {
            dropped: Arc<AtomicBool>,
        }
        struct Cancellation(Arc<AtomicBool>);
        impl Drop for Cancellation {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        #[async_trait::async_trait]
        impl HttpClient for Pending {
            async fn send(&self, _: HttpRequest) -> Result<HttpResponse, HttpError> {
                let _cancellation = Cancellation(self.dropped.clone());
                std::future::pending().await
            }
        }
        let http = Pending {
            dropped: Arc::new(AtomicBool::new(false)),
        };
        let destination = ApiDestination {
            name: "deadline".into(),
            arn: "arn:aws:events:us-east-1:000000000000:api-destination/deadline".into(),
            connection_arn: "arn:aws:events:us-east-1:000000000000:connection/deadline".into(),
            endpoint: "https://example.invalid/invoke".into(),
            method: "POST".into(),
            rate_limit: None,
            tags: BTreeMap::new(),
        };
        let connection = Connection {
            name: "deadline".into(),
            arn: destination.connection_arn.clone(),
            auth_type: "API_KEY".into(),
            auth_parameters: json!({"ApiKeyAuthParameters":{"ApiKeyName":"x-api-key","ApiKeyValue":"fictional-key"}}),
            tags: BTreeMap::new(),
        };
        let started = tokio::time::Instant::now();
        assert_eq!(
            tokio::time::timeout(
                std::time::Duration::from_secs(8),
                invoke_api_destination(&http, &destination, &connection, "{}"),
            )
            .await
            .expect("the destination deadline must cancel a pending request"),
            ApiDelivery::RetriableFailure
        );
        assert!(started.elapsed() >= std::time::Duration::from_secs(5));
        assert!(http.dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn classic_api_destination_uses_status_without_reading_or_retrying_a_success_body() {
        use crate::http_client::HttpResponse;
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct StatusClient {
            status_reads: AtomicUsize,
            body_reads: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl HttpClient for StatusClient {
            async fn send(&self, _: HttpRequest) -> Result<HttpResponse, HttpError> {
                self.body_reads.fetch_add(1, Ordering::SeqCst);
                Err(HttpError::ResponseTooLarge)
            }
            async fn send_for_status(&self, _: HttpRequest) -> Result<HttpResponse, HttpError> {
                self.status_reads.fetch_add(1, Ordering::SeqCst);
                Ok(HttpResponse {
                    status: 202,
                    body: Vec::new(),
                    retry_after: None,
                })
            }
        }
        let client = StatusClient {
            status_reads: AtomicUsize::new(0),
            body_reads: AtomicUsize::new(0),
        };
        let destination = ApiDestination {
            name: "owned-status".into(),
            arn: "arn:aws:events:us-east-1:000000000000:api-destination/owned-status".into(),
            connection_arn: "arn:aws:events:us-east-1:000000000000:connection/owned-status".into(),
            endpoint: "https://owned-status.invalid/invoke".into(),
            method: "POST".into(),
            rate_limit: None,
            tags: BTreeMap::new(),
        };
        let connection = Connection {
            name: "owned-status".into(),
            arn: destination.connection_arn.clone(),
            auth_type: "API_KEY".into(),
            auth_parameters: json!({"ApiKeyAuthParameters":{"ApiKeyName":"x-api-key","ApiKeyValue":"fictional-key"}}),
            tags: BTreeMap::new(),
        };
        assert_eq!(
            invoke_api_destination_for_status(&client, &destination, &connection, "{}").await,
            ApiDelivery::Success(Value::Null)
        );
        assert_eq!(client.status_reads.load(Ordering::SeqCst), 1);
        assert_eq!(client.body_reads.load(Ordering::SeqCst), 0);
        assert_eq!(
            invoke_api_destination(&client, &destination, &connection, "{}").await,
            ApiDelivery::RetriableFailure
        );
        assert_eq!(client.status_reads.load(Ordering::SeqCst), 1);
        assert_eq!(client.body_reads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn retry_after_extends_but_never_shortens_the_policy_backoff() {
        let request = DeliveryRequest {
            source_service: "events",
            source_arn: None,
            arn: "arn:aws:events:us-east-1:000000000000:api-destination/owned".into(),
            payload: "{}".into(),
            role_arn: None,
            sqs_parameters: None,
            target_parameters: None,
            retry: RetryPolicy {
                maximum_attempts: 3,
                maximum_age_seconds: None,
            },
            dead_letter_arn: None,
            scheduled_at: None,
            retry_second: Some(std::time::Duration::from_millis(1)),
        };
        let ms = std::time::Duration::from_millis;
        for _ in 0..32 {
            assert!(api_retry_delay(&request, 1, &ApiDelivery::RetriableFailure) < ms(30));
            assert!(api_retry_delay(&request, 1, &ApiDelivery::RetryAfter(0)) < ms(30));
            assert_eq!(
                api_retry_delay(&request, 1, &ApiDelivery::RetryAfter(30)),
                ms(30)
            );
        }
        assert_eq!(
            api_retry_delay(&request, 1, &ApiDelivery::RetryAfter(u64::MAX)),
            std::time::Duration::from_millis(86_400)
        );
    }

    #[tokio::test]
    async fn local_body_budget_failure_retains_existing_destination_retry_classification() {
        use crate::http_client::HttpResponse;
        struct Fixed(Result<HttpResponse, HttpError>);
        #[async_trait::async_trait]
        impl HttpClient for Fixed {
            async fn send(&self, _: HttpRequest) -> Result<HttpResponse, HttpError> {
                self.0.clone()
            }
        }
        let destination = ApiDestination {
            name: "owned-budget".into(),
            arn: "arn:aws:events:us-east-1:000000000000:api-destination/owned-budget".into(),
            connection_arn: "arn:aws:events:us-east-1:000000000000:connection/owned-budget".into(),
            endpoint: "https://owned-budget.invalid/invoke".into(),
            method: "POST".into(),
            rate_limit: None,
            tags: BTreeMap::new(),
        };
        let connection = Connection {
            name: "owned-budget".into(),
            arn: destination.connection_arn.clone(),
            auth_type: "API_KEY".into(),
            auth_parameters: json!({"ApiKeyAuthParameters":{"ApiKeyName":"x-api-key","ApiKeyValue":"fictional-key"}}),
            tags: BTreeMap::new(),
        };
        for (reply, expected) in [
            (
                Err(HttpError::ResponseTooLarge),
                ApiDelivery::RetriableFailure,
            ),
            (Err(HttpError::Transport), ApiDelivery::RetriableFailure),
            (
                Err(HttpError::DestinationDenied),
                ApiDelivery::TerminalFailure,
            ),
            (Err(HttpError::InvalidRequest), ApiDelivery::TerminalFailure),
            (
                Ok(HttpResponse {
                    status: 429,
                    body: Vec::new(),
                    retry_after: Some(7),
                }),
                ApiDelivery::RetryAfter(7),
            ),
            (
                Ok(HttpResponse {
                    status: 503,
                    body: Vec::new(),
                    retry_after: Some(-1),
                }),
                ApiDelivery::TerminalFailure,
            ),
            (
                Ok(HttpResponse {
                    status: 400,
                    body: Vec::new(),
                    retry_after: Some(5),
                }),
                ApiDelivery::TerminalFailure,
            ),
            (
                Ok(HttpResponse {
                    status: 503,
                    body: Vec::new(),
                    retry_after: None,
                }),
                ApiDelivery::RetriableFailure,
            ),
            (
                Ok(HttpResponse {
                    status: 429,
                    body: Vec::new(),
                    retry_after: None,
                }),
                ApiDelivery::RetriableFailure,
            ),
            (
                Ok(HttpResponse {
                    status: 403,
                    body: Vec::new(),
                    retry_after: None,
                }),
                ApiDelivery::TerminalFailure,
            ),
            (
                Ok(HttpResponse {
                    status: 201,
                    body: b"{}".to_vec(),
                    retry_after: None,
                }),
                ApiDelivery::Success(json!({})),
            ),
        ] {
            assert_eq!(
                invoke_api_destination(&Fixed(reply), &destination, &connection, "{}").await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn oauth_policy_failures_are_terminal_before_the_destination_is_contacted() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct FailedOAuth {
            error: HttpError,
            calls: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl HttpClient for FailedOAuth {
            async fn send(
                &self,
                request: HttpRequest,
            ) -> Result<crate::http_client::HttpResponse, HttpError> {
                assert_eq!(request.url, "https://auth.example/token");
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(self.error)
            }
        }
        let destination = ApiDestination {
            name: "oauth-policy".into(),
            arn: "arn:aws:events:us-east-1:000000000000:api-destination/oauth-policy".into(),
            connection_arn: "arn:aws:events:us-east-1:000000000000:connection/oauth-policy".into(),
            endpoint: "https://api.example/invoke".into(),
            method: "POST".into(),
            rate_limit: None,
            tags: BTreeMap::new(),
        };
        let connection = Connection {
            name: "oauth-policy".into(),
            arn: destination.connection_arn.clone(),
            auth_type: "OAUTH_CLIENT_CREDENTIALS".into(),
            auth_parameters: json!({"OAuthParameters": {
                "AuthorizationEndpoint":"https://auth.example/token",
                "ClientParameters":{"ClientID":"client","ClientSecret":"fictional-secret"}
            }}),
            tags: BTreeMap::new(),
        };
        for (error, expected) in [
            (HttpError::DestinationDenied, ApiDelivery::TerminalFailure),
            (HttpError::InvalidRequest, ApiDelivery::TerminalFailure),
            (HttpError::Transport, ApiDelivery::RetriableFailure),
            (HttpError::ResponseTooLarge, ApiDelivery::RetriableFailure),
        ] {
            let http = FailedOAuth {
                error,
                calls: AtomicUsize::new(0),
            };
            assert_eq!(
                invoke_api_destination(&http, &destination, &connection, "{}").await,
                expected
            );
            assert_eq!(
                invoke_api_destination_for_status(&http, &destination, &connection, "{}").await,
                expected
            );
            assert_eq!(http.calls.load(Ordering::SeqCst), 2);
        }
    }

    #[tokio::test]
    async fn injectable_http_client_records_api_key_basic_and_oauth() {
        use std::collections::VecDeque;

        use crate::http_client::HttpResponse;

        struct Recorder {
            requests: Mutex<Vec<HttpRequest>>,
            responses: Mutex<VecDeque<HttpResponse>>,
        }

        #[async_trait::async_trait]
        impl HttpClient for Recorder {
            async fn send(
                &self,
                request: HttpRequest,
            ) -> Result<HttpResponse, crate::http_client::HttpError> {
                self.requests.lock().unwrap().push(request);
                self.responses
                    .lock()
                    .unwrap()
                    .pop_front()
                    .ok_or(crate::http_client::HttpError::Transport)
            }
        }

        let http = Recorder {
            requests: Mutex::new(Vec::new()),
            responses: Mutex::new(VecDeque::from([
                HttpResponse {
                    status: 200,
                    body: br#"{"access_token":"test-token"}"#.to_vec(),
                    retry_after: None,
                },
                HttpResponse {
                    status: 200,
                    body: br#"{"auth":"oauth"}"#.to_vec(),
                    retry_after: None,
                },
                HttpResponse {
                    status: 200,
                    body: br#"{"auth":"api-key"}"#.to_vec(),
                    retry_after: None,
                },
                HttpResponse {
                    status: 200,
                    body: br#"{"auth":"basic"}"#.to_vec(),
                    retry_after: None,
                },
            ])),
        };
        let destination = ApiDestination {
            name: "api".into(),
            arn: "arn:aws:events:r:a:api-destination/api".into(),
            connection_arn: "arn:aws:events:r:a:connection/c".into(),
            endpoint: "https://api.example/invoke".into(),
            method: "POST".into(),
            rate_limit: None,
            tags: BTreeMap::new(),
        };
        let oauth = Connection {
            name: "oauth".into(),
            arn: destination.connection_arn.clone(),
            auth_type: "OAUTH_CLIENT_CREDENTIALS".into(),
            auth_parameters: json!({
                "OAuthParameters": {
                    "AuthorizationEndpoint": "https://auth.example/token",
                    "HttpMethod": "POST",
                    "ClientParameters": {"ClientID":"client","ClientSecret":"secret"}
                }
            }),
            tags: BTreeMap::new(),
        };
        assert_eq!(
            invoke_api_destination(&http, &destination, &oauth, "{\"ok\":true}").await,
            ApiDelivery::Success(json!({"auth":"oauth"}))
        );
        let api_key = Connection {
            name: "key".into(),
            arn: destination.connection_arn.clone(),
            auth_type: "API_KEY".into(),
            auth_parameters: json!({"ApiKeyAuthParameters":{"ApiKeyName":"x-api-key","ApiKeyValue":"key-secret"}}),
            tags: BTreeMap::new(),
        };
        assert!(matches!(
            invoke_api_destination(&http, &destination, &api_key, "{}").await,
            ApiDelivery::Success(_)
        ));
        let basic = Connection {
            name: "basic".into(),
            arn: destination.connection_arn.clone(),
            auth_type: "BASIC".into(),
            auth_parameters: json!({"BasicAuthParameters":{"Username":"user","Password":"pass"}}),
            tags: BTreeMap::new(),
        };
        assert!(matches!(
            invoke_api_destination(&http, &destination, &basic, "{}").await,
            ApiDelivery::Success(_)
        ));

        for status in [401, 407, 409, 429, 500, 503, 599] {
            http.responses.lock().unwrap().push_back(HttpResponse {
                status,
                body: Vec::new(),
                retry_after: None,
            });
            assert_eq!(
                invoke_api_destination(&http, &destination, &api_key, "{}").await,
                ApiDelivery::RetriableFailure,
                "HTTP {status}"
            );
        }
        for status in [100, 300, 400, 403, 404, 408, 410, 422, 499] {
            http.responses.lock().unwrap().push_back(HttpResponse {
                status,
                body: Vec::new(),
                retry_after: None,
            });
            assert_eq!(
                invoke_api_destination(&http, &destination, &api_key, "{}").await,
                ApiDelivery::TerminalFailure,
                "HTTP {status}"
            );
        }
        for status in [301, 302, 303, 307, 308] {
            http.responses.lock().unwrap().push_back(HttpResponse {
                status,
                body: Vec::new(),
                retry_after: None,
            });
            assert_eq!(
                invoke_api_destination(&http, &destination, &api_key, "{}").await,
                ApiDelivery::TerminalFailure
            );
            let count = http.requests.lock().unwrap().len();
            http.responses.lock().unwrap().push_back(HttpResponse {
                status,
                body: br#"{"access_token":"must-not-be-used"}"#.to_vec(),
                retry_after: None,
            });
            assert_eq!(
                invoke_api_destination(&http, &destination, &oauth, "{}").await,
                ApiDelivery::RetriableFailure
            );
            assert_eq!(http.requests.lock().unwrap().len(), count + 1);
        }

        let requests = http.requests.lock().unwrap();
        assert!(requests[0].body.contains("client_secret=secret"));
        assert_eq!(
            requests[1]
                .headers
                .iter()
                .find(|(name, _)| name == "authorization")
                .map(|(_, value)| value.as_str()),
            Some("Bearer test-token")
        );
        assert!(requests[2]
            .headers
            .contains(&("x-api-key".into(), "key-secret".into())));
        assert!(requests[3]
            .headers
            .contains(&("authorization".into(), "Basic dXNlcjpwYXNz".into())));
    }

    #[test]
    fn target_rejects_multiple_input_modes() {
        assert!(parse_target(
            &json!({"Id":"x","Arn":"arn:aws:sqs:r:a:q","Input":"{}","InputPath":"$.detail"})
        )
        .is_err());
    }

    #[test]
    fn classic_retry_defaults_and_explicit_zero_are_validated() {
        let mut input = json!({"Id":"retry","Arn":"arn:aws:sqs:us-east-1:000000000000:q"});
        let target = parse_target(&input).unwrap();
        assert_eq!(target.retry.maximum_attempts, 185);
        assert_eq!(target.retry.maximum_age_seconds, Some(86400));
        input["RetryPolicy"] = json!({"MaximumRetryAttempts":0});
        assert_eq!(parse_target(&input).unwrap().retry.maximum_attempts, 0);
        for invalid in [
            json!({"MaximumRetryAttempts":186}),
            json!({"MaximumRetryAttempts":-1}),
            json!({"MaximumRetryAttempts":1.5}),
            json!({"MaximumEventAgeInSeconds":59}),
            json!({"MaximumEventAgeInSeconds":86401}),
            json!(null),
        ] {
            input["RetryPolicy"] = invalid;
            assert!(parse_target(&input).is_err());
        }
    }

    #[test]
    fn target_rejects_invalid_input_transformer_map() {
        let base = "arn:aws:sqs:us-east-1:000000000000:q";
        for transformer in [
            json!({"InputTemplate":"<x>","InputPathsMap":{"x":42}}),
            json!({"InputTemplate":"<x>","InputPathsMap":{"x":"not-a-path"}}),
            json!({"InputTemplate":"<x>","InputPathsMap":{"bad.key":"$.detail.x"}}),
            json!({"InputTemplate":"","InputPathsMap":{}}),
        ] {
            assert!(
                parse_target(&json!({"Id":"x","Arn":base,"InputTransformer":transformer})).is_err()
            );
        }
    }

    #[test]
    fn pagination_is_deterministic_and_validated() {
        let values = vec![json!("a"), json!("b"), json!("c")];
        let first =
            paginated_response(&json!({"Limit":2}), "Items", values.clone(), "Limit").unwrap();
        assert_eq!(first["Items"], json!(["a", "b"]));
        assert_eq!(first["NextToken"], "2");

        let second = paginated_response(
            &json!({"Limit":2,"NextToken":first["NextToken"]}),
            "Items",
            values,
            "Limit",
        )
        .unwrap();
        assert_eq!(second["Items"], json!(["c"]));
        assert!(second.get("NextToken").is_none());
        assert!(paginated_response(&json!({"Limit":0}), "Items", vec![], "Limit").is_err());
        assert!(paginated_response(
            &json!({"NextToken":"not-a-token"}),
            "Items",
            vec![],
            "Limit"
        )
        .is_err());
    }

    #[test]
    fn retention_is_validated_and_prunes_at_the_boundary() {
        assert!(retention_days(&json!({"RetentionDays":-1})).is_err());
        assert!(retention_days(&json!({"RetentionDays":"1"})).is_err());
        assert_eq!(
            retention_days(&json!({"RetentionDays":0})).unwrap(),
            Some(0)
        );

        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let mut archive = Archive {
            name: "archive".into(),
            arn: "arn:aws:events:r:a:archive/archive".into(),
            source_arn: "arn:aws:events:r:a:event-bus/default".into(),
            description: None,
            event_pattern: None,
            retention_days: 1,
            tags: BTreeMap::new(),
            events: vec![
                ArchivedEvent {
                    forwarded: Some(false),
                    event: json!({"id":"expired"}),
                    time: now - time::Duration::days(1) - time::Duration::seconds(1),
                },
                ArchivedEvent {
                    forwarded: Some(false),
                    event: json!({"id":"boundary"}),
                    time: now - time::Duration::days(1),
                },
            ],
        };
        prune_archive(&mut archive, now);
        assert_eq!(archive.events.len(), 1);
        assert_eq!(archive.events[0].event["id"], "boundary");
    }

    struct FixedClock(OffsetDateTime);

    impl Clock for FixedClock {
        fn now(&self) -> OffsetDateTime {
            self.0
        }
    }

    fn test_service(now: OffsetDateTime) -> EventsService {
        EventsService::new(
            Arc::new(EbStore::new()),
            Weak::new(),
            Arc::new(FixedClock(now)),
            Arc::new(crate::http_client::CurlHttpClient::default()),
        )
    }

    #[tokio::test]
    async fn target_rules_are_listed_only_for_the_selected_event_bus() {
        let service = test_service(OffsetDateTime::now_utc());
        let ctx = RequestContext {
            account: "111111111111",
            region: "us-east-1",
            request_id: "list-target-rules",
        };
        let target = "arn:aws:sqs:us-east-1:111111111111:orders";
        let custom = service
            .dispatch("CreateEventBus", &ctx, &json!({"Name":"custom"}))
            .await
            .unwrap();
        for (bus, rule) in [("default", "default-rule"), ("custom", "custom-rule")] {
            service
                .dispatch(
                    "PutRule",
                    &ctx,
                    &json!({
                        "EventBusName":bus, "Name":rule, "EventPattern":"{\"source\":[\"orders\"]}"
                    }),
                )
                .await
                .unwrap();
            service
                .dispatch(
                    "PutTargets",
                    &ctx,
                    &json!({
                        "EventBusName":bus, "Rule":rule, "Targets":[{"Id":"queue", "Arn":target}]
                    }),
                )
                .await
                .unwrap();
        }
        for (selector, expected) in [
            (json!({"TargetArn":target}), "default-rule"),
            (
                json!({"TargetArn":target,"EventBusName":"custom"}),
                "custom-rule",
            ),
            (
                json!({"TargetArn":target,"EventBusName":custom["EventBusArn"]}),
                "custom-rule",
            ),
        ] {
            let page = service
                .dispatch("ListRuleNamesByTarget", &ctx, &selector)
                .await
                .unwrap();
            assert_eq!(page["RuleNames"], json!([expected]));
        }
        for bus in [
            "missing",
            "arn:aws:events:us-east-1:222222222222:event-bus/custom",
        ] {
            assert!(matches!(
                service
                    .dispatch(
                        "ListRuleNamesByTarget",
                        &ctx,
                        &json!({
                            "TargetArn": target, "EventBusName":bus
                        })
                    )
                    .await,
                Err(EventsError::ResourceNotFound(_))
            ));
        }
    }

    #[tokio::test]
    async fn missing_event_bus_does_not_create_scopes_and_own_default_remains_implicit() {
        let service = test_service(OffsetDateTime::now_utc());
        let ctx = RequestContext {
            account: "111111111111",
            region: "us-east-1",
            request_id: "missing",
        };
        for selector in [
            "missing",
            "arn:aws:events:us-east-1:222222222222:event-bus/missing",
            "arn:aws:events:us-east-1:222222222222:event-bus/default",
        ] {
            let result = service.dispatch("PutEvents", &ctx, &json!({"Entries":[{
                "Source":"app.orders", "DetailType":"created", "Detail":"{}", "EventBusName":selector
            }]})).await.unwrap();
            assert_eq!(result["FailedEntryCount"], 0);
            assert!(service
                .store
                .scope_if_present(ctx.account, ctx.region)
                .is_none());
            assert!(service
                .store
                .scope_if_present("222222222222", ctx.region)
                .is_none());
            assert!(service.store.pending_fanouts().await.unwrap().is_empty());
        }
        let accepted = service
            .dispatch(
                "PutEvents",
                &ctx,
                &json!({"Entries":[{
                    "Source":"app.orders", "DetailType":"created", "Detail":"{}"
                }]}),
            )
            .await
            .unwrap();
        assert_eq!(accepted["FailedEntryCount"], 0);
        assert!(service
            .store
            .scope_if_present(ctx.account, ctx.region)
            .is_some());
        assert_eq!(service.store.pending_fanouts().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn put_events_reports_malformed_detail_without_dropping_other_entries() {
        let service = test_service(OffsetDateTime::now_utc());
        let ctx = RequestContext {
            account: "111111111111",
            region: "us-east-1",
            request_id: "batch",
        };
        let result = service
            .dispatch(
                "PutEvents",
                &ctx,
                &json!({"Entries":[
                    {"Source":"app.orders", "DetailType":"created", "Detail":"{\"order\":1}"},
                    {"Source":"app.orders", "DetailType":"created", "Detail":"{"},
                    {"Source":"app.orders", "DetailType":"created", "Detail":"{\"order\":3}"}
                ]}),
            )
            .await
            .unwrap();
        // https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutEventsResultEntry.html
        assert_eq!(result["FailedEntryCount"], 1);
        let entries = result["Entries"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1]["ErrorCode"], "MalformedDetail");
        assert!(entries[1].get("EventId").is_none());

        let pending = service.store.pending_fanouts().await.unwrap();
        assert_eq!(pending.len(), 2);
        for (index, order) in [(0, 1), (2, 3)] {
            let id = entries[index]["EventId"].as_str().unwrap();
            let published = pending
                .iter()
                .find(|event| event.event["id"] == id)
                .unwrap();
            assert_eq!(published.event["detail"]["order"], order);
        }
    }

    #[tokio::test]
    async fn malformed_event_bus_rejects_batch_before_accepting_events() {
        let service = test_service(OffsetDateTime::now_utc());
        let ctx = RequestContext {
            account: "111111111111",
            region: "us-east-1",
            request_id: "malformed-bus",
        };
        let implicit = json!({"Source":"app.orders","DetailType":"created","Detail":"{}"});
        // AWS PutEventsRequestEntry models EventBusName as an optional string.
        for invalid in [json!(17), json!({}), Value::Null] {
            let mut malformed = implicit.clone();
            malformed["EventBusName"] = invalid;
            let result = service
                .dispatch("PutEvents", &ctx, &json!({"Entries":[implicit, malformed]}))
                .await;
            assert!(matches!(result, Err(EventsError::Validation(_))));
            assert!(service
                .store
                .scope_if_present(ctx.account, ctx.region)
                .is_none());
            assert!(service.store.pending_fanouts().await.unwrap().is_empty());
        }

        let result = service
            .dispatch("PutEvents", &ctx, &json!({"Entries":[implicit]}))
            .await
            .unwrap();
        assert_eq!(result["FailedEntryCount"], 0);
        assert_eq!(service.store.pending_fanouts().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn mixed_put_events_authorization_preserves_order_and_only_accepts_allowed_work() {
        let service = test_service(OffsetDateTime::now_utc());
        let caller = RequestContext {
            account: "111111111111",
            region: "us-east-1",
            request_id: "batch",
        };
        for owner in ["222222222222", "333333333333"] {
            let receiver = RequestContext {
                account: owner,
                ..caller.clone()
            };
            service
                .dispatch("CreateEventBus", &receiver, &json!({"Name":"shared"}))
                .await
                .unwrap();
        }
        let body = json!({"Entries":[
            {"Source":"app.orders", "DetailType":"created", "Detail":"{}", "EventBusName":"arn:aws:events:us-east-1:333333333333:event-bus/shared"},
            {"Source":"app.orders", "DetailType":"created", "Detail":"{}", "EventBusName":"arn:aws:events:us-east-1:222222222222:event-bus/shared"}
        ]});
        let result = service
            .dispatch_with_producer(
                "PutEvents",
                &caller,
                &body,
                RequestAuthorization {
                    endpoint: None,
                    forwarded_event: None,
                    producer: ProducerScope::Untrusted,
                    entry_results: Some(vec![Err(EventsError::unexplained_denial()), Ok(())]),
                },
            )
            .await
            .unwrap();
        assert_eq!(result["FailedEntryCount"], 1);
        assert_eq!(result["Entries"][0]["ErrorCode"], "AccessDeniedException");
        assert!(result["Entries"][1]["EventId"].is_string());
        let pending = service.store.pending_fanouts().await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].account, "222222222222");
        assert_eq!(pending[0].event["account"], caller.account);
        let mismatch = service
            .dispatch_with_producer(
                "PutEvents",
                &caller,
                &body,
                RequestAuthorization {
                    endpoint: None,
                    forwarded_event: None,
                    producer: ProducerScope::Untrusted,
                    entry_results: Some(vec![Ok(())]),
                },
            )
            .await;
        assert!(matches!(mismatch, Err(EventsError::Internal(_))));
        assert_eq!(service.store.pending_fanouts().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn unsupported_bus_target_admission_preserves_existing_rule_targets() {
        let service = test_service(OffsetDateTime::now_utc());
        let ctx = RequestContext {
            account: "111111111111",
            region: "us-east-1",
            request_id: "targets",
        };
        service
            .dispatch(
                "PutRule",
                &ctx,
                &json!({"Name":"orders", "EventPattern":"{\"source\":[\"app.orders\"]}"}),
            )
            .await
            .unwrap();
        let initial = service
            .dispatch(
                "PutTargets",
                &ctx,
                &json!({"Rule":"orders", "Targets":[
                    {"Id":"queue", "Arn":"arn:aws:sqs:us-east-1:222222222222:orders"},
                    {"Id":"bus", "Arn":"arn:aws:events:us-east-1:111111111111:event-bus/local", "RoleArn":"arn:aws:iam::111111111111:role/events"}
                ]}),
            )
            .await
            .unwrap();
        assert_eq!(initial["FailedEntryCount"], 0);
        let previous = service
            .dispatch("ListTargetsByRule", &ctx, &json!({"Rule":"orders"}))
            .await
            .unwrap();
        for arn in [
            "arn:aws:events:us-east-1:222222222222:event-bus/shared",
            "arn:aws:events:us-west-2:111111111111:event-bus/shared",
        ] {
            let rejected = service.dispatch("PutTargets", &ctx, &json!({"Rule":"orders", "Targets":[
                {"Id":"bus", "Arn":"arn:aws:events:us-east-1:111111111111:event-bus/replacement", "RoleArn":"arn:aws:iam::111111111111:role/events"},
                {"Id":"unsupported", "Arn":arn}
            ]})).await;
            assert!(matches!(
                rejected,
                Err(EventsError::NotImplemented(_) | EventsError::Validation(_))
            ));
            let current = service
                .dispatch("ListTargetsByRule", &ctx, &json!({"Rule":"orders"}))
                .await
                .unwrap();
            assert_eq!(current, previous);
        }
    }

    #[tokio::test]
    async fn target_query_roundtrips_supported_parameters_without_extra_metadata() {
        let service = test_service(OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap());
        let ctx = RequestContext {
            account: "000000000000",
            region: "us-east-1",
            request_id: "roundtrip",
        };
        service
            .put_rule(
                &ctx,
                &json!({"Name":"ledger", "EventPattern":"{\"source\":[\"order-app.ledger\"]}"}),
            )
            .await
            .unwrap();
        let targets = json!([
            {"Id":"stream", "Arn":"arn:aws:kinesis:us-east-1:000000000000:stream/ledger",
             "RoleArn":"arn:aws:iam::000000000000:role/events", "InputPath":"$.detail",
             "KinesisParameters":{"PartitionKeyPath":"$.detail.ledgerId"},
             "RetryPolicy":{"MaximumRetryAttempts":2,"MaximumEventAgeInSeconds":1800},
             "DeadLetterConfig":{"Arn":"arn:aws:sqs:us-east-1:000000000000:errors"},
             "InternalMetadata":"must-not-leak"},
            {"Id":"queue", "Arn":"arn:aws:sqs:us-east-1:000000000000:ledger.fifo",
             "SqsParameters":{"MessageGroupId":"ledger"}, "Input":"{\"ledgerId\":\"one\"}"}
        ]);
        let added = service
            .put_targets(&ctx, &json!({"Rule":"ledger","Targets":targets}))
            .await
            .unwrap();
        assert_eq!(added["FailedEntryCount"], 0);
        let result = service
            .list_targets(&ctx, &json!({"Rule":"ledger"}))
            .await
            .unwrap();
        let returned = result["Targets"].as_array().unwrap();
        assert_eq!(returned.len(), 2);
        for target in returned {
            let original = targets
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["Id"] == target["Id"])
                .unwrap();
            let mut expected = original.clone();
            expected.as_object_mut().unwrap().remove("InternalMetadata");
            assert_eq!(*target, expected);
        }
    }

    #[tokio::test]
    async fn archive_reads_updates_and_replay_prune_expired_events() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let service = test_service(now);
        let ctx = RequestContext {
            account: "a",
            region: "r",
            request_id: "request",
        };
        let scope = service.store.scope(ctx.account, ctx.region).await;
        let bus_arn = scope.read().await.buses["default"].arn.clone();
        {
            let mut state = scope.write().await;
            for name in ["describe", "list", "update", "replay"] {
                state.archives.insert(
                    name.into(),
                    Archive {
                        name: name.into(),
                        arn: format!("arn:aws:events:r:a:archive/{name}"),
                        source_arn: bus_arn.clone(),
                        description: None,
                        event_pattern: None,
                        retention_days: 1,
                        tags: BTreeMap::new(),
                        events: vec![ArchivedEvent {
                            forwarded: Some(false),
                            event: json!({"version":"0","id":name,"time":(now - time::Duration::days(2)).format(&Rfc3339).unwrap()}),
                            time: now - time::Duration::days(2),
                        }],
                    },
                );
            }
        }

        let described = service
            .describe_archive(&ctx, &json!({"ArchiveName":"describe"}))
            .await
            .unwrap();
        assert_eq!(described["EventCount"], 0);
        service.list_archives(&ctx, &json!({})).await.unwrap();
        service
            .update_archive(&ctx, &json!({"ArchiveName":"update","RetentionDays":1}))
            .await
            .unwrap();
        service
            .start_replay(
                &ctx,
                &json!({
                    "ReplayName":"replay-run",
                    "EventSourceArn":"arn:aws:events:r:a:archive/replay",
                    "EventStartTime":now.unix_timestamp() - 300_000,
                    "EventEndTime":now.unix_timestamp(),
                    "Destination":{"Arn":bus_arn}
                }),
            )
            .await
            .unwrap();
        tokio::task::yield_now().await;

        let state = scope.read().await;
        assert!(state
            .archives
            .values()
            .all(|archive| archive.events.is_empty()));
        assert_eq!(state.replays["replay-run"].state, "COMPLETED");
        drop(state);
        for _ in 0..10 {
            if service.workers.lock().unwrap().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(service.workers.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn completed_replay_cannot_be_cancelled_and_handles_are_reaped() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let service = test_service(now);
        let ctx = RequestContext {
            account: "a",
            region: "r",
            request_id: "request",
        };
        let scope = service.store.scope(ctx.account, ctx.region).await;
        scope.write().await.replays.insert(
            "completed".into(),
            Replay {
                name: "completed".into(),
                arn: "arn:aws:events:r:a:replay/completed".into(),
                source_arn: "arn:aws:events:r:a:archive/source".into(),
                destination: json!({}),
                start: now,
                end: now,
                state: "COMPLETED".into(),
            },
        );
        assert!(matches!(
            service
                .cancel_replay(&ctx, &json!({"ReplayName":"completed"}))
                .await,
            Err(EventsError::Validation(_))
        ));

        service
            .workers
            .lock()
            .unwrap()
            .insert("finished".into(), tokio::spawn(async {}));
        tokio::task::yield_now().await;
        service.reap_finished_workers();
        assert!(service.workers.lock().unwrap().is_empty());
    }

    #[test]
    fn untransformed_bus_target_keeps_the_canonical_envelope_payload() {
        let target = parse_target(&json!({
            "Id":"bus",
            "Arn":"arn:aws:events:r:a:event-bus/destination"
        }))
        .unwrap();
        let event = json!({
            "version":"0","id":"event","detail-type":"type","source":"source",
            "account":"a","time":"2024-01-01T00:00:00Z","region":"r",
            "resources":[],"detail":{"nested":true}
        });
        let event_json = event.to_string();
        let context = Context {
            rule_arn: "arn:aws:events:r:a:rule/rule",
            rule_name: "rule",
            event_json: &event_json,
            ingestion_time: "2024-01-01T00:00:00Z",
        };
        let payload = transform::apply(&target_mode(&target), &event, &context);
        assert_eq!(serde_json::from_str::<Value>(&payload).unwrap(), event);
    }
}

#[cfg(test)]
#[path = "forwarding_tests.rs"]
mod forwarding_tests;
