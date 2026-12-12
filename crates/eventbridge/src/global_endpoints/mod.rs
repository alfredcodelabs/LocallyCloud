//! Classic EventBridge global endpoints. API sources are in the companion plan.
mod managed;
mod persistence;
mod routing;
pub(crate) use managed::assignment_source;
pub(crate) use persistence::Store;
pub(crate) use routing::{prepare, replication_source};

use crate::{arn::EbArn, error::EventsError, events::RequestContext, store::EbStore};
use locallycloud_core::registry::ServiceRegistry;
use persistence::WriteMode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, Weak};

const MAX_NAME: usize = 64;
const MAX_DESCRIPTION: usize = 512;
const MAX_ROLE: usize = 256;
const MAX_PAGE: usize = 100;
const MIN_REGION_LENGTH: usize = 9;
const MAX_REGION_LENGTH: usize = 20;
// Bounded native inventory; independent of adjustable AWS account quotas.
const MAX_NATIVE_ENDPOINTS: usize = 1000;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum EndpointState {
    Active,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct Endpoint {
    pub name: String,
    pub arn: String,
    pub endpoint_id: String,
    pub endpoint_url: String,
    pub event_buses: [Bus; 2],
    pub routing_config: Routing,
    pub replication_config: Replication,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_arn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub creation_time: f64,
    pub last_modified_time: f64,
    pub state: EndpointState,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct Bus {
    pub event_bus_arn: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct Routing {
    pub failover_config: Failover,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct Failover {
    pub primary: Primary,
    pub secondary: Secondary,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct Primary {
    pub health_check: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct Secondary {
    pub route: String,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum ReplicationState {
    Enabled,
    Disabled,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct Replication {
    pub state: ReplicationState,
}

#[derive(Clone, Copy)]
pub(crate) enum Operation {
    Create,
    Update,
    Delete,
    Describe,
    List,
}
impl Operation {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "CreateEndpoint" => Some(Self::Create),
            "UpdateEndpoint" => Some(Self::Update),
            "DeleteEndpoint" => Some(Self::Delete),
            "DescribeEndpoint" => Some(Self::Describe),
            "ListEndpoints" => Some(Self::List),
            _ => None,
        }
    }
}
fn validation(message: &str) -> EventsError {
    EventsError::Validation(message.into())
}
fn required<'a>(body: &'a Value, key: &str) -> Result<&'a str, EventsError> {
    body.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| validation(&format!("{key} is required")))
}
fn name(value: &str) -> Result<(), EventsError> {
    if value.is_empty()
        || value.len() > MAX_NAME
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    {
        return Err(validation("Invalid endpoint name"));
    }
    Ok(())
}
fn home<'a>(ctx: &'a RequestContext<'_>, body: &'a Value) -> Result<&'a str, EventsError> {
    match body.get("HomeRegion") {
        None => Ok(ctx.region),
        Some(Value::String(region))
            if (MIN_REGION_LENGTH..=MAX_REGION_LENGTH).contains(&region.len())
                && region
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') =>
        {
            Ok(region)
        }
        _ => Err(validation("Invalid HomeRegion")),
    }
}
fn only(body: &Value, allowed: &[&str]) -> Result<(), EventsError> {
    let object = body
        .as_object()
        .ok_or_else(|| validation("Request must be an object"))?;
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(EventsError::NotImplemented(format!(
            "Endpoint member {key} is unsupported"
        )));
    }
    Ok(())
}

pub(crate) async fn control(
    store: &Arc<EbStore>,
    registry: &Weak<ServiceRegistry>,
    operation: Operation,
    ctx: &RequestContext<'_>,
    body: &Value,
) -> Result<Value, EventsError> {
    let _mutation = if matches!(
        operation,
        Operation::Create | Operation::Update | Operation::Delete
    ) {
        Some(store.endpoints.gate.lock().await)
    } else {
        None
    };
    let region = home(ctx, body)?;
    if matches!(operation, Operation::List) {
        only(
            body,
            &["HomeRegion", "NamePrefix", "MaxResults", "NextToken"],
        )?;
        return store.endpoints.list(ctx.account, region, body);
    }
    let endpoint_name = required(body, "Name")?;
    name(endpoint_name)?;
    match operation {
        Operation::Describe => {
            only(body, &["Name", "HomeRegion"])?;
            serde_json::to_value(store.endpoints.get(ctx.account, region, endpoint_name)?)
                .map_err(|_| EventsError::Internal("Endpoint serialization failed".into()))
        }
        Operation::Delete => {
            only(body, &["Name", "HomeRegion"])?;
            let store = store.clone();
            let key = (
                ctx.account.to_string(),
                region.to_string(),
                endpoint_name.to_string(),
            );
            tokio::task::spawn_blocking(move || store.endpoints.delete(key))
                .await
                .map_err(|_| EventsError::Internal("Endpoint deletion failed".into()))??;
            Ok(json!({}))
        }
        Operation::Create | Operation::Update => {
            only(
                body,
                &[
                    "Name",
                    "Description",
                    "RoutingConfig",
                    "ReplicationConfig",
                    "EventBuses",
                    "RoleArn",
                ],
            )?;
            let previous = match operation {
                Operation::Update => Some(store.endpoints.get(
                    ctx.account,
                    ctx.region,
                    endpoint_name,
                )?),
                Operation::Create | Operation::Delete | Operation::Describe | Operation::List => {
                    None
                }
            };
            let now =
                time::OffsetDateTime::now_utc().unix_timestamp_nanos() as f64 / 1_000_000_000.0;
            let id = previous
                .as_ref()
                .map(|p| p.endpoint_id.clone())
                .unwrap_or_else(|| {
                    let random = uuid::Uuid::new_v4().simple().to_string();
                    format!("{}.{}", &random[..8], &random[8..16])
                });
            let field = |key: &str| {
                body.get(key).cloned().or_else(|| {
                    previous
                        .as_ref()
                        .and_then(|p| serde_json::to_value(p).ok())
                        .and_then(|v| v.get(key).cloned())
                })
            };
            let parse =
                |key: &str| field(key).ok_or_else(|| validation(&format!("{key} is required")));
            let event_buses: [Bus; 2] = serde_json::from_value(parse("EventBuses")?)
                .map_err(|_| validation("EventBuses requires exactly two event-bus ARNs"))?;
            let routing_config: Routing = serde_json::from_value(parse("RoutingConfig")?)
                .map_err(|_| validation("Invalid RoutingConfig"))?;
            let replication_config: Replication = serde_json::from_value(
                field("ReplicationConfig").unwrap_or_else(|| json!({"State":"ENABLED"})),
            )
            .map_err(|_| validation("Invalid ReplicationConfig"))?;
            let role_arn = field("RoleArn")
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| validation("Invalid RoleArn"))
                })
                .transpose()?;
            let description = field("Description")
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| validation("Invalid Description"))
                })
                .transpose()?;
            if description
                .as_ref()
                .is_some_and(|v| v.chars().count() > MAX_DESCRIPTION)
            {
                return Err(validation("Description exceeds maximum length"));
            }
            if matches!(replication_config.state, ReplicationState::Enabled) && role_arn.is_none() {
                return Err(validation(
                    "RoleArn is required when replication is enabled",
                ));
            }
            if role_arn.as_ref().is_some_and(|role| {
                role.len() > MAX_ROLE
                    || !role.starts_with(&format!("arn:aws:iam::{}:role/", ctx.account))
                    || role.ends_with('/')
                    || !role
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b":/+=,.@_-".contains(&c))
            }) {
                return Err(validation("Invalid RoleArn"));
            }
            let buses = event_buses
                .iter()
                .map(|bus| EbArn::parse(&bus.event_bus_arn))
                .collect::<Result<Vec<_>, _>>()?;
            let [EbArn::EventBus {
                region: first_region,
                account: first_account,
                name: first_name,
            }, EbArn::EventBus {
                region: second_region,
                account: second_account,
                name: second_name,
            }] = buses.as_slice()
            else {
                return Err(validation("Only Classic event-bus ARNs are supported"));
            };
            if first_account != ctx.account
                || second_account != ctx.account
                || first_region == second_region
                || first_name != second_name
            {
                return Err(validation(
                    "Endpoint buses require the same account and name in two Regions",
                ));
            }
            let secondary = &routing_config.failover_config.secondary.route;
            if ![first_region, second_region].contains(&secondary)
                || secondary == ctx.region
                || ![first_region.as_str(), second_region.as_str()].contains(&ctx.region)
            {
                return Err(validation(
                    "Endpoint buses must match the home and secondary Regions",
                ));
            }
            for bus in &buses {
                let scope = store.scope(bus.account(), bus.region()).await;
                let EbArn::EventBus { name, .. } = bus else {
                    return Err(validation("Invalid event bus"));
                };
                let state = scope.read().await;
                let existing = state.buses.get(name).ok_or_else(|| {
                    EventsError::ResourceNotFound("Endpoint event bus does not exist".into())
                })?;
                let endpoint_arn = format!(
                    "arn:aws:events:{}:{}:endpoint/{endpoint_name}",
                    ctx.region, ctx.account
                );
                if matches!(replication_config.state, ReplicationState::Enabled)
                    && existing
                        .rules
                        .contains_key(&managed::rule_name(&endpoint_arn))
                {
                    return Err(EventsError::ResourceAlreadyExists(
                        "A customer rule occupies the managed replication rule name".into(),
                    ));
                }
            }
            routing::health(
                registry,
                ctx.account,
                ctx.region,
                &routing_config.failover_config.primary.health_check,
            )
            .await?;
            let endpoint = Endpoint {
                name: endpoint_name.into(),
                arn: format!(
                    "arn:aws:events:{}:{}:endpoint/{endpoint_name}",
                    ctx.region, ctx.account
                ),
                endpoint_url: format!("https://{id}.endpoint.events.amazonaws.com"),
                endpoint_id: id,
                event_buses,
                routing_config,
                replication_config,
                role_arn,
                description,
                creation_time: previous.as_ref().map_or(now, |p| p.creation_time),
                last_modified_time: now,
                state: EndpointState::Active,
            };
            let mut output = serde_json::to_value(&endpoint)
                .map_err(|_| EventsError::Internal("Endpoint serialization failed".into()))?;
            for key in [
                "EndpointId",
                "EndpointUrl",
                "CreationTime",
                "LastModifiedTime",
                "Description",
            ] {
                output
                    .as_object_mut()
                    .ok_or_else(|| validation("Invalid endpoint"))?
                    .remove(key);
            }
            let store = store.clone();
            let key = (
                ctx.account.to_string(),
                ctx.region.to_string(),
                endpoint_name.into(),
            );
            let mode = if previous.is_none() {
                WriteMode::Create
            } else {
                WriteMode::Update
            };
            tokio::task::spawn_blocking(move || store.endpoints.put(key, endpoint, mode))
                .await
                .map_err(|_| EventsError::Internal("Endpoint commit failed".into()))??;
            Ok(output)
        }
        Operation::List => Err(EventsError::Internal("Invalid endpoint operation".into())),
    }
}

#[cfg(test)]
mod tests;
