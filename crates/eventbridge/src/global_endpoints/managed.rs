//! Managed replication rules derive from the persisted endpoint, and use ordinary fanout.
use super::*;
use crate::model::{RetryPolicy, Rule, Target};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(super) fn rule_name(endpoint_arn: &str) -> String {
    let digest = format!("{:x}", Sha256::digest(endpoint_arn.as_bytes()));
    format!("GlobalEndpoint-{}", &digest[..32])
}
pub(super) fn source_arn(endpoint_arn: &str, account: &str, region: &str, bus: &str) -> String {
    EbArn::Rule {
        region: region.into(),
        account: account.into(),
        bus: bus.into(),
        name: rule_name(endpoint_arn),
    }
    .to_string()
}
pub(super) fn rule(point: &Endpoint, account: &str, region: &str, bus: &str) -> Option<Rule> {
    if !matches!(point.replication_config.state, ReplicationState::Enabled) {
        return None;
    }
    let source = EbArn::EventBus {
        region: region.into(),
        account: account.into(),
        name: bus.into(),
    }
    .to_string();
    if !point
        .event_buses
        .iter()
        .any(|member| member.event_bus_arn == source)
    {
        return None;
    }
    let destination = point
        .event_buses
        .iter()
        .find(|member| member.event_bus_arn != source)?;
    let role = point.role_arn.clone()?;
    Some(Rule {
        name: rule_name(&point.arn),
        arn: source_arn(&point.arn, account, region, bus),
        state: "ENABLED".into(),
        event_pattern: Some(json!({"source":[{"anything-but":{"prefix":"aws."}}]})),
        schedule_expression: None,
        description: Some(format!(
            "Managed replication for global endpoint {}",
            point.name
        )),
        role_arn: Some(role.clone()),
        targets: vec![Target {
            id: "replicate".into(),
            arn: destination.event_bus_arn.clone(),
            role_arn: Some(role),
            input: None,
            input_path: None,
            input_transformer: None,
            sqs_parameters: None,
            retry: RetryPolicy {
                maximum_attempts: RetryPolicy::MAX_RETRY_ATTEMPTS,
                maximum_age_seconds: None,
            },
            dead_letter_arn: None,
            extra: json!({}),
        }],
        tags: BTreeMap::new(),
        generation: 0,
    })
}
pub(crate) fn assignment_source(
    store: &EbStore,
    account: &str,
    region: &str,
    body: &Value,
) -> Result<String, EventsError> {
    let name = required(body, "Name")?;
    let point = if body.get("EventBuses").is_none() {
        Some(store.endpoints.get(account, region, name)?)
    } else {
        None
    };
    let buses: Vec<String> = match body.get("EventBuses") {
        Some(Value::Array(buses)) => buses
            .iter()
            .map(|bus| required(bus, "EventBusArn").map(str::to_owned))
            .collect::<Result<_, _>>()?,
        None => point
            .as_ref()
            .ok_or_else(|| validation("EventBuses is required"))?
            .event_buses
            .iter()
            .map(|bus| bus.event_bus_arn.clone())
            .collect(),
        _ => return Err(validation("Invalid EventBuses")),
    };
    for bus in buses {
        if let EbArn::EventBus {
            region: home,
            account: owner,
            name: bus,
        } = EbArn::parse(&bus)?
        {
            if home == region && owner == account {
                return Ok(source_arn(
                    &format!("arn:aws:events:{region}:{account}:endpoint/{name}"),
                    account,
                    region,
                    &bus,
                ));
            }
        }
    }
    Err(validation(
        "Endpoint requires an event bus in its home Region",
    ))
}
