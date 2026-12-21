//! Recipient-owned CloudWatch Logs subscription destinations.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::arn::Arn;
use locallycloud_core::integration::authorization::{
    verified_caller, AuthorizationError, AuthorizationRequest,
};
use locallycloud_core::integration::request_context::verified_request_context;
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

use crate::error::LogsError;
use crate::model::{GroupKey, ScopeKey};
use crate::persistence::{remove, row};
use crate::store::LogsStore;
use crate::subscription_target::{authorize_role, source_arn, Destination, StreamDestination};

const MAX_NAME_BYTES: usize = 512;
const MAX_PAGE_SIZE: usize = 50;
const MAX_TOKEN_BYTES: usize = 8192;
const MAX_POLICY_BYTES: usize = 5120;
const ROW_KIND: &str = "destination";
const SUBSCRIBE_ACTION: &str = "logs:PutSubscriptionFilter";
const SENDER_ROLE_ACTION: &str = "logs:PutLogEvents";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DestinationRef {
    pub(crate) scope: ScopeKey,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sender_role_arn: Option<String>,
}

impl DestinationRef {
    pub(crate) fn from_arn(arn: Arn, sender_role_arn: Option<String>) -> Result<Self, LogsError> {
        let name = arn
            .resource
            .strip_prefix("destination:")
            .filter(|name| valid_name(name))
            .ok_or_else(invalid_name)?;
        if !arn.has_valid_account() {
            return Err(invalid_name());
        }
        Ok(Self {
            scope: ScopeKey::new(&arn.account_id, &arn.region),
            name: name.into(),
            generation: None,
            sender_role_arn,
        })
    }

    fn new(scope: ScopeKey, name: String) -> Result<Self, LogsError> {
        if !valid_name(&name) {
            return Err(invalid_name());
        }
        Ok(Self {
            scope,
            name,
            generation: None,
            sender_role_arn: None,
        })
    }

    pub(crate) fn arn(&self) -> String {
        format!(
            "arn:aws:logs:{}:{}:destination:{}",
            self.scope.region, self.scope.account_id, self.name
        )
    }

    fn key(&self) -> (ScopeKey, String) {
        (self.scope.clone(), self.name.clone())
    }

    fn row_scope(&self) -> GroupKey {
        GroupKey {
            scope: self.scope.clone(),
            name: String::new(),
        }
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_BYTES && !name.contains([':', '*', '\0'])
}

fn invalid_name() -> LogsError {
    LogsError::InvalidParameter("Invalid CloudWatch Logs destination name".into())
}

fn not_found() -> LogsError {
    LogsError::ResourceNotFound("Destination does not exist".into())
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct LogicalDestination {
    pub(crate) stream: StreamDestination,
    target_arn: String,
    role_arn: String,
    policy: Option<String>,
    creation_time: i64,
    generation: Uuid,
}

impl LogicalDestination {
    fn response(&self, reference: &DestinationRef) -> Value {
        let mut result = json!({
            "destinationName": reference.name,
            "targetArn": self.target_arn,
            "roleArn": self.role_arn,
            "arn": reference.arn(),
            "creationTime": self.creation_time,
        });
        if let Some(policy) = &self.policy {
            result["accessPolicy"] = json!(policy);
        }
        result
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Put {
    destination_name: String,
    target_arn: String,
    role_arn: String,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PutPolicy {
    destination_name: String,
    access_policy: String,
    #[serde(default)]
    force_update: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Delete {
    destination_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Describe {
    #[serde(alias = "DestinationNamePrefix")]
    destination_name_prefix: Option<String>,
    limit: Option<usize>,
    next_token: Option<String>,
}

pub(crate) fn put(
    store: &LogsStore,
    registry: &ServiceRegistry,
    scope: ScopeKey,
    input: Put,
    request: &ServiceRequest,
    now: i64,
) -> Result<Value, LogsError> {
    let reference = DestinationRef::new(scope, input.destination_name)?;
    if !input.tags.is_empty() {
        return Err(LogsError::InvalidParameter(
            "Destination tags are not supported".into(),
        ));
    }
    let Destination::Stream(stream) = Destination::parse(
        &input.target_arn,
        Some(input.role_arn.clone()),
        &reference.scope,
    )?
    else {
        return Err(LogsError::InvalidParameter(
            "targetArn must identify a native stream".into(),
        ));
    };
    stream.validate_from(registry, &reference.scope, &reference.arn(), request)?;
    let mut state = store.write()?;
    let key = reference.key();
    let existing = state.destinations.get(&key);
    let destination = LogicalDestination {
        stream,
        target_arn: input.target_arn,
        role_arn: input.role_arn,
        policy: existing.and_then(|old| old.policy.clone()),
        creation_time: existing.map_or(now, |old| old.creation_time),
        generation: existing.map_or_else(Uuid::new_v4, |old| old.generation),
    };
    let change = row(
        ROW_KIND,
        &reference.row_scope(),
        "",
        &reference.name,
        0,
        &destination,
    )?;
    let result = json!({"destination": destination.response(&reference)});
    state.destinations.insert(key, destination);
    store.commit(&mut state, vec![change])?;
    Ok(result)
}

pub(crate) fn put_policy(
    store: &LogsStore,
    registry: &ServiceRegistry,
    scope: ScopeKey,
    input: PutPolicy,
) -> Result<Value, LogsError> {
    let reference = DestinationRef::new(scope, input.destination_name)?;
    if input.force_update {
        return Err(LogsError::InvalidParameter(
            "forceUpdate is not supported".into(),
        ));
    }
    if input.access_policy.len() > MAX_POLICY_BYTES {
        return Err(LogsError::InvalidParameter(
            "Destination policy exceeds the size limit".into(),
        ));
    }
    evaluator(registry)?
        .validate_resource_policy(&input.access_policy)
        .map_err(|_| LogsError::InvalidParameter("Invalid destination access policy".into()))?;
    let mut state = store.write()?;
    let destination = state
        .destinations
        .get_mut(&reference.key())
        .ok_or_else(not_found)?;
    let mut updated = destination.clone();
    updated.policy = Some(input.access_policy);
    let change = row(
        ROW_KIND,
        &reference.row_scope(),
        "",
        &reference.name,
        0,
        &updated,
    )?;
    *destination = updated;
    store.commit(&mut state, vec![change])?;
    Ok(json!({}))
}

pub(crate) fn delete(
    store: &LogsStore,
    scope: ScopeKey,
    input: Delete,
) -> Result<Value, LogsError> {
    let reference = DestinationRef::new(scope, input.destination_name)?;
    let mut state = store.write()?;
    state
        .destinations
        .remove(&reference.key())
        .ok_or_else(not_found)?;
    let change = remove(
        Some(ROW_KIND),
        &reference.row_scope(),
        Some(""),
        Some(&reference.name),
    );
    store.commit(&mut state, vec![change])?;
    Ok(json!({}))
}

pub(crate) fn describe(
    store: &LogsStore,
    scope: ScopeKey,
    input: Describe,
) -> Result<Value, LogsError> {
    let prefix = input.destination_name_prefix.unwrap_or_default();
    if !prefix.is_empty() && !valid_name(&prefix) {
        return Err(invalid_name());
    }
    let limit = input.limit.unwrap_or(MAX_PAGE_SIZE);
    if !(1..=MAX_PAGE_SIZE).contains(&limit) {
        return Err(LogsError::InvalidParameter(format!(
            "limit must be 1-{MAX_PAGE_SIZE}"
        )));
    }
    let cursor = match input.next_token {
        None => None,
        Some(token) => {
            let invalid = || LogsError::InvalidParameter("Invalid destination nextToken".into());
            if token.len() > MAX_TOKEN_BYTES {
                return Err(invalid());
            }
            let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
            let (token_scope, token_prefix, after): (ScopeKey, String, String) =
                serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if token_scope != scope || token_prefix != prefix || !valid_name(&after) {
                return Err(invalid());
            }
            Some(after)
        }
    };
    let state = store.read()?;
    let resumed = cursor.is_some();
    let lower = (scope.clone(), cursor.unwrap_or_else(|| prefix.clone()));
    let mut matches = state
        .destinations
        .range(lower.clone()..)
        .take_while(|((owner, name), _)| owner == &scope && name.starts_with(&prefix))
        .filter(|((_, name), _)| !resumed || name != &lower.1);
    let mut destinations = Vec::new();
    let mut last = None;
    for ((_, name), destination) in matches.by_ref().take(limit) {
        let reference = DestinationRef {
            sender_role_arn: None,
            scope: scope.clone(),
            name: name.clone(),
            generation: None,
        };
        destinations.push(destination.response(&reference));
        last = Some(name.clone());
    }
    let mut result = json!({"destinations": destinations});
    if matches.next().is_some() {
        let token = serde_json::to_vec(&(scope, prefix, last))
            .map_err(|_| crate::persistence::unavailable())?;
        result["nextToken"] = json!(URL_SAFE_NO_PAD.encode(token));
    }
    Ok(result)
}

fn evaluator(
    registry: &ServiceRegistry,
) -> Result<
    std::sync::Arc<dyn locallycloud_core::integration::authorization::AuthorizationEvaluator>,
    LogsError,
> {
    registry
        .authorization_evaluator(&ServiceName::new("iam"))
        .ok_or_else(|| {
            LogsError::OperationUnavailable("Destination policy evaluation is unavailable".into())
        })
}

pub(crate) fn authorize_subscription(
    store: &LogsStore,
    registry: &ServiceRegistry,
    reference: &mut DestinationRef,
    group: &GroupKey,
    request: &ServiceRequest,
) -> Result<(), LogsError> {
    let denied = || LogsError::AccessDenied("Caller cannot subscribe to this destination".into());
    let destination = resolve(store, reference).map_err(|_| denied())?;
    let policy = destination.policy.as_deref().ok_or_else(denied)?;
    let evaluator = evaluator(registry)?;
    let (request_identity, delegated_identity) =
        verified_caller(evaluator.as_ref(), request).map_err(|_| denied())?;
    evaluator
        .authorize_resource_policy(
            AuthorizationRequest {
                request_identity,
                delegated_identity,
                source_service: "logs".into(),
                action: SUBSCRIBE_ACTION.into(),
                resource: reference.arn(),
                context: verified_request_context(request),
            },
            Some(policy),
            &reference.scope.account_id,
        )
        .map_err(|_| denied())?;
    if let Some(role_arn) = reference.sender_role_arn.as_deref() {
        // AWS validates the sender role against the source log group. The recipient's
        // destination role still owns delivery to the target stream.
        // https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CreateSubscriptionFilter-IAMrole.html
        let source = source_arn(&group.scope, &group.name);
        authorize_role(
            registry,
            &group.scope,
            &source,
            role_arn,
            SENDER_ROLE_ACTION,
            &format!("{source}:*"),
            Some(request),
        )
        .map_err(|error| match error {
            AuthorizationError::Denied | AuthorizationError::InvalidRequest => {
                LogsError::AccessDenied(
                    "The sender role cannot be assigned to this subscription".into(),
                )
            }
            AuthorizationError::Internal | AuthorizationError::Unavailable => {
                LogsError::OperationUnavailable("Sender role authorization is unavailable".into())
            }
        })?;
    }
    reference.generation = Some(destination.generation);
    Ok(())
}

pub(crate) fn resolve(
    store: &LogsStore,
    reference: &DestinationRef,
) -> Result<LogicalDestination, LogsError> {
    store
        .read()?
        .destinations
        .get(&reference.key())
        .filter(|destination| {
            reference
                .generation
                .is_none_or(|generation| generation == destination.generation)
        })
        .cloned()
        .ok_or_else(not_found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recreated_destination_does_not_rebind_old_subscriptions() {
        let store = LogsStore::default();
        let scope = ScopeKey::new("111122223333", "us-east-1");
        let role_arn = "arn:aws:iam::111122223333:role/log-delivery";
        let target_arn = "arn:aws:kinesis:us-east-1:111122223333:stream/receiver";
        let Destination::Stream(stream) =
            Destination::parse(target_arn, Some(role_arn.into()), &scope).unwrap()
        else {
            panic!("expected a stream");
        };
        let mut reference = DestinationRef::new(scope.clone(), "receiver".into()).unwrap();
        let mut destination = LogicalDestination {
            stream,
            target_arn: target_arn.into(),
            role_arn: role_arn.into(),
            policy: None,
            creation_time: 0,
            generation: Uuid::new_v4(),
        };
        reference.generation = Some(destination.generation);
        store
            .write()
            .unwrap()
            .destinations
            .insert(reference.key(), destination.clone());
        assert!(resolve(&store, &reference).is_ok());
        delete(
            &store,
            scope,
            Delete {
                destination_name: reference.name.clone(),
            },
        )
        .unwrap();
        assert!(resolve(&store, &reference).is_err());
        destination.generation = Uuid::new_v4();
        store
            .write()
            .unwrap()
            .destinations
            .insert(reference.key(), destination);
        assert!(resolve(&store, &reference).is_err());
    }
}
