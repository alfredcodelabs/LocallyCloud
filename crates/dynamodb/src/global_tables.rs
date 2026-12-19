//! Multi-account MREC topology and replication. Contracts:
//! https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/V2globaltables_MA_HowItWorks.html
//! https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/globaltables_MA_security.html
use std::sync::{Arc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::registry::ServiceRegistry;
use serde_json::{json, Value};

use crate::error::DdbError;
use crate::ops::Ctx;
use crate::store::{ReplicaIdentity, StoredTable, TableData, TableDefinition, TableStore};

const MAX_TABLE_ARN_BYTES: usize = 1024;
/// Emulator safeguard, not an AWS replica quota.
const MAX_MULTI_ACCOUNT_REPLICAS: usize = 64;
/// Emulator safeguard: one maintenance turn never drains an unbounded denied backlog.
const REPLICATION_RECORDS_PER_PASS: usize = 1000;
const SETTINGS_ENABLED: &str = "ENABLED";
const REPLICA_SOURCE_HOLD_SECONDS: f64 = 24.0 * 60.0 * 60.0;
const REPLICATION_ACTIONS: &[&str] = &[
    "ReadDataForReplication",
    "WriteDataForReplication",
    "ReplicateSettings",
];

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs_f64())
        .unwrap_or_default()
}
fn invalid(message: &str) -> DdbError {
    DdbError::Validation(message.into())
}
fn unsupported(field: &str) -> DdbError {
    DdbError::UnsupportedOperation(format!(
        "{field} is not supported for native multi-account global tables"
    ))
}
fn required<'a>(req: &'a Value, name: &str) -> Result<&'a str, DdbError> {
    req.get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid(&format!("{name} must be a nonempty string")))
}

impl ReplicaIdentity {
    pub(crate) fn from_arn(arn: &str) -> Result<Self, DdbError> {
        if arn.len() > MAX_TABLE_ARN_BYTES {
            return Err(invalid("DynamoDB table ARN exceeds the maximum length"));
        }
        let parts: Vec<_> = arn.split(':').collect();
        let ["arn", "aws", "dynamodb", region, account, resource] = parts.as_slice() else {
            return Err(invalid("Invalid DynamoDB table ARN"));
        };
        crate::streams::validate_scope_values(account, region)?;
        let name = resource
            .strip_prefix("table/")
            .ok_or_else(|| invalid("Invalid DynamoDB table ARN"))?;
        crate::store::validate_table_name(name)?;
        Ok(Self {
            account: (*account).into(),
            region: (*region).into(),
            name: name.into(),
        })
    }
}

pub(crate) fn parse_mode(req: &Value) -> Result<Option<String>, DdbError> {
    req.get("GlobalTableSettingsReplicationMode")
        .map(|value| match value.as_str() {
            Some(mode @ ("ENABLED" | "DISABLED" | "ENABLED_WITH_OVERRIDES")) => Ok(mode.into()),
            _ => Err(invalid("Invalid GlobalTableSettingsReplicationMode")),
        })
        .transpose()
}

pub(crate) fn describe(def: &TableDefinition, out: &mut Value) {
    if let Some(mode) = &def.settings_replication_mode {
        out["GlobalTableSettingsReplicationMode"] = json!(mode);
    }
    if !def.replica_members.is_empty() {
        out["GlobalTableVersion"] = json!("2019.11.21");
        out["MultiRegionConsistency"] = json!("EVENTUAL");
        out["DisassociationProtectionEnabled"] = json!(def.disassociation_protection_enabled);
        out["Replicas"] = json!(def.replica_members.iter().map(|member|json!({"RegionName":member.region,"ReplicaArn":member.arn(),"ReplicaStatus":if def.replication_unauthorized.contains(&member.arn()) { "REPLICATION_NOT_AUTHORIZED" } else { "ACTIVE" },"GlobalTableSettingsReplicationMode":SETTINGS_ENABLED})).collect::<Vec<_>>());
    }
}

fn get(store: &TableStore, member: &ReplicaIdentity) -> Result<Arc<StoredTable>, DdbError> {
    store
        .get(&member.account, &member.region, &member.name)
        .ok_or_else(|| DdbError::ResourceNotFound("Global table replica not found".into()))
}
fn authorize_pair(
    registry: &Weak<ServiceRegistry>,
    policy: Option<&str>,
    owner: &ReplicaIdentity,
    peer: &ReplicaIdentity,
    action: &str,
) -> Result<(), DdbError> {
    crate::resource_policy::authorize_replication(
        registry,
        policy,
        &owner.arn(),
        &owner.account,
        &peer.arn(),
        &peer.account,
        action,
    )
}
fn authorize_group(
    registry: &Weak<ServiceRegistry>,
    members: &[ReplicaIdentity],
    documents: &[Option<String>],
) -> Result<(), DdbError> {
    for (owner, document) in members.iter().zip(documents) {
        for peer in members {
            for action in REPLICATION_ACTIONS {
                authorize_pair(registry, document.as_deref(), owner, peer, action)?;
            }
        }
    }
    Ok(())
}

/// The service owns operation_gate. Mutation starts only after all fallible validation and
/// nonblocking guard acquisition; no table guard crosses an await or partial topology change.
pub(crate) async fn create_replica(
    ctx: &Ctx<'_>,
    registry: &Weak<ServiceRegistry>,
    request: &ServiceRequest,
    req: &Value,
) -> Result<Value, DdbError> {
    let source = ReplicaIdentity::from_arn(required(req, "GlobalTableSourceArn")?)?;
    let target = ReplicaIdentity {
        account: ctx.account.into(),
        region: ctx.region.into(),
        name: required(req, "TableName")?.into(),
    };
    crate::store::validate_table_name(&target.name)?;
    if parse_mode(req)?.as_deref() != Some(SETTINGS_ENABLED) {
        return Err(invalid(
            "Multi-account replicas require GlobalTableSettingsReplicationMode=ENABLED",
        ));
    }
    for key in req
        .as_object()
        .ok_or_else(|| invalid("CreateTable must be an object"))?
        .keys()
    {
        if !matches!(
            key.as_str(),
            "TableName"
                | "GlobalTableSourceArn"
                | "GlobalTableSettingsReplicationMode"
                | "ResourcePolicy"
                | "Tags"
                | "SSESpecification"
                | "KeySchema"
                | "AttributeDefinitions"
                | "BillingMode"
                | "ProvisionedThroughput"
                | "GlobalSecondaryIndexes"
                | "LocalSecondaryIndexes"
                | "StreamSpecification"
                | "WarmThroughput"
        ) {
            return Err(unsupported(key));
        }
    }
    if ctx
        .store
        .get(ctx.account, ctx.region, &target.name)
        .is_some()
    {
        return Err(DdbError::ResourceInUse("Table already exists".into()));
    }
    let target_policy = required(req, "ResourcePolicy")?.to_string();
    crate::resource_policy::validate_document(registry, &target_policy)?;
    let tags = crate::ops::parse_tag_list(req.get("Tags"))?;
    let source_table = get(ctx.store, &source)?;
    let (mut definition, members, ttl) = {
        let table = source_table.read().await;
        if table.def.replica_members.len() >= MAX_MULTI_ACCOUNT_REPLICAS {
            return Err(DdbError::UnsupportedOperation(format!("Native multi-account global tables support at most {MAX_MULTI_ACCOUNT_REPLICAS} replicas")));
        }
        if table.cmk.is_some() || table.def.sse_type.is_some() {
            return Err(unsupported("Customer-managed or AWS-managed encryption"));
        }
        if !table.def.replicas.is_empty() {
            return Err(invalid(
                "Start multi-account replication from a regional table",
            ));
        }
        if table.def.settings_replication_mode.as_deref() != Some(SETTINGS_ENABLED) {
            return Err(invalid("Source table must enable settings replication"));
        }
        if table.def.status != "ACTIVE" {
            return Err(DdbError::ResourceInUse("Source table is not ACTIVE".into()));
        }
        (
            table.def.clone(),
            table.def.replica_members.clone(),
            table.ttl_attribute.clone(),
        )
    };
    if definition
        .stream_spec
        .as_ref()
        .is_none_or(|stream| !stream.enabled)
    {
        definition.stream_spec = Some(crate::store::StreamSpecification {
            enabled: true,
            view_type: "NEW_AND_OLD_IMAGES".into(),
        });
    }
    let shared_stream = definition.stream_spec.clone();
    let mut members = if members.is_empty() {
        vec![source.clone()]
    } else {
        members
    };
    if members
        .iter()
        .any(|member| member.account == target.account || member.region == target.region)
    {
        return Err(invalid(
            "Every multi-account replica must have a distinct account and Region",
        ));
    }
    // Inherited fields, when explicitly supplied, must describe the existing shared settings.
    let described = crate::ops::describe(&definition, 0);
    for field in [
        "KeySchema",
        "AttributeDefinitions",
        "BillingMode",
        "ProvisionedThroughput",
        "GlobalSecondaryIndexes",
        "LocalSecondaryIndexes",
        "StreamSpecification",
        "WarmThroughput",
    ] {
        if let Some(value) = req.get(field) {
            let expected = match field {
                "BillingMode" => json!(definition.billing_mode),
                "ProvisionedThroughput" => json!({"ReadCapacityUnits":definition.read_capacity,"WriteCapacityUnits":definition.write_capacity}),
                "WarmThroughput" => definition.warm_throughput.map(|warm|json!({"ReadUnitsPerSecond":warm.read,"WriteUnitsPerSecond":warm.write})).unwrap_or(Value::Null),
                _ => described.get(field).cloned().unwrap_or(Value::Null),
            };
            if value != &expected {
                return Err(unsupported(&format!("Overriding inherited {field}")));
            }
        }
    }
    if req.get("SSESpecification").is_some() {
        return Err(unsupported("SSESpecification"));
    }
    let mut tables = Vec::new();
    let mut policies = Vec::new();
    for member in &members {
        let table = get(ctx.store, member)?;
        let policy = table.read().await.resource_policy.clone();
        crate::resource_policy::authorize_association(
            registry,
            request,
            policy.as_deref(),
            &member.arn(),
            &member.account,
        )?;
        tables.push(table);
        policies.push(policy);
    }
    members.push(target.clone());
    members.sort();
    // Documents must follow the same ordering as membership during the full matrix check.
    let mut documents = Vec::new();
    for member in &members {
        documents.push(if member == &target {
            Some(target_policy.clone())
        } else {
            let index = tables
                .iter()
                .position(|table| {
                    ctx.store
                        .get(&member.account, &member.region, &member.name)
                        .is_some_and(|other| Arc::ptr_eq(table, &other))
                })
                .ok_or_else(|| invalid("Global table topology changed"))?;
            policies
                .get(index)
                .cloned()
                .ok_or_else(|| invalid("Global table topology changed"))?
        });
    }
    authorize_group(registry, &members, &documents)?;
    definition.deletion_protection_enabled = false;
    definition.name = target.name.clone();
    definition.arn = target.arn();
    definition.creation_date = now().to_string();
    definition.replica_members = members.clone();
    definition.replication_unauthorized.clear();
    definition.global_table_source_arn = Some(source.arn());
    definition.disassociation_protection_enabled = true;
    definition.last_replica_source_time = 0.0;
    let mut replica = TableData::new(definition, tags, ttl, false);
    replica.resource_policy = Some(target_policy);
    replica.policy_revision = Some(crate::resource_policy::revision());
    let mut guards = tables
        .iter()
        .map(|table| table.try_write())
        .collect::<Result<Vec<_>, _>>()?;
    for (table, policy) in guards.iter().zip(&policies) {
        if table.resource_policy != *policy {
            return Err(DdbError::ResourceInUse(
                "Replica policy changed; retry".into(),
            ));
        }
    }
    let source_guard = guards
        .iter()
        .find(|guard| guard.def.arn == source.arn())
        .ok_or_else(|| invalid("Source membership changed"))?;
    replica.items = source_guard.items.clone();
    replica.replica_versions = source_guard.replica_versions.clone();
    replica.dirty_keys.extend(replica.items.keys().cloned());
    replica
        .dirty_keys
        .extend(replica.replica_versions.keys().cloned());
    let description = crate::ops::describe(&replica.def, replica.items.len());
    ctx.store.create(ctx.account, ctx.region, replica)?;
    for table in &mut guards {
        table.def.replica_members = members.clone();
        table.def.replication_unauthorized.clear();
        table.def.stream_spec = shared_stream.clone();
        if table.def.arn == source.arn() {
            table.def.last_replica_source_time = now();
        }
    }
    Ok(json!({"TableDescription":description}))
}

/// Handles regional settings opt-in and the explicitly supported multi-account updates.
pub(crate) async fn update(
    ctx: &Ctx<'_>,
    registry: &Weak<ServiceRegistry>,
    _request: &ServiceRequest,
    req: &Value,
) -> Result<Option<Value>, DdbError> {
    let name = required(req, "TableName")?;
    let local = ReplicaIdentity {
        account: ctx.account.into(),
        region: ctx.region.into(),
        name: name.into(),
    };
    let table = get(ctx.store, &local)?;
    let (members, mode) = {
        let guard = table.read().await;
        (
            guard.def.replica_members.clone(),
            guard.def.settings_replication_mode.clone(),
        )
    };
    if members.is_empty() {
        if req.get("GlobalTableSettingsReplicationMode").is_none()
            && req.get("DisassociationProtectionEnabled").is_none()
        {
            return Ok(None);
        }
        if req.as_object().is_some_and(|object| {
            object.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "TableName" | "GlobalTableSettingsReplicationMode"
                )
            })
        }) {
            return Err(unsupported(
                "Combining settings replication mode with other changes",
            ));
        }
        let mode = parse_mode(req)?;
        let mut guard = table.try_write()?;
        if !guard.def.replicas.is_empty() {
            return Err(unsupported(
                "Changing settings replication mode on same-account global tables",
            ));
        }
        guard.def.settings_replication_mode = mode;
        return Ok(Some(
            json!({"TableDescription":crate::ops::describe(&guard.def,guard.items.len())}),
        ));
    }
    let object = req
        .as_object()
        .ok_or_else(|| invalid("UpdateTable must be an object"))?;
    let field = object
        .keys()
        .find(|field| field.as_str() != "TableName")
        .ok_or_else(|| invalid("UpdateTable requires a change"))?;
    if object.len() != 2 {
        return Err(unsupported("Combining multi-account replica updates"));
    }
    let tables = members
        .iter()
        .map(|member| get(ctx.store, member))
        .collect::<Result<Vec<_>, _>>()?;
    let mut guards = tables
        .iter()
        .map(|table| table.try_write())
        .collect::<Result<Vec<_>, _>>()?;
    let local_index = members
        .iter()
        .position(|member| member == &local)
        .ok_or_else(|| invalid("Global table topology is inconsistent"))?;
    let documents = guards
        .iter()
        .map(|guard| guard.resource_policy.clone())
        .collect::<Vec<_>>();
    authorize_group(registry, &members, &documents)?;
    match field.as_str() {
        "GlobalTableSettingsReplicationMode" => {
            if parse_mode(req)?.as_deref() != Some(SETTINGS_ENABLED)
                || mode.as_deref() != Some(SETTINGS_ENABLED)
            {
                return Err(invalid(
                    "Multi-account settings replication must remain ENABLED",
                ));
            }
        }
        "DisassociationProtectionEnabled" => {
            guards[local_index].def.disassociation_protection_enabled = req[field]
                .as_bool()
                .ok_or_else(|| invalid("DisassociationProtectionEnabled must be a boolean"))?;
        }
        "WarmThroughput" => {
            let current = guards[local_index]
                .def
                .warm_throughput
                .ok_or_else(|| invalid("Warm throughput metadata unavailable"))?;
            let warm = crate::ops::parse_warm_throughput(req.get(field), current)?;
            for guard in &mut guards {
                guard.def.warm_throughput = Some(warm);
            }
        }
        "ReplicaUpdates" => {
            let updates = req[field]
                .as_array()
                .filter(|updates| updates.len() == 1)
                .ok_or_else(|| invalid("One local Disassociate update is required"))?;
            let disassociate=updates.first().and_then(Value::as_object).filter(|update|update.len()==1).and_then(|update|update.get("Disassociate")).ok_or_else(||unsupported("ReplicaUpdates: create replicas with CreateTable and remove them with local DeleteTable"))?;
            let action = disassociate
                .as_object()
                .filter(|object| {
                    object.len() == 2
                        && object
                            .keys()
                            .all(|key| matches!(key.as_str(), "RegionName" | "DisassociationMode"))
                })
                .ok_or_else(|| {
                    invalid("Disassociate requires local RegionName and WAIT_FOR_REPLICATION")
                })?;
            if action.get("RegionName").and_then(Value::as_str) != Some(ctx.region)
                || action.get("DisassociationMode").and_then(Value::as_str)
                    != Some("WAIT_FOR_REPLICATION")
            {
                return Err(invalid(
                    "Disassociate requires local RegionName and WAIT_FOR_REPLICATION",
                ));
            }
            if guards[local_index].def.disassociation_protection_enabled {
                return Err(invalid(
                    "Disable DisassociationProtectionEnabled before disassociating",
                ));
            }
            if guards[local_index].def.last_replica_source_time > 0.0
                && now() - guards[local_index].def.last_replica_source_time
                    < REPLICA_SOURCE_HOLD_SECONDS
            {
                return Err(invalid(
                    "A replica that sourced a new replica in the last 24 hours cannot disassociate",
                ));
            }
            // Drain the stop boundary before changing membership; accepted local writes must
            // reach every peer, and no partially detached topology is exposed.
            if guards.iter().any(|guard| !guard.replica_pending.is_empty()) {
                return Err(DdbError::ResourceInUse(
                    "Wait for pending replication before disassociating".into(),
                ));
            }
            let remaining = members
                .iter()
                .filter(|member| *member != &local)
                .cloned()
                .collect::<Vec<_>>();
            for (index, guard) in guards.iter_mut().enumerate() {
                guard.def.replica_members = if index == local_index || remaining.len() < 2 {
                    vec![]
                } else {
                    remaining.clone()
                };
                let remaining_arns = guard
                    .def
                    .replica_members
                    .iter()
                    .map(ReplicaIdentity::arn)
                    .collect::<Vec<_>>();
                guard
                    .def
                    .replication_unauthorized
                    .retain(|arn| remaining_arns.contains(arn));
                if guard.def.replica_members.is_empty() {
                    guard.def.global_table_source_arn = None;
                    guard.def.settings_replication_mode = None;
                }
            }
        }
        other => return Err(unsupported(other)),
    }
    let guard = &guards[local_index];
    Ok(Some(
        json!({"TableDescription":crate::ops::describe(&guard.def,guard.items.len())}),
    ))
}

/// Called under the owning operation gate. Deleting a member must never delete a peer.
pub(crate) async fn remove_member(ctx: &Ctx<'_>, local: &Arc<StoredTable>) -> Result<(), DdbError> {
    let (identity, members) = {
        let guard = local.read().await;
        if guard.def.last_replica_source_time > 0.0
            && now() - guard.def.last_replica_source_time < REPLICA_SOURCE_HOLD_SECONDS
        {
            return Err(invalid(
                "A replica that sourced a new replica in the last 24 hours cannot be removed",
            ));
        }
        (
            ReplicaIdentity::from_arn(&guard.def.arn)?,
            guard.def.replica_members.clone(),
        )
    };
    let tables = members
        .iter()
        .map(|member| get(ctx.store, member))
        .collect::<Result<Vec<_>, _>>()?;
    let mut guards = tables
        .iter()
        .map(|table| table.try_write())
        .collect::<Result<Vec<_>, _>>()?;
    if guards.iter().any(|guard| !guard.replica_pending.is_empty()) {
        return Err(DdbError::ResourceInUse(
            "Wait for pending replication before deleting a replica".into(),
        ));
    }
    let remaining = members
        .into_iter()
        .filter(|member| member != &identity)
        .collect::<Vec<_>>();
    for guard in &mut guards {
        guard.def.replica_members = if guard.def.arn == identity.arn() || remaining.len() < 2 {
            vec![]
        } else {
            remaining.clone()
        };
        let remaining_arns = guard
            .def
            .replica_members
            .iter()
            .map(ReplicaIdentity::arn)
            .collect::<Vec<_>>();
        guard
            .def
            .replication_unauthorized
            .retain(|arn| remaining_arns.contains(arn));
        if guard.def.replica_members.is_empty() {
            guard.def.global_table_source_arn = None;
            guard.def.settings_replication_mode = None;
        }
    }
    Ok(())
}

fn refresh_authorization(
    store: &TableStore,
    registry: &Weak<ServiceRegistry>,
    members: &[ReplicaIdentity],
) -> Option<bool> {
    let Ok(tables) = members
        .iter()
        .map(|member| get(store, member))
        .collect::<Result<Vec<_>, _>>()
    else {
        return None;
    };
    let Ok(mut guards) = tables
        .iter()
        .map(|table| table.try_write())
        .collect::<Result<Vec<_>, _>>()
    else {
        return None;
    };
    let mut denied = Vec::new();
    for (owner, guard) in members.iter().zip(&guards) {
        if members.iter().any(|peer| {
            ["ReadDataForReplication", "WriteDataForReplication"]
                .iter()
                .any(|action| {
                    authorize_pair(
                        registry,
                        guard.resource_policy.as_deref(),
                        owner,
                        peer,
                        action,
                    )
                    .is_err()
                })
        }) {
            denied.push(owner.arn());
        }
    }
    let mut changed = false;
    for guard in &mut guards {
        if guard.def.replication_unauthorized != denied {
            guard.def.replication_unauthorized = denied.clone();
            changed = true;
        }
    }
    Some(changed)
}

/// Deliver accepted local changes only while both current resource policies permit the
/// replication service. Denied or busy peers keep the durable source journal for retry.
pub(crate) async fn replicate_pending(
    store: &TableStore,
    registry: &Weak<ServiceRegistry>,
) -> bool {
    let mut changed = false;
    for (account, region, source_table) in store.all_tables() {
        let eligible = source_table.try_read().is_ok_and(|source| {
            !source.def.replica_members.is_empty() && !source.replica_pending.is_empty()
        });
        if !eligible {
            continue;
        }
        let members = match source_table.try_read() {
            Ok(source) => source.def.replica_members.clone(),
            Err(_) => continue,
        };
        let Some(status_changed) = refresh_authorization(store, registry, &members) else {
            continue;
        };
        changed |= status_changed;
        let Ok(mut source) = source_table.try_write() else {
            continue;
        };
        if source.def.replica_members.is_empty() || source.replica_pending.is_empty() {
            continue;
        }
        let identity = ReplicaIdentity {
            account,
            region,
            name: source.def.name.clone(),
        };
        let members = source.def.replica_members.clone();
        let count = source
            .replica_pending
            .len()
            .min(REPLICATION_RECORDS_PER_PASS);
        let pending = source.replica_pending.drain(..count).collect::<Vec<_>>();
        for (key, item, version) in pending {
            let mut delivered = true;
            for member in members.iter().filter(|member| *member != &identity) {
                let Ok(target) = get(store, member) else {
                    delivered = false;
                    continue;
                };
                let Ok(mut dest) = target.try_write() else {
                    delivered = false;
                    continue;
                };
                if !dest.def.replica_members.contains(&identity) {
                    delivered = false;
                    continue;
                }
                if source
                    .def
                    .replication_unauthorized
                    .contains(&identity.arn())
                    || dest.def.replication_unauthorized.contains(&member.arn())
                {
                    delivered = false;
                    continue;
                }
                if authorize_pair(
                    registry,
                    source.resource_policy.as_deref(),
                    &identity,
                    member,
                    "ReadDataForReplication",
                )
                .is_err()
                    || authorize_pair(
                        registry,
                        dest.resource_policy.as_deref(),
                        member,
                        &identity,
                        "WriteDataForReplication",
                    )
                    .is_err()
                {
                    delivered = false;
                    continue;
                }
                if dest
                    .replica_versions
                    .get(&key)
                    .is_some_and(|old| old >= &version)
                {
                    continue;
                }
                let old = dest.items.get(&key).cloned();
                dest.emit_replica_stream(old.as_ref(), item.as_ref());
                match &item {
                    Some(item) => {
                        dest.items.insert(key.clone(), item.clone());
                    }
                    None => {
                        dest.items.remove(&key);
                    }
                }
                dest.replica_versions.insert(key.clone(), version.clone());
                dest.dirty_keys.insert(key.clone());
                changed = true;
            }
            if !delivered {
                source.replica_pending.push((key, item, version));
            } else {
                changed = true;
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests;
