//! Incremental EC2 topology. Persist proposed entities while the scope mutex is held.
use super::*;
use locallycloud_state::resource_lifetimes::{self, Resource, ResourceKind as BillingKind};
use rusqlite::params;

pub type Ec2StateError = Box<dyn std::error::Error + Send + Sync>;
const MAX_RECORD: usize = 8 * 1024 * 1024;

pub(super) struct Change {
    kind: &'static str,
    id: String,
    payload: Option<Vec<u8>>,
    token_identity: Option<TokenIdentity>,
    billable: Option<BillingKind>,
}
impl Change {
    pub(super) fn put(
        kind: &'static str,
        id: &str,
        value: &impl serde::Serialize,
    ) -> Result<Self, Ec2Error> {
        let payload = serde_json::to_vec(value).map_err(|_| unavailable())?;
        if payload.len() > MAX_RECORD {
            return Err(Ec2Error::new(
                "ResourceLimitExceeded",
                "EC2 topology entity exceeds local persistence limit",
            ));
        }
        Ok(Self {
            kind,
            id: id.into(),
            payload: Some(payload),
            token_identity: None,
            billable: None,
        })
    }
    pub(super) fn delete_instance_token(
        kind: &'static str,
        id: &str,
        token_identity: TokenIdentity,
    ) -> Self {
        Self {
            kind,
            id: id.into(),
            payload: None,
            token_identity: Some(token_identity),
            billable: None,
        }
    }

    fn token_identity(&self, key: &(String, String)) -> Result<Option<TokenIdentity>, Ec2Error> {
        if let Some(token) = &self.token_identity {
            return Ok(Some(token.clone()));
        }
        let identity = match self.kind {
            "eni-token" => TokenIdentity {
                account: key.0.clone(),
                scope: TokenScope::NetworkInterface,
                raw: self.id.clone(),
            },
            "eni-token-v2" => {
                let (account, raw) = serde_json::from_str::<(String, String)>(&self.id)
                    .map_err(|_| unavailable())?;
                TokenIdentity {
                    account,
                    scope: TokenScope::NetworkInterface,
                    raw,
                }
            }
            "instance-token-v3" => {
                let (account, zone, raw) =
                    serde_json::from_str::<(String, String, String)>(&self.id)
                        .map_err(|_| unavailable())?;
                TokenIdentity {
                    account,
                    scope: TokenScope::Instance(zone),
                    raw,
                }
            }
            _ => return Ok(None),
        };
        Ok(Some(identity))
    }

    pub(super) fn delete(kind: &'static str, id: &str) -> Self {
        Self {
            kind,
            id: id.into(),
            payload: None,
            token_identity: None,
            billable: None,
        }
    }

    pub(super) fn billable(mut self, kind: BillingKind) -> Self {
        self.billable = Some(kind);
        self
    }
}

pub(super) struct Persistence {
    database: Arc<StateDb>,
    cipher: StateCipher,
}
fn unavailable() -> Ec2Error {
    Ec2Error::new(
        "InternalError",
        "EC2 persistence unavailable; topology was not changed",
    )
}
fn invalid() -> Ec2StateError {
    std::io::Error::other("invalid persisted EC2 topology").into()
}
impl Persistence {
    pub(super) fn new(database: Arc<StateDb>, cipher: StateCipher) -> Result<Self, Ec2StateError> {
        let connection = database.connection()?;
        resource_lifetimes::initialize(&connection)?;
        connection.execute_batch("CREATE TABLE IF NOT EXISTS ec2_records(account TEXT NOT NULL,region TEXT NOT NULL,kind TEXT NOT NULL,id TEXT NOT NULL,version INTEGER NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(account,region,kind,id));")?;
        Ok(Self { database, cipher })
    }
    fn save_scoped<'a>(
        &self,
        groups: impl IntoIterator<Item = (&'a (String, String), &'a [Change])>,
    ) -> Result<(), Ec2StateError> {
        let mut connection = self.database.connection()?;
        let transaction = connection.transaction()?;
        let now = resource_lifetimes::now_ms();
        for (key, changes) in groups {
            for change in changes {
                match &change.payload {
                    Some(clear) => {
                        let payload = self
                            .cipher
                            .seal(&["ec2", &key.0, &key.1, change.kind, &change.id], clear)?;
                        transaction.execute("INSERT INTO ec2_records(account,region,kind,id,version,payload) VALUES (?1,?2,?3,?4,?5,?6) ON CONFLICT(account,region,kind,id) DO UPDATE SET version=excluded.version,payload=excluded.payload",params![key.0,key.1,change.kind,change.id,if change.kind == "sg" { 2 } else { 1 },payload])?;
                    }
                    None => {
                        transaction.execute("DELETE FROM ec2_records WHERE account=?1 AND region=?2 AND kind=?3 AND id=?4",params![key.0,key.1,change.kind,change.id])?;
                    }
                }
                if let Some(kind) = change.billable {
                    let resource = billing_resource(key, kind, &change.id);
                    if change.payload.is_some() {
                        resource.start(&transaction, now)?;
                    } else {
                        resource.end(&transaction, now)?;
                    }
                }
            }
        }
        transaction.commit()?;
        Ok(())
    }
    pub(super) fn restore(&self, handler: &Ec2Handler) -> Result<(), Ec2StateError> {
        let connection = self.database.connection()?;
        let mut statement=connection.prepare("SELECT account,region,kind,id,version,CASE WHEN length(payload)<=?1 THEN payload ELSE NULL END FROM ec2_records")?;
        let mut rows = statement.query([i64::try_from(MAX_RECORD + 64)?])?;
        let mut state = handler.scopes.lock().map_err(|_| invalid())?;
        let mut migrated_groups = Vec::new();
        let recover_orphans = handler
            .runtime
            .as_ref()
            .is_some_and(|runtime| runtime.supports_orphan_recovery());
        let mut pending_recovery = BTreeMap::new();
        let mut pending_resumes = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let account: String = row.get(0)?;
            let region: String = row.get(1)?;
            let kind: String = row.get(2)?;
            let id: String = row.get(3)?;
            let version: u32 = row.get(4)?;
            let payload: Vec<u8> = row.get(5)?;
            if !(version == 1 || (kind == "sg" && version == 2)) || id.is_empty() {
                return Err(invalid());
            }
            let clear = self
                .cipher
                .open(&["ec2", &account, &region, &kind, &id], &payload)?;
            let scope = state.entry((account.clone(), region.clone())).or_default();
            macro_rules! restore {
                ($ty:ty,$field:ident) => {{
                    let value: $ty = serde_json::from_slice(&clear)?;
                    if value.id != id {
                        return Err(invalid());
                    }
                    scope.$field.insert(id, value);
                }};
            }
            match kind.as_str() {
                "vpc" => {
                    let value: Vpc = serde_json::from_slice(&clear)?;
                    if value.id != id {
                        return Err(invalid());
                    }
                    scope.vpcs.insert(id, Arc::new(value));
                }
                "dns" => {
                    scope.vpc_dns.insert(id, serde_json::from_slice(&clear)?);
                }
                "subnet" => restore!(Subnet, subnets),
                dhcp::RECORD => restore!(dhcp::DhcpOptions, dhcp_options),
                dhcp::ASSOCIATION => {
                    scope
                        .dhcp_associations
                        .insert(id, serde_json::from_slice(&clear)?);
                }
                "sg" => {
                    let mut group: SecurityGroup = serde_json::from_slice(&clear)?;
                    if group.id != id {
                        return Err(invalid());
                    }
                    let mut migrated = false;
                    // Version 1 enforced this permission implicitly. Version 2 persists it,
                    // including its absence after a successful revocation.
                    if version == 1
                        && group.is_default
                        && !group.ingress.iter().any(|rule| {
                            rule.protocol == "-1"
                                && matches!(&rule.peer, RulePeer::Group(peer) if peer == &id)
                        })
                    {
                        group.ingress.extend(default_ingress(&id));
                        migrated = true;
                    }
                    for rule in group.ingress.iter_mut().chain(&mut group.egress) {
                        if rule.id.is_empty() {
                            rule.id = resource_id("sgr");
                            migrated = true;
                        }
                    }
                    if migrated {
                        let change = Change::put("sg", &id, &group).map_err(|_| invalid())?;
                        migrated_groups.push(((account, region), vec![change]));
                    }
                    scope.security_groups.insert(id, group);
                }
                "eni" => {
                    let mut eni: NetworkInterface = serde_json::from_slice(&clear)?;
                    if eni.id != id {
                        return Err(invalid());
                    }
                    eni.auto_ipv4 = eni.auto_ipv4.map(public_ipv4::AutoIpv4::release);
                    scope.network_interfaces.insert(id, eni);
                }
                "route-table" => restore!(RouteTable, route_tables),
                "igw" => restore!(InternetGateway, internet_gateways),
                "eip" => {
                    let value: ElasticIp = serde_json::from_slice(&clear)?;
                    if value.allocation_id != id {
                        return Err(invalid());
                    }
                    scope.elastic_ips.insert(id, value);
                }
                "nat" => restore!(NatGateway, nat_gateways),
                "endpoint" => restore!(VpcEndpoint, vpc_endpoints),
                "eni-token" => {
                    scope
                        .eni_tokens
                        .insert((account.clone(), id), serde_json::from_slice(&clear)?);
                }
                "eni-token-v2" => {
                    let token: (String, String) = serde_json::from_str(&id)?;
                    let value: IdempotentEni = serde_json::from_slice(&clear)?;
                    if value.owner != token.0 {
                        return Err(invalid());
                    }
                    scope.eni_tokens.insert(token, value);
                }
                "instance-token-v2" => {
                    let (account, raw): (String, String) = serde_json::from_str(&id)?;
                    let mut value: IdempotentInstance = serde_json::from_slice(&clear)?;
                    if value.owner != account {
                        return Err(invalid());
                    }
                    value.namespace = InstanceTokenNamespace::Account;
                    scope
                        .instance_tokens
                        .insert((account, String::new(), raw), value);
                }
                "instance-token-v3" => {
                    let token: (String, String, String) = serde_json::from_str(&id)?;
                    let mut value: IdempotentInstance = serde_json::from_slice(&clear)?;
                    if value.owner != token.0 || token.1.is_empty() {
                        return Err(invalid());
                    }
                    value.namespace = InstanceTokenNamespace::Zonal;
                    scope.instance_tokens.insert(token, value);
                }
                "route-token" => {
                    scope
                        .route_table_tokens
                        .insert(id, serde_json::from_slice(&clear)?);
                }
                "nat-token" => {
                    scope
                        .nat_gateway_tokens
                        .insert(id, serde_json::from_slice(&clear)?);
                }
                "endpoint-token" => {
                    scope
                        .vpc_endpoint_tokens
                        .insert(id, serde_json::from_slice(&clear)?);
                }
                "instance-token" => {
                    scope.instance_tokens.insert(
                        (account.clone(), String::new(), id),
                        serde_json::from_slice(&clear)?,
                    );
                }
                "instance" => {
                    let mut value: Instance = serde_json::from_slice(&clear)?;
                    if value.owner.is_empty() {
                        value.owner = account.clone();
                    }
                    if value.spec.instance_id != id {
                        return Err(invalid());
                    }
                    // Older ECS images inherited the standalone HTTP demo's listener.
                    if let Some(image) = local_image(&value.spec.image_id).filter(|image| {
                        image.kind == LocalImageKind::Ecs
                            && value.spec.guest_port == LOCAL_IMAGE_HTTP_PORT
                    }) {
                        value.spec.guest_port = image.port;
                    }
                    let terminating = value.termination_pending();
                    if recover_orphans && value.state != InstanceState::Terminated {
                        if terminating || value.state != InstanceState::Stopped {
                            pending_recovery.insert(id.clone(), (account.clone(), region.clone()));
                        }
                        if !terminating
                            && (value.resume_on_restart || value.state == InstanceState::Running)
                        {
                            value.resume_on_restart = true;
                            pending_resumes
                                .insert(id.clone(), (value.owner.clone(), region.clone()));
                        }
                    }
                    value.state = if terminating {
                        InstanceState::ShuttingDown
                    } else {
                        match value.state {
                            InstanceState::Terminated | InstanceState::Stopped => value.state,
                            InstanceState::Pending
                            | InstanceState::Running
                            | InstanceState::ShuttingDown
                            | InstanceState::Stopping => {
                                if recover_orphans {
                                    InstanceState::Stopping
                                } else {
                                    InstanceState::Stopped
                                }
                            }
                        }
                    };
                    value.endpoint = None;
                    scope.instances.insert(id, value);
                }
                _ => return Err(invalid()),
            }
        }
        // Legacy keys lack a zone. Recover it from live topology; once a
        // terminated instance's subnet is gone, retire only that unusable token.
        let mut retired_tokens = Vec::new();
        for (key, scope) in state.iter_mut() {
            if scope.dhcp_associations.iter().any(|(vpc, options)| {
                !scope.vpcs.contains_key(vpc) || !scope.dhcp_options.contains_key(options)
            }) {
                return Err(invalid());
            }
            let mut retired = Vec::new();
            for ((account, stored_zone, raw), record) in std::mem::take(&mut scope.instance_tokens)
            {
                let instance = scope
                    .instances
                    .get(&record.instance_id)
                    .ok_or_else(invalid)?;
                if instance.owner != account {
                    return Err(invalid());
                }
                let subnet = scope.subnets.get(&instance.spec.subnet_id);
                let zone = match (stored_zone.is_empty(), subnet) {
                    (false, Some(subnet)) if stored_zone != subnet.zone => return Err(invalid()),
                    (false, _) => stored_zone,
                    (true, Some(subnet)) => subnet.zone.clone(),
                    (true, None) if instance.state == InstanceState::Terminated => {
                        let (kind, id) = match record.namespace {
                            InstanceTokenNamespace::Legacy => ("instance-token", raw),
                            InstanceTokenNamespace::Account => {
                                ("instance-token-v2", serde_json::to_string(&(account, raw))?)
                            }
                            InstanceTokenNamespace::Zonal => return Err(invalid()),
                        };
                        retired.push(Change::delete(kind, &id));
                        continue;
                    }
                    (true, None) => return Err(invalid()),
                };
                if scope
                    .instance_tokens
                    .insert((account, zone, raw), record)
                    .is_some()
                {
                    return Err(invalid());
                }
            }
            if !retired.is_empty() {
                retired_tokens.push((key.clone(), retired));
            }
        }
        // Retain configured stopped-instance addresses before any producer can
        // allocate a new lease. Runtime task/ALB ENIs, sockets and PIDs stay absent.
        for scope in state.values_mut() {
            for instance in scope
                .instances
                .values()
                .filter(|instance| instance.state != InstanceState::Terminated)
            {
                let spec = &instance.spec;
                let subnet = scope
                    .subnets
                    .get(&spec.subnet_id)
                    .filter(|subnet| subnet.vpc_id == spec.vpc_id)
                    .ok_or_else(invalid)?;
                if !scope.vpcs.contains_key(&spec.vpc_id)
                    || spec.security_group_ids.is_empty()
                    || spec.security_group_ids.iter().any(|id| {
                        scope.security_groups.get(id).is_none_or(|group| {
                            group.vpc_id != spec.vpc_id || group.owner != instance.owner
                        })
                    })
                    || !subnet.cidr.contains(&spec.private_ip)
                    || scope.network_interfaces.values().any(|eni| {
                        eni.id != instance.eni_id
                            && eni.vpc_id == spec.vpc_id
                            && eni.private_ip == spec.private_ip
                    })
                {
                    return Err(invalid());
                }
                let eni = NetworkInterface {
                    id: instance.eni_id.clone(),
                    subnet_id: spec.subnet_id.clone(),
                    vpc_id: spec.vpc_id.clone(),
                    zone: subnet.zone.clone(),
                    private_ip: spec.private_ip,
                    description: format!("Primary network interface for {}", spec.instance_id),
                    owner: instance.owner.clone(),
                    group_ids: spec.security_group_ids.clone(),
                    source_dest_check: default_source_dest_check(),
                    auto_ipv4: None,
                };
                if let Some(previous) = scope.network_interfaces.get(&instance.eni_id) {
                    if previous.owner != eni.owner
                        || previous.vpc_id != eni.vpc_id
                        || previous.subnet_id != eni.subnet_id
                        || previous.private_ip != eni.private_ip
                        || previous.group_ids != eni.group_ids
                    {
                        return Err(invalid());
                    }
                } else {
                    scope.network_interfaces.insert(eni.id.clone(), eni);
                }
            }
        }
        let migrated = allocate_legacy_endpoint_enis(&mut state)?;
        for scope in state.values() {
            let mut endpoint_enis = std::collections::HashSet::new();
            let mut private_dns = std::collections::HashSet::new();
            for endpoint in scope.vpc_endpoints.values() {
                if !scope.vpcs.contains_key(&endpoint.vpc_id)
                    || super::endpoints::endpoint_policy(Some(&endpoint.policy_document)).is_err()
                    || endpoint.group_ids.iter().any(|id| {
                        scope
                            .security_groups
                            .get(id)
                            .is_none_or(|group| group.vpc_id != endpoint.vpc_id)
                    })
                    || endpoint.route_table_ids.iter().any(|id| {
                        scope
                            .route_tables
                            .get(id)
                            .is_none_or(|table| table.vpc_id != endpoint.vpc_id)
                    })
                {
                    return Err(invalid());
                }
                if endpoint.kind == super::endpoints::EndpointKind::Interface {
                    if endpoint.network_interface_ids.len() != endpoint.subnet_ids.len()
                        || endpoint.subnet_ids.is_empty()
                        || endpoint.group_ids.is_empty()
                    {
                        return Err(invalid());
                    }
                    let mut subnets = std::collections::HashSet::new();
                    let mut zones = std::collections::HashSet::new();
                    for id in &endpoint.network_interface_ids {
                        let eni = scope.network_interfaces.get(id).ok_or_else(invalid)?;
                        let subnet = scope.subnets.get(&eni.subnet_id).ok_or_else(invalid)?;
                        if !endpoint_enis.insert(id)
                            || !subnets.insert(&eni.subnet_id)
                            || !zones.insert(&subnet.zone)
                            || !endpoint.subnet_ids.contains(&eni.subnet_id)
                            || eni.vpc_id != endpoint.vpc_id
                            || eni.group_ids != endpoint.group_ids
                            || !subnet.cidr.contains(&eni.private_ip)
                        {
                            return Err(invalid());
                        }
                    }
                    if endpoint.private_dns
                        && !private_dns.insert((&endpoint.vpc_id, &endpoint.service))
                    {
                        return Err(invalid());
                    }
                } else if !endpoint.network_interface_ids.is_empty() {
                    return Err(invalid());
                }
            }
        }
        for scope in state.values() {
            if scope.subnets.values().any(|value|!scope.vpcs.contains_key(&value.vpc_id))
                || scope.security_groups.values().any(|value|!scope.vpcs.contains_key(&value.vpc_id))
                || scope.route_tables.values().any(|value|!scope.vpcs.contains_key(&value.vpc_id))
                || scope.network_interfaces.values().any(|eni| scope.subnets.get(&eni.subnet_id).is_none_or(|subnet|subnet.vpc_id!=eni.vpc_id) || eni.group_ids.iter().any(|id|scope.security_groups.get(id).is_none_or(|group|group.vpc_id!=eni.vpc_id || group.owner!=eni.owner)))
                || scope.security_groups.values().any(|group|group.ingress.iter().chain(&group.egress).any(|rule|matches!(&rule.peer,RulePeer::Group(id) if scope.security_groups.get(id).is_none_or(|peer|peer.vpc_id!=group.vpc_id || rule.peer_owner.as_ref().is_some_and(|owner| owner != &peer.owner))))) {return Err(invalid());}
        }
        let mut index = ResourceIndex::default();
        index.restore(&state).map_err(|_| invalid())?;
        let mut seen_interfaces = std::collections::HashSet::new();
        let mut seen_associations = std::collections::HashSet::new();
        for ((account, region), scope) in state.iter() {
            for address in scope.elastic_ips.values() {
                let Some(association) = &address.association else {
                    continue;
                };
                if address.nat_gateway_id.is_some()
                    || index.resource_owner(
                        region,
                        ResourceKind::NetworkInterface,
                        &association.eni_id,
                    ) != Some(account.as_str())
                    || !seen_interfaces.insert((region, &association.eni_id))
                    || !seen_associations.insert((region, &association.id))
                {
                    return Err(invalid());
                }
            }
        }
        self.save_scoped(
            migrated
                .iter()
                .chain(&retired_tokens)
                .chain(&migrated_groups)
                .map(|(key, changes)| (key, changes.as_slice())),
        )?;
        let mut connection = self.database.connection()?;
        let transaction = connection.transaction()?;
        let now = resource_lifetimes::now_ms();
        for (key, scope) in state.iter() {
            for id in scope.elastic_ips.keys() {
                billing_resource(key, BillingKind::ElasticIpv4, id).start(&transaction, now)?;
            }
            for gateway in scope.nat_gateways.values() {
                billing_resource(key, gateway.billing_kind(), &gateway.id)
                    .start(&transaction, now)?;
            }
        }
        transaction.commit()?;
        *handler.resource_index.lock().map_err(|_| invalid())? = index;
        *handler.recovery.pending.lock().map_err(|_| invalid())? = pending_recovery;
        *handler.recovery.resume.lock().map_err(|_| invalid())? = pending_resumes;
        Ok(())
    }
}

fn billing_resource<'a>(key: &'a (String, String), kind: BillingKind, id: &'a str) -> Resource<'a> {
    Resource {
        account: &key.0,
        region: &key.1,
        kind,
        identity: id,
    }
}

type ScopeChanges = Vec<((String, String), Vec<Change>)>;

/// 0.1.2 persisted interface endpoints without ENIs. Allocate them once, after instance
/// addresses are reserved, and persist them only when the whole topology validates.
fn allocate_legacy_endpoint_enis(
    state: &mut HashMap<(String, String), ScopeState>,
) -> Result<ScopeChanges, Ec2StateError> {
    let mut migrated = Vec::new();
    for (key, scope) in state.iter_mut() {
        let legacy: Vec<VpcEndpoint> = scope
            .vpc_endpoints
            .values()
            .filter(|endpoint| {
                endpoint.kind == super::endpoints::EndpointKind::Interface
                    && endpoint.network_interface_ids.is_empty()
            })
            .cloned()
            .collect();
        let mut changes = Vec::new();
        for mut endpoint in legacy {
            // 0.1.2 accepted several subnets in one zone; AWS keeps one per zone.
            let mut zones = std::collections::HashSet::new();
            let (kept, dropped): (Vec<_>, Vec<_>) =
                endpoint.subnet_ids.iter().cloned().partition(|id| {
                    scope
                        .subnets
                        .get(id)
                        .is_none_or(|subnet| zones.insert(subnet.zone.clone()))
                });
            if !dropped.is_empty() {
                tracing::warn!(
                    endpoint = %endpoint.id,
                    subnets = ?dropped,
                    "dropped extra same-zone subnets from a legacy interface endpoint"
                );
            }
            endpoint.subnet_ids = kept;
            let enis = super::endpoints::endpoint_enis(
                scope,
                &key.0,
                &endpoint.vpc_id,
                &endpoint.subnet_ids,
                &endpoint.group_ids,
            )
            .map_err(|_| -> Ec2StateError {
                std::io::Error::other(format!(
                    "legacy VPC endpoint {} cannot allocate interfaces in its subnets",
                    endpoint.id
                ))
                .into()
            })?;
            endpoint.network_interface_ids = enis.iter().map(|eni| eni.id.clone()).collect();
            changes.push(Change::put("endpoint", &endpoint.id, &endpoint).map_err(|_| invalid())?);
            for eni in enis {
                changes.push(Change::put("eni", &eni.id, &eni).map_err(|_| invalid())?);
                scope.network_interfaces.insert(eni.id.clone(), eni);
            }
            scope.vpc_endpoints.insert(endpoint.id.clone(), endpoint);
        }
        if !changes.is_empty() {
            migrated.push((key.clone(), changes));
        }
    }
    Ok(migrated)
}
impl Ec2Handler {
    pub(super) fn persist(
        &self,
        key: &(String, String),
        changes: &[Change],
    ) -> Result<(), Ec2Error> {
        self.persist_scoped(std::iter::once((key, changes)))
    }

    pub(super) fn persist_scoped<'a>(
        &self,
        groups: impl IntoIterator<Item = (&'a (String, String), &'a [Change])>,
    ) -> Result<(), Ec2Error> {
        let groups = groups.into_iter().collect::<Vec<_>>();
        let mut index = self.resource_index.lock().map_err(|_| unavailable())?;
        #[derive(serde::Deserialize)]
        struct RecordOwner {
            #[serde(default)]
            owner: Option<String>,
        }
        let owners = groups
            .iter()
            .map(|(key, changes)| {
                changes
                    .iter()
                    .map(|change| {
                        if ResourceKind::from_record(change.kind).is_some() {
                            change
                                .payload
                                .as_ref()
                                .map(|payload| {
                                    serde_json::from_slice::<RecordOwner>(payload)
                                        .map(|record| record.owner.unwrap_or_else(|| key.0.clone()))
                                        .map_err(|_| unavailable())
                                })
                                .transpose()
                        } else {
                            Ok(None)
                        }
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let tokens = groups
            .iter()
            .map(|(key, changes)| {
                changes
                    .iter()
                    .map(|change| {
                        let token = change.token_identity(key)?;
                        if change.payload.is_some()
                            && token.as_ref().is_some_and(|token| {
                                index
                                    .token_owner(&key.1, token)
                                    .is_some_and(|owner| owner != key.0)
                            })
                        {
                            return Err(unavailable());
                        }
                        Ok(token)
                    })
                    .collect::<Result<Vec<_>, Ec2Error>>()
            })
            .collect::<Result<Vec<_>, Ec2Error>>()?;
        if let Some(persistence) = &self.persistence {
            persistence
                .save_scoped(groups.iter().copied())
                .map_err(|_| unavailable())?;
        }
        for (((key, changes), owners), tokens) in groups.into_iter().zip(owners).zip(tokens) {
            for ((change, owner), token) in changes.iter().zip(owners).zip(tokens) {
                if let Some(token) = token {
                    index.change_token(key, token, change.payload.is_some());
                }
                if let Some(kind) = ResourceKind::from_record(change.kind) {
                    if change.payload.is_some() {
                        index.put(key, kind, &change.id, owner.as_deref().unwrap_or(&key.0));
                    } else {
                        index.remove(key, kind, &change.id);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Verify that the selected state database contains one recoverable local instance.
/// The offline caller must hold the database's runtime lease.
pub async fn verify_legacy_recovery_instance(
    database: Arc<StateDb>,
    id: String,
) -> Result<(), Ec2StateError> {
    tokio::task::spawn_blocking(move || {
        verify_legacy_instance(&database, &StateCipher::from_env()?, &id)
    })
    .await?
}

pub(super) fn verify_legacy_instance(
    database: &StateDb,
    cipher: &StateCipher,
    id: &str,
) -> Result<(), Ec2StateError> {
    if ec2_id_suffix(id, "i-").is_none() {
        return Err(std::io::Error::other("invalid EC2 instance ID").into());
    }
    let connection = database.connection()?;
    let mut statement = connection.prepare(
        "SELECT account, region, version, CASE WHEN length(payload)<=?2 THEN payload END
             FROM ec2_records WHERE kind='instance' AND id=?1 LIMIT 2",
    )?;
    let mut rows = statement.query(params![id, i64::try_from(MAX_RECORD + 64)?])?;
    let Some(row) = rows.next()? else {
        return Err(std::io::Error::other("instance is missing from the selected state").into());
    };
    let account: String = row.get(0)?;
    let region: String = row.get(1)?;
    let version: u32 = row.get(2)?;
    let payload: Vec<u8> = row.get(3)?;
    if version != 1 || rows.next()?.is_some() {
        return Err(invalid());
    }
    let clear = cipher.open(&["ec2", &account, &region, "instance", id], &payload)?;
    let instance: Instance = serde_json::from_slice(&clear)?;
    if instance.spec.instance_id != id
        || instance.spec.image_id != LOCAL_IMAGE_HTTP_ID
        || instance.state == InstanceState::Terminated
    {
        return Err(std::io::Error::other("instance is ineligible for legacy recovery").into());
    }
    Ok(())
}

pub async fn register_with_state_and_instance_runtime(
    registry: &Arc<ServiceRegistry>,
    database: Arc<StateDb>,
    runtime: Arc<dyn InstanceRuntime>,
) -> Result<Arc<Ec2Handler>, Ec2StateError> {
    let registry_weak = Arc::downgrade(registry);
    let handler = tokio::task::spawn_blocking(move || {
        let persistence = Arc::new(Persistence::new(database, StateCipher::from_env()?)?);
        let mut handler = Ec2Handler::with_instance_runtime(runtime);
        handler.persistence = Some(persistence.clone());
        handler.registry = Some(registry_weak);
        persistence.restore(&handler)?;
        Ok::<_, Ec2StateError>(Arc::new(handler))
    })
    .await
    .map_err(|error| -> Ec2StateError { Box::new(error) })??;
    Ok(register_handler(registry, handler))
}
