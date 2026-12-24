//! Canonical network ownership for shared VPC resources.
//! https://docs.aws.amazon.com/vpc/latest/userguide/vpc-share-limitations.html
use super::*;
use locallycloud_core::integration::sharing::{ShareableSubnet, SharingError, SubnetInventory};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum NetworkAdmission {
    NewResource,
    ExistingResource,
}

#[derive(Clone, Hash, PartialEq, Eq)]
pub(super) enum TokenScope {
    NetworkInterface,
    Instance(String),
}

#[derive(Clone)]
pub(super) struct TokenIdentity {
    pub account: String,
    pub scope: TokenScope,
    pub raw: String,
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(super) enum ResourceKind {
    Vpc,
    Subnet,
    SecurityGroup,
    NetworkInterface,
    Instance,
}

impl ResourceKind {
    pub(super) fn from_arn_kind(kind: &str) -> Option<Self> {
        match kind {
            "vpc" => Some(Self::Vpc),
            "subnet" => Some(Self::Subnet),
            "security-group" => Some(Self::SecurityGroup),
            "network-interface" => Some(Self::NetworkInterface),
            "instance" => Some(Self::Instance),
            _ => None,
        }
    }
    pub(super) fn from_record(kind: &str) -> Option<Self> {
        match kind {
            "vpc" => Some(Self::Vpc),
            "subnet" => Some(Self::Subnet),
            "sg" => Some(Self::SecurityGroup),
            "eni" => Some(Self::NetworkInterface),
            "instance" => Some(Self::Instance),
            _ => None,
        }
    }
}

#[derive(Clone)]
struct ResourceLocation {
    network_owner: String,
    resource_owner: String,
}

#[derive(Default)]
pub(super) struct ResourceIndex {
    tokens: HashMap<(String, String, TokenScope, String), String>,
    locations: HashMap<(String, ResourceKind, String), ResourceLocation>,
    owned: HashMap<(String, String, ResourceKind), BTreeMap<String, String>>,
}

impl ResourceIndex {
    pub(super) fn token_owner(&self, region: &str, token: &TokenIdentity) -> Option<&str> {
        self.tokens
            .get(&(
                token.account.clone(),
                region.into(),
                token.scope.clone(),
                token.raw.clone(),
            ))
            .map(String::as_str)
    }

    pub(super) fn change_token(
        &mut self,
        key: &(String, String),
        token: TokenIdentity,
        insert: bool,
    ) {
        let identity = (token.account, key.1.clone(), token.scope, token.raw);
        if insert {
            self.tokens.insert(identity, key.0.clone());
        } else if self.tokens.get(&identity) == Some(&key.0) {
            self.tokens.remove(&identity);
        }
    }

    pub(super) fn resource_owner(
        &self,
        region: &str,
        kind: ResourceKind,
        id: &str,
    ) -> Option<&str> {
        self.locations
            .get(&(region.into(), kind, id.into()))
            .map(|location| location.resource_owner.as_str())
    }
    pub(super) fn owner(&self, region: &str, kind: ResourceKind, id: &str) -> Option<&str> {
        self.locations
            .get(&(region.into(), kind, id.into()))
            .map(|location| location.network_owner.as_str())
    }

    pub(super) fn put(
        &mut self,
        key: &(String, String),
        kind: ResourceKind,
        id: &str,
        owner: &str,
    ) {
        self.locations.insert(
            (key.1.clone(), kind, id.into()),
            ResourceLocation {
                network_owner: key.0.clone(),
                resource_owner: owner.into(),
            },
        );
        self.owned
            .entry((owner.into(), key.1.clone(), kind))
            .or_default()
            .insert(id.into(), key.0.clone());
    }

    pub(super) fn remove(&mut self, key: &(String, String), kind: ResourceKind, id: &str) {
        let index_key = (key.1.clone(), kind, id.into());
        if self
            .locations
            .get(&index_key)
            .is_some_and(|location| location.network_owner == key.0)
        {
            if let Some(location) = self.locations.remove(&index_key) {
                let owned_key = (location.resource_owner, key.1.clone(), kind);
                if let Some(resources) = self.owned.get_mut(&owned_key) {
                    resources.remove(id);
                    if resources.is_empty() {
                        self.owned.remove(&owned_key);
                    }
                }
            }
        }
    }

    fn owned(&self, account: &str, region: &str, kind: ResourceKind) -> Vec<(String, String)> {
        self.owned
            .get(&(account.into(), region.into(), kind))
            .into_iter()
            .flat_map(|entries| {
                entries
                    .iter()
                    .map(|(id, owner)| (owner.clone(), id.clone()))
            })
            .collect()
    }

    pub(super) fn regions(&self, account: &str) -> std::collections::BTreeSet<String> {
        self.owned
            .keys()
            .filter(|(owner, _, _)| owner == account)
            .map(|(_, region, _)| region.clone())
            .collect()
    }

    fn restore_token(&mut self, key: &(String, String), token: TokenIdentity) -> Result<(), ()> {
        if self.token_owner(&key.1, &token).is_some() {
            return Err(());
        }
        self.change_token(key, token, true);
        Ok(())
    }

    pub(super) fn restore(
        &mut self,
        state: &HashMap<(String, String), ScopeState>,
    ) -> Result<(), ()> {
        self.tokens.clear();
        self.locations.clear();
        self.owned.clear();
        for (key, scope) in state {
            for (account, raw) in scope.eni_tokens.keys() {
                self.restore_token(
                    key,
                    TokenIdentity {
                        account: account.clone(),
                        scope: TokenScope::NetworkInterface,
                        raw: raw.clone(),
                    },
                )?;
            }
            for (account, zone, raw) in scope.instance_tokens.keys() {
                self.restore_token(
                    key,
                    TokenIdentity {
                        account: account.clone(),
                        scope: TokenScope::Instance(zone.clone()),
                        raw: raw.clone(),
                    },
                )?;
            }
            for value in scope.vpcs.values() {
                self.put(key, ResourceKind::Vpc, &value.id, &value.owner);
            }
            for value in scope.subnets.values() {
                self.put(key, ResourceKind::Subnet, &value.id, &value.owner);
            }
            for value in scope.security_groups.values() {
                self.put(key, ResourceKind::SecurityGroup, &value.id, &value.owner);
            }
            for value in scope.network_interfaces.values() {
                self.put(key, ResourceKind::NetworkInterface, &value.id, &value.owner);
            }
            for value in scope.instances.values() {
                self.put(
                    key,
                    ResourceKind::Instance,
                    &value.spec.instance_id,
                    &value.owner,
                );
            }
        }
        Ok(())
    }
}

impl TaskNetworkLease {
    pub fn network_owner_account_id(&self) -> &str {
        &self.key.0
    }
}

impl LambdaNetworkLease {
    pub fn network_owner_account_id(&self) -> &str {
        &self.network_owner_account_id
    }
}

impl AlbNetworkLease {
    pub fn network_owner_account_id(&self) -> &str {
        &self.network_owner_account_id
    }
}

impl VpcLease {
    pub fn network_owner_account_id(&self) -> &str {
        &self.vpc.owner
    }
}

impl Ec2Handler {
    pub(super) fn operation_key(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<(String, String), Ec2Error> {
        enum Selection {
            Owned(ResourceKind, String),
            SharedSubnet(String),
            SharedVpc(String),
            Account,
        }
        let selection = match input.required("Action")? {
            "CreateSecurityGroup" | "DescribeVpcAttribute" => {
                Selection::SharedVpc(input.required("VpcId")?.into())
            }
            "CreateNetworkInterface" | "RunInstances" => {
                Selection::SharedSubnet(input.required("SubnetId")?.into())
            }
            "DeleteSecurityGroup"
            | "AuthorizeSecurityGroupIngress"
            | "RevokeSecurityGroupIngress"
            | "AuthorizeSecurityGroupEgress"
            | "RevokeSecurityGroupEgress" => Selection::Owned(
                ResourceKind::SecurityGroup,
                input.required("GroupId")?.into(),
            ),
            "DeleteNetworkInterface" => Selection::Owned(
                ResourceKind::NetworkInterface,
                input.required("NetworkInterfaceId")?.into(),
            ),
            "StartInstances" => input
                .indexed("InstanceId")?
                .first()
                .cloned()
                .map_or(Selection::Account, |id| {
                    Selection::Owned(ResourceKind::Instance, id)
                }),
            _ => Selection::Account,
        };
        let account = req.account_id.as_str();
        let region = req.region.as_str();
        let own = (account.into(), region.into());
        let state = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let token_scope = match input.required("Action")? {
            "CreateNetworkInterface" => Some(TokenScope::NetworkInterface),
            "RunInstances" => input.one("SubnetId")?.and_then(|subnet_id| {
                let key = self.resource_location(
                    &state,
                    account,
                    region,
                    ResourceKind::Subnet,
                    subnet_id,
                )?;
                let zone = state.get(&key)?.subnets.get(subnet_id)?.zone.clone();
                Some(TokenScope::Instance(zone))
            }),
            _ => None,
        };
        if let (Some(scope), Some(raw)) = (token_scope, input.one("ClientToken")?) {
            let token = TokenIdentity {
                account: account.into(),
                scope,
                raw: raw.into(),
            };
            if let Some(owner) = self
                .resource_index
                .lock()
                .map_err(|_| Self::sharing_unavailable())?
                .token_owner(region, &token)
            {
                return Ok((owner.into(), region.into()));
            }
        }
        let selected = match selection {
            Selection::Owned(kind, id) => {
                let key = self.resource_location(&state, account, region, kind, &id);
                if key.is_some()
                    && self
                        .owned_resource_key(&state, account, region, kind, &id)
                        .is_none()
                {
                    if key.as_ref().is_some_and(|key| key.0 == account) {
                        return Err(Ec2Error::new(
                            "UnauthorizedOperation",
                            "Only the resource owner can modify this resource",
                        ));
                    }
                    return Ok(own);
                }
                key
            }
            Selection::SharedSubnet(id) => self.subnet_network_key(
                &state,
                account,
                region,
                &id,
                NetworkAdmission::ExistingResource,
            ),
            Selection::SharedVpc(id) => self.vpc_network_key(&state, account, region, &id),
            Selection::Account => None,
        };
        Ok(selected.unwrap_or(own))
    }

    pub(super) fn owned_locations(
        &self,
        account: &str,
        region: &str,
        kind: ResourceKind,
    ) -> Vec<(String, String)> {
        self.resource_index
            .lock()
            .map(|index| index.owned(account, region, kind))
            .unwrap_or_default()
    }

    pub(super) fn sharing_unavailable() -> Ec2Error {
        Ec2Error::new(
            "InternalError",
            "Resource sharing authorization is unavailable",
        )
    }

    pub(super) fn subnet_shared(
        &self,
        owner: &str,
        participant: &str,
        region: &str,
        id: &str,
    ) -> bool {
        if owner == participant {
            return true;
        }
        self.registry
            .as_ref()
            .and_then(Weak::upgrade)
            .and_then(|registry| registry.resource_sharing_api(&ServiceName::new("ram")))
            .is_some_and(|sharing| {
                sharing
                    .is_shared(
                        &format!("arn:aws:ec2:{region}:{owner}:subnet/{id}"),
                        owner,
                        participant,
                    )
                    .unwrap_or(false)
            })
    }

    pub(super) fn shared_subnet_keys(
        &self,
        account: &str,
        region: &str,
    ) -> Result<Vec<(String, String)>, Ec2Error> {
        let Some(registry) = self.registry.as_ref().and_then(Weak::upgrade) else {
            return Ok(Vec::new());
        };
        let Some(sharing) = registry.resource_sharing_api(&ServiceName::new("ram")) else {
            return Ok(Vec::new());
        };
        let mut keys = Vec::new();
        for resource in sharing
            .shared_resources(account, region, "ec2:Subnet")
            .map_err(|_| Self::sharing_unavailable())?
        {
            let arn = locallycloud_core::integration::arn::Arn::parse(&resource.arn)
                .map_err(|_| Self::sharing_unavailable())?;
            let Some(id) = arn.resource.strip_prefix("subnet/") else {
                continue;
            };
            if arn.service == "ec2"
                && arn.region == region
                && arn.account_id == resource.owner_account_id
            {
                keys.push((resource.owner_account_id, id.into()));
            }
        }
        Ok(keys)
    }

    /// Call only while retaining the topology mutex. Lock order is topology, index, RAM.
    pub(super) fn resource_location(
        &self,
        state: &HashMap<(String, String), ScopeState>,
        account: &str,
        region: &str,
        kind: ResourceKind,
        id: &str,
    ) -> Option<(String, String)> {
        let own = (account.to_owned(), region.to_owned());
        let has = |scope: &ScopeState| match kind {
            ResourceKind::Vpc => scope.vpcs.contains_key(id),
            ResourceKind::Subnet => scope.subnets.contains_key(id),
            ResourceKind::SecurityGroup => scope.security_groups.contains_key(id),
            ResourceKind::NetworkInterface => scope.network_interfaces.contains_key(id),
            ResourceKind::Instance => scope.instances.contains_key(id),
        };
        if state.get(&own).is_some_and(has) {
            return Some(own);
        }
        let owner = self
            .resource_index
            .lock()
            .ok()?
            .owner(region, kind, id)?
            .to_owned();
        let key = (owner, region.into());
        state.get(&key).is_some_and(has).then_some(key)
    }

    pub(super) fn subnet_network_key(
        &self,
        state: &HashMap<(String, String), ScopeState>,
        account: &str,
        region: &str,
        subnet_id: &str,
        admission: NetworkAdmission,
    ) -> Option<(String, String)> {
        let key =
            self.resource_location(state, account, region, ResourceKind::Subnet, subnet_id)?;
        (admission == NetworkAdmission::ExistingResource
            || self.subnet_shared(&key.0, account, region, subnet_id))
        .then_some(key)
    }

    pub(super) fn vpc_network_key(
        &self,
        state: &HashMap<(String, String), ScopeState>,
        account: &str,
        region: &str,
        vpc_id: &str,
    ) -> Option<(String, String)> {
        let key = self.resource_location(state, account, region, ResourceKind::Vpc, vpc_id)?;
        if key.0 == account {
            return Some(key);
        }
        let scope = state.get(&key)?;
        self.shared_subnet_keys(account, region)
            .ok()?
            .iter()
            .any(|(owner, id)| {
                owner == &key.0
                    && scope
                        .subnets
                        .get(id)
                        .is_some_and(|subnet| subnet.vpc_id == vpc_id)
            })
            .then_some(key)
    }

    pub(super) fn owned_resource_key(
        &self,
        state: &HashMap<(String, String), ScopeState>,
        account: &str,
        region: &str,
        kind: ResourceKind,
        id: &str,
    ) -> Option<(String, String)> {
        let key = self.resource_location(state, account, region, kind, id)?;
        let scope = state.get(&key)?;
        let owner = match kind {
            ResourceKind::Vpc => &scope.vpcs.get(id)?.owner,
            ResourceKind::Subnet => &scope.subnets.get(id)?.owner,
            ResourceKind::SecurityGroup => &scope.security_groups.get(id)?.owner,
            ResourceKind::NetworkInterface => &scope.network_interfaces.get(id)?.owner,
            ResourceKind::Instance => &scope.instances.get(id)?.owner,
        };
        (owner == account).then_some(key)
    }

    pub(super) fn token_record_id(token: &(String, String)) -> Result<String, Ec2Error> {
        serde_json::to_string(token).map_err(|_| Self::sharing_unavailable())
    }

    pub(super) fn delete_instance_token(
        token: &(String, String, String),
        record: &IdempotentInstance,
    ) -> Result<Change, Ec2Error> {
        let (kind, id) = match record.namespace {
            InstanceTokenNamespace::Legacy => ("instance-token", token.2.clone()),
            InstanceTokenNamespace::Account => (
                "instance-token-v2",
                Self::token_record_id(&(token.0.clone(), token.2.clone()))?,
            ),
            InstanceTokenNamespace::Zonal => (
                "instance-token-v3",
                serde_json::to_string(token).map_err(|_| Self::sharing_unavailable())?,
            ),
        };
        Ok(Change::delete_instance_token(
            kind,
            &id,
            TokenIdentity {
                account: token.0.clone(),
                scope: TokenScope::Instance(token.1.clone()),
                raw: token.2.clone(),
            },
        ))
    }

    pub(super) fn delete_token_records(
        kind: &'static str,
        legacy_kind: &'static str,
        physical_owner: &str,
        token: &(String, String),
    ) -> Result<Vec<Change>, Ec2Error> {
        let mut changes = vec![Change::delete(kind, &Self::token_record_id(token)?)];
        if token.0 == physical_owner {
            changes.push(Change::delete(legacy_kind, &token.1));
        }
        Ok(changes)
    }
}

impl SubnetInventory for Ec2Handler {
    fn subnet(
        &self,
        owner: &str,
        region: &str,
        id: &str,
    ) -> Result<Option<ShareableSubnet>, SharingError> {
        let state = self.scopes.lock().map_err(|_| SharingError::Unavailable)?;
        let Some(subnet) = state
            .get(&(owner.into(), region.into()))
            .and_then(|scope| scope.subnets.get(id))
        else {
            return Ok(None);
        };
        if subnet.owner != owner {
            return Ok(None);
        }
        Ok(Some(ShareableSubnet {
            arn: format!("arn:aws:ec2:{region}:{owner}:subnet/{id}"),
            owner_account_id: owner.into(),
            region: region.into(),
            subnet_id: id.into(),
            vpc_id: subnet.vpc_id.clone(),
            is_default_vpc: false,
            guard: subnet.guard.clone(),
        }))
    }
}

type VpcVisibility = BTreeMap<(String, String), std::collections::BTreeSet<String>>;

impl Ec2Handler {
    pub(super) fn visible_vpcs_by_owner(
        &self,
        account: &str,
        region: &str,
        state: &HashMap<(String, String), ScopeState>,
    ) -> Result<VpcVisibility, Ec2Error> {
        let own = (account.into(), region.into());
        // Retain the own scope even without VPCs: its unattached IGWs are visible.
        let owned_vpcs = state
            .get(&own)
            .into_iter()
            .flat_map(|scope| scope.vpcs.keys().cloned())
            .collect::<std::collections::BTreeSet<_>>();
        let mut visible = BTreeMap::from([(own, owned_vpcs)]);
        for (owner, id) in self.shared_subnet_keys(account, region)? {
            let key = (owner, region.into());
            if let Some(subnet) = state.get(&key).and_then(|scope| {
                scope
                    .subnets
                    .get(&id)
                    .filter(|subnet| scope.vpcs.contains_key(&subnet.vpc_id))
            }) {
                visible
                    .entry(key)
                    .or_default()
                    .insert(subnet.vpc_id.clone());
            }
        }
        Ok(visible)
    }

    fn visible_subnet_locations(
        &self,
        account: &str,
        region: &str,
        state: &HashMap<(String, String), ScopeState>,
    ) -> Result<BTreeMap<String, (String, String)>, Ec2Error> {
        let mut result = BTreeMap::new();
        let own = (account.into(), region.into());
        if let Some(scope) = state.get(&own) {
            result.extend(scope.subnets.keys().map(|id| (id.clone(), own.clone())));
        }
        for (owner, id) in self.shared_subnet_keys(account, region)? {
            let key = (owner, region.into());
            if state
                .get(&key)
                .is_some_and(|scope| scope.subnets.contains_key(&id))
            {
                result.insert(id, key);
            }
        }
        Ok(result)
    }

    pub(super) fn describe_visible_vpcs(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow_describe(
            "VpcId",
            &[
                "vpc-id",
                "cidr",
                "state",
                "owner-id",
                "tag-key",
                "dhcp-options-id",
            ],
        )?;
        let ids = input.indexed("VpcId")?;
        let filters = input.filters()?;
        let state = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let own = (req.account_id.clone(), req.region.clone());
        let mut visible = BTreeMap::new();
        if let Some(scope) = state.get(&own) {
            visible.extend(scope.vpcs.keys().map(|id| (id.clone(), own.clone())));
        }
        for (id, key) in self.visible_subnet_locations(&req.account_id, &req.region, &state)? {
            if let Some(subnet) = state.get(&key).and_then(|scope| scope.subnets.get(&id)) {
                visible.insert(subnet.vpc_id.clone(), key);
            }
        }
        let selected = selected_locations(visible, &ids, "InvalidVpcID.NotFound")?;
        let body = selected
            .iter()
            .filter_map(|(id, key)| {
                let scope = state.get(key)?;
                Some((
                    scope.vpcs.get(id)?,
                    scope.dhcp_associations.get(id).map(String::as_str),
                ))
            })
            .map(|(vpc, dhcp)| {
                let mut value = (**vpc).clone();
                if value.owner != req.account_id {
                    value.tags.clear();
                }
                (value, dhcp)
            })
            .filter(|(vpc, dhcp)| {
                filters.iter().all(|(name, vals)| match name.as_str() {
                    "vpc-id" => vals.contains(&vpc.id),
                    "dhcp-options-id" => {
                        dhcp.is_some_and(|id| vals.iter().any(|value| value == id))
                    }
                    "cidr" => vals.contains(&vpc.cidr.to_string()),
                    "state" => vals.iter().any(|value| value == "available"),
                    "owner-id" => vals.contains(&vpc.owner),
                    name => security_group_tags::tag_filter(&vpc.tags, name, vals),
                })
            })
            .map(|(vpc, dhcp)| format!("<item>{}</item>", vpc_xml(&vpc, dhcp)))
            .collect::<String>();
        Ok(format!("<vpcSet>{body}</vpcSet>"))
    }

    pub(super) fn describe_visible_subnets(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow_describe(
            "SubnetId",
            &[
                "subnet-id",
                "vpc-id",
                "cidr-block",
                "state",
                "availability-zone",
                "owner-id",
                "tag-key",
                "map-public-ip-on-launch",
            ],
        )?;
        let ids = input.indexed("SubnetId")?;
        let filters = input.filters()?;
        let state = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let visible = self.visible_subnet_locations(&req.account_id, &req.region, &state)?;
        let selected = selected_locations(visible, &ids, "InvalidSubnetID.NotFound")?;
        let mut body = String::new();
        for (id, key) in selected {
            let Some(scope) = state.get(&key) else {
                continue;
            };
            let Some(subnet) = scope.subnets.get(&id) else {
                continue;
            };
            let mut subnet = subnet.clone();
            if subnet.owner != req.account_id {
                subnet.tags.clear();
            }
            if filters.iter().all(|(name, vals)| match name.as_str() {
                "subnet-id" => vals.contains(&subnet.id),
                "vpc-id" => vals.contains(&subnet.vpc_id),
                "cidr-block" => vals.contains(&subnet.cidr.to_string()),
                "state" => vals.iter().any(|value| value == "available"),
                "availability-zone" => vals.contains(&subnet.zone),
                "owner-id" => vals.contains(&subnet.owner),
                "map-public-ip-on-launch" => vals.iter().any(|value| {
                    value.parse::<bool>().ok() == Some(subnet.map_public_ip_on_launch)
                }),
                name => security_group_tags::tag_filter(&subnet.tags, name, vals),
            }) {
                body.push_str(&format!(
                    "<item>{}</item>",
                    subnet_xml(&subnet, &req.region, scope)
                ));
            }
        }
        Ok(format!("<subnetSet>{body}</subnetSet>"))
    }

    pub(super) fn described_resource_locations(
        &self,
        req: &ServiceRequest,
        state: &HashMap<(String, String), ScopeState>,
        kind: ResourceKind,
    ) -> BTreeMap<String, (String, String)> {
        let own = (req.account_id.clone(), req.region.clone());
        let mut result = BTreeMap::new();
        if let Some(scope) = state.get(&own) {
            match kind {
                ResourceKind::SecurityGroup => result.extend(
                    scope
                        .security_groups
                        .keys()
                        .map(|id| (id.clone(), own.clone())),
                ),
                ResourceKind::NetworkInterface => result.extend(
                    scope
                        .network_interfaces
                        .keys()
                        .map(|id| (id.clone(), own.clone())),
                ),
                ResourceKind::Instance => result.extend(
                    scope
                        .instances
                        .iter()
                        .filter(|(_, instance)| {
                            instance.owner == req.account_id || instance.owner.is_empty()
                        })
                        .map(|(id, _)| (id.clone(), own.clone())),
                ),
                ResourceKind::Vpc | ResourceKind::Subnet => {}
            }
        }
        for (owner, id) in self.owned_locations(&req.account_id, &req.region, kind) {
            result.insert(id, (owner, req.region.clone()));
        }
        result
    }

    pub(super) fn describe_visible_security_groups(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow_describe(
            "GroupId",
            &[
                "group-id",
                "group-name",
                "vpc-id",
                "description",
                "owner-id",
                "tag-key",
            ],
        )?;
        if !input.indexed("GroupName")?.is_empty() {
            return Err(Ec2Error::unsupported("GroupName"));
        }
        let ids = input.indexed("GroupId")?;
        let filters = input.filters()?;
        let state = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let selected = selected_locations(
            self.described_resource_locations(req, &state, ResourceKind::SecurityGroup),
            &ids,
            "InvalidGroup.NotFound",
        )?;
        let body = selected
            .iter()
            .filter_map(|(id, key)| state.get(key)?.security_groups.get(id))
            .cloned()
            .map(|mut group| {
                if group.owner != req.account_id {
                    group.tags.clear();
                }
                group
            })
            .filter(|group| {
                filters.iter().all(|(name, vals)| match name.as_str() {
                    "group-id" => vals.contains(&group.id),
                    "group-name" => vals.contains(&group.name),
                    "vpc-id" => vals.contains(&group.vpc_id),
                    "description" => vals.contains(&group.description),
                    "owner-id" => vals.contains(&group.owner),
                    name => security_group_tags::tag_filter(&group.tags, name, vals),
                })
            })
            .map(|group| format!("<item>{}</item>", group_xml(&group)))
            .collect::<String>();
        Ok(format!("<securityGroupInfo>{body}</securityGroupInfo>"))
    }

    pub(super) fn describe_visible_network_interfaces(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow_describe_with_members(
            "NetworkInterfaceId",
            &[
                "network-interface-id",
                "subnet-id",
                "vpc-id",
                "private-ip-address",
                "group-id",
                "status",
                "availability-zone",
                "owner-id",
                "description",
                "interface-type",
                "requester-managed",
            ],
            &["MaxResults", "NextToken"],
        )?;
        let ids = input.indexed("NetworkInterfaceId")?;
        let page = QueryPage::parse(
            req,
            input,
            !ids.is_empty(),
            QueryPageResource::NetworkInterfaces,
        )?;
        let filters = input.filters()?;
        let descriptions: Vec<_> = filters
            .iter()
            .filter(|(name, _)| name == "description")
            .map(|(_, values)| {
                values
                    .iter()
                    .map(|value| DescriptionPattern::parse(value))
                    .collect::<Vec<_>>()
            })
            .collect();
        let state = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let selected = selected_locations(
            self.described_resource_locations(req, &state, ResourceKind::NetworkInterface),
            &ids,
            "InvalidNetworkInterfaceID.NotFound",
        )?;
        let mut entries = selected.iter().filter_map(|(id, key)| {
            if page.after.is_some_and(|after| id.as_str() <= after) {
                return None;
            }
            let scope = state.get(key)?;
            let eni = scope.network_interfaces.get(id)?;
            let projection = NetworkInterfaceProjection::new(eni, scope);
            let matches = filters.iter().all(|(name, vals)| match name.as_str() {
                "network-interface-id" => vals.contains(&eni.id),
                "subnet-id" => vals.contains(&eni.subnet_id),
                "vpc-id" => vals.contains(&eni.vpc_id),
                "private-ip-address" => vals.contains(&eni.private_ip.to_string()),
                "group-id" => eni.group_ids.iter().any(|id| vals.contains(id)),
                "status" => vals.iter().any(|value| value == projection.status),
                "interface-type" => vals
                    .iter()
                    .any(|value| value == projection.interface_type()),
                "requester-managed" => vals
                    .iter()
                    .any(|value| value.parse::<bool>().ok() == Some(projection.endpoint_owned)),
                "description" => true,
                "availability-zone" => vals.contains(&eni.zone),
                "owner-id" => vals.contains(&eni.owner),
                _ => false,
            }) && descriptions.iter().all(|values| {
                values
                    .iter()
                    .any(|pattern| pattern.matches(&eni.description))
            });
            matches.then_some((eni, scope, projection))
        });
        let mut body = String::new();
        let mut last = None;
        for (eni, scope, projection) in entries.by_ref().take(page.limit) {
            body.push_str(&format!(
                "<item>{}</item>",
                eni_xml_with_projection(
                    eni,
                    scope,
                    projection,
                    elastic_ips::interface_address(&state, &req.region, eni)
                )
            ));
            last = Some(eni.id.as_str());
        }
        let cursor = match (last, entries.next()) {
            (Some(last), Some(_)) => format!(
                "<nextToken>{}{}</nextToken>",
                escape(&page.prefix),
                escape(last)
            ),
            _ => String::new(),
        };
        Ok(format!(
            "<networkInterfaceSet>{body}</networkInterfaceSet>{cursor}"
        ))
    }
}

#[derive(PartialEq)]
enum DescriptionPart {
    Literal(char),
    AnyCharacter,
    AnySequence,
}

struct DescriptionPattern(Vec<DescriptionPart>);

impl DescriptionPattern {
    fn parse(value: &str) -> Self {
        let mut input = value.chars();
        let mut parts = Vec::new();
        while let Some(character) = input.next() {
            parts.push(match character {
                '*' => DescriptionPart::AnySequence,
                '?' => DescriptionPart::AnyCharacter,
                '\\' => DescriptionPart::Literal(input.next().unwrap_or('\\')),
                character => DescriptionPart::Literal(character),
            });
        }
        Self(parts)
    }

    fn matches(&self, value: &str) -> bool {
        let mut text = value.chars();
        let mut parts = self.0.as_slice();
        let mut retry = None;
        while let Some(character) = text.clone().next() {
            match parts.split_first() {
                Some((DescriptionPart::AnySequence, rest)) => {
                    retry = Some((text.clone(), rest));
                    parts = rest;
                }
                Some((DescriptionPart::AnyCharacter, rest)) => {
                    text.next();
                    parts = rest;
                }
                Some((DescriptionPart::Literal(expected), rest)) if *expected == character => {
                    text.next();
                    parts = rest;
                }
                _ => {
                    let Some((tail, rest)) = &mut retry else {
                        return false;
                    };
                    if tail.next().is_none() {
                        return false;
                    }
                    text = tail.clone();
                    parts = rest;
                }
            }
        }
        parts
            .iter()
            .all(|part| *part == DescriptionPart::AnySequence)
    }
}

pub(super) fn selected_locations(
    visible: BTreeMap<String, (String, String)>,
    ids: &[String],
    error: &'static str,
) -> Result<BTreeMap<String, (String, String)>, Ec2Error> {
    if ids.is_empty() {
        return Ok(visible);
    }
    let mut selected = BTreeMap::new();
    for id in ids {
        let key = visible
            .get(id)
            .ok_or_else(|| Ec2Error::new(error, format!("The resource '{id}' does not exist")))?;
        selected.insert(id.clone(), key.clone());
    }
    Ok(selected)
}
