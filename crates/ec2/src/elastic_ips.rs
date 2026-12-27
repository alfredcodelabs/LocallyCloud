//! EC2 Elastic IP allocation bindings. Addresses are projected without host port exposure.
use super::*;
use std::fmt::Write as _;

const ASSOCIATION_ID_PREFIX: &str = "eipassoc";
const ADDRESS_FILTERS: &[&str] = &[
    "allocation-id",
    "association-id",
    "domain",
    "instance-id",
    "network-interface-id",
    "network-interface-owner-id",
    "private-ip-address",
    "public-ip",
];

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct Association {
    pub(super) id: String,
    pub(super) eni_id: String,
}

pub(super) enum Target<'a> {
    Instance(&'a str),
    Interface(&'a str),
}

enum AutomaticAddressChange {
    Assign,
    Release,
}

struct InterfaceUpdate {
    scope: (String, String),
    interface: NetworkInterface,
}

pub(super) fn target(input: &Input) -> Result<Target<'_>, Ec2Error> {
    match (input.one("InstanceId")?, input.one("NetworkInterfaceId")?) {
        (Some(id), None) if !id.is_empty() => Ok(Target::Instance(id)),
        (None, Some(id)) if !id.is_empty() => Ok(Target::Interface(id)),
        (Some(_), Some(_)) => Err(Ec2Error::new(
            "InvalidParameterCombination",
            "Specify only one of InstanceId and NetworkInterfaceId",
        )),
        _ => Err(Ec2Error::new(
            "MissingParameter",
            "Specify InstanceId or NetworkInterfaceId",
        )),
    }
}

fn missing_allocation(id: &str) -> Ec2Error {
    Ec2Error::new(
        "InvalidAllocationID.NotFound",
        format!("The allocation ID '{id}' does not exist"),
    )
}

fn invalid_instance_state() -> Ec2Error {
    Ec2Error::new(
        "IncorrectInstanceState",
        "The target instance must be running or stopped",
    )
}

fn ready_for_address(instance: &Instance) -> bool {
    matches!(
        instance.state,
        InstanceState::Running | InstanceState::Stopped
    )
}

impl ScopeState {
    pub(super) fn address_on_interface(&self, id: &str) -> Option<&ElasticIp> {
        self.elastic_ips.values().find(|address| {
            address
                .association
                .as_ref()
                .is_some_and(|association| association.eni_id == id)
        })
    }

    pub(super) fn address_with_association(&self, id: &str) -> Option<&ElasticIp> {
        self.elastic_ips.values().find(|address| {
            address
                .association
                .as_ref()
                .is_some_and(|association| association.id == id)
        })
    }
}

pub(super) fn interface_address<'a>(
    states: &'a HashMap<(String, String), ScopeState>,
    region: &str,
    eni: &NetworkInterface,
) -> Option<&'a ElasticIp> {
    states
        .get(&(eni.owner.clone(), region.into()))?
        .address_on_interface(&eni.id)
}

pub(super) fn instance_address<'a>(
    states: &'a HashMap<(String, String), ScopeState>,
    region: &str,
    instance: &Instance,
) -> Option<&'a ElasticIp> {
    states
        .get(&(instance.owner.clone(), region.into()))?
        .address_on_interface(&instance.eni_id)
}

impl Ec2Handler {
    fn automatic_address_change(
        &self,
        states: &HashMap<(String, String), ScopeState>,
        owner: &(String, String),
        eni_id: &str,
        change: AutomaticAddressChange,
    ) -> Result<Option<InterfaceUpdate>, Ec2Error> {
        let Some(key) = self.owned_resource_key(
            states,
            &owner.0,
            &owner.1,
            ResourceKind::NetworkInterface,
            eni_id,
        ) else {
            return Ok(None);
        };
        let scope = states.get(&key).ok_or_else(Self::sharing_unavailable)?;
        let eni = scope
            .network_interfaces
            .get(eni_id)
            .ok_or_else(Self::sharing_unavailable)?;
        let Some(current) = eni.auto_ipv4 else {
            return Ok(None);
        };
        let next = match change {
            AutomaticAddressChange::Release => current.release(),
            AutomaticAddressChange::Assign
                if scope.instances.values().any(|instance| {
                    instance.eni_id == eni_id && instance.state == InstanceState::Running
                }) =>
            {
                current.assign(states)?
            }
            AutomaticAddressChange::Assign => current,
        };
        Ok((next != current).then(|| {
            let mut interface = eni.clone();
            interface.auto_ipv4 = Some(next);
            InterfaceUpdate {
                scope: key,
                interface,
            }
        }))
    }

    fn persist_address_bindings(
        &self,
        states: &mut HashMap<(String, String), ScopeState>,
        owner: &(String, String),
        changes: Vec<Change>,
        interfaces: impl IntoIterator<Item = InterfaceUpdate>,
    ) -> Result<(), Ec2Error> {
        let interfaces: Vec<_> = interfaces.into_iter().collect();
        let mut scoped = BTreeMap::from([(owner.clone(), changes)]);
        for update in &interfaces {
            let eni = &update.interface;
            scoped
                .entry(update.scope.clone())
                .or_default()
                .push(Change::put("eni", &eni.id, eni)?);
        }
        self.persist_scoped(
            scoped
                .iter()
                .map(|(key, changes)| (key, changes.as_slice())),
        )?;
        for update in interfaces {
            let eni = update.interface;
            states
                .get_mut(&update.scope)
                .ok_or_else(Self::sharing_unavailable)?
                .network_interfaces
                .insert(eni.id.clone(), eni);
        }
        Ok(())
    }

    fn elastic_ip_target<'a>(
        &self,
        states: &'a HashMap<(String, String), ScopeState>,
        request: &ServiceRequest,
        target: Target<'_>,
    ) -> Result<&'a NetworkInterface, Ec2Error> {
        let owned = |kind, id| {
            let key =
                self.owned_resource_key(states, &request.account_id, &request.region, kind, id)?;
            states.get(&key)
        };
        let (scope, eni) = match target {
            Target::Instance(id) => {
                let scope = owned(ResourceKind::Instance, id).ok_or_else(|| {
                    Ec2Error::new("InvalidInstanceID.NotFound", "The instance does not exist")
                })?;
                let instance = scope
                    .instances
                    .get(id)
                    .filter(|instance| ready_for_address(instance))
                    .ok_or_else(invalid_instance_state)?;
                let eni = scope
                    .network_interfaces
                    .get(&instance.eni_id)
                    .ok_or_else(Self::sharing_unavailable)?;
                (scope, eni)
            }
            Target::Interface(id) => {
                let scope = owned(ResourceKind::NetworkInterface, id).ok_or_else(|| {
                    Ec2Error::new(
                        "InvalidNetworkInterfaceID.NotFound",
                        "The network interface does not exist",
                    )
                })?;
                let eni = scope
                    .network_interfaces
                    .get(id)
                    .ok_or_else(Self::sharing_unavailable)?;
                (scope, eni)
            }
        };
        if scope.task_networks.contains_key(&eni.id)
            || scope
                .vpc_endpoints
                .values()
                .any(|endpoint| endpoint.network_interface_ids.contains(&eni.id))
        {
            return Err(Ec2Error::unsupported(
                "Elastic IP association with service-owned network interfaces",
            ));
        }
        if scope
            .instances
            .values()
            .any(|instance| instance.eni_id == eni.id && !ready_for_address(instance))
        {
            return Err(invalid_instance_state());
        }
        if !scope
            .internet_gateways
            .values()
            .any(|gateway| gateway.vpc_id.as_deref() == Some(&eni.vpc_id))
        {
            return Err(Ec2Error::new(
                "Gateway.NotAttached",
                "The target VPC does not have an attached internet gateway",
            ));
        }
        Ok(eni)
    }

    pub(super) fn associate_address(
        &self,
        request: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&[
            "Action",
            "Version",
            "DryRun",
            "AllocationId",
            "InstanceId",
            "NetworkInterfaceId",
            "AllowReassociation",
            "PrivateIpAddress",
        ])?;
        let id = input.required("AllocationId")?;
        let target = target(input)?;
        let reassociate = match input.one("AllowReassociation")? {
            None | Some("true") => true,
            Some("false") => false,
            Some(_) => {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "AllowReassociation must be true or false",
                ))
            }
        };
        let private_ip = input
            .one("PrivateIpAddress")?
            .map(|value| {
                value.parse::<Ipv4Addr>().map_err(|_| {
                    Ec2Error::new(
                        "InvalidParameterValue",
                        "PrivateIpAddress must be an IPv4 address",
                    )
                })
            })
            .transpose()?;
        let key = (request.account_id.clone(), request.region.clone());
        let mut states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let scope = states.get(&key).ok_or_else(|| missing_allocation(id))?;
        let address = scope
            .elastic_ips
            .get(id)
            .ok_or_else(|| missing_allocation(id))?;
        let eni = self.elastic_ip_target(&states, request, target)?;
        if private_ip.is_some_and(|ip| ip != eni.private_ip) {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "The private IP address is not assigned to the target",
            ));
        }
        if address.nat_gateway_id.is_some() {
            return Err(Ec2Error::new(
                "Resource.AlreadyAssociated",
                "The address is associated with a NAT gateway",
            ));
        }
        if let Some(association) = &address.association {
            if association.eni_id == eni.id {
                input.dry_run()?;
                return Ok(association_response(&association.id));
            }
            if !reassociate {
                return Err(Ec2Error::new(
                    "Resource.AlreadyAssociated",
                    "The address is associated with another network interface",
                ));
            }
        }
        input.dry_run()?;
        let association_id = resource_id(ASSOCIATION_ID_PREFIX);
        let mut interfaces = Vec::new();
        if let Some(interface) =
            self.automatic_address_change(&states, &key, &eni.id, AutomaticAddressChange::Release)?
        {
            interfaces.push(interface);
        }
        if let Some(binding) = &address.association {
            if let Some(interface) = self.automatic_address_change(
                &states,
                &key,
                &binding.eni_id,
                AutomaticAddressChange::Assign,
            )? {
                interfaces.push(interface);
            }
        }
        let mut proposed = address.clone();
        proposed.association = Some(Association {
            id: association_id.clone(),
            eni_id: eni.id.clone(),
        });
        let previous = scope.address_on_interface(&eni.id).map(without_association);
        let mut changes = vec![Change::put("eip", id, &proposed)?];
        if let Some(previous) = &previous {
            changes.push(Change::put("eip", &previous.allocation_id, previous)?);
        }
        self.persist_address_bindings(&mut states, &key, changes, interfaces)?;
        let scope = states.get_mut(&key).ok_or_else(Self::sharing_unavailable)?;
        scope.elastic_ips.insert(id.into(), proposed);
        if let Some(previous) = previous {
            scope
                .elastic_ips
                .insert(previous.allocation_id.clone(), previous);
        }
        Ok(association_response(&association_id))
    }

    pub(super) fn disassociate_address(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&["Action", "Version", "DryRun", "AssociationId"])?;
        let id = input.required("AssociationId")?;
        let mut states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let missing = || {
            Ec2Error::new(
                "InvalidAssociationID.NotFound",
                "The address association does not exist",
            )
        };
        let scope = states.get(&key).ok_or_else(missing)?;
        let address = scope.address_with_association(id).ok_or_else(missing)?;
        let binding = address.association.as_ref().ok_or_else(missing)?;
        let proposed = without_association(address);
        input.dry_run()?;
        let interface = self.automatic_address_change(
            &states,
            &key,
            &binding.eni_id,
            AutomaticAddressChange::Assign,
        )?;
        self.persist_address_bindings(
            &mut states,
            &key,
            vec![Change::put("eip", &proposed.allocation_id, &proposed)?],
            interface,
        )?;
        let scope = states.get_mut(&key).ok_or_else(Self::sharing_unavailable)?;
        scope
            .elastic_ips
            .insert(proposed.allocation_id.clone(), proposed);
        Ok("<return>true</return>".into())
    }

    pub(super) fn describe_addresses(
        &self,
        request: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow_describe("AllocationId", ADDRESS_FILTERS)?;
        input.dry_run()?;
        let ids = input.indexed("AllocationId")?;
        let filters = input.filters()?;
        let key = (request.account_id.clone(), request.region.clone());
        let states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let scope = states.get(&key);
        for id in &ids {
            if !scope.is_some_and(|scope| scope.elastic_ips.contains_key(id)) {
                return Err(missing_allocation(id));
            }
        }
        let mut body = String::from("<addressesSet>");
        for address in scope
            .into_iter()
            .flat_map(|scope| scope.elastic_ips.values())
        {
            if !ids.is_empty() && !ids.contains(&address.allocation_id) {
                continue;
            }
            let binding = address.association.as_ref().and_then(|association| {
                let key = self.owned_resource_key(
                    &states,
                    &request.account_id,
                    &request.region,
                    ResourceKind::NetworkInterface,
                    &association.eni_id,
                )?;
                let scope = states.get(&key)?;
                let eni = scope.network_interfaces.get(&association.eni_id)?;
                let instance = scope.instances.values().find(|instance| {
                    instance.eni_id == eni.id && instance.state != InstanceState::Terminated
                });
                Some((association, eni, instance))
            });
            if !filters.iter().all(|(name, values)| match name.as_str() {
                "allocation-id" => values.contains(&address.allocation_id),
                "public-ip" => values.contains(&address.public_ip.to_string()),
                "domain" => values.iter().any(|value| value == "vpc"),
                "association-id" => {
                    binding.is_some_and(|(binding, _, _)| values.contains(&binding.id))
                }
                "network-interface-id" => {
                    binding.is_some_and(|(_, eni, _)| values.contains(&eni.id))
                }
                "network-interface-owner-id" => {
                    binding.is_some_and(|(_, eni, _)| values.contains(&eni.owner))
                }
                "private-ip-address" => {
                    binding.is_some_and(|(_, eni, _)| values.contains(&eni.private_ip.to_string()))
                }
                "instance-id" => binding
                    .and_then(|(_, _, instance)| instance)
                    .is_some_and(|instance| values.contains(&instance.spec.instance_id)),
                _ => false,
            }) {
                continue;
            }
            let _ = write!(
                body,
                "<item><allocationId>{}</allocationId><publicIp>{}</publicIp><domain>vpc</domain>",
                escape(&address.allocation_id),
                address.public_ip
            );
            if let Some((binding, eni, instance)) = binding {
                let _ = write!(body, "<associationId>{}</associationId><networkInterfaceId>{}</networkInterfaceId><networkInterfaceOwnerId>{}</networkInterfaceOwnerId><privateIpAddress>{}</privateIpAddress>", escape(&binding.id), escape(&eni.id), escape(&eni.owner), eni.private_ip);
                if let Some(instance) = instance {
                    let _ = write!(
                        body,
                        "<instanceId>{}</instanceId>",
                        escape(&instance.spec.instance_id)
                    );
                }
            }
            body.push_str("</item>");
        }
        body.push_str("</addressesSet>");
        Ok(body)
    }

    /// Retire any association in the same transaction that removes its network interface.
    pub(super) fn persist_interface_removal(
        &self,
        states: &mut HashMap<(String, String), ScopeState>,
        key: &(String, String),
        id: &str,
        changes: &[Change],
    ) -> Result<(), Ec2Error> {
        let detached = states
            .get(key)
            .and_then(|scope| scope.network_interfaces.get(id))
            .and_then(|eni| {
                let owner_key = (eni.owner.clone(), key.1.clone());
                let address = states.get(&owner_key)?.address_on_interface(id)?;
                Some((owner_key, without_association(address)))
            });
        if let Some((owner_key, address)) = detached {
            let address_change = [Change::put("eip", &address.allocation_id, &address)?];
            self.persist_scoped([(key, changes), (&owner_key, address_change.as_slice())])?;
            states
                .get_mut(&owner_key)
                .ok_or_else(Self::sharing_unavailable)?
                .elastic_ips
                .insert(address.allocation_id.clone(), address);
        } else {
            self.persist(key, changes)?;
        }
        Ok(())
    }
}

fn without_association(address: &ElasticIp) -> ElasticIp {
    let mut detached = address.clone();
    detached.association = None;
    detached
}

fn association_response(id: &str) -> String {
    format!(
        "<return>true</return><associationId>{}</associationId>",
        escape(id)
    )
}
