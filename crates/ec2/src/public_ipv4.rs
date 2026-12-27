//! Synthetic public IPv4 addresses allocated to primary instance interfaces.
use super::*;
use std::fmt::Write as _;

pub(super) const LAUNCH_OVERRIDE: &str = "NetworkInterface.1.AssociatePublicIpAddress";
// RFC 5737 TEST-NET-1, distinct from the synthetic Elastic IP pool.
const AUTO_IPV4_NETWORK: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 0);
const AUTO_IPV4_HOSTS: std::ops::RangeInclusive<u32> = 1..=254;
const AUTO_IPV4_OWNER: &str = "amazon";

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum AutoIpv4 {
    Requested,
    Assigned(Ipv4Addr),
    Released(Ipv4Addr),
}

impl AutoIpv4 {
    pub(super) fn address(self) -> Option<Ipv4Addr> {
        match self {
            Self::Assigned(ip) => Some(ip),
            Self::Requested | Self::Released(_) => None,
        }
    }

    pub(super) fn release(self) -> Self {
        match self {
            Self::Assigned(ip) => Self::Released(ip),
            state => state,
        }
    }

    pub(super) fn assign(
        self,
        states: &HashMap<(String, String), ScopeState>,
    ) -> Result<Self, Ec2Error> {
        let avoid = match self {
            Self::Assigned(_) => return Ok(self),
            Self::Released(ip) => Some(ip),
            Self::Requested => None,
        };
        let used = states
            .values()
            .flat_map(|scope| scope.network_interfaces.values())
            .filter_map(|eni| eni.auto_ipv4.and_then(Self::address))
            .collect::<std::collections::HashSet<_>>();
        let base = u32::from(AUTO_IPV4_NETWORK);
        AUTO_IPV4_HOSTS
            .map(|offset| Ipv4Addr::from(base + offset))
            .find(|ip| Some(*ip) != avoid && !used.contains(ip))
            .map(Self::Assigned)
            .ok_or_else(|| {
                Ec2Error::new(
                    "AddressLimitExceeded",
                    "The local automatic public IPv4 address pool is exhausted",
                )
            })
    }
}

pub(super) fn association_xml(
    address: Option<&ElasticIp>,
    eni: Option<&NetworkInterface>,
    owner: &str,
    include_ids: bool,
) -> String {
    let binding = address.and_then(|address| {
        address
            .association
            .as_ref()
            .map(|binding| (address, binding))
    });
    let (ip, ip_owner) = match binding {
        Some((address, _)) => (address.public_ip, owner),
        None => match eni.and_then(|eni| eni.auto_ipv4?.address()) {
            Some(ip) => (ip, AUTO_IPV4_OWNER),
            None => return String::new(),
        },
    };
    let mut xml = format!(
        "<association><ipOwnerId>{}</ipOwnerId><publicIp>{ip}</publicIp>",
        escape(ip_owner),
    );
    if let Some((address, binding)) = binding.filter(|_| include_ids) {
        let _ = write!(
            xml,
            "<allocationId>{}</allocationId><associationId>{}</associationId>",
            escape(&address.allocation_id),
            escape(&binding.id),
        );
    }
    xml.push_str("</association>");
    xml
}

pub(super) fn for_instance_state(
    states: &HashMap<(String, String), ScopeState>,
    key: &(String, String),
    instance: &Instance,
) -> Result<Option<NetworkInterface>, Ec2Error> {
    let scope = states
        .get(key)
        .ok_or_else(Ec2Handler::sharing_unavailable)?;
    let Some(eni) = scope.network_interfaces.get(&instance.eni_id) else {
        return Ok(None);
    };
    let Some(current) = eni.auto_ipv4 else {
        return Ok(None);
    };
    let next = match instance.state {
        InstanceState::Running if elastic_ips::interface_address(states, &key.1, eni).is_none() => {
            current.assign(states)?
        }
        InstanceState::Stopped => current.release(),
        InstanceState::Pending
        | InstanceState::Running
        | InstanceState::Stopping
        | InstanceState::ShuttingDown
        | InstanceState::Terminated => current,
    };
    let proposed = (next != current).then(|| {
        let mut proposed = eni.clone();
        proposed.auto_ipv4 = Some(next);
        proposed
    });
    Ok(proposed)
}
