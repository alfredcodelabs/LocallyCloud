//! Bridge tasks borrow a live EC2 host's primary network interface.
use super::*;
use locallycloud_core::integration::ecs::reserved_host_tcp_ports;
use std::collections::BTreeSet;

// Linux fallback documented by the ECS PortMapping API.
const DYNAMIC_PORTS: std::ops::RangeInclusive<u16> = 49153..=u16::MAX;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct BridgeNetwork {
    pub(super) eni_id: String,
    instance_id: String,
    pub(super) host_port: Option<u16>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BridgeNetworkError {
    InstanceUnavailable,
    PortUnavailable,
    Internal,
}

impl ScopeState {
    pub(super) fn running_instance_network(
        &self,
        id: &str,
    ) -> Option<(&Instance, &NetworkInterface)> {
        let instance = self.instances.get(id)?;
        let eni = self.network_interfaces.get(&instance.eni_id)?;
        (instance.state == InstanceState::Running
            && eni.owner == instance.owner
            && eni.vpc_id == instance.spec.vpc_id
            && eni.subnet_id == instance.spec.subnet_id
            && eni.private_ip == instance.spec.private_ip)
            .then_some((instance, eni))
    }

    pub(super) fn active_bridge(&self, task: &str) -> Option<&BridgeNetwork> {
        let bridge = self.bridge_networks.get(task)?;
        let (_, eni) = self.running_instance_network(&bridge.instance_id)?;
        (bridge.eni_id == eni.id).then_some(bridge)
    }

    pub(super) fn release_bridge(&mut self, task: &str, expected: &BridgeNetwork) {
        if self.bridge_networks.get(task) != Some(expected) {
            return;
        }
        self.bridge_networks.remove(task);
        self.remove_bridge_endpoint(task, expected);
    }

    pub(super) fn revoke_instance_bridges(&mut self, instance_id: &str) {
        let removed: Vec<_> = self
            .bridge_networks
            .extract_if(.., |_, bridge| bridge.instance_id == instance_id)
            .collect();
        for (task, bridge) in removed {
            self.remove_bridge_endpoint(&task, &bridge);
        }
    }

    fn remove_bridge_endpoint(&mut self, task: &str, bridge: &BridgeNetwork) {
        let (Some(port), Some(eni)) = (
            bridge.host_port,
            self.network_interfaces.get(&bridge.eni_id),
        ) else {
            return;
        };
        let key = (eni.vpc_id.clone(), eni.private_ip, port);
        if self
            .task_endpoints
            .get(&key)
            .is_some_and(|endpoint| endpoint.task_id == task)
        {
            self.task_endpoints.remove(&key);
        }
    }

    fn select_bridge_port(
        &self,
        instance: &Instance,
        requested: Option<u16>,
    ) -> Result<Option<u16>, BridgeNetworkError> {
        let Some(requested) = requested else {
            return Ok(None);
        };
        let reserved = reserved_host_tcp_ports(instance.spec.guest_port)
            .chain(self.bridge_networks.values().filter_map(|bridge| {
                (bridge.eni_id == instance.eni_id)
                    .then_some(bridge.host_port)
                    .flatten()
            }))
            .collect::<BTreeSet<_>>();
        let available = |port: &u16| !reserved.contains(port);
        match requested {
            0 => DYNAMIC_PORTS.clone().find(available),
            port => available(&port).then_some(port),
        }
        .map(Some)
        .ok_or(BridgeNetworkError::PortUnavailable)
    }
}

impl Ec2Handler {
    /// Check current topology and port eligibility before scheduling a bridge task.
    pub fn bridge_port_available(
        &self,
        account: &str,
        region: &str,
        instance_id: &str,
        host_port: Option<u16>,
    ) -> bool {
        let Ok(state) = self.scopes.lock() else {
            return false;
        };
        let Some(key) =
            self.owned_resource_key(&state, account, region, ResourceKind::Instance, instance_id)
        else {
            return false;
        };
        state.get(&key).is_some_and(|scope| {
            scope
                .running_instance_network(instance_id)
                .is_some_and(|(instance, _)| scope.select_bridge_port(instance, host_port).is_ok())
        })
    }

    /// Retain the host ENI for routing and reserve a host port under one topology lock.
    /// None requests no inbound mapping. Zero chooses an available dynamic port.
    pub fn reserve_bridge_task_network(
        &self,
        account: &str,
        region: &str,
        instance_id: &str,
        task_id: &str,
        host_port: Option<u16>,
    ) -> Result<TaskNetworkLease, BridgeNetworkError> {
        use BridgeNetworkError::{InstanceUnavailable, Internal};
        let mut state = self.scopes.lock().map_err(|_| Internal)?;
        let key = self
            .owned_resource_key(&state, account, region, ResourceKind::Instance, instance_id)
            .ok_or(InstanceUnavailable)?;
        let scope = state.get_mut(&key).ok_or(InstanceUnavailable)?;
        if task_id.is_empty() || scope.bridge_networks.contains_key(task_id) {
            return Err(Internal);
        }
        let (instance, eni) = scope
            .running_instance_network(instance_id)
            .ok_or(InstanceUnavailable)?;
        let bridge = BridgeNetwork {
            eni_id: eni.id.clone(),
            instance_id: instance_id.into(),
            host_port: scope.select_bridge_port(instance, host_port)?,
        };
        let lease = TaskNetworkLease {
            eni_id: eni.id.clone(),
            vpc_id: eni.vpc_id.clone(),
            subnet_id: eni.subnet_id.clone(),
            private_ip: eni.private_ip,
            security_group_ids: eni.group_ids.clone(),
            task_id: task_id.into(),
            bridge: Some(bridge.clone()),
            key,
            scopes: self.scopes.clone(),
            resource_index: self.resource_index.clone(),
        };
        scope.bridge_networks.insert(task_id.into(), bridge);
        Ok(lease)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "111111111111";
    const REGION: &str = "us-east-1";
    const INSTANCE: &str = "i-bridge";
    const ENI: &str = "eni-host";
    const VPC: &str = "vpc-bridge";
    const SUBNET: &str = "subnet-bridge";
    const GROUP: &str = "sg-host";
    const HOST_PORT: u16 = 3000;
    const HOST_IP: Ipv4Addr = Ipv4Addr::new(10, 4, 0, 20);

    fn fixture() -> Ec2Handler {
        let handler = Ec2Handler::default();
        let mut scope = ScopeState::default();
        scope.instances.insert(
            INSTANCE.into(),
            Instance {
                owner: ACCOUNT.into(),
                spec: InstanceSpec {
                    instance_id: INSTANCE.into(),
                    image_id: "ami-local".into(),
                    instance_type: TEST_INSTANCE_TYPE.into(),
                    capacity: InstanceCapacity::legacy_demo(),
                    metadata_options: InstanceMetadataOptions::default(),
                    vpc_id: VPC.into(),
                    subnet_id: SUBNET.into(),
                    private_ip: HOST_IP,
                    security_group_ids: vec![GROUP.into()],
                    guest_port: 8080,
                    user_data: None,
                },
                eni_id: ENI.into(),
                root_volume: None,
                state: InstanceState::Running,
                tags: BTreeMap::new(),
                profile: None,
                termination_requested: false,
                ecs_termination: None,
                resume_on_restart: false,
                endpoint: None,
            },
        );
        scope.network_interfaces.insert(
            ENI.into(),
            NetworkInterface {
                id: ENI.into(),
                subnet_id: SUBNET.into(),
                vpc_id: VPC.into(),
                zone: "us-east-1a".into(),
                private_ip: HOST_IP,
                description: String::new(),
                owner: ACCOUNT.into(),
                group_ids: vec![GROUP.into()],
                source_dest_check: default_source_dest_check(),
                auto_ipv4: None,
            },
        );
        handler
            .scopes
            .lock()
            .unwrap()
            .insert((ACCOUNT.into(), REGION.into()), scope);
        handler
    }

    #[test]
    fn native_service_egress_requires_a_live_public_bridge_route_and_https_egress() {
        use locallycloud_core::integration::ecs::RegionalTaskService;

        let handler = fixture();
        let task = "bridge-with-logs";
        let lease = handler
            .reserve_bridge_task_network(ACCOUNT, REGION, INSTANCE, task, None)
            .unwrap();
        let allowed =
            || handler.ecs_bridge_public_service_access(ACCOUNT, REGION, ENI, task, "logs");
        let endpoint_addresses = |host: &str| {
            handler
                .task_endpoint_dns_addresses(ACCOUNT, REGION, host, &lease)
                .unwrap()
        };
        let key = (ACCOUNT.into(), REGION.into());
        let gateway = "igw-bridge";
        {
            let mut state = handler.scopes.lock().unwrap();
            let scope = state.get_mut(&key).unwrap();
            scope.network_interfaces.get_mut(ENI).unwrap().auto_ipv4 = Some(
                public_ipv4::AutoIpv4::Assigned(Ipv4Addr::new(192, 0, 2, 20)),
            );
        }
        assert!(!allowed(), "a public IPv4 alone does not provide a route");
        {
            let mut state = handler.scopes.lock().unwrap();
            let scope = state.get_mut(&key).unwrap();
            scope.internet_gateways.insert(
                gateway.into(),
                InternetGateway {
                    id: gateway.into(),
                    vpc_id: Some(VPC.into()),
                },
            );
            scope.route_tables.insert(
                "rtb-main".into(),
                RouteTable {
                    id: "rtb-main".into(),
                    vpc_id: VPC.into(),
                    owner: ACCOUNT.into(),
                    main: true,
                    routes: BTreeMap::from([(
                        "0.0.0.0/0".parse().unwrap(),
                        RouteTarget::InternetGateway(gateway.into()),
                    )]),
                    endpoint_routes: BTreeMap::new(),
                    associations: BTreeMap::new(),
                },
            );
            scope.security_groups.insert(
                GROUP.into(),
                SecurityGroup {
                    id: GROUP.into(),
                    vpc_id: VPC.into(),
                    name: GROUP.into(),
                    description: String::new(),
                    owner: ACCOUNT.into(),
                    is_default: false,
                    tags: BTreeMap::new(),
                    ingress: Vec::new(),
                    egress: Vec::new(),
                    guard: Arc::new(()),
                },
            );
        }
        assert!(!allowed(), "routing must also respect the security group");
        for service in RegionalTaskService::ALL {
            assert!(endpoint_addresses(&service.regional_hostname(REGION)).is_empty());
        }
        handler
            .scopes
            .lock()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .security_groups
            .get_mut(GROUP)
            .unwrap()
            .egress = default_egress();
        assert!(allowed());
        let mut destinations = Vec::new();
        for service in RegionalTaskService::ALL {
            let host = service.regional_hostname(REGION);
            let addresses = endpoint_addresses(&host);
            assert_eq!(addresses.len(), 1);
            if service == RegionalTaskService::S3 {
                assert_eq!(
                    endpoint_addresses(&format!("test-bucket.{host}")),
                    addresses
                );
            }
            let destination = std::net::SocketAddrV4::new(addresses[0], 443);
            assert_eq!(
                handler.ecs_task_endpoint_ingress(ACCOUNT, REGION, &lease, destination),
                Some(service)
            );
            destinations.push(destination);
        }
        handler
            .scopes
            .lock()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .internet_gateways
            .remove(gateway);
        for destination in destinations {
            assert_eq!(
                handler.ecs_task_endpoint_ingress(ACCOUNT, REGION, &lease, destination),
                None
            );
        }
        drop(lease);
        assert!(!allowed(), "a released task may not reuse the host route");
    }

    #[tokio::test]
    async fn bridge_embeds_host_identity_and_releases_only_its_reserved_port() {
        use BridgeNetworkError::{InstanceUnavailable, PortUnavailable};
        let handler = fixture();
        let key = (ACCOUNT.into(), REGION.into());
        handler
            .scopes
            .lock()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .instances
            .get_mut(INSTANCE)
            .unwrap()
            .endpoint = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 10501)));
        assert_eq!(
            handler.instance_target_ip(ACCOUNT, REGION, VPC, INSTANCE),
            Some(HOST_IP)
        );
        assert_eq!(
            handler.instance_target_ip(ACCOUNT, REGION, "vpc-other", INSTANCE),
            None
        );
        assert_eq!(
            handler.instance_target_ip("222222222222", REGION, VPC, INSTANCE),
            None
        );
        let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 10500));
        let reserve =
            |task, port| handler.reserve_bridge_task_network(ACCOUNT, REGION, INSTANCE, task, port);
        assert!(matches!(
            handler.reserve_bridge_task_network(
                "222222222222",
                REGION,
                INSTANCE,
                "foreign",
                Some(HOST_PORT)
            ),
            Err(InstanceUnavailable)
        ));
        assert!(matches!(
            reserve("demo-conflict", Some(8080)),
            Err(PortUnavailable)
        ));

        let lease = reserve("task-fixed", Some(HOST_PORT)).unwrap();
        assert_eq!(lease.eni_id, ENI);
        assert_eq!(lease.private_ip, HOST_IP);
        assert_eq!(lease.security_group_ids, [GROUP]);
        assert!(!lease.set_isolated_endpoint(HOST_PORT + 1, endpoint));
        assert!(lease.set_isolated_endpoint(HOST_PORT, endpoint));
        assert!(matches!(
            reserve("conflict", Some(HOST_PORT)),
            Err(PortUnavailable)
        ));
        assert_eq!(
            handler.private_target_owner(ACCOUNT, REGION, VPC, HOST_IP, HOST_PORT),
            Some(PrivateTargetOwner::Task("task-fixed".into()))
        );

        let auto_a = reserve("auto-a", Some(0)).unwrap();
        let auto_b = reserve("auto-b", Some(0)).unwrap();
        assert!(DYNAMIC_PORTS.contains(&auto_a.bridge_host_port().unwrap()));
        assert_ne!(auto_a.bridge_host_port(), auto_b.bridge_host_port());
        let no_ingress = reserve("no-port", None).unwrap();
        assert_eq!(no_ingress.bridge_host_port(), None);
        assert!(!no_ingress.set_isolated_endpoint(HOST_PORT + 1, endpoint));

        drop(lease);
        assert_eq!(
            handler.private_target_owner(ACCOUNT, REGION, VPC, HOST_IP, HOST_PORT),
            None
        );
        assert!(handler.bridge_port_available(ACCOUNT, REGION, INSTANCE, Some(HOST_PORT)));
        assert!(auto_a.is_active() && auto_b.is_active() && no_ingress.is_active());
        let replacement = reserve("replacement", Some(HOST_PORT)).unwrap();
        assert!(replacement.set_isolated_endpoint(HOST_PORT, endpoint));

        {
            let state = handler.scopes.lock().unwrap();
            let scope = &state[&key];
            assert_eq!(scope.network_interfaces.len(), 1);
            assert!(scope.task_networks.is_empty());
        }
        handler
            .record_shutdown_state(&key, INSTANCE, InstanceState::Stopped)
            .await
            .unwrap();
        assert_eq!(
            handler.instance_target_ip(ACCOUNT, REGION, VPC, INSTANCE),
            None
        );
        assert!(!replacement.is_active());
        assert!(matches!(reserve("late", None), Err(InstanceUnavailable)));
        assert_eq!(
            handler.private_target_owner(ACCOUNT, REGION, VPC, HOST_IP, HOST_PORT),
            None
        );
        {
            let mut state = handler.scopes.lock().unwrap();
            let scope = state.get_mut(&key).unwrap();
            assert!(scope.bridge_networks.is_empty() && scope.task_endpoints.is_empty());
            scope.instances.get_mut(INSTANCE).unwrap().state = InstanceState::Running;
        }
        assert!(!replacement.is_active());
        assert!(reserve("fresh-boot", Some(HOST_PORT)).is_ok());
    }
}
