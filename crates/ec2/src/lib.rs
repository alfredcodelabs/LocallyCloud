//! EC2 Query control plane for IPv4 VPCs and subnets.

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use ipnet::Ipv4Net;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use uuid::Uuid;

const XMLNS: &str = "http://ec2.amazonaws.com/doc/2016-11-15/";
const INSTANCE_PLACEMENT_ZONE: &str = "Placement.AvailabilityZone";
pub const IMAGE_ROOTFS_ENV: &str = "LOCALLYCLOUD_EC2_IMAGE_ROOTFS";

#[cfg(test)]
const TEST_INSTANCE_TYPE: &str = if cfg!(target_arch = "aarch64") {
    "t4g.micro"
} else {
    "t3.micro"
};

mod dhcp;
mod elastic_ips;
mod images;
mod instance_describe;
mod instance_metadata;
mod public_ipv4;
mod root_volume;
pub use instance_metadata::{InstanceMetadataOptions, MetadataHttpEndpoint, MetadataHttpTokens};
pub use root_volume::volume_id as root_volume_id;
mod instance_types;
mod instance_user_data;
pub use images::{
    local_image, public_image_parameter, LocalImage, LocalImageKind, LOCAL_IMAGE_HTTP,
    LOCAL_IMAGE_HTTP_ID, LOCAL_IMAGE_HTTP_PORT,
};
pub use instance_types::{Architecture, InstanceCapacity};
pub use instance_user_data::ecs_cluster_from_user_data;
#[cfg(test)]
mod durability_tests;
#[cfg(test)]
mod multi_account_tests;
mod persistence;
mod shared;
use locallycloud_state::{StateCipher, StateDb};
pub use persistence::{
    register_with_state_and_instance_runtime, verify_legacy_recovery_instance, Ec2StateError,
};
use persistence::{Change, Persistence};
use shared::{NetworkAdmission, ResourceIndex, ResourceKind, TokenIdentity, TokenScope};
mod authorization;
mod bridge_network;
mod cloudfront_origin;
use bridge_network::BridgeNetwork;
pub use bridge_network::BridgeNetworkError;
mod instance_profile;
mod network_acl;
use instance_profile::InstanceProfileBinding;
use locallycloud_core::integration::authorization::Ec2InstanceProfile;
mod security_group_tags;
mod tag_describe;
use security_group_tags::tags_xml;
mod endpoints;
pub mod guest_dns;
mod instance_control;
mod instance_recovery;
use instance_recovery::InstanceRecovery;
mod nat;
pub mod private_api;
mod private_tcp;
mod regions;
pub use private_tcp::{PrivateConnectionTarget, PrivateTargetOwner};
mod security_group_egress;
pub use endpoints::InterfaceEndpointContext;
use endpoints::VpcEndpoint;
use security_group_egress::{default_egress, default_ingress, permission_xml};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Vpc {
    id: String,
    cidr: Ipv4Net,
    owner: String,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Subnet {
    id: String,
    vpc_id: String,
    cidr: Ipv4Net,
    zone: String,
    owner: String,
    #[serde(skip)]
    guard: Arc<()>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
    #[serde(default)]
    map_public_ip_on_launch: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum RulePeer {
    Cidr(Ipv4Net),
    Group(String),
    CloudFrontOrigin,
}

impl RulePeer {
    fn weight(&self) -> usize {
        match self {
            Self::Cidr(_) | Self::Group(_) => 1,
            Self::CloudFrontOrigin => cloudfront_origin::PREFIX_LIST_WEIGHT,
        }
    }

    fn contains(&self, ip: &Ipv4Addr) -> bool {
        matches!(self, Self::Cidr(cidr) if cidr.contains(ip))
    }

    fn matches(&self, ip: Ipv4Addr, group_ids: &[String]) -> bool {
        match self {
            Self::Cidr(cidr) => cidr.contains(&ip),
            Self::Group(id) => group_ids.contains(id),
            Self::CloudFrontOrigin => false,
        }
    }
}

const MAX_SECURITY_GROUP_RULES: usize = 60;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct IngressRule {
    #[serde(default)]
    id: String,
    protocol: String,
    from_port: Option<u16>,
    to_port: Option<u16>,
    peer: RulePeer,
    #[serde(default)]
    peer_owner: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct SecurityGroup {
    id: String,
    vpc_id: String,
    name: String,
    description: String,
    owner: String,
    is_default: bool,
    #[serde(default)]
    tags: BTreeMap<String, String>,
    ingress: Vec<IngressRule>,
    egress: Vec<IngressRule>,
    #[serde(skip)]
    guard: Arc<()>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct NetworkInterface {
    id: String,
    subnet_id: String,
    vpc_id: String,
    zone: String,
    private_ip: Ipv4Addr,
    description: String,
    owner: String,
    group_ids: Vec<String>,
    #[serde(default = "default_source_dest_check")]
    source_dest_check: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_ipv4: Option<public_ipv4::AutoIpv4>,
}

const fn default_source_dest_check() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkSelection {
    pub network_owner_account_id: String,
    pub vpc_id: String,
    pub subnet_id: String,
    pub subnet_cidr: Ipv4Net,
    pub availability_zone: String,
    pub security_group_ids: Vec<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct InstanceSpec {
    pub instance_id: String,
    pub image_id: String,
    pub instance_type: String,
    #[serde(default = "InstanceCapacity::legacy_demo")]
    pub capacity: InstanceCapacity,
    #[serde(default)]
    pub metadata_options: InstanceMetadataOptions,
    pub vpc_id: String,
    pub subnet_id: String,
    pub private_ip: Ipv4Addr,
    pub security_group_ids: Vec<String>,
    pub guest_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_data: Option<Vec<u8>>,
}

impl InstanceSpec {
    fn has_root_volume(&self) -> bool {
        local_image(&self.image_id).is_some_and(|image| image.root_volume().is_some())
    }
}

/// EC2-controlled launch context for instance-local metadata.
pub struct InstanceLaunchIdentity<'a> {
    pub account_id: &'a str,
    pub region: &'a str,
    pub availability_zone: &'a str,
    pub profile: Option<&'a Ec2InstanceProfile>,
}

/// Launch diagnostics that may be returned by the EC2 Query API.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstanceStartError {
    UnsupportedImage,
    RootfsUnavailable,
    RootfsNotDirectory,
    BuiltinRootfsUnavailable,
    RootVolumeUnavailable,
    RuntimeUnavailable,
    MetadataUnavailable,
    BootAlreadyActive,
    GuestLaunchFailed,
    GuestPortNotReady,
    GuestUnhealthy,
}

impl std::fmt::Display for InstanceStartError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedImage => "The EC2 runtime does not support this image configuration",
            Self::RootfsUnavailable => "The configured EC2 image rootfs is unavailable",
            Self::RootfsNotDirectory => "The configured EC2 image rootfs must be a directory",
            Self::BuiltinRootfsUnavailable => {
                "LocallyCloud could not prepare the built-in EC2 image in its cache directory"
            }
            Self::RootVolumeUnavailable => "LocallyCloud could not prepare the EC2 root volume",
            Self::RuntimeUnavailable => "The EC2 guest requires an available crun or youki runtime",
            Self::MetadataUnavailable => "The EC2 guest metadata service could not be prepared",
            Self::BootAlreadyActive => "The EC2 instance already has an active boot",
            Self::GuestLaunchFailed => "The rootless OCI runtime could not start the EC2 guest",
            Self::GuestPortNotReady => {
                "The EC2 guest did not become ready on its configured TCP port"
            }
            Self::GuestUnhealthy => {
                "The EC2 guest did not return a successful HTTP health response"
            }
        })
    }
}

/// Reversible preparation owns any resources until EC2 commits the instance record.
pub type PreparedMetadataUpdate = Box<dyn FnOnce() + Send>;

#[async_trait]
pub trait InstanceRuntime: Send + Sync {
    fn supports_orphan_recovery(&self) -> bool {
        false
    }

    async fn recover_instance(&self, _instance_id: &str) -> Result<(), String> {
        Err("EC2 runtime recovery is unavailable".into())
    }

    fn finish_orphan_recovery(&self) {}

    async fn start_instance(
        &self,
        spec: &InstanceSpec,
        identity: InstanceLaunchIdentity<'_>,
    ) -> Result<(), InstanceStartError>;

    /// Notify the runtime once EC2 has published a running instance and owns its proxy.
    async fn instance_started(&self, _spec: &InstanceSpec) {}

    async fn connect_instance(
        &self,
        instance_id: &str,
        guest_port: u16,
    ) -> Result<TcpStream, String>;
    async fn prepare_metadata_update(
        &self,
        _instance_id: &str,
        _options: InstanceMetadataOptions,
    ) -> Result<PreparedMetadataUpdate, InstanceStartError> {
        Err(InstanceStartError::MetadataUnavailable)
    }
    async fn stop_instance(&self, instance_id: &str) -> Result<(), String>;
    /// Called once the instance runtime has stopped and released its root filesystem.
    async fn delete_instance_storage(&self, _instance_id: &str) -> Result<(), String> {
        Ok(())
    }
    async fn instance_running(&self, instance_id: &str) -> bool;

    async fn connected_ecs_boot(&self, _account: &str, _region: &str, _id: &str) -> Option<String> {
        None
    }
}

async fn start_instance_guest(
    runtime: &dyn InstanceRuntime,
    spec: &InstanceSpec,
    identity: InstanceLaunchIdentity<'_>,
) -> Result<(), Ec2Error> {
    runtime.start_instance(spec, identity).await?;
    if !probe_instance(runtime, spec).await {
        return Err(InstanceStartError::GuestUnhealthy.into());
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum InstanceState {
    Pending,
    Running,
    ShuttingDown,
    Terminated,
    Stopped,
    Stopping,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Instance {
    #[serde(default)]
    owner: String,
    spec: InstanceSpec,
    eni_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_volume: Option<root_volume::RootVolumeConfig>,
    state: InstanceState,
    #[serde(default)]
    tags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<InstanceProfileBinding>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    termination_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ecs_termination: Option<EcsHostTermination>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    resume_on_restart: bool,
    #[serde(skip)]
    endpoint: Option<SocketAddr>,
}

impl Instance {
    fn termination_pending(&self) -> bool {
        self.state != InstanceState::Terminated
            && (self.termination_requested || self.ecs_termination.is_some())
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct EcsHostTermination {
    boot_id: String,
    completed_at: Option<std::time::SystemTime>,
}

#[derive(Clone, Copy, Default)]
enum InstanceTokenNamespace {
    #[default]
    Legacy,
    Account,
    Zonal,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct IdempotentInstance {
    #[serde(skip)]
    namespace: InstanceTokenNamespace,
    #[serde(default)]
    owner: String,
    params: BTreeMap<String, String>,
    instance_id: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct IdempotentEni {
    #[serde(default)]
    owner: String,
    params: BTreeMap<String, String>,
    eni_id: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct RouteTable {
    id: String,
    vpc_id: String,
    owner: String,
    main: bool,
    routes: BTreeMap<Ipv4Net, RouteTarget>,
    endpoint_routes: BTreeMap<String, String>,
    associations: BTreeMap<String, Option<String>>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
enum RouteTarget {
    Local,
    NetworkInterface(String),
    InternetGateway(String),
    #[serde(alias = "BlackholeNatGateway")]
    NatGateway(String),
}

enum RouteWrite {
    Create,
    Replace,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct InternetGateway {
    id: String,
    vpc_id: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct ElasticIp {
    allocation_id: String,
    public_ip: Ipv4Addr,
    nat_gateway_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    association: Option<elastic_ips::Association>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct NatGateway {
    id: String,
    vpc_id: String,
    subnet_id: Option<String>,
    allocation_id: Option<String>,
    private_ip: Option<Ipv4Addr>,
    regional: bool,
}

#[derive(Default)]
struct ScopeState {
    vpcs: BTreeMap<String, Arc<Vpc>>,
    vpc_dns: BTreeMap<String, (bool, bool)>,
    dhcp_options: BTreeMap<String, dhcp::DhcpOptions>,
    dhcp_associations: BTreeMap<String, String>,
    subnets: BTreeMap<String, Subnet>,
    security_groups: BTreeMap<String, SecurityGroup>,
    network_interfaces: BTreeMap<String, NetworkInterface>,
    eni_tokens: BTreeMap<(String, String), IdempotentEni>,
    instances: BTreeMap<String, Instance>,
    instance_tokens: BTreeMap<(String, String, String), IdempotentInstance>,
    route_tables: BTreeMap<String, RouteTable>,
    internet_gateways: BTreeMap<String, InternetGateway>,
    elastic_ips: BTreeMap<String, ElasticIp>,
    nat_gateways: BTreeMap<String, NatGateway>,
    nat_gateway_tokens: BTreeMap<String, (BTreeMap<String, String>, String)>,
    route_table_tokens: BTreeMap<String, (String, String)>,
    vpc_endpoints: BTreeMap<String, VpcEndpoint>,
    vpc_endpoint_tokens: BTreeMap<String, (BTreeMap<String, String>, String)>,
    task_networks: BTreeMap<String, String>,
    bridge_networks: BTreeMap<String, BridgeNetwork>,
    task_dns: BTreeMap<String, String>,
    task_endpoints: BTreeMap<(String, Ipv4Addr, u16), PrivateEndpoint>,
}

impl ScopeState {
    fn default_security_group(&self, vpc_id: &str) -> Option<&SecurityGroup> {
        self.security_groups
            .values()
            .find(|group| group.vpc_id == vpc_id && group.is_default)
    }

    fn task_security_groups<'a>(
        &'a self,
        account: &str,
        vpc_id: &str,
        group_ids: &'a [String],
    ) -> Option<&'a [String]> {
        if group_ids.is_empty() {
            let group = self.default_security_group(vpc_id)?;
            return (group.owner == account).then_some(std::slice::from_ref(&group.id));
        }
        let mut seen = std::collections::HashSet::new();
        group_ids
            .iter()
            .all(|id| {
                seen.insert(id)
                    && self
                        .security_groups
                        .get(id)
                        .is_some_and(|group| group.vpc_id == vpc_id && group.owner == account)
            })
            .then_some(group_ids)
    }

    fn local_route_cidr(&self, table: &RouteTable) -> Option<Ipv4Net> {
        self.vpcs.get(&table.vpc_id).map(|vpc| vpc.cidr)
    }

    fn route_table_association(&self, id: &str) -> Option<(&RouteTable, &Option<String>)> {
        self.route_tables
            .values()
            .find_map(|table| table.associations.get(id).map(|subnet| (table, subnet)))
    }

    fn route_table_for_subnet(&self, vpc_id: &str, subnet_id: &str) -> Option<&RouteTable> {
        self.route_tables
            .values()
            .filter(|table| table.vpc_id == vpc_id)
            .find(|table| {
                table
                    .associations
                    .values()
                    .any(|id| id.as_deref() == Some(subnet_id))
            })
            .or_else(|| {
                self.route_tables
                    .values()
                    .find(|table| table.vpc_id == vpc_id && table.main)
            })
    }

    fn route_target_available(&self, vpc_id: &str, target: &RouteTarget) -> bool {
        match target {
            RouteTarget::Local => true,
            RouteTarget::NetworkInterface(id) => self
                .network_interfaces
                .get(id)
                .is_some_and(|interface| interface.vpc_id == vpc_id),
            RouteTarget::InternetGateway(id) => self
                .internet_gateways
                .get(id)
                .is_some_and(|gateway| gateway.vpc_id.as_deref() == Some(vpc_id)),
            RouteTarget::NatGateway(id) => self
                .nat_gateways
                .get(id)
                .is_some_and(|gateway| gateway.vpc_id == vpc_id),
        }
    }

    fn route_target(
        &self,
        vpc_id: &str,
        subnet_id: &str,
        destination: Ipv4Addr,
    ) -> Option<&RouteTarget> {
        self.route_table_for_subnet(vpc_id, subnet_id)?
            .routes
            .iter()
            .filter(|(cidr, _)| cidr.contains(&destination))
            .max_by_key(|(cidr, _)| cidr.prefix_len())
            .map(|(_, target)| target)
            .filter(|target| self.route_target_available(vpc_id, target))
    }

    fn direct_route(&self, vpc_id: &str, subnet_id: &str, target: &NetworkInterface) -> bool {
        match self.route_target(vpc_id, subnet_id, target.private_ip) {
            Some(RouteTarget::Local) => true,
            Some(RouteTarget::NetworkInterface(id)) => id == &target.id,
            Some(RouteTarget::InternetGateway(_) | RouteTarget::NatGateway(_)) | None => false,
        }
    }

    fn occupied_private_ips<'a>(
        &'a self,
        subnet_id: &'a str,
    ) -> impl Iterator<Item = Ipv4Addr> + Clone + 'a {
        self.network_interfaces
            .values()
            .filter(move |eni| eni.subnet_id == subnet_id)
            .map(|eni| eni.private_ip)
            .chain(
                self.nat_gateways
                    .values()
                    .filter(move |gateway| gateway.subnet_id.as_deref() == Some(subnet_id))
                    .filter_map(|gateway| gateway.private_ip),
            )
    }
}

/// An opaque dependency that prevents VPC deletion while a consumer retains it.
#[derive(Clone)]
pub struct VpcLease {
    vpc: Arc<Vpc>,
}

impl VpcLease {
    pub fn vpc_id(&self) -> &str {
        &self.vpc.id
    }
}

struct PrivateEndpoint {
    task_id: String,
    address: SocketAddr,
    owner: PrivateTargetOwner,
}

/// Retained task network identity and any published loopback ingress endpoints.
pub struct TaskNetworkLease {
    pub eni_id: String,
    pub vpc_id: String,
    pub subnet_id: String,
    pub private_ip: Ipv4Addr,
    pub security_group_ids: Vec<String>,
    task_id: String,
    bridge: Option<BridgeNetwork>,
    key: (String, String),
    scopes: Arc<Mutex<HashMap<(String, String), ScopeState>>>,
    resource_index: Arc<Mutex<ResourceIndex>>,
}

impl TaskNetworkLease {
    pub fn bridge_host_port(&self) -> Option<u16> {
        self.bridge.as_ref()?.host_port
    }

    pub fn is_active(&self) -> bool {
        self.scopes.lock().is_ok_and(|state| {
            state
                .get(&self.key)
                .is_some_and(|scope| self.active_in(scope))
        })
    }

    fn active_in(&self, scope: &ScopeState) -> bool {
        match &self.bridge {
            Some(bridge) => scope.active_bridge(&self.task_id) == Some(bridge),
            None => scope.task_networks.get(&self.eni_id) == Some(&self.task_id),
        }
    }

    pub fn set_dns_name(&self, name: &str) -> bool {
        if self.bridge.is_some()
            || name.len() > 253
            || name.is_empty()
            || name.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return false;
        }
        let Ok(mut state) = self.scopes.lock() else {
            return false;
        };
        let Some(scope) = state.get_mut(&self.key) else {
            return false;
        };
        if !self.active_in(scope) {
            return false;
        }
        scope
            .task_dns
            .insert(self.eni_id.clone(), name.to_ascii_lowercase());
        true
    }

    pub fn set_endpoint(&self, port: u16, endpoint: SocketAddr) -> bool {
        self.publish_endpoint(port, endpoint, PrivateTargetOwner::HostSocket)
    }

    /// Publish a task whose application lives inside its owned compute namespace.
    pub fn set_isolated_endpoint(&self, port: u16, endpoint: SocketAddr) -> bool {
        self.publish_endpoint(
            port,
            endpoint,
            PrivateTargetOwner::Task(self.task_id.clone()),
        )
    }

    fn publish_endpoint(&self, port: u16, endpoint: SocketAddr, owner: PrivateTargetOwner) -> bool {
        if endpoint.ip() != std::net::IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return false;
        }
        let Ok(mut state) = self.scopes.lock() else {
            return false;
        };
        let Some(scope) = state.get_mut(&self.key) else {
            return false;
        };
        if !self.active_in(scope)
            || self.bridge.as_ref().is_some_and(|bridge| {
                bridge.host_port != Some(port) || !matches!(&owner, PrivateTargetOwner::Task(_))
            })
        {
            return false;
        }
        let Some(eni) = scope.network_interfaces.get(&self.eni_id) else {
            return false;
        };
        scope.task_endpoints.insert(
            (eni.vpc_id.clone(), eni.private_ip, port),
            PrivateEndpoint {
                task_id: self.task_id.clone(),
                address: endpoint,
                owner,
            },
        );
        true
    }
}

impl Drop for TaskNetworkLease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.scopes.lock() {
            if let Some(scope) = state.get_mut(&self.key) {
                if let Some(bridge) = &self.bridge {
                    scope.release_bridge(&self.task_id, bridge);
                    return;
                }
                if scope.task_networks.get(&self.eni_id) == Some(&self.task_id) {
                    scope.task_networks.remove(&self.eni_id);
                    scope.task_dns.remove(&self.eni_id);
                    let eni = scope.network_interfaces.remove(&self.eni_id);
                    if let Ok(mut index) = self.resource_index.lock() {
                        index.remove(&self.key, ResourceKind::NetworkInterface, &self.eni_id);
                    }
                    if let Some(eni) = eni {
                        scope.task_endpoints.retain(|(vpc, ip, _), endpoint| {
                            vpc != &eni.vpc_id
                                || *ip != eni.private_ip
                                || endpoint.task_id != self.task_id
                        });
                    }
                }
            }
        }
    }
}

/// Retains Lambda VPC dependencies until the function or its versions are removed.
#[derive(Clone, Debug)]
pub struct LambdaNetworkLease {
    network_owner_account_id: String,
    pub vpc_id: String,
    pub subnet_ids: Vec<String>,
    pub security_group_ids: Vec<String>,
    _vpc: Arc<Vpc>,
    _subnet_guards: Vec<Arc<()>>,
    _group_guards: Vec<Arc<()>>,
}

#[derive(Debug)]
pub enum AlbNetworkError {
    Unavailable,
    InternetGatewayMissing(String),
}

/// Atomic reference to an ALB network selection. Dropping all clones releases its dependencies.
#[derive(Clone)]
pub struct AlbNetworkLease {
    network_owner_account_id: String,
    pub vpc_id: String,
    /// Subnet ID and availability zone pairs.
    pub subnets: Vec<(String, String)>,
    pub security_group_ids: Vec<String>,
    _vpc: Arc<Vpc>,
    _subnet_guards: Vec<Arc<()>>,
    _group_guards: Vec<Arc<()>>,
    source_networks: Vec<Arc<TaskNetworkLease>>,
}

#[derive(Clone)]
pub struct Ec2Handler {
    scopes: Arc<Mutex<HashMap<(String, String), ScopeState>>>,
    resource_index: Arc<Mutex<ResourceIndex>>,
    runtime: Option<Arc<dyn InstanceRuntime>>,
    persistence: Option<Arc<Persistence>>,
    registry: Option<Weak<ServiceRegistry>>,
    instance_operations: Arc<tokio::sync::Semaphore>,
    recovery: Arc<InstanceRecovery>,
}
impl Default for Ec2Handler {
    fn default() -> Self {
        Self {
            scopes: Arc::default(),
            resource_index: Arc::default(),
            runtime: None,
            persistence: None,
            registry: None,
            // This is the instance lifecycle exclusion gate, including shutdown.
            instance_operations: Arc::new(tokio::sync::Semaphore::new(1)),
            recovery: Arc::default(),
        }
    }
}

impl Ec2Handler {
    pub fn with_instance_runtime(runtime: Arc<dyn InstanceRuntime>) -> Self {
        Self {
            runtime: Some(runtime),
            ..Self::default()
        }
    }

    pub fn resolve_target(
        &self,
        account: &str,
        region: &str,
        vpc_id: &str,
        private_ip: Ipv4Addr,
        port: u16,
    ) -> Option<SocketAddr> {
        let state = self.scopes.lock().unwrap();
        let scope = state.get(&(account.to_owned(), region.to_owned()))?;
        scope.resolve_target(vpc_id, private_ip, port)
    }

    /// Whether at least one ALB subnet has a direct route to the target ENI.
    /// A route to another ENI represents an appliance path that this runtime
    /// does not forward, so the local loopback shortcut must not bypass it.
    pub fn alb_can_reach_target(
        &self,
        account: &str,
        region: &str,
        vpc_id: &str,
        source_subnet_ids: &[String],
        target_ip: Ipv4Addr,
    ) -> bool {
        let state = self.scopes.lock().unwrap();
        let Some(key) = self.resource_location(&state, account, region, ResourceKind::Vpc, vpc_id)
        else {
            return false;
        };
        let Some(scope) = state.get(&key) else {
            return false;
        };
        let Some(target) = scope
            .network_interfaces
            .values()
            .find(|eni| eni.vpc_id == vpc_id && eni.private_ip == target_ip)
        else {
            return false;
        };
        source_subnet_ids.iter().any(|subnet_id| {
            let Some(subnet) = scope.subnets.get(subnet_id) else {
                return false;
            };
            subnet.vpc_id == target.vpc_id
                && (subnet.cidr.contains(&target_ip)
                    || scope.direct_route(&subnet.vpc_id, subnet_id, target))
        })
    }

    #[cfg(test)]
    fn vpc_exists(&self, account: &str, region: &str, vpc_id: &str) -> bool {
        self.scopes.lock().ok().is_some_and(|state| {
            self.vpc_network_key(&state, account, region, vpc_id)
                .is_some()
        })
    }

    /// Acquire a scoped dependency atomically with `DeleteVpc`.
    pub fn vpc_lease(&self, account: &str, region: &str, vpc_id: &str) -> Option<VpcLease> {
        let state = self.scopes.lock().ok()?;
        let key = self.vpc_network_key(&state, account, region, vpc_id)?;
        state
            .get(&key)?
            .vpcs
            .get(vpc_id)
            .map(|vpc| VpcLease { vpc: vpc.clone() })
    }

    /// Restore a VPC dependency belonging to a previously persisted service resource.
    pub fn existing_vpc_lease(
        &self,
        account: &str,
        region: &str,
        vpc_id: &str,
    ) -> Option<VpcLease> {
        let state = self.scopes.lock().ok()?;
        let key = self.resource_location(&state, account, region, ResourceKind::Vpc, vpc_id)?;
        state
            .get(&key)?
            .vpcs
            .get(vpc_id)
            .map(|vpc| VpcLease { vpc: vpc.clone() })
    }

    /// Reserve a private ENI for a running isolated task.
    pub fn reserve_task_network(
        &self,
        account: &str,
        region: &str,
        subnet_id: &str,
        group_ids: &[String],
        task_id: &str,
    ) -> Option<TaskNetworkLease> {
        self.reserve_task_network_impl(
            account,
            region,
            subnet_id,
            group_ids,
            task_id,
            NetworkAdmission::NewResource,
        )
    }

    /// Restore a network only for an already persisted service resource.
    pub fn reserve_existing_task_network(
        &self,
        account: &str,
        region: &str,
        subnet_id: &str,
        group_ids: &[String],
        task_id: &str,
    ) -> Option<TaskNetworkLease> {
        self.reserve_task_network_impl(
            account,
            region,
            subnet_id,
            group_ids,
            task_id,
            NetworkAdmission::ExistingResource,
        )
    }

    fn reserve_task_network_impl(
        &self,
        account: &str,
        region: &str,
        subnet_id: &str,
        group_ids: &[String],
        task_id: &str,
        admission: NetworkAdmission,
    ) -> Option<TaskNetworkLease> {
        if task_id.is_empty()
            || (admission == NetworkAdmission::ExistingResource && group_ids.is_empty())
        {
            return None;
        }
        let mut state = self.scopes.lock().ok()?;
        let key = self.subnet_network_key(&state, account, region, subnet_id, admission)?;
        let scope = state.get_mut(&key)?;
        let subnet = scope.subnets.get(subnet_id)?.clone();
        let group_ids = scope
            .task_security_groups(account, &subnet.vpc_id, group_ids)?
            .to_vec();
        let private_ip =
            first_available_private_ip(subnet.cidr, scope.occupied_private_ips(subnet_id))?;
        let mut index = self.resource_index.lock().ok()?;
        let eni_id = resource_id("eni");
        scope.network_interfaces.insert(
            eni_id.clone(),
            NetworkInterface {
                id: eni_id.clone(),
                subnet_id: subnet.id.clone(),
                vpc_id: subnet.vpc_id.clone(),
                zone: subnet.zone,
                private_ip,
                description: format!("Primary network interface for managed service {task_id}"),
                owner: account.into(),
                group_ids: group_ids.clone(),
                source_dest_check: default_source_dest_check(),
                auto_ipv4: None,
            },
        );
        scope.task_networks.insert(eni_id.clone(), task_id.into());
        index.put(&key, ResourceKind::NetworkInterface, &eni_id, account);
        Some(TaskNetworkLease {
            eni_id,
            vpc_id: subnet.vpc_id,
            subnet_id: subnet.id,
            private_ip,
            security_group_ids: group_ids,
            task_id: task_id.into(),
            bridge: None,
            key,
            scopes: self.scopes.clone(),
            resource_index: self.resource_index.clone(),
        })
    }

    /// Read-only scoped metadata for VPC-aware service adapters.
    pub fn subnet_description(
        &self,
        account: &str,
        region: &str,
        subnet_id: &str,
    ) -> Option<(String, String, Ipv4Net)> {
        let state = self.scopes.lock().ok()?;
        let key = self.subnet_network_key(
            &state,
            account,
            region,
            subnet_id,
            NetworkAdmission::NewResource,
        )?;
        let subnet = state.get(&key)?.subnets.get(subnet_id)?;
        Some((subnet.vpc_id.clone(), subnet.zone.clone(), subnet.cidr))
    }

    pub fn security_group_vpc_id(
        &self,
        account: &str,
        region: &str,
        group_id: &str,
    ) -> Option<String> {
        let state = self.scopes.lock().ok()?;
        let key = self.owned_resource_key(
            &state,
            account,
            region,
            ResourceKind::SecurityGroup,
            group_id,
        )?;
        state
            .get(&key)?
            .security_groups
            .get(group_id)
            .map(|group| group.vpc_id.clone())
    }

    pub fn default_security_group_id(
        &self,
        account: &str,
        region: &str,
        vpc_id: &str,
    ) -> Option<String> {
        self.scopes
            .lock()
            .ok()?
            .get(&(account.to_owned(), region.to_owned()))?
            .default_security_group(vpc_id)
            .map(|group| group.id.clone())
    }

    /// Snapshot of a scoped subnet and security groups for a new task.
    /// Consumers that need stable ownership across operations must retain a VPC lease too.
    pub fn network_selection(
        &self,
        account: &str,
        region: &str,
        subnet_id: &str,
        group_ids: &[String],
    ) -> Option<NetworkSelection> {
        let state = self.scopes.lock().ok()?;
        let key = self.subnet_network_key(
            &state,
            account,
            region,
            subnet_id,
            NetworkAdmission::NewResource,
        )?;
        let scope = state.get(&key)?;
        let subnet = scope.subnets.get(subnet_id)?;
        let group_ids = scope.task_security_groups(account, &subnet.vpc_id, group_ids)?;
        Some(NetworkSelection {
            network_owner_account_id: key.0,
            vpc_id: subnet.vpc_id.clone(),
            subnet_id: subnet.id.clone(),
            subnet_cidr: subnet.cidr,
            availability_zone: subnet.zone.clone(),
            security_group_ids: group_ids.to_vec(),
        })
    }

    /// Validate a new Lambda VPC selection and retain its owner network dependencies.
    pub fn network_selection_lease(
        &self,
        account: &str,
        region: &str,
        subnet_ids: &[String],
        group_ids: &[String],
    ) -> Option<LambdaNetworkLease> {
        self.network_selection_lease_impl(
            account,
            region,
            subnet_ids,
            group_ids,
            NetworkAdmission::NewResource,
        )
    }

    /// Restore dependencies for a previously persisted Lambda VPC configuration.
    pub fn existing_network_selection_lease(
        &self,
        account: &str,
        region: &str,
        subnet_ids: &[String],
        group_ids: &[String],
    ) -> Option<LambdaNetworkLease> {
        self.network_selection_lease_impl(
            account,
            region,
            subnet_ids,
            group_ids,
            NetworkAdmission::ExistingResource,
        )
    }

    fn network_selection_lease_impl(
        &self,
        account: &str,
        region: &str,
        subnet_ids: &[String],
        group_ids: &[String],
        admission: NetworkAdmission,
    ) -> Option<LambdaNetworkLease> {
        if subnet_ids.is_empty() || group_ids.is_empty() {
            return None;
        }
        let unique = |ids: &[String]| {
            ids.iter().collect::<std::collections::HashSet<_>>().len() == ids.len()
        };
        if !unique(subnet_ids) || !unique(group_ids) {
            return None;
        }
        let state = self.scopes.lock().ok()?;
        let key =
            self.subnet_network_key(&state, account, region, subnet_ids.first()?, admission)?;
        let scope = state.get(&key)?;
        let first = scope.subnets.get(subnet_ids.first()?)?;
        let vpc_id = first.vpc_id.clone();
        let vpc = scope.vpcs.get(&vpc_id)?.clone();
        let subnet_guards = subnet_ids
            .iter()
            .map(|id| {
                let subnet = scope.subnets.get(id)?;
                (subnet.vpc_id == vpc_id
                    && (admission == NetworkAdmission::ExistingResource
                        || self.subnet_shared(&key.0, account, region, id)))
                .then(|| subnet.guard.clone())
            })
            .collect::<Option<Vec<_>>>()?;
        let group_guards = group_ids
            .iter()
            .map(|id| {
                let group = scope.security_groups.get(id)?;
                (group.vpc_id == vpc_id && group.owner == account).then(|| group.guard.clone())
            })
            .collect::<Option<Vec<_>>>()?;
        Some(LambdaNetworkLease {
            network_owner_account_id: key.0,
            vpc_id,
            subnet_ids: subnet_ids.to_vec(),
            security_group_ids: group_ids.to_vec(),
            _vpc: vpc,
            _subnet_guards: subnet_guards,
            _group_guards: group_guards,
        })
    }

    /// Evaluate the current IPv4 ingress policy of scoped security groups.
    /// Any missing group denies the selection; matching rules are ORed across groups.
    pub fn security_groups_allow_ingress(
        &self,
        account: &str,
        region: &str,
        group_ids: &[String],
        source: Ipv4Addr,
        port: u16,
    ) -> bool {
        self.group_ingress_allowed(account, region, group_ids, port, |peer| {
            peer.contains(&source)
        })
    }

    pub fn security_groups_allow_cloudfront_origin(
        &self,
        account: &str,
        region: &str,
        group_ids: &[String],
        port: u16,
    ) -> bool {
        self.group_ingress_allowed(account, region, group_ids, port, |peer| {
            matches!(peer, RulePeer::CloudFrontOrigin)
        })
    }

    fn group_ingress_allowed(
        &self,
        account: &str,
        region: &str,
        group_ids: &[String],
        port: u16,
        matches_source: impl Fn(&RulePeer) -> bool,
    ) -> bool {
        if group_ids.is_empty() {
            return false;
        }
        let state = self.scopes.lock().unwrap();
        let Some(key) = self.owned_resource_key(
            &state,
            account,
            region,
            ResourceKind::SecurityGroup,
            &group_ids[0],
        ) else {
            return false;
        };
        let Some(scope) = state.get(&key) else {
            return false;
        };
        let groups = group_ids
            .iter()
            .map(|id| {
                scope
                    .security_groups
                    .get(id)
                    .filter(|group| group.owner == account)
            })
            .collect::<Option<Vec<_>>>();
        let Some(groups) = groups else {
            return false;
        };
        if groups.iter().any(|group| group.vpc_id != groups[0].vpc_id) {
            return false;
        }
        groups.iter().any(|group| {
            group.ingress.iter().any(|rule| {
                matches_source(&rule.peer)
                    && (rule.protocol == "-1"
                        || (rule.protocol == "tcp"
                            && rule.from_port.is_some_and(|from| from <= port)
                            && rule.to_port.is_some_and(|to| port <= to)))
            })
        })
    }

    /// Validate and retain a VPC, at least two subnets in distinct AZs, and security groups.
    /// Validation and guard capture are serialized with EC2 delete operations.
    pub fn alb_network_lease(
        &self,
        account: &str,
        region: &str,
        subnet_ids: &[String],
        security_group_ids: &[String],
    ) -> Option<AlbNetworkLease> {
        self.alb_network_lease_impl(
            account,
            region,
            subnet_ids,
            security_group_ids,
            NetworkAdmission::NewResource,
            false,
        )
        .ok()
    }

    /// Create an internet-facing ALB lease only when its VPC has an attached gateway.
    pub fn public_alb_network_lease(
        &self,
        account: &str,
        region: &str,
        subnet_ids: &[String],
        security_group_ids: &[String],
    ) -> Result<AlbNetworkLease, AlbNetworkError> {
        self.alb_network_lease_impl(
            account,
            region,
            subnet_ids,
            security_group_ids,
            NetworkAdmission::NewResource,
            true,
        )
    }

    /// Restore network leases for a previously persisted load balancer.
    pub fn existing_alb_network_lease(
        &self,
        account: &str,
        region: &str,
        subnet_ids: &[String],
        security_group_ids: &[String],
    ) -> Option<AlbNetworkLease> {
        self.alb_network_lease_impl(
            account,
            region,
            subnet_ids,
            security_group_ids,
            NetworkAdmission::ExistingResource,
            false,
        )
        .ok()
    }

    fn alb_network_lease_impl(
        &self,
        account: &str,
        region: &str,
        subnet_ids: &[String],
        security_group_ids: &[String],
        admission: NetworkAdmission,
        requires_gateway: bool,
    ) -> Result<AlbNetworkLease, AlbNetworkError> {
        use AlbNetworkError::Unavailable;
        if subnet_ids.len() < 2 || security_group_ids.is_empty() {
            return Err(Unavailable);
        }
        let mut state = self.scopes.lock().map_err(|_| Unavailable)?;
        let key = self
            .subnet_network_key(
                &state,
                account,
                region,
                subnet_ids.first().ok_or(Unavailable)?,
                admission,
            )
            .ok_or(Unavailable)?;
        let scope = state.get_mut(&key).ok_or(Unavailable)?;
        let mut vpc_id: Option<&str> = None;
        let mut zones = std::collections::HashSet::new();
        let mut subnets = Vec::with_capacity(subnet_ids.len());
        let mut subnet_guards = Vec::with_capacity(subnet_ids.len());
        for id in subnet_ids {
            let subnet = scope.subnets.get(id).ok_or(Unavailable)?;
            if admission == NetworkAdmission::NewResource
                && !self.subnet_shared(&key.0, account, region, id)
            {
                return Err(Unavailable);
            }
            if vpc_id.is_some_and(|vpc| vpc != subnet.vpc_id) || !zones.insert(subnet.zone.as_str())
            {
                return Err(Unavailable);
            }
            vpc_id = Some(&subnet.vpc_id);
            subnets.push((subnet.id.clone(), subnet.zone.clone()));
            subnet_guards.push(subnet.guard.clone());
        }
        let vpc_id = vpc_id.ok_or(Unavailable)?;
        let vpc = scope.vpcs.get(vpc_id).ok_or(Unavailable)?.clone();
        let mut seen_groups = std::collections::HashSet::new();
        let mut group_guards = Vec::with_capacity(security_group_ids.len());
        for id in security_group_ids {
            if !seen_groups.insert(id.as_str()) {
                return Err(Unavailable);
            }
            let group = scope.security_groups.get(id).ok_or(Unavailable)?;
            if group.vpc_id != vpc_id || group.owner != account {
                return Err(Unavailable);
            }
            group_guards.push(group.guard.clone());
        }
        if requires_gateway
            && !scope
                .internet_gateways
                .values()
                .any(|gateway| gateway.vpc_id.as_deref() == Some(vpc_id))
        {
            return Err(AlbNetworkError::InternetGatewayMissing(vpc_id.to_owned()));
        }
        let vpc_id = vpc_id.to_owned();
        // Plan every address before mutation so a full subnet cannot leave partial ENIs.
        let planned = subnet_ids
            .iter()
            .map(|id| {
                let subnet = scope.subnets.get(id)?;
                let ip = first_available_private_ip(subnet.cidr, scope.occupied_private_ips(id))?;
                Some((subnet.clone(), ip))
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(Unavailable)?;
        let mut index = self.resource_index.lock().map_err(|_| Unavailable)?;
        let mut source_networks = Vec::with_capacity(planned.len());
        for (subnet, private_ip) in planned {
            let eni_id = resource_id("eni");
            let task_id = format!("alb-network-{}", Uuid::new_v4());
            scope.network_interfaces.insert(
                eni_id.clone(),
                NetworkInterface {
                    id: eni_id.clone(),
                    subnet_id: subnet.id.clone(),
                    vpc_id: vpc_id.clone(),
                    zone: subnet.zone,
                    private_ip,
                    description: "Managed ALB source network interface".into(),
                    owner: account.into(),
                    group_ids: security_group_ids.to_vec(),
                    source_dest_check: default_source_dest_check(),
                    auto_ipv4: None,
                },
            );
            scope.task_networks.insert(eni_id.clone(), task_id.clone());
            index.put(&key, ResourceKind::NetworkInterface, &eni_id, account);
            source_networks.push(Arc::new(TaskNetworkLease {
                eni_id,
                vpc_id: vpc_id.clone(),
                subnet_id: subnet.id,
                private_ip,
                security_group_ids: security_group_ids.to_vec(),
                task_id,
                bridge: None,
                key: key.clone(),
                scopes: self.scopes.clone(),
                resource_index: self.resource_index.clone(),
            }));
        }
        Ok(AlbNetworkLease {
            network_owner_account_id: key.0,
            vpc_id: vpc_id.to_owned(),
            subnets,
            security_group_ids: security_group_ids.to_vec(),
            source_networks,
            _vpc: vpc,
            _subnet_guards: subnet_guards,
            _group_guards: group_guards,
        })
    }

    fn dispatch(&self, req: &ServiceRequest, input: &Input) -> Result<String, Ec2Error> {
        let action = input
            .one("Action")?
            .ok_or_else(|| Ec2Error::new("MissingAction", "Missing Action"))?;
        if let Some(version) = input.one("Version")? {
            if version != "2016-11-15" {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Unsupported API Version",
                ));
            }
        }
        let key = self.operation_key(req, input)?;
        match action {
            "CreateVpc" => {
                let tags = input.vpc_tags()?;
                input.dry_run()?;
                match input.one("AmazonProvidedIpv6CidrBlock")? {
                    None | Some("false") => {}
                    Some("true") => {
                        return Err(Ec2Error::unsupported("AmazonProvidedIpv6CidrBlock"))
                    }
                    Some(_) => {
                        return Err(Ec2Error::new(
                            "InvalidParameterValue",
                            "AmazonProvidedIpv6CidrBlock must be boolean",
                        ))
                    }
                }
                let tenancy = input.one("InstanceTenancy")?.unwrap_or("default");
                if tenancy != "default" {
                    return Err(Ec2Error::unsupported("InstanceTenancy"));
                }
                let cidr = parse_cidr(input.required("CidrBlock")?, "CidrBlock")?;
                let id = input.resource_id("vpc");
                let vpc = Vpc {
                    id: id.clone(),
                    cidr,
                    owner: req.account_id.clone(),
                    tags,
                };
                let mut state = self.scopes.lock().unwrap();
                let main_table = RouteTable {
                    id: resource_id("rtb"),
                    vpc_id: id.clone(),
                    owner: req.account_id.clone(),
                    main: true,
                    routes: BTreeMap::from([(cidr, RouteTarget::Local)]),
                    endpoint_routes: BTreeMap::new(),
                    associations: BTreeMap::from([(resource_id("rtbassoc"), None)]),
                };
                let default_id = resource_id("sg");
                let default_group = SecurityGroup {
                    id: default_id.clone(),
                    vpc_id: id.clone(),
                    name: "default".into(),
                    description: "default VPC security group".into(),
                    owner: req.account_id.clone(),
                    is_default: true,
                    tags: BTreeMap::new(),
                    ingress: default_ingress(&default_id),
                    egress: default_egress(),
                    guard: Arc::new(()),
                };
                self.persist(
                    &key,
                    &[
                        Change::put("vpc", &id, &vpc)?,
                        Change::put("dns", &id, &(true, false))?,
                        Change::put("route-table", &main_table.id, &main_table)?,
                        Change::put("sg", &default_id, &default_group)?,
                    ],
                )?;
                let scope = state.entry(key.clone()).or_default();
                scope.vpcs.insert(id.clone(), Arc::new(vpc.clone()));
                scope.vpc_dns.insert(id.clone(), (true, false));
                scope.route_tables.insert(main_table.id.clone(), main_table);
                scope.security_groups.insert(default_id, default_group);

                Ok(format!("<vpc>{}</vpc>", vpc_xml(&vpc, None)))
            }
            "ModifyVpcAttribute" => self.modify_vpc_attribute(key, input),
            "ModifyInstanceAttribute" => self.modify_instance_attribute(req, input),
            "DescribeVpcAttribute" => self.describe_vpc_attribute(key, input),
            "DescribeVpcs" => self.describe_visible_vpcs(req, input),
            "DescribeNetworkAcls" => self.describe_network_acls(key, req, input),
            "CreateDhcpOptions" => self.create_dhcp_options(key, input),
            "DescribeDhcpOptions" => self.describe_dhcp_options(key, req, input),
            "AssociateDhcpOptions" => self.associate_dhcp_options(key, req, input),
            "DeleteDhcpOptions" => self.delete_dhcp_options(key, input),
            "CreateTags" => self.write_tags(key, input, security_group_tags::TagWrite::Create),
            "DeleteTags" => self.write_tags(key, input, security_group_tags::TagWrite::Delete),
            "DeleteVpc" => {
                input.allow(&["Action", "Version", "VpcId", "DryRun"])?;
                input.dry_run()?;
                let id = input.required("VpcId")?;
                let mut state = self.scopes.lock().unwrap();
                let scope = state.get_mut(&key).ok_or_else(|| {
                    Ec2Error::new(
                        "InvalidVpcID.NotFound",
                        format!("The vpc ID '{id}' does not exist"),
                    )
                })?;
                if !scope.vpcs.contains_key(id) {
                    return Err(Ec2Error::new(
                        "InvalidVpcID.NotFound",
                        format!("The vpc ID '{id}' does not exist"),
                    ));
                }
                if scope.subnets.values().any(|subnet| subnet.vpc_id == id)
                    || scope
                        .route_tables
                        .values()
                        .any(|table| table.vpc_id == id && !table.main)
                    || scope
                        .security_groups
                        .values()
                        .any(|group| group.vpc_id == id && !group.is_default)
                    || scope
                        .network_interfaces
                        .values()
                        .any(|eni| eni.vpc_id == id)
                    || scope
                        .internet_gateways
                        .values()
                        .any(|gateway| gateway.vpc_id.as_deref() == Some(id))
                    || scope
                        .nat_gateways
                        .values()
                        .any(|gateway| gateway.vpc_id == id)
                    || scope
                        .vpc_endpoints
                        .values()
                        .any(|endpoint| endpoint.vpc_id == id)
                    || scope
                        .vpcs
                        .get(id)
                        .is_some_and(|vpc| Arc::strong_count(vpc) > 1)
                {
                    return Err(Ec2Error::new(
                        "DependencyViolation",
                        "The vpc has dependencies and cannot be deleted",
                    ));
                }
                let mut changes = vec![
                    Change::delete("vpc", id),
                    Change::delete("dns", id),
                    Change::delete(dhcp::ASSOCIATION, id),
                ];
                changes.extend(
                    scope
                        .route_tables
                        .values()
                        .filter(|table| table.vpc_id == id)
                        .map(|table| Change::delete("route-table", &table.id)),
                );
                changes.extend(
                    scope
                        .security_groups
                        .values()
                        .filter(|group| group.vpc_id == id)
                        .map(|group| Change::delete("sg", &group.id)),
                );
                self.persist(&key, &changes)?;
                scope.vpcs.remove(id);
                scope.vpc_dns.remove(id);
                scope.dhcp_associations.remove(id);
                scope.route_tables.retain(|_, table| table.vpc_id != id);
                scope.security_groups.retain(|_, group| group.vpc_id != id);
                Ok("<return>true</return>".into())
            }
            "CreateSubnet" => {
                let tags = input.subnet_tags()?;
                input.dry_run()?;
                let vpc_id = input.required("VpcId")?;
                let cidr = parse_cidr(input.required("CidrBlock")?, "CidrBlock")?;
                let zone = input
                    .one("AvailabilityZone")?
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("{}a", req.region));
                if !zone.starts_with(&req.region)
                    || zone.len() != req.region.len() + 1
                    || !zone.ends_with(|c: char| c.is_ascii_lowercase())
                {
                    return Err(Ec2Error::new(
                        "InvalidParameterValue",
                        "Invalid availability zone",
                    ));
                }
                let mut state = self.scopes.lock().unwrap();
                let scope = state.get_mut(&key).ok_or_else(|| {
                    Ec2Error::new(
                        "InvalidVpcID.NotFound",
                        format!("The vpc ID '{vpc_id}' does not exist"),
                    )
                })?;
                let vpc = scope.vpcs.get(vpc_id).ok_or_else(|| {
                    Ec2Error::new(
                        "InvalidVpcID.NotFound",
                        format!("The vpc ID '{vpc_id}' does not exist"),
                    )
                })?;
                if !contains_net(vpc.cidr, cidr) {
                    return Err(Ec2Error::new(
                        "InvalidSubnet.Range",
                        "The CIDR is outside the VPC range",
                    ));
                }
                if scope
                    .subnets
                    .values()
                    .any(|subnet| subnet.vpc_id == vpc_id && overlaps(subnet.cidr, cidr))
                {
                    return Err(Ec2Error::new(
                        "InvalidSubnet.Conflict",
                        "The CIDR conflicts with an existing subnet",
                    ));
                }
                let id = input.resource_id("subnet");
                let subnet = Subnet {
                    id: id.clone(),
                    vpc_id: vpc_id.to_owned(),
                    cidr,
                    zone,
                    owner: req.account_id.clone(),
                    guard: Arc::new(()),
                    tags,
                    map_public_ip_on_launch: false,
                };
                self.persist(&key, &[Change::put("subnet", &id, &subnet)?])?;
                scope.subnets.insert(id, subnet.clone());
                Ok(format!(
                    "<subnet>{}</subnet>",
                    subnet_xml(&subnet, &req.region, scope)
                ))
            }
            "DescribeSubnets" => self.describe_visible_subnets(req, input),
            "ModifySubnetAttribute" => self.modify_subnet_attribute(key, input),
            "DeleteSubnet" => {
                input.allow(&["Action", "Version", "SubnetId", "DryRun"])?;
                input.dry_run()?;
                let id = input.required("SubnetId")?;
                let mut state = self.scopes.lock().unwrap();
                let scope = state.get_mut(&key).ok_or_else(|| {
                    Ec2Error::new(
                        "InvalidSubnetID.NotFound",
                        format!("The subnet ID '{id}' does not exist"),
                    )
                })?;
                if !scope.subnets.contains_key(id) {
                    return Err(Ec2Error::new(
                        "InvalidSubnetID.NotFound",
                        format!("The subnet ID '{id}' does not exist"),
                    ));
                }
                if scope
                    .nat_gateways
                    .values()
                    .any(|gateway| gateway.subnet_id.as_deref() == Some(id))
                    || scope.route_tables.values().any(|table| {
                        table
                            .associations
                            .values()
                            .any(|subnet| subnet.as_deref() == Some(id))
                    })
                    || scope
                        .network_interfaces
                        .values()
                        .any(|eni| eni.subnet_id == id)
                    || scope
                        .vpc_endpoints
                        .values()
                        .any(|endpoint| endpoint.subnet_ids.iter().any(|subnet| subnet == id))
                    || scope
                        .subnets
                        .get(id)
                        .is_some_and(|subnet| Arc::strong_count(&subnet.guard) > 1)
                {
                    return Err(Ec2Error::new(
                        "DependencyViolation",
                        "The subnet has dependencies and cannot be deleted",
                    ));
                }
                self.persist(&key, &[Change::delete("subnet", id)])?;
                if scope.subnets.remove(id).is_none() {
                    return Err(Ec2Error::new(
                        "InvalidSubnetID.NotFound",
                        format!("The subnet ID '{id}' does not exist"),
                    ));
                }
                Ok("<return>true</return>".into())
            }
            "CreateSecurityGroup" => {
                self.create_security_group(key, &req.account_id, &req.region, input)
            }
            "DescribeSecurityGroups" => self.describe_visible_security_groups(req, input),
            "DescribeSecurityGroupRules" => self.describe_security_group_rules(req, input),
            "DeleteSecurityGroup" => self.delete_security_group(key, input),
            "AuthorizeSecurityGroupIngress" => self.authorize_security_group_ingress(key, input),
            "RevokeSecurityGroupIngress" => self.revoke_security_group_ingress(key, input),
            "AuthorizeSecurityGroupEgress" => self.authorize_security_group_egress(key, input),
            "RevokeSecurityGroupEgress" => self.revoke_security_group_egress(key, input),
            "CreateNetworkInterface" => {
                self.create_network_interface(key, &req.account_id, &req.region, input)
            }
            "DescribeNetworkInterfaces" => self.describe_visible_network_interfaces(req, input),
            "DeleteNetworkInterface" => self.delete_network_interface(key, input),
            "CreateInternetGateway" => self.create_internet_gateway(key, input),
            "DescribeInternetGateways" => self.describe_internet_gateways(key, input),
            "AttachInternetGateway" => self.attach_internet_gateway(key, input),
            "DetachInternetGateway" => self.detach_internet_gateway(key, input),
            "DeleteInternetGateway" => self.delete_internet_gateway(key, input),
            "AllocateAddress" => self.allocate_address(key, input),
            "AssociateAddress" => self.associate_address(req, input),
            "DisassociateAddress" => self.disassociate_address(key, input),
            "DescribeAddresses" => self.describe_addresses(req, input),
            "DescribeAddressesAttribute" => self.describe_addresses_attribute(key, input),
            "ReleaseAddress" => self.release_address(key, input),
            "CreateNatGateway" => self.create_nat_gateway(key, input),
            "DescribeNatGateways" => self.describe_nat_gateways(key, input),
            "DescribeVolumes" => self.describe_root_volumes(req, input),
            "DeleteNatGateway" => self.delete_nat_gateway(key, input),
            "CreateRouteTable" => self.create_route_table(key, &req.account_id, input),
            "DescribeRouteTables" => self.describe_route_tables(key, input),
            "DeleteRouteTable" => self.delete_route_table(key, input),
            "CreateRoute" => self.write_route(key, input, RouteWrite::Create),
            "ReplaceRoute" => self.write_route(key, input, RouteWrite::Replace),
            "DeleteRoute" => self.delete_route(key, input),
            "AssociateRouteTable" => self.associate_route_table(key, input),
            "ReplaceRouteTableAssociation" => self.replace_route_table_association(key, input),
            "DisassociateRouteTable" => self.disassociate_route_table(key, input),
            "CreateVpcEndpoint" => self.create_vpc_endpoint(key, &req.region, input),
            "DescribeVpcEndpoints" => self.describe_vpc_endpoints(key, req, input),
            "ModifyVpcEndpoint" => self.modify_vpc_endpoint(key, input),
            "DescribePrefixLists" => self.describe_prefix_lists(&req.region, input),
            "DescribeManagedPrefixLists" => self.describe_managed_prefix_lists(input),
            "DeleteVpcEndpoints" => self.delete_vpc_endpoints(key, input),
            _ => Err(Ec2Error::new(
                "InvalidAction",
                format!("The action {action} is not valid for this endpoint"),
            )),
        }
    }
}

impl Ec2Handler {
    fn create_security_group(
        &self,
        key: (String, String),
        account: &str,
        region: &str,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        let tags = input.security_group_tags()?;
        input.dry_run()?;
        let vpc_id = input.required("VpcId")?;
        let name = input.required("GroupName")?;
        let description = input.required("GroupDescription")?;
        if name.len() > 255
            || name.to_ascii_lowercase().starts_with("sg-")
            || !valid_group_text(name)
            || description.len() > 255
            || !valid_group_text(description)
        {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "Invalid security group name or description",
            ));
        }
        let mut state = self.scopes.lock().unwrap();
        if self
            .vpc_network_key(&state, account, region, vpc_id)
            .as_ref()
            != Some(&key)
        {
            return Err(Ec2Error::new(
                "InvalidVpcID.NotFound",
                "The VPC is unavailable",
            ));
        }
        let scope = state.get_mut(&key).ok_or_else(|| {
            Ec2Error::new(
                "InvalidVpcID.NotFound",
                format!("The vpc ID '{vpc_id}' does not exist"),
            )
        })?;
        if !scope.vpcs.contains_key(vpc_id) {
            return Err(Ec2Error::new(
                "InvalidVpcID.NotFound",
                format!("The vpc ID '{vpc_id}' does not exist"),
            ));
        }
        if scope.security_groups.values().any(|group| {
            group.vpc_id == vpc_id
                && group.owner == account
                && group.name.eq_ignore_ascii_case(name)
        }) {
            return Err(Ec2Error::new(
                "InvalidGroup.Duplicate",
                "The security group already exists",
            ));
        }
        let id = input.resource_id("sg");
        let group = SecurityGroup {
            id: id.clone(),
            vpc_id: vpc_id.into(),
            name: name.into(),
            description: description.into(),
            owner: account.into(),
            is_default: false,
            tags,
            ingress: Vec::new(),
            egress: default_egress(),
            guard: Arc::new(()),
        };
        let tag_set = tags_xml(&group.tags);
        self.persist(&key, &[Change::put("sg", &id, &group)?])?;
        scope.security_groups.insert(id.clone(), group);

        Ok(format!("<return>true</return><groupId>{}</groupId><securityGroupArn>arn:aws:ec2:{}:{}:security-group/{}</securityGroupArn>{tag_set}", escape(&id), escape(region), escape(account), escape(&id)))
    }

    fn delete_security_group(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&["Action", "Version", "DryRun", "GroupId"])?;
        input.dry_run()?;
        let id = input.required("GroupId")?;
        let mut state = self.scopes.lock().unwrap();
        let scope = state.get_mut(&key).ok_or_else(|| {
            Ec2Error::new(
                "InvalidGroup.NotFound",
                format!("The security group '{id}' does not exist"),
            )
        })?;
        let group = scope.security_groups.get(id).ok_or_else(|| {
            Ec2Error::new(
                "InvalidGroup.NotFound",
                format!("The security group '{id}' does not exist"),
            )
        })?;
        if group.is_default {
            return Err(Ec2Error::new(
                "Client.CannotDelete",
                "The default security group cannot be deleted",
            ));
        }
        if scope
            .network_interfaces
            .values()
            .any(|eni| eni.group_ids.iter().any(|group_id| group_id == id))
            || scope
                .vpc_endpoints
                .values()
                .any(|endpoint| endpoint.group_ids.iter().any(|group| group == id))
            || scope.security_groups.values().any(|other| {
                other.id != id
                    && other
                        .ingress
                        .iter()
                        .chain(&other.egress)
                        .any(|rule| matches!(&rule.peer, RulePeer::Group(peer) if peer == id))
            })
            || Arc::strong_count(&group.guard) > 1
        {
            return Err(Ec2Error::new(
                "DependencyViolation",
                "The security group has dependencies and cannot be deleted",
            ));
        }
        self.persist(&key, &[Change::delete("sg", id)])?;
        scope.security_groups.remove(id);
        Ok("<return>true</return>".into())
    }

    fn authorize_security_group_ingress(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        self.change_security_rule(key, input, false, true)
    }

    fn revoke_security_group_ingress(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        self.change_security_rule(key, input, false, false)
    }

    fn create_network_interface(
        &self,
        key: (String, String),
        account: &str,
        region: &str,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow_eni_create()?;
        input.dry_run()?;
        let subnet_id = input.required("SubnetId")?;
        let requested_ip = input
            .one("PrivateIpAddress")?
            .map(|value| {
                value
                    .parse::<Ipv4Addr>()
                    .map_err(|_| Ec2Error::new("InvalidParameterValue", "Invalid PrivateIpAddress"))
            })
            .transpose()?;
        let group_ids = input.indexed("SecurityGroupId")?;
        let token = input.one("ClientToken")?.filter(|value| !value.is_empty());
        if input.one("ClientToken")?.is_some()
            && token.is_none_or(|value| value.len() > 64 || !value.is_ascii())
        {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "ClientToken must be 1-64 ASCII characters",
            ));
        }
        let params = input.eni_idempotency_params();
        let description = input.one("Description")?.unwrap_or("");
        if description.len() > 255 {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "Description is too long",
            ));
        }
        let mut state = self.scopes.lock().unwrap();
        let token_key = token.map(|token| (account.to_owned(), token.to_owned()));
        let scope = state.get(&key).ok_or_else(|| {
            Ec2Error::new(
                "InvalidSubnetID.NotFound",
                format!("The subnet ID '{subnet_id}' does not exist"),
            )
        })?;
        if let Some(token) = token {
            if let Some(previous) = scope
                .eni_tokens
                .get(&(account.to_owned(), token.to_owned()))
            {
                if previous.params != params {
                    return Err(Ec2Error::new(
                        "IdempotentParameterMismatch",
                        "ClientToken was already used with different parameters",
                    ));
                }
                if let Some(eni) = scope
                    .network_interfaces
                    .get(&previous.eni_id)
                    .filter(|eni| eni.owner == account)
                {
                    return Ok(format!(
                        "<networkInterface>{}</networkInterface>",
                        eni_xml(
                            eni,
                            scope,
                            elastic_ips::interface_address(&state, region, eni)
                        )
                    ));
                }
            }
        }
        if !self.subnet_shared(&key.0, account, region, subnet_id) {
            return Err(Ec2Error::new(
                "InvalidSubnetID.NotFound",
                "The subnet is unavailable",
            ));
        }
        let subnet = scope.subnets.get(subnet_id).ok_or_else(|| {
            Ec2Error::new(
                "InvalidSubnetID.NotFound",
                format!("The subnet ID '{subnet_id}' does not exist"),
            )
        })?;
        let group_ids = if group_ids.is_empty() {
            vec![scope
                .default_security_group(&subnet.vpc_id)
                .ok_or_else(|| {
                    Ec2Error::new("InvalidGroup.NotFound", "Default security group is missing")
                })?
                .id
                .clone()]
        } else {
            group_ids
        };
        for id in &group_ids {
            let group = scope.security_groups.get(id).ok_or_else(|| {
                Ec2Error::new(
                    "InvalidGroup.NotFound",
                    format!("The security group '{id}' does not exist"),
                )
            })?;
            if group.vpc_id != subnet.vpc_id || group.owner != account {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Security group is not in the subnet VPC",
                ));
            }
        }
        if group_ids.len()
            != group_ids
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
        {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "Duplicate security group",
            ));
        }
        let base = u32::from(subnet.cidr.network());
        let size = 1_u32 << (32 - subnet.cidr.prefix_len());
        let is_usable = |ip: Ipv4Addr| {
            let offset = u32::from(ip).wrapping_sub(base);
            offset >= 4 && offset < size - 1
        };
        let is_free = |ip: Ipv4Addr| {
            !scope
                .occupied_private_ips(subnet_id)
                .any(|occupied| occupied == ip)
        };
        let private_ip = match requested_ip {
            Some(ip) if !is_usable(ip) => {
                return Err(Ec2Error::new(
                    "InvalidIPAddress.InUse",
                    "Private IP is reserved or outside subnet",
                ))
            }
            Some(ip) if !is_free(ip) => {
                return Err(Ec2Error::new(
                    "InvalidIPAddress.InUse",
                    "Private IP is already in use",
                ))
            }
            Some(ip) => ip,
            None => first_available_private_ip(subnet.cidr, scope.occupied_private_ips(subnet_id))
                .ok_or_else(|| {
                    Ec2Error::new(
                        "InsufficientFreeAddressesInSubnet",
                        "No private IP addresses available",
                    )
                })?,
        };
        let id = input.resource_id("eni");
        let eni = NetworkInterface {
            id: id.clone(),
            subnet_id: subnet_id.into(),
            vpc_id: subnet.vpc_id.clone(),
            zone: subnet.zone.clone(),
            private_ip,
            description: description.into(),
            owner: account.into(),
            group_ids,
            source_dest_check: default_source_dest_check(),
            auto_ipv4: None,
        };
        let mut changes = vec![Change::put("eni", &id, &eni)?];
        if let Some(token) = token_key.as_ref() {
            changes.push(Change::put(
                "eni-token-v2",
                &Self::token_record_id(token)?,
                &IdempotentEni {
                    owner: account.into(),
                    params: params.clone(),
                    eni_id: id.clone(),
                },
            )?);
        }
        self.persist(&key, &changes)?;
        let scope = state.get_mut(&key).ok_or_else(Self::sharing_unavailable)?;
        scope.network_interfaces.insert(id.clone(), eni.clone());
        if let Some(token) = token_key {
            scope.eni_tokens.insert(
                token,
                IdempotentEni {
                    owner: account.into(),
                    params,
                    eni_id: id,
                },
            );
        }
        Ok(format!(
            "<networkInterface>{}</networkInterface>",
            eni_xml(&eni, scope, None)
        ))
    }

    fn delete_network_interface(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&["Action", "Version", "DryRun", "NetworkInterfaceId"])?;
        input.dry_run()?;
        let id = input.required("NetworkInterfaceId")?;
        let mut state = self.scopes.lock().unwrap();
        let scope = state.get_mut(&key).ok_or_else(|| {
            Ec2Error::new(
                "InvalidNetworkInterfaceID.NotFound",
                format!("The network interface '{id}' does not exist"),
            )
        })?;
        if !scope.network_interfaces.contains_key(id) {
            return Err(Ec2Error::new(
                "InvalidNetworkInterfaceID.NotFound",
                format!("The network interface '{id}' does not exist"),
            ));
        }
        if scope
            .vpc_endpoints
            .values()
            .any(|endpoint| endpoint.network_interface_ids.iter().any(|eni| eni == id))
            || scope.task_networks.contains_key(id)
            || scope.instances.values().any(|instance| {
                instance.eni_id == id && instance.state != InstanceState::Terminated
            })
        {
            return Err(Ec2Error::new(
                "DependencyViolation",
                "The network interface is attached to an instance",
            ));
        }
        if scope.route_tables.values().any(|table| {
            table.routes.values().any(
                |target| matches!(target, RouteTarget::NetworkInterface(eni_id) if eni_id == id),
            )
        }) {
            return Err(Ec2Error::new(
                "DependencyViolation",
                "The network interface is a route target",
            ));
        }
        let mut changes = vec![Change::delete("eni", id)];
        changes.extend(
            scope
                .eni_tokens
                .iter()
                .filter(|(_, record)| record.eni_id == id)
                .map(|(token, _)| {
                    Self::delete_token_records("eni-token-v2", "eni-token", &key.0, token)
                })
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .flatten(),
        );
        self.persist_interface_removal(&mut state, &key, id, &changes)?;
        let scope = state.get_mut(&key).ok_or_else(Self::sharing_unavailable)?;
        scope.network_interfaces.remove(id);
        scope.eni_tokens.retain(|_, record| record.eni_id != id);
        Ok("<return>true</return>".into())
    }
}

impl Ec2Handler {
    fn create_route_table(
        &self,
        key: (String, String),
        account: &str,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&["Action", "Version", "DryRun", "VpcId", "ClientToken"])?;
        input.dry_run()?;
        let vpc_id = input.required("VpcId")?;
        let token = input.one("ClientToken")?;
        if token.is_some_and(|value| value.is_empty() || value.len() > 64 || !value.is_ascii()) {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "ClientToken must be 1-64 ASCII characters",
            ));
        }
        let mut state = self.scopes.lock().unwrap();
        let scope = state.get_mut(&key).ok_or_else(|| {
            Ec2Error::new(
                "InvalidVpcID.NotFound",
                format!("The vpc ID '{vpc_id}' does not exist"),
            )
        })?;
        if let Some(token) = token {
            if let Some((previous_vpc, table_id)) = scope.route_table_tokens.get(token) {
                if previous_vpc != vpc_id {
                    return Err(Ec2Error::new(
                        "IdempotentParameterMismatch",
                        "ClientToken was already used with a different VpcId",
                    ));
                }
                if let Some(table) = scope.route_tables.get(table_id) {
                    return Ok(format!(
                        "<routeTable>{}</routeTable><clientToken>{}</clientToken>",
                        route_table_xml(scope, table),
                        escape(token)
                    ));
                }
            }
        }
        let vpc = scope.vpcs.get(vpc_id).ok_or_else(|| {
            Ec2Error::new(
                "InvalidVpcID.NotFound",
                format!("The vpc ID '{vpc_id}' does not exist"),
            )
        })?;
        let table = RouteTable {
            id: input.resource_id("rtb"),
            vpc_id: vpc_id.into(),
            owner: account.into(),
            main: false,
            routes: BTreeMap::from([(vpc.cidr, RouteTarget::Local)]),
            endpoint_routes: BTreeMap::new(),
            associations: BTreeMap::new(),
        };
        let xml = route_table_xml(scope, &table);
        let mut changes = vec![Change::put("route-table", &table.id, &table)?];
        if let Some(token) = token {
            changes.push(Change::put(
                "route-token",
                token,
                &(vpc_id.to_owned(), table.id.clone()),
            )?);
        }
        self.persist(&key, &changes)?;
        if let Some(token) = token {
            scope
                .route_table_tokens
                .insert(token.into(), (vpc_id.into(), table.id.clone()));
        }
        scope.route_tables.insert(table.id.clone(), table);
        let token_xml = token
            .map(|value| format!("<clientToken>{}</clientToken>", escape(value)))
            .unwrap_or_default();
        Ok(format!("<routeTable>{xml}</routeTable>{token_xml}"))
    }

    fn describe_route_tables(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow_describe(
            "RouteTableId",
            &[
                "route-table-id",
                "vpc-id",
                "association.main",
                "association.subnet-id",
                "association.route-table-association-id",
                "route.destination-cidr-block",
                "route.network-interface-id",
                "route.gateway-id",
                "route.nat-gateway-id",
            ],
        )?;
        let ids = input.indexed("RouteTableId")?;
        let filters = input.filters()?;
        let state = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let visible = self.visible_vpcs_by_owner(&key.0, &key.1, &state)?;
        let mut available = BTreeMap::new();
        for (network_key, vpcs) in visible {
            if let Some(scope) = state.get(&network_key) {
                available.extend(
                    scope
                        .route_tables
                        .iter()
                        .filter(|(_, table)| network_key.0 == key.0 || vpcs.contains(&table.vpc_id))
                        .map(|(id, table)| (id.clone(), (table, scope))),
                );
            }
        }
        let tables = if ids.is_empty() {
            available.values().copied().collect::<Vec<_>>()
        } else {
            ids.iter()
                .map(|id| {
                    available.get(id).copied().ok_or_else(|| {
                        Ec2Error::new(
                            "InvalidRouteTableID.NotFound",
                            format!("The route table ID '{id}' does not exist"),
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        let body = tables
            .into_iter()
            .filter(|(table, _)| {
                filters.iter().all(|(name, vals)| match name.as_str() {
                    "route-table-id" => vals.contains(&table.id),
                    "vpc-id" => vals.contains(&table.vpc_id),
                    "association.main" => vals.contains(&table.main.to_string()),
                    "association.subnet-id" => table
                        .associations
                        .values()
                        .flatten()
                        .any(|id| vals.contains(id)),
                    "association.route-table-association-id" => {
                        table.associations.keys().any(|id| vals.contains(id))
                    }
                    "route.destination-cidr-block" => table
                        .routes
                        .keys()
                        .any(|cidr| vals.contains(&cidr.to_string())),
                    "route.network-interface-id" => table.routes.values().any(|target| matches!(target, RouteTarget::NetworkInterface(id) if vals.contains(id))),
                    "route.gateway-id" => table.routes.values().any(|target| match target {
                        RouteTarget::InternetGateway(id) => vals.contains(id),
                        RouteTarget::Local => vals.iter().any(|id| id == "local"),
                        RouteTarget::NetworkInterface(_)
                        | RouteTarget::NatGateway(_) => false,
                    }),
                    "route.nat-gateway-id" => table.routes.values().any(|target| matches!(target, RouteTarget::NatGateway(id) if vals.contains(id))),
                    _ => false,
                })
            })
            .map(|(table, scope)| format!("<item>{}</item>", route_table_xml(scope, table)))
            .collect::<String>();
        Ok(format!("<routeTableSet>{body}</routeTableSet>"))
    }

    fn delete_route_table(&self, key: (String, String), input: &Input) -> Result<String, Ec2Error> {
        input.allow(&["Action", "Version", "DryRun", "RouteTableId"])?;
        input.dry_run()?;
        let id = input.required("RouteTableId")?;
        let mut state = self.scopes.lock().unwrap();
        let scope = state.get_mut(&key).ok_or_else(|| {
            Ec2Error::new(
                "InvalidRouteTableID.NotFound",
                format!("The route table ID '{id}' does not exist"),
            )
        })?;
        let table = scope.route_tables.get(id).ok_or_else(|| {
            Ec2Error::new(
                "InvalidRouteTableID.NotFound",
                format!("The route table ID '{id}' does not exist"),
            )
        })?;
        if table.main || !table.associations.is_empty() || !table.endpoint_routes.is_empty() {
            return Err(Ec2Error::new(
                "DependencyViolation",
                "The route table has associations or is the main route table",
            ));
        }
        let mut changes = vec![Change::delete("route-table", id)];
        changes.extend(
            scope
                .route_table_tokens
                .iter()
                .filter(|(_, (_, table_id))| table_id == id)
                .map(|(token, _)| Change::delete("route-token", token)),
        );
        self.persist(&key, &changes)?;
        scope.route_tables.remove(id);
        scope
            .route_table_tokens
            .retain(|_, (_, table_id)| table_id != id);
        Ok("<return>true</return>".into())
    }

    fn write_route(
        &self,
        key: (String, String),
        input: &Input,
        write: RouteWrite,
    ) -> Result<String, Ec2Error> {
        input.allow(&[
            "Action",
            "Version",
            "DryRun",
            "RouteTableId",
            "DestinationCidrBlock",
            "NetworkInterfaceId",
            "GatewayId",
            "NatGatewayId",
            "LocalTarget",
        ])?;
        input.dry_run()?;
        let id = input.required("RouteTableId")?;
        let destination = parse_any_ipv4_cidr(
            input.required("DestinationCidrBlock")?,
            "DestinationCidrBlock",
        )?;
        let reset_local = match (&write, input.one("LocalTarget")?) {
            (_, None) | (RouteWrite::Replace, Some("false")) => false,
            (RouteWrite::Replace, Some("true")) => true,
            (RouteWrite::Create, Some(_)) => return Err(Ec2Error::unsupported("LocalTarget")),
            (RouteWrite::Replace, Some(_)) => {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "LocalTarget must be true or false",
                ));
            }
        };
        let targets = [
            input.one("NetworkInterfaceId")?,
            input.one("GatewayId")?,
            input.one("NatGatewayId")?,
        ];
        if targets.iter().filter(|target| target.is_some()).count() + usize::from(reset_local) != 1
        {
            return Err(Ec2Error::new(
                "InvalidParameterCombination",
                "Exactly one route target is required",
            ));
        }
        let mut state = self.scopes.lock().unwrap();
        let scope = state.get_mut(&key).ok_or_else(|| {
            Ec2Error::new(
                "InvalidRouteTableID.NotFound",
                format!("The route table ID '{id}' does not exist"),
            )
        })?;
        let table = scope.route_tables.get(id).ok_or_else(|| {
            Ec2Error::new(
                "InvalidRouteTableID.NotFound",
                format!("The route table ID '{id}' does not exist"),
            )
        })?;
        let is_local = scope.local_route_cidr(table) == Some(destination);
        let target = if reset_local {
            if !is_local {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "LocalTarget can only restore the VPC's local route",
                ));
            }
            RouteTarget::Local
        } else if let Some(eni_id) = targets[0] {
            let eni = scope.network_interfaces.get(eni_id).ok_or_else(|| {
                Ec2Error::new(
                    "InvalidNetworkInterfaceID.NotFound",
                    format!("The network interface '{eni_id}' does not exist"),
                )
            })?;
            if eni.vpc_id != table.vpc_id {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Route target must be in the route table VPC",
                ));
            }
            RouteTarget::NetworkInterface(eni_id.into())
        } else if let Some(gateway_id) = targets[1] {
            if is_local && matches!(write, RouteWrite::Replace) {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "An internet gateway cannot be the target of the VPC's local route",
                ));
            }
            let gateway = scope.internet_gateways.get(gateway_id).ok_or_else(|| {
                Ec2Error::new(
                    "InvalidInternetGatewayID.NotFound",
                    format!("The internet gateway ID '{gateway_id}' does not exist"),
                )
            })?;
            if gateway.vpc_id.as_deref() != Some(&table.vpc_id) {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Internet gateway must be attached to the route table VPC",
                ));
            }
            RouteTarget::InternetGateway(gateway_id.into())
        } else {
            let nat_id = targets[2].unwrap();
            let nat = scope.nat_gateways.get(nat_id).ok_or_else(|| {
                Ec2Error::new(
                    "NatGatewayNotFound",
                    format!("The NAT gateway ID '{nat_id}' does not exist"),
                )
            })?;
            if nat.vpc_id != table.vpc_id {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "NAT gateway must be in the route table VPC",
                ));
            }
            RouteTarget::NatGateway(nat_id.into())
        };
        match (write, table.routes.get(&destination)) {
            (RouteWrite::Create, Some(_)) => return Err(Ec2Error::new(
                "RouteAlreadyExists",
                "The route already exists",
            )),
            (RouteWrite::Replace, None) => return Err(Ec2Error::new(
                "InvalidParameterValue",
                format!("There is no route defined for '{destination}' in the route table. Use CreateRoute instead."),
            )),
            (RouteWrite::Create, None) | (RouteWrite::Replace, Some(_)) => {}
        }
        let mut table = table.clone();
        table.routes.insert(destination, target);
        self.persist(&key, &[Change::put("route-table", id, &table)?])?;
        scope.route_tables.insert(id.into(), table);
        Ok("<return>true</return>".into())
    }

    fn delete_route(&self, key: (String, String), input: &Input) -> Result<String, Ec2Error> {
        input.allow(&[
            "Action",
            "Version",
            "DryRun",
            "RouteTableId",
            "DestinationCidrBlock",
        ])?;
        input.dry_run()?;
        let id = input.required("RouteTableId")?;
        let destination = parse_any_ipv4_cidr(
            input.required("DestinationCidrBlock")?,
            "DestinationCidrBlock",
        )?;
        let mut state = self.scopes.lock().unwrap();
        let scope = state.get_mut(&key).ok_or_else(|| {
            Ec2Error::new(
                "InvalidRouteTableID.NotFound",
                format!("The route table ID '{id}' does not exist"),
            )
        })?;
        let mut table = scope.route_tables.get(id).cloned().ok_or_else(|| {
            Ec2Error::new(
                "InvalidRouteTableID.NotFound",
                format!("The route table ID '{id}' does not exist"),
            )
        })?;
        match table.routes.get(&destination) {
            None => {
                return Err(Ec2Error::new(
                    "InvalidRoute.NotFound",
                    "The route does not exist",
                ))
            }
            Some(target)
                if matches!(target, RouteTarget::Local)
                    || scope.local_route_cidr(&table) == Some(destination) =>
            {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "The local route cannot be deleted",
                ))
            }
            Some(_) => {}
        }
        table.routes.remove(&destination);
        self.persist(&key, &[Change::put("route-table", id, &table)?])?;
        scope.route_tables.insert(id.into(), table);
        Ok("<return>true</return>".into())
    }

    fn associate_route_table(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&["Action", "Version", "DryRun", "RouteTableId", "SubnetId"])?;
        input.dry_run()?;
        let id = input.required("RouteTableId")?;
        let subnet_id = input.required("SubnetId")?;
        let mut state = self.scopes.lock().unwrap();
        let scope = state.get_mut(&key).ok_or_else(|| {
            Ec2Error::new(
                "InvalidSubnetID.NotFound",
                format!("The subnet ID '{subnet_id}' does not exist"),
            )
        })?;
        let subnet = scope.subnets.get(subnet_id).ok_or_else(|| {
            Ec2Error::new(
                "InvalidSubnetID.NotFound",
                format!("The subnet ID '{subnet_id}' does not exist"),
            )
        })?;
        let table = scope.route_tables.get(id).ok_or_else(|| {
            Ec2Error::new(
                "InvalidRouteTableID.NotFound",
                format!("The route table ID '{id}' does not exist"),
            )
        })?;
        if subnet.vpc_id != table.vpc_id {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "Subnet and route table must be in the same VPC",
            ));
        }
        if scope.route_tables.values().any(|t| {
            t.associations
                .values()
                .any(|s| s.as_deref() == Some(subnet_id))
        }) {
            return Err(Ec2Error::new(
                "Resource.AlreadyAssociated",
                "The subnet already has an explicit route table association",
            ));
        }
        let association_id = resource_id("rtbassoc");
        let mut table = table.clone();
        table
            .associations
            .insert(association_id.clone(), Some(subnet_id.into()));
        self.persist(&key, &[Change::put("route-table", id, &table)?])?;
        scope.route_tables.insert(id.into(), table);
        Ok(format!("<associationId>{association_id}</associationId><associationState><state>associated</state></associationState>"))
    }

    fn replace_route_table_association(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&[
            "Action",
            "Version",
            "DryRun",
            "AssociationId",
            "RouteTableId",
        ])?;
        input.dry_run()?;
        let association_id = input.required("AssociationId")?;
        let table_id = input.required("RouteTableId")?;
        let mut state = self.scopes.lock().unwrap();
        let scope = state
            .get_mut(&key)
            .ok_or_else(|| route_table_association_not_found(association_id))?;
        let (previous, subnet) = scope
            .route_table_association(association_id)
            .ok_or_else(|| route_table_association_not_found(association_id))?;
        let target = scope.route_tables.get(table_id).ok_or_else(|| {
            Ec2Error::new(
                "InvalidRouteTableID.NotFound",
                format!("The route table ID '{table_id}' does not exist"),
            )
        })?;
        if previous.vpc_id != target.vpc_id {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "The association and replacement route table must be in the same VPC",
            ));
        }

        let association = resource_id("rtbassoc");
        let mut target = target.clone();
        let mut previous = (previous.id != target.id).then(|| previous.clone());
        let displaced = previous.as_mut().unwrap_or(&mut target);
        displaced.associations.remove(association_id);
        if subnet.is_none() {
            displaced.main = false;
            target.main = true;
        }
        target
            .associations
            .insert(association.clone(), subnet.clone());
        let changes = previous
            .iter()
            .chain(std::iter::once(&target))
            .map(|table| Change::put("route-table", &table.id, table))
            .collect::<Result<Vec<_>, _>>()?;
        self.persist(&key, &changes)?;
        for table in previous.into_iter().chain(std::iter::once(target)) {
            scope.route_tables.insert(table.id.clone(), table);
        }
        Ok(format!("<newAssociationId>{association}</newAssociationId><associationState><state>associated</state></associationState>"))
    }

    fn disassociate_route_table(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&["Action", "Version", "DryRun", "AssociationId"])?;
        input.dry_run()?;
        let id = input.required("AssociationId")?;
        let mut state = self.scopes.lock().unwrap();
        let scope = state
            .get_mut(&key)
            .ok_or_else(|| route_table_association_not_found(id))?;
        let (table, subnet) = scope
            .route_table_association(id)
            .ok_or_else(|| route_table_association_not_found(id))?;
        if subnet.is_none() {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "The main route table association cannot be disassociated",
            ));
        }
        let mut table = table.clone();
        table.associations.remove(id);
        self.persist(&key, &[Change::put("route-table", &table.id, &table)?])?;
        scope.route_tables.insert(table.id.clone(), table);
        Ok("<return>true</return>".into())
    }
}

fn route_table_association_not_found(id: &str) -> Ec2Error {
    Ec2Error::new(
        "InvalidAssociationID.NotFound",
        format!("The association ID '{id}' does not exist"),
    )
}

fn route_table_xml(scope: &ScopeState, table: &RouteTable) -> String {
    let local_cidr = scope.local_route_cidr(table);
    let routes = table.routes.iter().map(|(cidr, target)| {
        let (tag, id) = match target {
            RouteTarget::Local => ("gatewayId", "local"),
            RouteTarget::NetworkInterface(id) => ("networkInterfaceId", id.as_str()),
            RouteTarget::InternetGateway(id) => ("gatewayId", id.as_str()),
            RouteTarget::NatGateway(id) => ("natGatewayId", id.as_str()),
        };
        let state = if scope.route_target_available(&table.vpc_id, target) {
            "active"
        } else {
            "blackhole"
        };
        let origin = if matches!(target, RouteTarget::Local) || Some(*cidr) == local_cidr {
            "CreateRouteTable"
        } else {
            "CreateRoute"
        };
        format!("<item><destinationCidrBlock>{cidr}</destinationCidrBlock><{tag}>{}</{tag}><state>{state}</state><origin>{origin}</origin></item>", escape(id))
    }).collect::<String>();
    let endpoint_routes = table.endpoint_routes.iter().map(|(service, endpoint_id)| {
        let prefix = match service.as_str() { "s3" => "pl-00000001", "dynamodb" => "pl-00000002", _ => unreachable!("validated gateway service") };
        format!("<item><destinationPrefixListId>{prefix}</destinationPrefixListId><vpcEndpointId>{}</vpcEndpointId><state>active</state><origin>CreateRoute</origin></item>", escape(endpoint_id))
    }).collect::<String>();
    let associations = table.associations.iter().map(|(id, subnet)| {
        let subnet_xml = subnet.as_ref().map(|id| format!("<subnetId>{}</subnetId>", escape(id))).unwrap_or_default();
        format!("<item><routeTableAssociationId>{}</routeTableAssociationId><routeTableId>{}</routeTableId>{subnet_xml}<main>{}</main><associationState><state>associated</state></associationState></item>", escape(id), escape(&table.id), subnet.is_none())
    }).collect::<String>();
    format!("<routeTableId>{}</routeTableId><vpcId>{}</vpcId><ownerId>{}</ownerId><routeSet>{routes}{endpoint_routes}</routeSet><associationSet>{associations}</associationSet><propagatingVgwSet/><tagSet/>", escape(&table.id), escape(&table.vpc_id), escape(&table.owner))
}
enum PreparedInstance {
    Replay(String),
    Launch(InstanceSpec),
}
impl Ec2Handler {
    fn prepare_instance(
        &self,
        req: &ServiceRequest,
        input: &Input,
        profile: Option<&Ec2InstanceProfile>,
    ) -> Result<PreparedInstance, Ec2Error> {
        let tags = input.instance_tags()?;
        let profile = profile.map(InstanceProfileBinding::from);
        input.dry_run()?;
        let image = input.required("ImageId")?;
        let kind = input.required("InstanceType")?;
        let image = local_image(image).ok_or_else(|| {
            Ec2Error::new(
                "UnsupportedOperation",
                format!("AMI '{image}' is not available locally"),
            )
        })?;
        let instance_type = instance_types::catalog().get(kind).ok_or_else(|| {
            Ec2Error::new(
                "InvalidInstanceType",
                format!("The instance type '{kind}' is unavailable"),
            )
        })?;
        if input.required("MinCount")? != "1" || input.required("MaxCount")? != "1" {
            return Err(Ec2Error::new(
                "UnsupportedOperation",
                "Only one instance per request is supported",
            ));
        }
        let subnet_id = input.required("SubnetId")?;
        let token = input.one("ClientToken")?;
        if token.is_some_and(|s| s.is_empty() || s.len() > 64 || !s.is_ascii()) {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "ClientToken must be 1-64 ASCII characters",
            ));
        }
        let group_ids = input.indexed("SecurityGroupId")?;
        if !input.indexed("SecurityGroup")?.is_empty() {
            return Err(Ec2Error::unsupported("SecurityGroup"));
        }
        let user_data = instance_user_data::decode(input)?;
        let mut params = input.eni_idempotency_params();
        root_volume::fingerprint(input, image, &mut params);
        if user_data.is_none() {
            params.remove(instance_user_data::PARAMETER);
        }
        if self.runtime.is_none() {
            return Err(Ec2Error::new(
                "UnsupportedOperation",
                "Instance runtime is not configured",
            ));
        }
        let spec = {
            let mut state = self.scopes.lock().unwrap();
            let subnet_key = self
                .subnet_network_key(
                    &state,
                    &req.account_id,
                    &req.region,
                    subnet_id,
                    NetworkAdmission::ExistingResource,
                )
                .ok_or_else(|| {
                    Ec2Error::new("InvalidSubnetID.NotFound", "The subnet is unavailable")
                })?;
            let zone = state
                .get(&subnet_key)
                .and_then(|scope| scope.subnets.get(subnet_id))
                .map(|subnet| subnet.zone.clone())
                .ok_or_else(Self::sharing_unavailable)?;
            if input
                .one(INSTANCE_PLACEMENT_ZONE)?
                .is_some_and(|requested| !requested.is_empty() && requested != zone)
            {
                return Err(Ec2Error::new(
                    "InvalidParameterCombination",
                    "The requested Availability Zone does not match the subnet",
                ));
            }
            params.remove(INSTANCE_PLACEMENT_ZONE);
            let key = if let Some(raw) = token {
                let identity = TokenIdentity {
                    account: req.account_id.clone(),
                    scope: TokenScope::Instance(zone.clone()),
                    raw: raw.into(),
                };
                self.resource_index
                    .lock()
                    .map_err(|_| Self::sharing_unavailable())?
                    .token_owner(&req.region, &identity)
                    .map(|owner| (owner.into(), req.region.clone()))
                    .unwrap_or(subnet_key)
            } else {
                subnet_key
            };
            let scope = state.get(&key).ok_or_else(|| {
                Ec2Error::new(
                    "InvalidSubnetID.NotFound",
                    format!("The subnet ID '{subnet_id}' does not exist"),
                )
            })?;
            let previous = token.and_then(|token| {
                scope
                    .instance_tokens
                    .get(&(req.account_id.clone(), zone.clone(), token.to_owned()))
            });
            let associate_public_ipv4 = input.associate_public_ipv4.unwrap_or_else(|| {
                previous.map_or_else(
                    || {
                        scope
                            .subnets
                            .get(subnet_id)
                            .is_some_and(|subnet| subnet.map_public_ip_on_launch)
                    },
                    |previous| previous.params.contains_key(public_ipv4::LAUNCH_OVERRIDE),
                )
            });
            if associate_public_ipv4 {
                params.insert(public_ipv4::LAUNCH_OVERRIDE.into(), true.to_string());
            }
            if let Some(previous) = previous {
                if previous.params != params {
                    return Err(Ec2Error::new(
                        "IdempotentParameterMismatch",
                        "ClientToken was already used with different parameters",
                    ));
                }
                if let Some(instance) = scope
                    .instances
                    .get(&previous.instance_id)
                    .filter(|instance| instance.owner == req.account_id)
                {
                    if instance.profile != profile {
                        return Err(Ec2Error::new(
                                "IdempotentParameterMismatch",
                                "ClientToken was already used with a different IAM instance profile binding",
                            ));
                    }
                    let address = elastic_ips::instance_address(&state, &req.region, instance);
                    return Ok(PreparedInstance::Replay(format!("<reservationId>{}</reservationId><ownerId>{}</ownerId><groupSet/><instancesSet><item>{}</item></instancesSet>", escape(&format!("r-{}", &instance.spec.instance_id[2..])), escape(&req.account_id), instance_xml(instance, scope, address))));
                }
            }
            if instance_type.capacity.architecture != image.architecture {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    format!("The architecture '{}' of the instance type does not match the architecture '{}' of the AMI",
                        instance_type.capacity.architecture.as_str(), image.architecture.as_str()),
                ));
            }
            if !self.subnet_shared(&key.0, &req.account_id, &req.region, subnet_id) {
                return Err(Ec2Error::new(
                    "InvalidSubnetID.NotFound",
                    "The subnet is unavailable",
                ));
            }
            let subnet = scope.subnets.get(subnet_id).ok_or_else(|| {
                Ec2Error::new(
                    "InvalidSubnetID.NotFound",
                    format!("The subnet ID '{subnet_id}' does not exist"),
                )
            })?;
            let ids = if group_ids.is_empty() {
                vec![scope
                    .default_security_group(&subnet.vpc_id)
                    .ok_or_else(|| {
                        Ec2Error::new("InvalidGroup.NotFound", "Default security group is missing")
                    })?
                    .id
                    .clone()]
            } else {
                group_ids
            };
            if ids.len() != ids.iter().collect::<std::collections::HashSet<_>>().len() {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Duplicate security group",
                ));
            }
            for id in &ids {
                let group = scope.security_groups.get(id).ok_or_else(|| {
                    Ec2Error::new(
                        "InvalidGroup.NotFound",
                        format!("The security group '{id}' does not exist"),
                    )
                })?;
                if group.vpc_id != subnet.vpc_id || group.owner != req.account_id {
                    return Err(Ec2Error::new(
                        "InvalidParameterValue",
                        "Security group is not in the subnet VPC",
                    ));
                }
            }
            let private_ip =
                first_available_private_ip(subnet.cidr, scope.occupied_private_ips(subnet_id))
                    .ok_or_else(|| {
                        Ec2Error::new(
                            "InsufficientFreeAddressesInSubnet",
                            "No private IP addresses available",
                        )
                    })?;
            let spec = InstanceSpec {
                instance_id: input.resource_id("i"),
                image_id: image.id.into(),
                instance_type: kind.into(),
                capacity: instance_type.capacity,
                metadata_options: input.metadata_options,
                vpc_id: subnet.vpc_id.clone(),
                subnet_id: subnet.id.clone(),
                private_ip,
                security_group_ids: ids.clone(),
                guest_port: image.port,
                user_data,
            };
            let eni = NetworkInterface {
                id: input.resource_id("eni"),
                subnet_id: subnet.id.clone(),
                vpc_id: subnet.vpc_id.clone(),
                zone: subnet.zone.clone(),
                private_ip,
                description: format!("Primary network interface for {}", spec.instance_id),
                owner: req.account_id.clone(),
                group_ids: ids,
                source_dest_check: default_source_dest_check(),
                auto_ipv4: associate_public_ipv4.then_some(public_ipv4::AutoIpv4::Requested),
            };
            let eni_id = eni.id.clone();
            let instance = Instance {
                owner: req.account_id.clone(),
                spec: spec.clone(),
                eni_id: eni_id.clone(),
                root_volume: input.root_volume,
                state: InstanceState::Pending,
                tags,
                profile,
                termination_requested: false,
                ecs_termination: None,
                resume_on_restart: false,
                endpoint: None,
            };
            let mut changes = vec![
                Change::put("instance", &spec.instance_id, &instance)?,
                Change::put("eni", &eni.id, &eni)?,
            ];
            if let Some(token) = token {
                changes.push(Change::put(
                    "instance-token-v3",
                    &serde_json::to_string(&(
                        req.account_id.clone(),
                        zone.clone(),
                        token.to_owned(),
                    ))
                    .map_err(|_| Self::sharing_unavailable())?,
                    &IdempotentInstance {
                        namespace: InstanceTokenNamespace::Zonal,
                        owner: req.account_id.clone(),
                        params: params.clone(),
                        instance_id: spec.instance_id.clone(),
                    },
                )?);
            }
            self.persist(&key, &changes)?;
            let scope = state.get_mut(&key).ok_or_else(Self::sharing_unavailable)?;
            scope.network_interfaces.insert(eni_id, eni);
            scope.instances.insert(spec.instance_id.clone(), instance);
            if let Some(token) = token {
                scope.instance_tokens.insert(
                    (req.account_id.clone(), zone.clone(), token.into()),
                    IdempotentInstance {
                        namespace: InstanceTokenNamespace::Zonal,
                        owner: req.account_id.clone(),
                        params,
                        instance_id: spec.instance_id.clone(),
                    },
                );
            }
            spec
        };
        Ok(PreparedInstance::Launch(spec))
    }

    async fn run_instances(
        &self,
        req: &ServiceRequest,
        input: &Input,
        profile: Option<Ec2InstanceProfile>,
    ) -> Result<String, Ec2Error> {
        let handler = self.clone();
        let req = req.clone();
        let input = input.clone();
        tokio::spawn(async move {
            let _permit = handler
                .instance_operations
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| {
                    Ec2Error::new("InternalError", "EC2 instance operations unavailable")
                })?;
            handler.run_instances_owned(&req, &input, profile).await
        })
        .await
        .map_err(|_| Ec2Error::new("InternalError", "EC2 instance launch worker unavailable"))?
    }

    async fn run_instances_owned(
        &self,
        req: &ServiceRequest,
        input: &Input,
        profile: Option<Ec2InstanceProfile>,
    ) -> Result<String, Ec2Error> {
        let handler = self.clone();
        let operation_request = req.clone();
        let operation_input = input.clone();
        let operation_profile = profile.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            handler.prepare_instance(
                &operation_request,
                &operation_input,
                operation_profile.as_ref(),
            )
        })
        .await
        .map_err(|_| {
            Ec2Error::new(
                "InternalError",
                "EC2 instance preparation worker unavailable",
            )
        })??;
        let spec = match prepared {
            PreparedInstance::Replay(xml) => return Ok(xml),
            PreparedInstance::Launch(spec) => spec,
        };
        let runtime = self.runtime.clone().ok_or_else(|| {
            Ec2Error::new("UnsupportedOperation", "Instance runtime is not configured")
        })?;
        let (key, zone) = {
            let state = self
                .scopes
                .lock()
                .map_err(|_| Self::sharing_unavailable())?;
            let key = self
                .owned_resource_key(
                    &state,
                    &req.account_id,
                    &req.region,
                    ResourceKind::Instance,
                    &spec.instance_id,
                )
                .ok_or_else(Self::sharing_unavailable)?;
            let zone = state
                .get(&key)
                .and_then(|scope| scope.subnets.get(&spec.subnet_id))
                .map(|subnet| subnet.zone.clone())
                .ok_or_else(Self::sharing_unavailable)?;
            (key, zone)
        };
        if let Err(error) = start_instance_guest(
            runtime.as_ref(),
            &spec,
            InstanceLaunchIdentity {
                account_id: &req.account_id,
                region: &req.region,
                availability_zone: &zone,
                profile: profile.as_ref(),
            },
        )
        .await
        {
            self.cleanup_failed_start(&key, &spec, runtime.as_ref())
                .await;
            return Err(error);
        }
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(_) => {
                self.cleanup_failed_start(&key, &spec, runtime.as_ref())
                    .await;
                return Err(Ec2Error::new(
                    "InternalError",
                    "Could not bind instance proxy",
                ));
            }
        };
        let endpoint = listener
            .local_addr()
            .expect("bound TCP listener has an address");
        if let Err(error) = self
            .commit_control_state(
                &key,
                &spec.instance_id,
                InstanceState::Pending,
                InstanceState::Running,
                Some(endpoint),
            )
            .await
        {
            self.cleanup_failed_start(&key, &spec, runtime.as_ref())
                .await;
            return Err(error);
        }
        let xml = {
            let state = self
                .scopes
                .lock()
                .map_err(|_| Self::sharing_unavailable())?;
            let scope = state.get(&key).ok_or_else(Self::sharing_unavailable)?;
            let instance = scope
                .instances
                .get(&spec.instance_id)
                .ok_or_else(Self::sharing_unavailable)?;
            let address = elastic_ips::instance_address(&state, &req.region, instance);
            format!("<reservationId>{}</reservationId><ownerId>{}</ownerId><groupSet/><instancesSet><item>{}</item></instancesSet>", escape(&format!("r-{}", &spec.instance_id[2..])), escape(&req.account_id), instance_xml(instance, scope, address))
        };
        let handler = self.clone();
        let proxy_runtime = runtime.clone();
        let proxy_spec = spec.clone();
        tokio::spawn(async move {
            serve_instance_proxy(listener, handler, key, proxy_spec, proxy_runtime).await;
        });
        runtime.instance_started(&spec).await;
        Ok(xml)
    }

    fn modify_subnet_attribute(
        &self,
        key: (String, String),
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow(&[
            "Action",
            "Version",
            "SubnetId",
            "MapPublicIpOnLaunch.Value",
            "DryRun",
        ])?;
        let id = input.required("SubnetId")?;
        let enabled = input
            .required("MapPublicIpOnLaunch.Value")?
            .parse::<bool>()
            .map_err(|_| {
                Ec2Error::new(
                    "InvalidParameterValue",
                    "MapPublicIpOnLaunch must be true or false",
                )
            })?;
        let mut states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let subnet = states
            .get_mut(&key)
            .and_then(|scope| scope.subnets.get_mut(id))
            .ok_or_else(|| {
                Ec2Error::new("InvalidSubnetID.NotFound", "The subnet does not exist")
            })?;
        input.dry_run()?;
        if subnet.map_public_ip_on_launch != enabled {
            let mut proposed = subnet.clone();
            proposed.map_public_ip_on_launch = enabled;
            self.persist(&key, &[Change::put("subnet", id, &proposed)?])?;
            *subnet = proposed;
        }
        Ok("<return>true</return>".into())
    }

    async fn describe_instances(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.allow_describe_with_members(
            "InstanceId",
            &[
                "instance-id",
                "image-id",
                "instance-state-name",
                "private-ip-address",
                "subnet-id",
                "vpc-id",
                "tag-key",
            ],
            &["MaxResults", "NextToken"],
        )?;
        let ids = input.indexed("InstanceId")?;
        let filters = input.filters()?;
        let page = QueryPage::parse(req, input, !ids.is_empty(), QueryPageResource::Instances)?;
        if let Some(runtime) = &self.runtime {
            let running = {
                let state = self
                    .scopes
                    .lock()
                    .map_err(|_| Self::sharing_unavailable())?;
                self.described_resource_locations(req, &state, ResourceKind::Instance)
                    .into_iter()
                    .filter_map(|(id, key)| {
                        let instance = state.get(&key)?.instances.get(&id)?;
                        (instance.state == InstanceState::Running)
                            .then(|| instance.endpoint.map(|endpoint| (key, id, endpoint)))
                            .flatten()
                    })
                    .collect::<Vec<_>>()
            };
            for (key, id, endpoint) in running {
                if !runtime.instance_running(&id).await {
                    self.mark_terminated(&key, &id, Some(endpoint)).await?;
                }
            }
        }
        let state = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let selected = shared::selected_locations(
            self.described_resource_locations(req, &state, ResourceKind::Instance),
            &ids,
            "InvalidInstanceID.NotFound",
        )?;
        let mut body = String::new();
        let mut emitted = 0;
        let mut last = None;
        let mut next_token = String::new();
        for (id, key) in selected {
            if page.after.is_some_and(|after| id.as_str() <= after) {
                continue;
            }
            let Some(scope) = state.get(&key) else {
                continue;
            };
            let Some(instance) = scope.instances.get(&id) else {
                continue;
            };
            if filters.iter().all(|(name, values)| match name.as_str() {
                "instance-id" => values.contains(&instance.spec.instance_id),
                "image-id" => values.contains(&instance.spec.image_id),
                "instance-state-name" => values
                    .iter()
                    .any(|value| value == instance_state(instance.state)),
                "private-ip-address" => values.contains(&instance.spec.private_ip.to_string()),
                "subnet-id" => values.contains(&instance.spec.subnet_id),
                "vpc-id" => values.contains(&instance.spec.vpc_id),
                name => security_group_tags::tag_filter(&instance.tags, name, values),
            }) {
                if let Some(last) = last.filter(|_| emitted == page.limit) {
                    next_token = format!(
                        "<nextToken>{}{}</nextToken>",
                        escape(&page.prefix),
                        escape(last)
                    );
                    break;
                }
                let reservation = id.strip_prefix("i-").unwrap_or(&id);
                let address = elastic_ips::instance_address(&state, &req.region, instance);
                body.push_str(&format!("<item><reservationId>r-{}</reservationId><ownerId>{}</ownerId><groupSet/><instancesSet><item>{}</item></instancesSet></item>", escape(reservation), escape(&req.account_id), instance_xml(instance, scope, address)));
                emitted += 1;
                last = Some(instance.spec.instance_id.as_str());
            }
        }
        Ok(format!(
            "<reservationSet>{body}</reservationSet>{next_token}"
        ))
    }

    async fn terminate_instances(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        for key in input.fields.keys() {
            if ["Action", "Version", "DryRun"].contains(&key.as_str())
                || indexed_key(key, "InstanceId").is_some()
            {
                continue;
            }
            return Err(Ec2Error::unsupported(key));
        }
        input.dry_run()?;
        let ids = input.indexed("InstanceId")?;
        let Some(_) = ids.first() else {
            return Err(Ec2Error::new("MissingParameter", "InstanceId is required"));
        };
        let handler = self.clone();
        let account = req.account_id.clone();
        let region = req.region.clone();
        tokio::spawn(async move {
            handler
                .terminate_admitted_instances(account, region, ids)
                .await
        })
        .await
        .map_err(|_| {
            Ec2Error::new(
                "InternalError",
                "EC2 instance termination worker unavailable",
            )
        })?
    }

    async fn terminate_admitted_instances(
        &self,
        account: String,
        region: String,
        ids: Vec<String>,
    ) -> Result<String, Ec2Error> {
        let _permit =
            self.instance_operations.acquire().await.map_err(|_| {
                Ec2Error::new("InternalError", "EC2 instance operations unavailable")
            })?;
        let runtime = self.runtime.as_ref().ok_or_else(|| {
            Ec2Error::new("UnsupportedOperation", "Instance runtime is not configured")
        })?;
        let handler = self.clone();
        let operation_ids = ids.clone();
        let mut connected_boots = BTreeMap::new();
        for id in &ids {
            if let Some(boot) = runtime.connected_ecs_boot(&account, &region, id).await {
                connected_boots.insert(id.clone(), boot);
            }
        }
        let previous = tokio::task::spawn_blocking(move || {
            let mut state = handler
                .scopes
                .lock()
                .map_err(|_| Self::sharing_unavailable())?;
            let mut previous = Vec::new();
            let mut proposed = BTreeMap::<(String, String), Vec<Instance>>::new();
            for id in &operation_ids {
                let key = handler
                    .owned_resource_key(&state, &account, &region, ResourceKind::Instance, id)
                    .ok_or_else(|| {
                        Ec2Error::new(
                            "InvalidInstanceID.NotFound",
                            format!("The instance ID '{id}' does not exist"),
                        )
                    })?;
                let mut instance = state
                    .get(&key)
                    .and_then(|scope| scope.instances.get(id))
                    .cloned()
                    .ok_or_else(Self::sharing_unavailable)?;
                handler.recovery.require_complete(id)?;
                previous.push((key.clone(), instance.state));
                if instance.state != InstanceState::Terminated {
                    if instance.state == InstanceState::Running {
                        instance.ecs_termination =
                            connected_boots.get(id).map(|boot| EcsHostTermination {
                                boot_id: boot.clone(),
                                completed_at: None,
                            });
                    }
                    instance.state = InstanceState::ShuttingDown;
                    instance.endpoint = None;
                    instance.termination_requested = true;
                    instance.resume_on_restart = false;
                    proposed.entry(key).or_default().push(instance);
                }
            }
            let changes = proposed
                .iter()
                .map(|(key, instances)| {
                    let changes = instances
                        .iter()
                        .map(|instance| {
                            Change::put("instance", &instance.spec.instance_id, instance)
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok((key.clone(), changes))
                })
                .collect::<Result<Vec<_>, Ec2Error>>()?;
            handler.persist_scoped(
                changes
                    .iter()
                    .map(|(key, changes)| (key, changes.as_slice())),
            )?;
            for (key, instances) in proposed {
                let scope = state.get_mut(&key).ok_or_else(Self::sharing_unavailable)?;
                for instance in instances {
                    scope.revoke_instance_bridges(&instance.spec.instance_id);
                    scope
                        .instances
                        .insert(instance.spec.instance_id.clone(), instance);
                }
            }
            Ok::<_, Ec2Error>(previous)
        })
        .await
        .map_err(|_| {
            Ec2Error::new(
                "InternalError",
                "EC2 instance termination worker unavailable",
            )
        })??;
        let mut body = String::new();
        for (id, (key, old)) in ids.iter().zip(previous) {
            if old != InstanceState::Terminated {
                runtime
                    .stop_instance(id)
                    .await
                    .map_err(|_| Ec2Error::new("InternalError", "Could not stop instance"))?;
                self.mark_terminated(&key, id, None).await?;
            }
            body.push_str(&format!("<item><instanceId>{}</instanceId><currentState><code>48</code><name>terminated</name></currentState><previousState><code>{}</code><name>{}</name></previousState></item>", escape(id), instance_state_code(old), instance_state(old)));
        }
        Ok(format!("<instancesSet>{body}</instancesSet>"))
    }

    pub fn ecs_host_terminated_at(
        &self,
        account: &str,
        region: &str,
        id: &str,
        boot_id: &str,
    ) -> Option<std::time::SystemTime> {
        let state = self.scopes.lock().ok()?;
        let key = self.owned_resource_key(&state, account, region, ResourceKind::Instance, id)?;
        let instance = state.get(&key)?.instances.get(id)?;
        let termination = instance.ecs_termination.as_ref()?;
        if instance.state != InstanceState::Terminated || termination.boot_id != boot_id {
            return None;
        }
        termination.completed_at
    }

    async fn cleanup_failed_start(
        &self,
        key: &(String, String),
        spec: &InstanceSpec,
        runtime: &dyn InstanceRuntime,
    ) {
        let id = spec.instance_id.clone();
        let cleaned = runtime.stop_instance(&id).await.is_ok()
            && (!spec.has_root_volume() || runtime.delete_instance_storage(&id).await.is_ok());
        let handler = self.clone();
        let key = key.clone();
        let result = tokio::task::spawn_blocking(move || {
            let mut state = handler.scopes.lock().unwrap();
            if let Some(scope) = state.get_mut(&key) {
                if cleaned {
                    let mut changes = vec![Change::delete("instance", &id)];
                    changes.extend(
                        scope
                            .instance_tokens
                            .iter()
                            .filter(|(_, record)| record.instance_id == id)
                            .map(|(token, record)| Self::delete_instance_token(token, record))
                            .collect::<Result<Vec<_>, _>>()?,
                    );
                    if let Some(instance) = scope.instances.get(&id) {
                        changes.push(Change::delete("eni", &instance.eni_id));
                    }
                    handler.persist(&key, &changes)?;
                    if let Some(instance) = scope.instances.remove(&id) {
                        scope.network_interfaces.remove(&instance.eni_id);
                    }
                    scope
                        .instance_tokens
                        .retain(|_, record| record.instance_id != id);
                } else if let Some(instance) = scope.instances.get(&id) {
                    let mut instance = instance.clone();
                    instance.state = InstanceState::ShuttingDown;
                    instance.endpoint = None;
                    instance.termination_requested = true;
                    handler.persist(&key, &[Change::put("instance", &id, &instance)?])?;
                    scope.instances.insert(id, instance);
                }
            }
            Ok::<_, Ec2Error>(())
        })
        .await;
        if !matches!(result, Ok(Ok(()))) {
            tracing::warn!(
                service = "ec2",
                cause_code = "instance_cleanup_pending",
                "EC2 failed instance cleanup remains pending"
            );
        }
    }

    async fn mark_terminated(
        &self,
        key: &(String, String),
        id: &str,
        observed_endpoint: Option<SocketAddr>,
    ) -> Result<(), Ec2Error> {
        let runtime = self
            .runtime
            .as_deref()
            .ok_or_else(Self::sharing_unavailable)?;
        let _permit = if let Some(endpoint) = observed_endpoint {
            let permit = self
                .instance_operations
                .acquire()
                .await
                .map_err(|_| Self::sharing_unavailable())?;
            if runtime.instance_running(id).await
                || !self.record_exited_termination(key, id, endpoint).await?
            {
                return Ok(());
            }
            runtime
                .stop_instance(id)
                .await
                .map_err(|_| Ec2Error::new("InternalError", "Could not stop instance"))?;
            Some(permit)
        } else {
            None
        };
        let Some(has_volume) = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?
            .get(key)
            .and_then(|scope| scope.instances.get(id))
            .filter(|instance| instance.termination_pending())
            .map(|instance| instance.spec.has_root_volume())
        else {
            return Ok(());
        };
        if has_volume {
            runtime.delete_instance_storage(id).await.map_err(|_| {
                Ec2Error::new("InternalError", "Could not remove instance root volume")
            })?;
        }
        let handler = self.clone();
        let key = key.clone();
        let id = id.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut state = handler.scopes.lock().unwrap();
            if let Some(scope) = state.get(&key) {
                if let Some(instance) = scope.instances.get(&id) {
                    if instance.state == InstanceState::Terminated {
                        return Ok(());
                    }
                    let mut instance = instance.clone();
                    instance.state = InstanceState::Terminated;
                    instance.endpoint = None;
                    instance.termination_requested = false;
                    instance.resume_on_restart = false;
                    if let Some(termination) = &mut instance.ecs_termination {
                        termination.completed_at = Some(std::time::SystemTime::now());
                    }
                    handler.persist_interface_removal(
                        &mut state,
                        &key,
                        &instance.eni_id,
                        &[
                            Change::put("instance", &id, &instance)?,
                            Change::delete("eni", &instance.eni_id),
                        ],
                    )?;
                    let scope = state.get_mut(&key).ok_or_else(Self::sharing_unavailable)?;
                    scope.revoke_instance_bridges(&id);
                    scope.network_interfaces.remove(&instance.eni_id);
                    scope.instances.insert(id, instance);
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| Ec2Error::new("InternalError", "EC2 instance cleanup worker unavailable"))?
    }

    async fn record_exited_termination(
        &self,
        key: &(String, String),
        id: &str,
        endpoint: SocketAddr,
    ) -> Result<bool, Ec2Error> {
        let handler = self.clone();
        let key = key.clone();
        let id = id.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut state = handler
                .scopes
                .lock()
                .map_err(|_| Self::sharing_unavailable())?;
            let Some(scope) = state.get_mut(&key) else {
                return Ok(false);
            };
            let Some(instance) = scope.instances.get(&id).filter(|instance| {
                instance.state == InstanceState::Running && instance.endpoint == Some(endpoint)
            }) else {
                return Ok(false);
            };
            let mut proposed = instance.clone();
            proposed.state = InstanceState::ShuttingDown;
            proposed.endpoint = None;
            proposed.termination_requested = true;
            proposed.resume_on_restart = false;
            handler.persist(&key, &[Change::put("instance", &id, &proposed)?])?;
            scope.revoke_instance_bridges(&id);
            scope.instances.insert(id, proposed);
            Ok(true)
        })
        .await
        .map_err(|_| Self::sharing_unavailable())?
    }

    async fn record_shutdown_state(
        &self,
        key: &(String, String),
        id: &str,
        target: InstanceState,
    ) -> Result<(), Ec2Error> {
        let handler = self.clone();
        let key = key.clone();
        let id = id.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut states = handler
                .scopes
                .lock()
                .map_err(|_| Ec2Error::new("InternalError", "EC2 shutdown state unavailable"))?;
            let Some(scope) = states.get(&key) else {
                return Ok(());
            };
            let Some(instance) = scope.instances.get(&id) else {
                return Ok(());
            };
            if instance.state == InstanceState::Terminated {
                return Ok(());
            }
            let mut proposed = instance.clone();
            if target == InstanceState::ShuttingDown && instance.state == InstanceState::Running {
                proposed.resume_on_restart = true;
            }
            proposed.state = target;
            proposed.endpoint = None;
            let persisted = handler.persist_instance_state(&mut states, &key, &proposed);
            let scope = states.get_mut(&key).ok_or_else(Self::sharing_unavailable)?;
            if persisted.is_err() {
                proposed.state = InstanceState::ShuttingDown;
            }
            // Shutdown cannot keep advertising a healthy endpoint when either
            // runtime cleanup or its durable state needs a retry.
            scope.revoke_instance_bridges(&id);
            scope.instances.insert(id, proposed);
            persisted
        })
        .await
        .map_err(|_| Ec2Error::new("InternalError", "EC2 shutdown worker unavailable"))?
    }

    fn has_termination_intent(&self, key: &(String, String), id: &str) -> Result<bool, Ec2Error> {
        let state = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        Ok(state
            .get(key)
            .and_then(|scope| scope.instances.get(id))
            .is_some_and(Instance::termination_pending))
    }

    pub async fn shutdown(&self) {
        self.stop_recovery();
        let Ok(_permit) = self.instance_operations.clone().acquire_owned().await else {
            return;
        };
        let Some(runtime) = &self.runtime else {
            return;
        };
        let instances = {
            let states = self.scopes.lock().unwrap();
            states
                .iter()
                .flat_map(|(key, scope)| {
                    scope
                        .instances
                        .values()
                        .filter(|instance| {
                            !matches!(
                                instance.state,
                                InstanceState::Terminated | InstanceState::Stopped
                            ) && self
                                .recovery
                                .require_complete(&instance.spec.instance_id)
                                .is_ok()
                        })
                        .map(move |instance| (key.clone(), instance.spec.instance_id.clone()))
                })
                .collect::<Vec<_>>()
        };
        for (key, id) in instances {
            if self
                .record_shutdown_state(&key, &id, InstanceState::ShuttingDown)
                .await
                .is_err()
            {
                tracing::warn!(
                    service = "ec2",
                    cause_code = "shutdown_intent_pending",
                    "EC2 shutdown intent persistence remains pending"
                );
            }
            if runtime.stop_instance(&id).await.is_err() {
                tracing::warn!(
                    service = "ec2",
                    cause_code = "shutdown_cleanup_pending",
                    "EC2 runtime shutdown cleanup remains pending"
                );
                continue;
            }
            let result = match self.has_termination_intent(&key, &id) {
                Ok(true) => self.mark_terminated(&key, &id, None).await,
                Ok(false) => {
                    self.record_shutdown_state(&key, &id, InstanceState::Stopped)
                        .await
                }
                Err(error) => Err(error),
            };
            if result.is_err() {
                tracing::warn!(
                    service = "ec2",
                    cause_code = "stopped_state_persistence_pending",
                    "EC2 stopped-state persistence remains pending"
                );
            }
        }
    }
}

fn instance_state(state: InstanceState) -> &'static str {
    match state {
        InstanceState::Pending => "pending",
        InstanceState::Running => "running",
        InstanceState::ShuttingDown => "shutting-down",
        InstanceState::Terminated => "terminated",
        InstanceState::Stopped => "stopped",
        InstanceState::Stopping => "stopping",
    }
}
fn instance_state_code(state: InstanceState) -> u16 {
    match state {
        InstanceState::Pending => 0,
        InstanceState::Running => 16,
        InstanceState::ShuttingDown => 32,
        InstanceState::Terminated => 48,
        InstanceState::Stopped => 80,
        InstanceState::Stopping => 64,
    }
}
fn instance_xml(instance: &Instance, scope: &ScopeState, address: Option<&ElasticIp>) -> String {
    let spec = &instance.spec;
    let metadata = spec.metadata_options.xml();
    let root_volume = root_volume::instance_mapping_xml(instance);
    let groups = spec
        .security_group_ids
        .iter()
        .filter_map(|id| scope.security_groups.get(id))
        .map(|g| {
            format!(
                "<item><groupId>{}</groupId><groupName>{}</groupName></item>",
                escape(&g.id),
                escape(&g.name)
            )
        })
        .collect::<String>();
    let profile = instance
        .profile
        .as_ref()
        .map_or_else(String::new, |profile| {
            format!(
                "<iamInstanceProfile><arn>{}</arn><id>{}</id></iamInstanceProfile>",
                escape(&profile.arn),
                escape(&profile.id)
            )
        });
    let eni = scope.network_interfaces.get(&instance.eni_id);
    let source_dest_check = eni.map_or_else(String::new, |eni| {
        format!(
            "<sourceDestCheck>{}</sourceDestCheck>",
            eni.source_dest_check
        )
    });
    let public_ip = address
        .map(|address| address.public_ip)
        .or_else(|| eni?.auto_ipv4?.address())
        .map_or_else(String::new, |ip| format!("<ipAddress>{ip}</ipAddress>"));
    let association = public_ipv4::association_xml(address, eni, &instance.owner, false);
    let interface = eni.map_or_else(String::new, |eni| {
        format!(
            "<item><networkInterfaceId>{}</networkInterfaceId><subnetId>{}</subnetId>\
                 <vpcId>{}</vpcId><privateIpAddress>{}</privateIpAddress><status>in-use</status>\
                 {source_dest_check}{association}\
                 <attachment><deviceIndex>0</deviceIndex><status>attached</status>\
                 <deleteOnTermination>true</deleteOnTermination></attachment></item>",
            escape(&eni.id),
            escape(&eni.subnet_id),
            escape(&eni.vpc_id),
            eni.private_ip
        )
    });
    format!("<instanceId>{}</instanceId><imageId>{}</imageId><instanceState><code>{}</code><name>{}</name></instanceState><privateDnsName/><privateIpAddress>{}</privateIpAddress>{public_ip}<instanceType>{}</instanceType><placement><availabilityZone>{}</availabilityZone><groupName/><tenancy>default</tenancy></placement><subnetId>{}</subnetId><vpcId>{}</vpcId>{source_dest_check}<groupSet>{groups}</groupSet>{profile}{metadata}{root_volume}<networkInterfaceSet>{interface}</networkInterfaceSet>{}", escape(&spec.instance_id), escape(&spec.image_id), instance_state_code(instance.state), instance_state(instance.state), spec.private_ip, escape(&spec.instance_type), escape(scope.subnets.get(&spec.subnet_id).map(|s| s.zone.as_str()).unwrap_or_default()), escape(&spec.subnet_id), escape(&spec.vpc_id), tags_xml(&instance.tags))
}

const MAX_HEALTH_STATUS_LINE_BYTES: u64 = 128;

fn successful_health_status(line: &[u8]) -> bool {
    let Some(status_line) = line.strip_suffix(b"\r\n") else {
        return false;
    };
    let mut fields = status_line.splitn(3, |&byte| byte == b' ');
    if !matches!(fields.next(), Some(b"HTTP/1.0" | b"HTTP/1.1")) {
        return false;
    }
    fields
        .next()
        .and_then(|code| axum::http::StatusCode::from_bytes(code).ok())
        .is_some_and(|code| code.is_success())
}

async fn probe_instance(runtime: &dyn InstanceRuntime, spec: &InstanceSpec) -> bool {
    for _ in 0..30 {
        if let Ok(Ok(mut stream)) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            runtime.connect_instance(&spec.instance_id, spec.guest_port),
        )
        .await
        {
            if stream
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .is_ok()
            {
                let mut line = Vec::new();
                let mut reader = BufReader::new(stream.take(MAX_HEALTH_STATUS_LINE_BYTES));
                if let Ok(Ok(_)) = tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    reader.read_until(b'\n', &mut line),
                )
                .await
                {
                    if successful_health_status(&line) {
                        return true;
                    }
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}

#[cfg(test)]
#[test]
fn ec2_health_checks_accept_http1_success_and_reject_partial_status_lines() {
    assert!(successful_health_status(b"HTTP/1.0 204 No Content\r\n"));
    assert!(successful_health_status(b"HTTP/1.1 200 OK\r\n"));
    assert!(!successful_health_status(b"HTTP/1.1 503 Unavailable\r\n"));
    assert!(!successful_health_status(b"HTTP/1.1 200"));
    assert!(!successful_health_status(b"HTTP/1.1 2000 Invalid\r\n"));
}

async fn serve_instance_proxy(
    listener: TcpListener,
    handler: Ec2Handler,
    key: (String, String),
    spec: InstanceSpec,
    runtime: Arc<dyn InstanceRuntime>,
) {
    let Ok(proxy_endpoint) = listener.local_addr() else {
        return;
    };
    let scopes = handler.scopes.clone();
    loop {
        let accepted =
            tokio::time::timeout(std::time::Duration::from_secs(1), listener.accept()).await;
        let active = {
            let state = scopes.lock().unwrap();
            state
                .get(&key)
                .and_then(|s| s.instances.get(&spec.instance_id))
                .is_some_and(|i| {
                    i.state == InstanceState::Running && i.endpoint == Some(proxy_endpoint)
                })
        };
        if !active {
            break;
        }
        if !runtime.instance_running(&spec.instance_id).await {
            if handler
                .mark_terminated(&key, &spec.instance_id, Some(proxy_endpoint))
                .await
                .is_err()
            {
                tracing::warn!(
                    service = "ec2",
                    cause_code = "exited_state_persistence_pending",
                    "EC2 exited instance state persistence remains pending"
                );
                break;
            }
            continue;
        }
        let Ok(Ok((mut inbound, peer))) = accepted else {
            continue;
        };
        let allowed = match peer.ip() {
            std::net::IpAddr::V4(source) => {
                let state = scopes.lock().unwrap();
                state.get(&key).is_some_and(|scope| {
                    scope
                        .instances
                        .get(&spec.instance_id)
                        .is_some_and(|instance| {
                            instance.state == InstanceState::Running
                                && instance.endpoint == Some(proxy_endpoint)
                        })
                        && spec
                            .security_group_ids
                            .iter()
                            .all(|id| scope.security_groups.contains_key(id))
                        && spec.security_group_ids.iter().any(|id| {
                            scope.security_groups.get(id).is_some_and(|group| {
                                group.ingress.iter().any(|rule| {
                                    rule.peer.contains(&source)
                                        && (rule.protocol == "-1"
                                            || (rule.protocol == "tcp"
                                                && rule
                                                    .from_port
                                                    .is_some_and(|v| v <= spec.guest_port)
                                                && rule
                                                    .to_port
                                                    .is_some_and(|v| spec.guest_port <= v)))
                                })
                            })
                        })
                })
            }
            _ => false,
        };
        if !allowed {
            continue;
        }
        let runtime = runtime.clone();
        let id = spec.instance_id.clone();
        let port = spec.guest_port;
        let connection_scopes = scopes.clone();
        let connection_key = key.clone();
        tokio::spawn(async move {
            if let Ok(mut outbound) = runtime.connect_instance(&id, port).await {
                let current = connection_scopes
                    .lock()
                    .ok()
                    .and_then(|states| {
                        states
                            .get(&connection_key)
                            .and_then(|scope| scope.instances.get(&id))
                            .map(|instance| {
                                instance.state == InstanceState::Running
                                    && instance.endpoint == Some(proxy_endpoint)
                            })
                    })
                    .unwrap_or(false);
                if !current {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            }
        });
    }
}

#[async_trait]
impl NativeHandler for Ec2Handler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let scopes = self
            .scopes
            .lock()
            .map_err(|_| "EC2 inventory unavailable")?;
        let mut regions = scopes
            .iter()
            .filter(|(key, scope)| {
                key.0 == account
                    && (!scope.vpcs.is_empty()
                        || !scope.dhcp_options.is_empty()
                        || !scope.internet_gateways.is_empty()
                        || !scope.elastic_ips.is_empty()
                        || scope.instances.values().any(|instance| {
                            instance.owner == account && instance.state != InstanceState::Terminated
                        }))
            })
            .map(|(key, _)| key.1.clone())
            .collect::<std::collections::BTreeSet<_>>();
        regions.extend(
            self.resource_index
                .lock()
                .map_err(|_| "EC2 inventory unavailable")?
                .regions(account),
        );
        Ok(regions.into_iter().collect())
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let mut input = match Input::parse(&request) {
            Ok(input) => input,
            Err(error) => return error.into_response(&request.request_id, None),
        };
        if matches!(input.one("Action"), Ok(Some("RunInstances"))) {
            if let Err(error) = self
                .resolve_instance_image_alias(&request, &mut input)
                .await
            {
                return error.into_response(&request.request_id, Some("RunInstances"));
            }
        }
        let profile = match self.authorize_input(&request, &mut input) {
            Ok(profile) => profile,
            Err(error) => return error.into_response(&request.request_id, None),
        };
        let action = input.one("Action").ok().flatten().unwrap_or("Unknown");
        if let Ok(Some(version)) = input.one("Version") {
            if version != "2016-11-15" {
                return Ec2Error::new("InvalidParameterValue", "Unsupported API Version")
                    .into_response(&request.request_id, Some(action));
            }
        }
        let result = match action {
            "RunInstances" => self.run_instances(&request, &input, profile).await,
            "StartInstances" => {
                self.control_instances(&request, &input, instance_control::InstanceControl::Start)
                    .await
            }
            "StopInstances" => {
                self.control_instances(&request, &input, instance_control::InstanceControl::Stop)
                    .await
            }
            "ModifyInstanceMetadataOptions" => {
                self.modify_instance_metadata_options(&request, &input)
                    .await
            }
            "DescribeInstances" => self.describe_instances(&request, &input).await,
            "DescribeInstanceCreditSpecifications" => {
                self.describe_instance_credits(&request, &input)
            }
            "DescribeInstanceAttribute" => self.describe_instance_attribute(&request, &input),
            "DescribeInstanceTypes" => instance_describe::describe_types(&request, &input),
            "DescribeTags" => self.describe_tags(&request, &input),
            "DescribeImages" => images::describe(&request, &input),
            "DescribeRegions" => regions::describe(&input),
            "TerminateInstances" => self.terminate_instances(&request, &input).await,
            _ => {
                let handler = self.clone();
                let operation_request = request.clone();
                let operation_input = input.clone();
                tokio::task::spawn_blocking(move || {
                    handler.dispatch(&operation_request, &operation_input)
                })
                .await
                .unwrap_or_else(|_| {
                    Err(Ec2Error::new(
                        "InternalError",
                        "EC2 topology worker unavailable",
                    ))
                })
            }
        };
        match result {
            Ok(inner) => {
                let body = format!("<{action}Response xmlns=\"{XMLNS}\"><requestId>{}</requestId>{inner}</{action}Response>", escape(&request.request_id));
                Response::builder()
                    .status(200)
                    .header("content-type", "text/xml")
                    .header("x-amzn-RequestId", request.request_id)
                    .body(Body::from(body))
                    .expect("valid EC2 response")
            }
            Err(error) => error.into_response(&request.request_id, Some(action)),
        }
    }
}

pub fn register(registry: &Arc<ServiceRegistry>) -> Arc<Ec2Handler> {
    let handler = Ec2Handler {
        registry: Some(Arc::downgrade(registry)),
        ..Ec2Handler::default()
    };
    register_handler(registry, Arc::new(handler))
}

#[cfg(test)]
fn register_with_instance_runtime(
    registry: &Arc<ServiceRegistry>,
    runtime: Arc<dyn InstanceRuntime>,
) -> Arc<Ec2Handler> {
    let mut handler = Ec2Handler::with_instance_runtime(runtime);
    handler.registry = Some(Arc::downgrade(registry));
    register_handler(registry, Arc::new(handler))
}

fn register_handler(registry: &ServiceRegistry, handler: Arc<Ec2Handler>) -> Arc<Ec2Handler> {
    let mut metadata = ServiceMetadata::new(AwsProtocol::Query, None);
    metadata.known_actions = [
        "RunInstances",
        "StartInstances",
        "StopInstances",
        "DescribeInstances",
        "DescribeInstanceCreditSpecifications",
        "DescribeInstanceAttribute",
        "ModifyInstanceAttribute",
        "ModifyInstanceMetadataOptions",
        "DescribeInstanceTypes",
        "DescribeTags",
        "DescribeImages",
        "DescribeVolumes",
        "DescribeRegions",
        "TerminateInstances",
        "CreateVpc",
        "CreateDhcpOptions",
        "DescribeDhcpOptions",
        "AssociateDhcpOptions",
        "DeleteDhcpOptions",
        "CreateTags",
        "DeleteTags",
        "DescribeVpcs",
        "DescribeNetworkAcls",
        "ModifyVpcAttribute",
        "DescribeVpcAttribute",
        "DeleteVpc",
        "CreateSubnet",
        "DescribeSubnets",
        "ModifySubnetAttribute",
        "DeleteSubnet",
        "CreateSecurityGroup",
        "DescribeSecurityGroups",
        "DescribeSecurityGroupRules",
        "DeleteSecurityGroup",
        "AuthorizeSecurityGroupIngress",
        "RevokeSecurityGroupIngress",
        "AuthorizeSecurityGroupEgress",
        "RevokeSecurityGroupEgress",
        "CreateNetworkInterface",
        "DescribeNetworkInterfaces",
        "DeleteNetworkInterface",
        "CreateInternetGateway",
        "DescribeInternetGateways",
        "AttachInternetGateway",
        "DetachInternetGateway",
        "DeleteInternetGateway",
        "AllocateAddress",
        "AssociateAddress",
        "DisassociateAddress",
        "DescribeAddresses",
        "DescribeAddressesAttribute",
        "ReleaseAddress",
        "CreateNatGateway",
        "DescribeNatGateways",
        "DeleteNatGateway",
        "CreateRouteTable",
        "DescribeRouteTables",
        "DeleteRouteTable",
        "CreateRoute",
        "ReplaceRoute",
        "DeleteRoute",
        "AssociateRouteTable",
        "ReplaceRouteTableAssociation",
        "DisassociateRouteTable",
        "CreateVpcEndpoint",
        "DescribeVpcEndpoints",
        "ModifyVpcEndpoint",
        "DescribePrefixLists",
        "DescribeManagedPrefixLists",
        "DeleteVpcEndpoints",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    registry.register_native_with_subnet_inventory(
        ServiceName::new("ec2"),
        metadata,
        handler.clone(),
        handler.clone(),
    );
    handler
}

enum QueryPageResource {
    NetworkAcls,
    Instances,
    InstanceCredits,
    InstanceTypes,
    Images,
    RootVolumes,
    DhcpOptions,
    NetworkInterfaces,
    VpcEndpoints,
    SecurityGroupRules,
}

struct QueryPage<'a> {
    limit: usize,
    prefix: String,
    after: Option<&'a str>,
}

impl<'a> QueryPage<'a> {
    // EC2 Query pagination uses this range for DescribeInstances.
    // https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-pagination.html
    const MIN_RESULTS: usize = 5;
    const MAX_RESULTS: usize = 1_000;

    fn parse(
        req: &ServiceRequest,
        input: &'a Input,
        explicit_ids: bool,
        resource: QueryPageResource,
    ) -> Result<Self, Ec2Error> {
        let clamp_maximum = matches!(resource, QueryPageResource::VpcEndpoints);
        let instance_types = matches!(resource, QueryPageResource::InstanceTypes);
        // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstanceTypes.html
        const INSTANCE_TYPE_MAX_RESULTS: usize = 100;
        let maximum = if instance_types {
            INSTANCE_TYPE_MAX_RESULTS
        } else {
            Self::MAX_RESULTS
        };
        let (namespace, id_prefix, pagination_conflict, minimum) = match resource {
            QueryPageResource::Instances => (
                "instances",
                "i-",
                "Pagination cannot be combined with instance IDs",
                Self::MIN_RESULTS,
            ),
            QueryPageResource::InstanceCredits => (
                "instance-credits",
                "i-",
                "Pagination cannot be combined with instance IDs",
                Self::MIN_RESULTS,
            ),
            QueryPageResource::InstanceTypes => ("instance-types", "", "", Self::MIN_RESULTS),
            QueryPageResource::Images => ("images", "", "", 1),
            QueryPageResource::RootVolumes => (
                "volumes",
                "vol-",
                "Pagination cannot be combined with volume IDs",
                Self::MIN_RESULTS,
            ),
            QueryPageResource::DhcpOptions => (
                dhcp::RECORD,
                "dopt-",
                "Pagination cannot be combined with DHCP options IDs",
                Self::MIN_RESULTS,
            ),
            QueryPageResource::NetworkInterfaces => (
                "network-interfaces",
                "eni-",
                "Pagination cannot be combined with network interface IDs",
                Self::MIN_RESULTS,
            ),
            QueryPageResource::NetworkAcls => (
                "network-acls",
                network_acl::ID_PREFIX,
                "Pagination cannot be combined with network ACL IDs",
                Self::MIN_RESULTS,
            ),
            QueryPageResource::VpcEndpoints => (
                "vpc-endpoints",
                "vpce-",
                "Pagination cannot be combined with VPC endpoint IDs",
                1,
            ),
            QueryPageResource::SecurityGroupRules => (
                "security-group-rules",
                "sgr-",
                "Pagination cannot be combined with security group rule IDs",
                Self::MIN_RESULTS,
            ),
        };
        let size = input.one("MaxResults")?;
        let token = input.one("NextToken")?;
        if explicit_ids && (size.is_some() || token.is_some()) {
            return Err(Ec2Error::new(
                "InvalidParameterCombination",
                pagination_conflict,
            ));
        }
        let limit = match (size, token) {
            (Some(size), _) => size
                .parse::<usize>()
                .ok()
                .map(|size| {
                    if clamp_maximum {
                        size.min(maximum)
                    } else {
                        size
                    }
                })
                .filter(|size| (minimum..=maximum).contains(size))
                .ok_or_else(|| {
                    Ec2Error::new(
                        "InvalidParameterValue",
                        format!("MaxResults must be between {minimum} and {maximum}",),
                    )
                })?,
            (None, Some(_)) => maximum,
            (None, None) => usize::MAX,
        };
        let prefix = format!("{namespace}:{}:{}:", req.account_id, req.region);
        let after = token
            .map(|value| {
                value
                    .strip_prefix(&prefix)
                    .filter(|id| match resource {
                        QueryPageResource::InstanceTypes => {
                            instance_types::catalog().contains_key(*id)
                        }
                        QueryPageResource::Images => local_image(id).is_some(),
                        _ => ec2_id_suffix(id, id_prefix).is_some(),
                    })
                    .ok_or_else(|| Ec2Error::new("InvalidNextToken", "Invalid pagination token"))
            })
            .transpose()?;
        Ok(Self {
            limit,
            prefix,
            after,
        })
    }
}

#[derive(Debug)]
struct Ec2Error {
    code: &'static str,
    message: String,
}

impl From<InstanceStartError> for Ec2Error {
    fn from(error: InstanceStartError) -> Self {
        Self::new("InternalError", error.to_string())
    }
}

impl Ec2Error {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    fn unsupported(field: &str) -> Self {
        Self::new("UnsupportedOperation", format!("{field} is not supported"))
    }
    fn http_status(&self) -> u16 {
        match self.code {
            "InternalError" => 500,
            "UnauthorizedOperation" => 403,
            "PreconditionFailed" => 412,
            _ => 400,
        }
    }
    fn into_response(self, request_id: &str, operation: Option<&str>) -> Response {
        locallycloud_core::observability::log_service_error(
            "ec2",
            operation,
            request_id,
            self.code,
            self.http_status(),
        );
        // EC2 Query errors use a different envelope from the generic AWS Query
        // protocol. The EC2 SDK reads Code only below Response/Errors/Error.
        let body = format!(
            "<Response><Errors><Error><Code>{}</Code><Message>{}</Message></Error></Errors><RequestID>{}</RequestID></Response>",
            escape(self.code),
            escape(&self.message),
            escape(request_id),
        );
        Response::builder()
            .status(self.http_status())
            .header("content-type", "text/xml")
            .header("x-amzn-RequestId", request_id)
            .body(Body::from(body))
            .expect("valid EC2 error response")
    }
}

/// The isolated ECS SDK endpoint exposes only the EC2 reads used for discovery.
pub fn allows_ecs_task_discovery(uri: &axum::http::Uri, body: &[u8]) -> bool {
    let Ok(input) = Input::parse_query(uri.query(), body) else {
        return false;
    };
    matches!(
        input.one("Action"),
        Ok(Some(
            "DescribeInstances"
                | "DescribeNetworkInterfaces"
                | "DescribeSecurityGroups"
                | "DescribeSubnets"
                | "DescribeVpcs"
        ))
    )
}

#[cfg(test)]
#[test]
fn ecs_task_discovery_reuses_native_query_parsing_without_ambiguous_actions() {
    let root = "/".parse().unwrap();
    assert!(allows_ecs_task_discovery(
        &root,
        b"Action=DescribeInstances&Version=2016-11-15"
    ));
    assert!(!allows_ecs_task_discovery(
        &root,
        b"Action=CreateVpc&CidrBlock=10.0.0.0/16"
    ));
    let query = "/?Action=DescribeVpcs".parse().unwrap();
    assert!(allows_ecs_task_discovery(&query, b""));
    assert!(!allows_ecs_task_discovery(&query, b"Action=CreateVpc"));
    assert!(!allows_ecs_task_discovery(&query, b"%41ction=DescribeVpcs"));
}

#[derive(Clone, Default)]
struct Input {
    root_volume: Option<root_volume::RootVolumeConfig>,
    metadata_update: Option<instance_metadata::MetadataUpdate>,
    metadata_options: InstanceMetadataOptions,
    associate_public_ipv4: Option<bool>,
    planned_ids: BTreeMap<String, String>,
    fields: BTreeMap<String, Vec<String>>,
}

impl Input {
    fn resource_id(&self, kind: &str) -> String {
        self.planned_ids
            .get(kind)
            .cloned()
            .unwrap_or_else(|| resource_id(kind))
    }

    fn parse(req: &ServiceRequest) -> Result<Self, Ec2Error> {
        Self::parse_query(req.uri.query(), &req.body)
    }

    fn parse_query(query: Option<&str>, body: &[u8]) -> Result<Self, Ec2Error> {
        let mut fields: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, value) in form_urlencoded::parse(query.unwrap_or("").as_bytes())
            .chain(form_urlencoded::parse(body))
        {
            fields
                .entry(name.into_owned())
                .or_default()
                .push(value.into_owned());
        }
        if fields.values().any(|values| values.len() != 1) {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "Duplicate query parameter",
            ));
        }
        Ok(Self {
            fields,
            planned_ids: BTreeMap::new(),
            ..Default::default()
        })
    }
    fn one(&self, name: &str) -> Result<Option<&str>, Ec2Error> {
        Ok(self
            .fields
            .get(name)
            .and_then(|v| v.first())
            .map(String::as_str))
    }
    fn required(&self, name: &str) -> Result<&str, Ec2Error> {
        self.one(name)?.filter(|v| !v.is_empty()).ok_or_else(|| {
            Ec2Error::new(
                "MissingParameter",
                format!("The request must contain the parameter {name}"),
            )
        })
    }
    fn dry_run(&self) -> Result<(), Ec2Error> {
        Self::check_dry_run(self.one("DryRun")?)
    }
    fn check_dry_run(value: Option<&str>) -> Result<(), Ec2Error> {
        match value {
            None | Some("false") => Ok(()),
            Some("true") => Err(Ec2Error::new(
                "DryRunOperation",
                "Request would have succeeded, but DryRun flag is set",
            )),
            Some(_) => Err(Ec2Error::new(
                "InvalidParameterValue",
                "DryRun must be true or false",
            )),
        }
    }
    fn allow(&self, allowed: &[&str]) -> Result<(), Ec2Error> {
        for key in self.fields.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(Ec2Error::unsupported(key));
            }
        }
        Ok(())
    }
    fn allow_describe(&self, id_prefix: &str, filters: &[&str]) -> Result<(), Ec2Error> {
        self.allow_describe_with_members(id_prefix, filters, &[])
    }

    fn allow_describe_with_members(
        &self,
        id_prefix: &str,
        filters: &[&str],
        additional: &[&str],
    ) -> Result<(), Ec2Error> {
        self.validate_describe(&[id_prefix], filters, additional)
    }

    fn validate_describe(
        &self,
        list_prefixes: &[&str],
        filters: &[&str],
        additional: &[&str],
    ) -> Result<(), Ec2Error> {
        for key in self.fields.keys() {
            if ["Action", "Version", "DryRun"].contains(&key.as_str())
                || additional.contains(&key.as_str())
                || list_prefixes
                    .iter()
                    .any(|prefix| indexed_key(key, prefix).is_some())
            {
                continue;
            }
            if key.starts_with("Filter.") && (key.ends_with(".Name") || key.contains(".Value.")) {
                continue;
            }
            return Err(Ec2Error::unsupported(key));
        }
        self.dry_run()?;
        for (name, _) in self.filters()? {
            if !(filters.contains(&name.as_str())
                || filters.contains(&"tag-key")
                    && name.strip_prefix("tag:").is_some_and(|key| !key.is_empty()))
            {
                return Err(Ec2Error::unsupported(&format!("Filter {name}")));
            }
        }
        Ok(())
    }
    fn indexed(&self, prefix: &str) -> Result<Vec<String>, Ec2Error> {
        let mut out = BTreeMap::new();
        for (key, values) in &self.fields {
            if let Some(index) = indexed_key(key, prefix) {
                out.insert(index, values[0].clone());
            }
        }
        if out.keys().enumerate().any(|(i, n)| *n != i + 1) {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "List indexes must be consecutive",
            ));
        }
        Ok(out.into_values().collect())
    }
    fn filters(&self) -> Result<Vec<(String, Vec<String>)>, Ec2Error> {
        let mut groups: BTreeMap<usize, (Option<String>, BTreeMap<usize, String>)> =
            BTreeMap::new();
        for (key, values) in &self.fields {
            let Some(tail) = key.strip_prefix("Filter.") else {
                continue;
            };
            let Some((index, field)) = tail.split_once('.') else {
                return Err(Ec2Error::unsupported(key));
            };
            let index: usize = index.parse().map_err(|_| Ec2Error::unsupported(key))?;
            let group = groups.entry(index).or_default();
            if field == "Name" {
                group.0 = Some(values[0].clone());
            } else if let Some(value_index) = field.strip_prefix("Value.") {
                let n: usize = value_index
                    .parse()
                    .map_err(|_| Ec2Error::unsupported(key))?;
                group.1.insert(n, values[0].clone());
            } else {
                return Err(Ec2Error::unsupported(key));
            }
        }
        let mut out = Vec::new();
        for (i, (key, (name, values))) in groups.into_iter().enumerate() {
            if key != i + 1
                || name.as_deref().unwrap_or("").is_empty()
                || values.is_empty()
                || values.keys().enumerate().any(|(n, key)| *key != n + 1)
            {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Invalid Filter structure",
                ));
            }
            out.push((name.unwrap(), values.into_values().collect()));
        }
        Ok(out)
    }
}

impl Input {
    fn ingress_rules(&self) -> Result<Vec<(IngressRule, Option<String>)>, Ec2Error> {
        let flat = [
            "Action",
            "Version",
            "DryRun",
            "GroupId",
            "IpProtocol",
            "FromPort",
            "ToPort",
            "CidrIp",
        ];
        let mut permissions: BTreeMap<usize, BTreeMap<String, Vec<String>>> = BTreeMap::new();
        for (key, values) in &self.fields {
            if flat.contains(&key.as_str()) {
                continue;
            }
            let (index, field) = key
                .strip_prefix("IpPermissions.")
                .and_then(|value| value.split_once('.'))
                .ok_or_else(|| Ec2Error::unsupported(key))?;
            let number = list_index(index, MAX_SECURITY_GROUP_RULES)?;
            permissions
                .entry(number)
                .or_default()
                .insert(field.into(), values.clone());
        }
        if permissions.is_empty() {
            return Ok(vec![(self.ingress_rule()?, None)]);
        }
        if ["IpProtocol", "FromPort", "ToPort", "CidrIp"]
            .iter()
            .any(|key| self.fields.contains_key(*key))
        {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "Cannot mix flat and IpPermissions rule parameters",
            ));
        }
        let mut rules = Vec::new();
        for (expected, (index, fields)) in permissions.into_iter().enumerate() {
            if index != expected + 1 {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "IpPermissions indexes must be consecutive",
                ));
            }
            let mut common = BTreeMap::new();
            let mut peers: BTreeMap<&str, BTreeMap<usize, BTreeMap<String, Vec<String>>>> =
                BTreeMap::new();
            for (field, values) in &fields {
                if ["IpProtocol", "FromPort", "ToPort"].contains(&field.as_str()) {
                    common.insert(format!("IpPermissions.1.{field}"), values.clone());
                    continue;
                }
                let (kind, tail) = field
                    .split_once('.')
                    .ok_or_else(|| Ec2Error::unsupported(field))?;
                let (index, attribute) = tail
                    .split_once('.')
                    .ok_or_else(|| Ec2Error::unsupported(field))?;
                let supported = match kind {
                    "IpRanges" => matches!(attribute, "CidrIp" | "Description"),
                    "Groups" => matches!(attribute, "GroupId" | "UserId" | "Description"),
                    "PrefixListIds" => matches!(attribute, "PrefixListId" | "Description"),
                    _ => false,
                };
                if !supported {
                    return Err(Ec2Error::unsupported(field));
                }
                peers
                    .entry(kind)
                    .or_default()
                    .entry(list_index(index, MAX_SECURITY_GROUP_RULES)?)
                    .or_default()
                    .insert(
                        format!("IpPermissions.1.{kind}.1.{attribute}"),
                        values.clone(),
                    );
            }
            if peers.is_empty() {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Specify a CIDR or security group peer",
                ));
            }
            for entries in peers.into_values() {
                for (expected, (index, attributes)) in entries.into_iter().enumerate() {
                    if index != expected + 1 {
                        return Err(Ec2Error::new(
                            "InvalidParameterValue",
                            "Peer indexes must be consecutive",
                        ));
                    }
                    if rules.len() >= MAX_SECURITY_GROUP_RULES {
                        return Err(Ec2Error::new(
                            "RulesPerSecurityGroupLimitExceeded",
                            "Too many security group rules",
                        ));
                    }
                    let mut fields = common.clone();
                    fields.extend(attributes);
                    let permission = Input {
                        fields,
                        ..Default::default()
                    };
                    let owner = permission
                        .one("IpPermissions.1.Groups.1.UserId")?
                        .map(str::to_owned);
                    rules.push((permission.ingress_rule()?, owner));
                }
            }
        }
        Ok(rules)
    }

    fn ingress_rule(&self) -> Result<IngressRule, Ec2Error> {
        let nested = self
            .fields
            .keys()
            .any(|key| key.starts_with("IpPermissions."));
        if nested
            && ["IpProtocol", "FromPort", "ToPort", "CidrIp"]
                .iter()
                .any(|key| self.fields.contains_key(*key))
        {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "Cannot mix flat and IpPermissions rule parameters",
            ));
        }
        let prefix = if nested { "IpPermissions.1." } else { "" };
        let protocol_key = format!("{prefix}IpProtocol");
        let cidr_key = if nested {
            "IpPermissions.1.IpRanges.1.CidrIp"
        } else {
            "CidrIp"
        };
        let protocol = self.required(&protocol_key)?;
        if !["tcp", "udp", "-1"].contains(&protocol) {
            return Err(Ec2Error::unsupported("IpProtocol"));
        }
        let from_key = format!("{prefix}FromPort");
        let to_key = format!("{prefix}ToPort");
        let (from_port, to_port) = if protocol == "-1" {
            if self.one(&from_key)?.is_some_and(|port| port != "0")
                || self.one(&to_key)?.is_some_and(|port| port != "0")
            {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Ports must be zero for protocol -1",
                ));
            }
            (None, None)
        } else {
            let from = self
                .required(&from_key)?
                .parse::<u16>()
                .map_err(|_| Ec2Error::new("InvalidParameterValue", "Invalid FromPort"))?;
            let to = self
                .required(&to_key)?
                .parse::<u16>()
                .map_err(|_| Ec2Error::new("InvalidParameterValue", "Invalid ToPort"))?;
            if from > to {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "FromPort exceeds ToPort",
                ));
            }
            (Some(from), Some(to))
        };
        let peer = match (
            self.one(cidr_key)?,
            self.one("IpPermissions.1.Groups.1.GroupId")?,
            self.one("IpPermissions.1.PrefixListIds.1.PrefixListId")?,
        ) {
            (Some(cidr), None, None) => RulePeer::Cidr(parse_any_ipv4_cidr(cidr, "CidrIp")?),
            (None, Some(id), None) if !id.is_empty() => RulePeer::Group(id.into()),
            (None, None, Some(cloudfront_origin::PREFIX_LIST_ID)) => RulePeer::CloudFrontOrigin,
            (None, None, Some(_)) => {
                return Err(Ec2Error::new(
                    "InvalidPrefixListID.NotFound",
                    "The prefix list does not exist",
                ))
            }
            _ => {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Specify exactly one CIDR, security group or prefix list peer",
                ))
            }
        };
        if self.one("IpPermissions.1.Groups.1.UserId")?.is_some()
            && !matches!(peer, RulePeer::Group(_))
        {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "UserId requires a security group peer",
            ));
        }
        let collection = match &peer {
            RulePeer::Cidr(_) => "IpRanges",
            RulePeer::Group(_) => "Groups",
            RulePeer::CloudFrontOrigin => "PrefixListIds",
        };
        for other in ["IpRanges", "Groups", "PrefixListIds"] {
            if other != collection
                && self
                    .one(&format!("IpPermissions.1.{other}.1.Description"))?
                    .is_some()
            {
                return Err(Ec2Error::new(
                    "InvalidParameterValue",
                    "Description must match the rule peer",
                ));
            }
        }
        let description = self
            .one(&format!("IpPermissions.1.{collection}.1.Description"))?
            .map(str::to_owned);
        if description.as_ref().is_some_and(|value| {
            value.len() > 255 || (!value.is_empty() && !valid_group_text(value))
        }) {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "Invalid security group rule description",
            ));
        }
        Ok(IngressRule {
            id: String::new(),
            peer_owner: None,
            protocol: protocol.into(),
            from_port,
            to_port,
            peer,
            description,
        })
    }

    fn eni_idempotency_params(&self) -> BTreeMap<String, String> {
        self.fields
            .iter()
            .filter(|(key, _)| {
                !["Action", "Version", "DryRun", "ClientToken"].contains(&key.as_str())
            })
            .map(|(key, values)| (key.clone(), values[0].clone()))
            .collect()
    }

    fn allow_eni_create(&self) -> Result<(), Ec2Error> {
        for key in self.fields.keys() {
            if [
                "Action",
                "Version",
                "DryRun",
                "SubnetId",
                "PrivateIpAddress",
                "Description",
                "ClientToken",
            ]
            .contains(&key.as_str())
                || indexed_key(key, "SecurityGroupId").is_some()
            {
                continue;
            }
            return Err(Ec2Error::unsupported(key));
        }
        Ok(())
    }
}

fn parse_any_ipv4_cidr(value: &str, field: &str) -> Result<Ipv4Net, Ec2Error> {
    value
        .parse::<Ipv4Net>()
        .map(|net| net.trunc())
        .map_err(|_| Ec2Error::new("InvalidParameterValue", format!("Invalid {field}")))
}

fn valid_group_text(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " ._-:/()#,@[]+=&;{}!$*".contains(c))
}

fn ports_xml(from: Option<u16>, to: Option<u16>) -> String {
    match (from, to) {
        (Some(from), Some(to)) => format!("<fromPort>{from}</fromPort><toPort>{to}</toPort>"),
        _ => String::new(),
    }
}

fn group_xml(group: &SecurityGroup) -> String {
    let ingress = group
        .ingress
        .iter()
        .map(|rule| permission_xml(rule, &group.owner))
        .collect::<String>();
    let egress = group
        .egress
        .iter()
        .map(|rule| permission_xml(rule, &group.owner))
        .collect::<String>();
    format!("<ownerId>{}</ownerId><groupId>{}</groupId><groupName>{}</groupName><groupDescription>{}</groupDescription><vpcId>{}</vpcId><ipPermissions>{ingress}</ipPermissions><ipPermissionsEgress>{egress}</ipPermissionsEgress>{}",
        escape(&group.owner), escape(&group.id), escape(&group.name), escape(&group.description), escape(&group.vpc_id), tags_xml(&group.tags))
}

struct NetworkInterfaceProjection {
    endpoint_owned: bool,
    status: &'static str,
}

impl NetworkInterfaceProjection {
    fn new(eni: &NetworkInterface, scope: &ScopeState) -> Self {
        let endpoint_owned = scope
            .vpc_endpoints
            .values()
            .any(|endpoint| endpoint.network_interface_ids.contains(&eni.id));
        let status = if endpoint_owned || scope.task_networks.contains_key(&eni.id) {
            "in-use"
        } else {
            "available"
        };
        Self {
            endpoint_owned,
            status,
        }
    }

    fn interface_type(&self) -> &'static str {
        if self.endpoint_owned {
            "vpc_endpoint"
        } else {
            "interface"
        }
    }
}

fn eni_xml(eni: &NetworkInterface, scope: &ScopeState, address: Option<&ElasticIp>) -> String {
    eni_xml_with_projection(
        eni,
        scope,
        NetworkInterfaceProjection::new(eni, scope),
        address,
    )
}

fn eni_xml_with_projection(
    eni: &NetworkInterface,
    scope: &ScopeState,
    projection: NetworkInterfaceProjection,
    address: Option<&ElasticIp>,
) -> String {
    let groups = eni
        .group_ids
        .iter()
        .filter_map(|id| scope.security_groups.get(id))
        .map(|group| {
            format!(
                "<item><groupId>{}</groupId><groupName>{}</groupName></item>",
                escape(&group.id),
                escape(&group.name)
            )
        })
        .collect::<String>();
    let endpoint_owned = projection.endpoint_owned;
    let association = public_ipv4::association_xml(address, Some(eni), &eni.owner, true);
    format!("<networkInterfaceId>{}</networkInterfaceId><subnetId>{}</subnetId><vpcId>{}</vpcId><availabilityZone>{}</availabilityZone><description>{}</description><ownerId>{}</ownerId><requesterManaged>{endpoint_owned}</requesterManaged><interfaceType>{}</interfaceType><status>{}</status><privateIpAddress>{}</privateIpAddress><sourceDestCheck>{}</sourceDestCheck>{association}<groupSet>{groups}</groupSet><tagSet/><privateIpAddressesSet><item><privateIpAddress>{}</privateIpAddress><primary>true</primary>{association}</item></privateIpAddressesSet><ipv6AddressesSet/>",
        escape(&eni.id), escape(&eni.subnet_id), escape(&eni.vpc_id), escape(&eni.zone), escape(&eni.description), escape(&eni.owner), projection.interface_type(), projection.status, eni.private_ip, eni.source_dest_check, eni.private_ip)
}

// Small scopes keep the cheaper scan; larger occupied scopes use a bounded bitmap.
// The cutoff comes from the fixed-fixture benchmark. Callers retain the scope lock.
fn first_available_private_ip(
    cidr: Ipv4Net,
    occupied: impl Iterator<Item = Ipv4Addr> + Clone,
) -> Option<Ipv4Addr> {
    const MIN_SUBNET_PREFIX: u8 = 16;
    const MAX_SUBNET_PREFIX: u8 = 28;
    const BITMAP_WORDS: usize = (1 << (32 - MIN_SUBNET_PREFIX)) / u64::BITS as usize;
    const SMALL_SCOPE_LIMIT: usize = 16;
    if !(MIN_SUBNET_PREFIX..=MAX_SUBNET_PREFIX).contains(&cidr.prefix_len()) {
        return None;
    }
    let base = u32::from(cidr.network());
    let size = 1_u32 << (32 - cidr.prefix_len());
    let is_occupied = |ip| occupied.clone().any(|existing| existing == ip);
    if occupied
        .size_hint()
        .1
        .is_some_and(|upper| upper <= SMALL_SCOPE_LIMIT)
    {
        return (4..size - 1)
            .map(|offset| Ipv4Addr::from(base + offset))
            .find(|ip| !is_occupied(*ip));
    }
    let first = Ipv4Addr::from(base + 4);
    if !is_occupied(first) {
        return Some(first);
    }
    // No heap allocation: at most 8 KiB for the largest supported AWS subnet (/16).
    let mut bitmap = [0_u64; BITMAP_WORDS];
    *bitmap.first_mut()? = 0b1111;
    *bitmap.get_mut(((size - 1) / u64::BITS) as usize)? |= 1 << ((size - 1) % u64::BITS);
    for ip in occupied {
        let Some(offset) = u32::from(ip)
            .checked_sub(base)
            .filter(|offset| *offset < size)
        else {
            continue;
        };
        *bitmap.get_mut((offset / u64::BITS) as usize)? |= 1 << (offset % u64::BITS);
    }
    for (index, word) in bitmap
        .get(..size.div_ceil(u64::BITS) as usize)?
        .iter()
        .enumerate()
    {
        if *word == u64::MAX {
            continue;
        }
        let offset = index as u32 * u64::BITS + (!word).trailing_zeros();
        if offset < size - 1 {
            return Some(Ipv4Addr::from(base + offset));
        }
    }
    None
}

fn list_index(value: &str, maximum: usize) -> Result<usize, Ec2Error> {
    value
        .parse::<usize>()
        .ok()
        .filter(|index| (1..=maximum).contains(index) && index.to_string() == value)
        .ok_or_else(|| Ec2Error::new("InvalidParameterValue", "Invalid list index"))
}

fn indexed_key(key: &str, prefix: &str) -> Option<usize> {
    key.strip_prefix(prefix)?.strip_prefix('.')?.parse().ok()
}

fn parse_cidr(value: &str, field: &str) -> Result<Ipv4Net, Ec2Error> {
    let (ip, prefix) = value
        .split_once('/')
        .ok_or_else(|| Ec2Error::new("InvalidParameterValue", format!("Invalid {field}")))?;
    let ip: Ipv4Addr = ip
        .parse()
        .map_err(|_| Ec2Error::new("InvalidParameterValue", format!("Invalid {field}")))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| Ec2Error::new("InvalidParameterValue", format!("Invalid {field}")))?;
    if !(16..=28).contains(&prefix) {
        return Err(Ec2Error::new(
            "InvalidParameterValue",
            format!("Invalid {field} mask"),
        ));
    }
    Ipv4Net::new(ip, prefix)
        .map(|net| net.trunc())
        .map_err(|_| Ec2Error::new("InvalidParameterValue", format!("Invalid {field}")))
}

fn contains_net(outer: Ipv4Net, inner: Ipv4Net) -> bool {
    outer.prefix_len() <= inner.prefix_len() && outer.contains(&inner.network())
}

fn overlaps(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn resource_id(prefix: &str) -> String {
    format!("{prefix}-{}", &Uuid::new_v4().simple().to_string()[..17])
}

fn ec2_id_suffix<'a>(id: &'a str, prefix: &str) -> Option<&'a str> {
    id.strip_prefix(prefix).filter(|suffix| {
        matches!(suffix.len(), 8 | 17) && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn vpc_xml(vpc: &Vpc, dhcp_options: Option<&str>) -> String {
    let dhcp = dhcp_options.map_or_else(String::new, |id| {
        format!("<dhcpOptionsId>{}</dhcpOptionsId>", escape(id))
    });
    format!("<vpcId>{}</vpcId><ownerId>{}</ownerId><state>available</state><cidrBlock>{}</cidrBlock><cidrBlockAssociationSet/><ipv6CidrBlockAssociationSet/><instanceTenancy>default</instanceTenancy><isDefault>false</isDefault>{dhcp}{}",
        escape(&vpc.id), escape(&vpc.owner), vpc.cidr, tags_xml(&vpc.tags))
}

fn subnet_xml(subnet: &Subnet, region: &str, scope: &ScopeState) -> String {
    let used = (scope
        .network_interfaces
        .values()
        .filter(|eni| eni.subnet_id == subnet.id)
        .count()
        + scope
            .nat_gateways
            .values()
            .filter(|nat| nat.subnet_id.as_deref() == Some(&subnet.id))
            .count()) as u32;
    let available = (1_u32 << (32 - subnet.cidr.prefix_len())) - 5 - used;
    format!("<subnetId>{}</subnetId><subnetArn>arn:aws:ec2:{}:{}:subnet/{}</subnetArn><state>available</state><ownerId>{}</ownerId><vpcId>{}</vpcId><cidrBlock>{}</cidrBlock><availableIpAddressCount>{available}</availableIpAddressCount><availabilityZone>{}</availabilityZone><defaultForAz>false</defaultForAz><mapPublicIpOnLaunch>{}</mapPublicIpOnLaunch><assignIpv6AddressOnCreation>false</assignIpv6AddressOnCreation><ipv6CidrBlockAssociationSet/>{}",
        escape(&subnet.id), escape(region), escape(&subnet.owner), escape(&subnet.id), escape(&subnet.owner), escape(&subnet.vpc_id), subnet.cidr, escape(&subnet.zone), subnet.map_public_ip_on_launch, tags_xml(&subnet.tags))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[test]
    fn private_ip_allocator_matches_reference_with_linear_occupancy_visits() {
        use std::cell::Cell;
        let cidr: Ipv4Net = "10.10.0.0/16".parse().unwrap();
        let base = u32::from(cidr.network());
        for count in [128_u32, 512, 2048] {
            let occupied: Vec<_> = (4..4 + count).map(|n| Ipv4Addr::from(base + n)).collect();
            let reference_visits = Cell::new(0_usize);
            let reference = (4..65535).map(|n| Ipv4Addr::from(base + n)).find(|ip| {
                !occupied.iter().any(|existing| {
                    reference_visits.set(reference_visits.get() + 1);
                    existing == ip
                })
            });
            let input_visits = Cell::new(0_usize);
            let actual = first_available_private_ip(
                cidr,
                occupied.iter().copied().inspect(|_| {
                    input_visits.set(input_visits.get() + 1);
                }),
            );
            assert_eq!(actual, reference);
            assert_eq!(actual, Some(Ipv4Addr::from(base + 4 + count)));
            // The first-IP probe stops at its first match; bitmap construction visits E once.
            assert_eq!(input_visits.get(), count as usize + 1);
            assert_eq!(
                reference_visits.get(),
                (count * (count + 1) / 2 + count) as usize
            );
            eprintln!(
                "IP allocation E={count}: reference_eni_visits={} bitmap_input_visits={}",
                reference_visits.get(),
                input_visits.get()
            );
        }
        let small: Ipv4Net = "10.10.0.0/28".parse().unwrap();
        let occupied: Vec<_> = (4..15).map(|n| Ipv4Addr::from(base + n)).collect();
        assert_eq!(
            first_available_private_ip(small, occupied.iter().copied()),
            None
        );
        assert_eq!(
            first_available_private_ip(
                small,
                occupied
                    .into_iter()
                    .filter(|ip| *ip != Ipv4Addr::from(base + 7))
            ),
            Some(Ipv4Addr::from(base + 7))
        );
    }

    #[test]
    fn private_ip_allocator_covers_supported_masks_holes_duplicates_and_foreign_addresses() {
        for prefix in 16..=28 {
            let cidr: Ipv4Net = format!("10.30.0.0/{prefix}").parse().unwrap();
            let base = u32::from(cidr.network());
            let size = 1_u32 << (32 - prefix);
            let all: Vec<_> = (4..size - 1)
                .map(|offset| Ipv4Addr::from(base + offset))
                .collect();
            assert_eq!(first_available_private_ip(cidr, all.iter().copied()), None);
            for hole in [4, size / 2, size - 2] {
                let occupied = all
                    .iter()
                    .copied()
                    .filter(|ip| u32::from(*ip) != base + hole)
                    .chain([
                        Ipv4Addr::from(base - 1),
                        Ipv4Addr::from(base + size),
                        Ipv4Addr::from(base),
                        Ipv4Addr::from(base + size - 1),
                    ])
                    .chain(
                        all.iter()
                            .copied()
                            .filter(|ip| u32::from(*ip) != base + hole),
                    );
                assert_eq!(
                    first_available_private_ip(cidr, occupied),
                    Some(Ipv4Addr::from(base + hole))
                );
            }
            assert_eq!(
                first_available_private_ip(cidr, std::iter::empty()),
                Some(Ipv4Addr::from(base + 4))
            );
        }
        for cidr in ["10.0.0.0/15", "10.0.0.0/29", "10.0.0.0/32"] {
            assert_eq!(
                first_available_private_ip(cidr.parse().unwrap(), std::iter::empty()),
                None
            );
        }
    }

    #[tokio::test]
    async fn eni_allocation_preserves_reserved_explicit_exhausted_and_reused_addresses() {
        let handler = Ec2Handler::default();
        let (_, body) = call(
            &handler,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.20.0.0%2F16",
        )
        .await;
        let vpc = id(&body, "vpcId");
        let (_, body) = call(
            &handler,
            "111",
            "us-east-1",
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.20.0.0%2F28"),
        )
        .await;
        let subnet = id(&body, "subnetId");
        let create = format!("Action=CreateNetworkInterface&SubnetId={subnet}");
        for offset in [0, 1, 2, 3, 15, 16] {
            let (status, body) = call(
                &handler,
                "111",
                "us-east-1",
                &format!("{create}&PrivateIpAddress=10.20.0.{offset}"),
            )
            .await;
            assert_eq!(status, 400, "{body}");
            assert!(body.contains("InvalidIPAddress.InUse"));
        }
        assert_eq!(
            call(
                &handler,
                "111",
                "us-east-1",
                &format!("{create}&PrivateIpAddress=10.20.0.8")
            )
            .await
            .0,
            200
        );
        let (status, body) = call(
            &handler,
            "111",
            "us-east-1",
            &format!("{create}&PrivateIpAddress=10.20.0.8"),
        )
        .await;
        assert_eq!(status, 400);
        assert!(body.contains("InvalidIPAddress.InUse"));
        let mut first_eni = String::new();
        for offset in (4..15).filter(|offset| *offset != 8) {
            let (status, body) = call(&handler, "111", "us-east-1", &create).await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(id(&body, "privateIpAddress"), format!("10.20.0.{offset}"));
            if offset == 4 {
                first_eni = id(&body, "networkInterfaceId");
            }
        }
        let (status, body) = call(&handler, "111", "us-east-1", &create).await;
        assert_eq!(status, 400);
        assert!(body.contains("InsufficientFreeAddressesInSubnet"));
        assert_eq!(
            call(
                &handler,
                "111",
                "us-east-1",
                &format!("Action=DeleteNetworkInterface&NetworkInterfaceId={first_eni}")
            )
            .await
            .0,
            200
        );
        let (status, body) = call(&handler, "111", "us-east-1", &create).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(id(&body, "privateIpAddress"), "10.20.0.4");
    }

    pub(super) fn request(account: &str, region: &str, form: &str) -> ServiceRequest {
        ServiceRequest {
            method: axum::http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: axum::http::HeaderMap::new(),
            body: form.to_owned().into(),
            account_id: account.into(),
            region: region.into(),
            request_id: "rid".into(),
        }
    }

    pub(super) async fn call(
        handler: &Ec2Handler,
        account: &str,
        region: &str,
        form: &str,
    ) -> (u16, String) {
        let response = handler.handle(request(account, region, form)).await;
        let status = response.status().as_u16();
        let body = String::from_utf8(
            to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        (status, body)
    }

    pub(super) fn id(xml: &str, tag: &str) -> String {
        xml.split(&format!("<{tag}>"))
            .nth(1)
            .unwrap()
            .split(&format!("</{tag}>"))
            .next()
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn ec2_errors_use_the_service_specific_query_envelope() {
        let handler = Ec2Handler::default();
        let (status, vpc) = call(
            &handler,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.0.0.0%2F16",
        )
        .await;
        assert_eq!(status, 200, "{vpc}");
        let (status, group) = call(
            &handler,
            "111",
            "us-east-1",
            &format!(
                "Action=CreateSecurityGroup&VpcId={}&GroupName=app&GroupDescription=app",
                id(&vpc, "vpcId")
            ),
        )
        .await;
        assert_eq!(status, 200, "{group}");
        let (status, body) = call(&handler, "111", "us-east-1", &format!("Action=RevokeSecurityGroupEgress&GroupId={}&IpPermissions.1.IpProtocol=-1&IpPermissions.1.FromPort=0&IpPermissions.1.ToPort=0&IpPermissions.1.Ipv6Ranges.1.CidrIpv6=%3A%3A%2F0", id(&group, "groupId"))).await;
        assert_eq!(status, 400);
        assert_eq!(body, "<Response><Errors><Error><Code>InvalidPermission.NotFound</Code><Message>The specified IPv6 rule does not exist</Message></Error></Errors><RequestID>rid</RequestID></Response>");
    }

    #[tokio::test]
    async fn vpc_subnet_lifecycle_and_scope() {
        let h = Ec2Handler::default();
        let (status, vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&Version=2016-11-15&CidrBlock=10.0.0.4%2F16",
        )
        .await;
        assert_eq!(status, 200, "{vpc_body}");
        assert!(vpc_body.contains("<cidrBlock>10.0.0.0/16</cidrBlock>"));
        let vpc = id(&vpc_body, "vpcId");
        assert!(h.vpc_exists("111", "us-east-1", &vpc));
        assert!(!h.vpc_exists("222", "us-east-1", &vpc));
        assert!(!h.vpc_exists("111", "us-west-2", &vpc));
        let (status, subnet_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.0.1.0%2F24"),
        )
        .await;
        assert_eq!(status, 200, "{subnet_body}");
        let subnet = id(&subnet_body, "subnetId");
        assert!(subnet_body.contains("<availableIpAddressCount>251</availableIpAddressCount>"));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.0.1.128%2F25"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("InvalidSubnet.Conflict"));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DeleteVpc&VpcId={vpc}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("DependencyViolation"));
        let (status, body) = call(
            &h,
            "222",
            "us-east-1",
            &format!("Action=DescribeVpcs&VpcId.1={vpc}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("InvalidVpcID.NotFound"));
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSubnet&SubnetId={subnet}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteVpc&VpcId={vpc}")
            )
            .await
            .0,
            200
        );
        assert!(!h.vpc_exists("111", "us-east-1", &vpc));
    }

    #[tokio::test]
    async fn rejects_unsupported_parameters_without_mutation() {
        let h = Ec2Handler::default();
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.0.0.0%2F16&AmazonProvidedIpv6CidrBlock=true",
        )
        .await;
        assert_eq!(status, 400);
        assert!(body.contains("UnsupportedOperation"));
        let (_, listed) = call(&h, "111", "us-east-1", "Action=DescribeVpcs").await;
        assert!(listed.contains("<vpcSet></vpcSet>"));
        let (status, body) = call(&h, "111", "us-east-1", "Action=RunInstances").await;
        assert_eq!(status, 400);
        assert!(body.contains("MissingParameter"));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.0.0.0%2F16&DryRun=true",
        )
        .await;
        assert_eq!(status, 400);
        assert!(body.contains("DryRunOperation"));
        let (_, listed) = call(&h, "111", "us-east-1", "Action=DescribeVpcs").await;
        assert!(listed.contains("<vpcSet></vpcSet>"));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.0.0.0%2F16&AmazonProvidedIpv6CidrBlock=false",
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<vpcId>vpc-"));
    }

    #[tokio::test]
    async fn filters_are_scoped_and_conjunctive() {
        let h = Ec2Handler::default();
        let (_, vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.0.0.0%2F16",
        )
        .await;
        let vpc = id(&vpc_body, "vpcId");
        let (_, body) = call(&h, "111", "us-east-1", &format!("Action=DescribeVpcs&Filter.1.Name=vpc-id&Filter.1.Value.1={vpc}&Filter.2.Name=state&Filter.2.Value.1=available")).await;
        assert!(body.contains(&vpc));
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=DescribeVpcs&Filter.1.Name=state&Filter.1.Value.1=pending",
        )
        .await;
        assert!(!body.contains(&vpc));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=DescribeVpcs&Filter.1.Name=banana&Filter.1.Value.1=x",
        )
        .await;
        assert_eq!(status, 400, "{body}");
    }
    #[tokio::test]
    async fn vpc_lease_blocks_delete_until_all_consumers_release_it() {
        let h = Ec2Handler::default();
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.0.0.0%2F16",
        )
        .await;
        let vpc = id(&body, "vpcId");
        assert!(h.vpc_lease("222", "us-east-1", &vpc).is_none());
        assert!(h.vpc_lease("111", "us-west-2", &vpc).is_none());
        let lease = h.vpc_lease("111", "us-east-1", &vpc).unwrap();
        assert_eq!(lease.vpc_id(), vpc);
        let second = lease.clone();
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DeleteVpc&VpcId={vpc}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("DependencyViolation"));
        drop(lease);
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DeleteVpc&VpcId={vpc}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("DependencyViolation"));
        drop(second);
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteVpc&VpcId={vpc}")
            )
            .await
            .0,
            200
        );
        assert!(h.vpc_lease("111", "us-east-1", &vpc).is_none());
    }
    #[tokio::test]
    async fn security_group_eni_lifecycle_and_dependencies() {
        let h = Ec2Handler::default();
        let (_, vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.2.0.0%2F16",
        )
        .await;
        let vpc = id(&vpc_body, "vpcId");
        let (_, subnet_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.2.1.0%2F24"),
        )
        .await;
        let subnet = id(&subnet_body, "subnetId");
        let (status, group_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!(
                "Action=CreateSecurityGroup&VpcId={vpc}&GroupName=web&GroupDescription=Web+servers"
            ),
        )
        .await;
        assert_eq!(status, 200, "{group_body}");
        let group = id(&group_body, "groupId");
        let (status, body) = call(&h, "111", "us-east-1", &format!("Action=AuthorizeSecurityGroupIngress&GroupId={group}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=80&IpPermissions.1.ToPort=80&IpPermissions.1.IpRanges.1.CidrIp=192.0.2.0%2F24")).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<securityGroupRuleId>sgr-"));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DescribeSecurityGroups&GroupId.1={group}"),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<fromPort>80</fromPort>"));
        assert!(body.contains("<cidrIp>192.0.2.0/24</cidrIp>"));
        let (status, eni_body) = call(&h, "111", "us-east-1", &format!("Action=CreateNetworkInterface&SubnetId={subnet}&SecurityGroupId.1={group}&PrivateIpAddress=10.2.1.10")).await;
        assert_eq!(status, 200, "{eni_body}");
        let eni = id(&eni_body, "networkInterfaceId");
        assert_eq!(
            h.network_selection("111", "us-east-1", &subnet, std::slice::from_ref(&group))
                .unwrap()
                .vpc_id,
            vpc
        );
        assert!(h
            .network_selection("222", "us-east-1", &subnet, std::slice::from_ref(&group))
            .is_none());
        let (_, subnets) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DescribeSubnets&SubnetId.1={subnet}"),
        )
        .await;
        assert!(subnets.contains("<availableIpAddressCount>250</availableIpAddressCount>"));
        let (status, body) = call(&h, "111", "us-east-1", &format!("Action=CreateNetworkInterface&SubnetId={subnet}&SecurityGroupId.1={group}&PrivateIpAddress=10.2.1.10")).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("InvalidIPAddress.InUse"));
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSecurityGroup&GroupId={group}")
            )
            .await
            .0,
            400
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSubnet&SubnetId={subnet}")
            )
            .await
            .0,
            400
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteNetworkInterface&NetworkInterfaceId={eni}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSecurityGroup&GroupId={group}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSubnet&SubnetId={subnet}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteVpc&VpcId={vpc}")
            )
            .await
            .0,
            200
        );
    }

    #[tokio::test]
    async fn default_group_and_unsupported_ingress_are_honest() {
        let h = Ec2Handler::default();
        let (_, vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.3.0.0%2F16",
        )
        .await;
        let vpc = id(&vpc_body, "vpcId");
        let (_, groups) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DescribeSecurityGroups&Filter.1.Name=vpc-id&Filter.1.Value.1={vpc}"),
        )
        .await;
        assert!(groups.contains("<groupName>default</groupName>"));
        let default_group = id(&groups, "groupId");
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DeleteSecurityGroup&GroupId={default_group}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("Client.CannotDelete"));
        let (status, body) = call(&h, "111", "us-east-1", &format!("Action=AuthorizeSecurityGroupIngress&GroupId={default_group}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=80&IpPermissions.1.ToPort=80&IpPermissions.1.Ipv6Ranges.1.CidrIpv6=%3A%3A%2F0")).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("UnsupportedOperation"));
        let (_, sub_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.3.1.0%2F24"),
        )
        .await;
        let subnet = id(&sub_body, "subnetId");
        // ECS AwsVpcConfiguration defaults to the security group of the selected VPC.
        let selection = h
            .network_selection("111", "us-east-1", &subnet, &[])
            .unwrap();
        assert_eq!(selection.security_group_ids, vec![default_group.clone()]);
        let task = h
            .reserve_task_network("111", "us-east-1", &subnet, &[], "ecs-task")
            .unwrap();
        assert_eq!(task.security_group_ids, vec![default_group.clone()]);
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!(
                "Action=DescribeNetworkInterfaces&NetworkInterfaceId.1={}",
                task.eni_id
            ),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(id(&body, "groupId"), default_group);
        assert!(h
            .network_selection("111", "us-east-1", &subnet, &["sg-unknown".into()])
            .is_none());
        let (status, eni_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateNetworkInterface&SubnetId={subnet}"),
        )
        .await;
        assert_eq!(status, 200, "{eni_body}");
        assert!(eni_body.contains(&default_group));
        let eni = id(&eni_body, "networkInterfaceId");
        let (status, body) = call(
            &h,
            "222",
            "us-east-1",
            &format!("Action=DescribeNetworkInterfaces&NetworkInterfaceId.1={eni}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("InvalidNetworkInterfaceID.NotFound"));
    }
    #[tokio::test]
    async fn eni_client_token_is_idempotent_within_account_and_region() {
        let h = Ec2Handler::default();
        let (_, vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.4.0.0%2F16",
        )
        .await;
        let vpc = id(&vpc_body, "vpcId");
        let (_, sub_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.4.1.0%2F24"),
        )
        .await;
        let subnet = id(&sub_body, "subnetId");
        let create = format!(
            "Action=CreateNetworkInterface&SubnetId={subnet}&ClientToken=token-1&Description=web"
        );
        let (status, first) = call(&h, "111", "us-east-1", &create).await;
        assert_eq!(status, 200, "{first}");
        let eni = id(&first, "networkInterfaceId");
        let ip = id(&first, "privateIpAddress");
        let (status, second) = call(&h, "111", "us-east-1", &create).await;
        assert_eq!(status, 200, "{second}");
        assert_eq!(id(&second, "networkInterfaceId"), eni);
        assert_eq!(id(&second, "privateIpAddress"), ip);
        let (status, mismatch) = call(&h, "111", "us-east-1", &format!("Action=CreateNetworkInterface&SubnetId={subnet}&ClientToken=token-1&Description=changed")).await;
        assert_eq!(status, 400, "{mismatch}");
        assert!(mismatch.contains("IdempotentParameterMismatch"));
        let (_, listed) = call(&h, "111", "us-east-1", &format!("Action=DescribeNetworkInterfaces&Filter.1.Name=subnet-id&Filter.1.Value.1={subnet}")).await;
        assert_eq!(listed.matches("<networkInterfaceId>").count(), 1);
        let (_, subnets) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DescribeSubnets&SubnetId.1={subnet}"),
        )
        .await;
        assert!(subnets.contains("<availableIpAddressCount>250</availableIpAddressCount>"));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateNetworkInterface&SubnetId={subnet}&ClientToken=bad-ñ"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateNetworkInterface&SubnetId={subnet}&ClientToken="),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteNetworkInterface&NetworkInterfaceId={eni}")
            )
            .await
            .0,
            200
        );
    }
    #[tokio::test]
    async fn alb_security_group_references_enforce_both_sides_and_owned_source() {
        let h = Ec2Handler::default();
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.55.0.0%2F16",
        )
        .await;
        let vpc = id(&body, "vpcId");
        let mut subnets = Vec::new();
        for (number, zone) in [(1, "a"), (2, "b")] {
            let (status, body) = call(&h, "111", "us-east-1", &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.55.{number}.0%2F24&AvailabilityZone=us-east-1{zone}")).await;
            assert_eq!(status, 200, "{body}");
            subnets.push(id(&body, "subnetId"));
        }
        let mut groups = Vec::new();
        for name in ["alb", "app", "unused"] {
            let (_, body) = call(&h, "111", "us-east-1", &format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName={name}&GroupDescription={name}")).await;
            groups.push(id(&body, "groupId"));
        }
        let lease = h
            .alb_network_lease("111", "us-east-1", &subnets, &groups[..1])
            .unwrap();
        let target = h
            .reserve_task_network("111", "us-east-1", &subnets[0], &groups[1..2], "ecs-task")
            .unwrap();
        assert_ne!(target.private_ip, lease.source_networks[0].private_ip);
        let endpoint = "127.0.0.1:12345".parse().unwrap();
        assert!(target.set_isolated_endpoint(8080, endpoint));
        let access = || h.alb_target_access("111", "us-east-1", &lease, target.private_ip, 8080);
        assert_eq!(access(), None);
        let reference = format!("GroupId={}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=8080&IpPermissions.1.ToPort=8080&IpPermissions.1.Groups.1.GroupId={}&IpPermissions.1.Groups.1.UserId=111", groups[1],groups[0]);
        for (action, expected) in [
            ("AuthorizeSecurityGroupIngress", 200),
            ("AuthorizeSecurityGroupIngress", 400),
        ] {
            let (status, body) = call(
                &h,
                "111",
                "us-east-1",
                &format!("Action={action}&{reference}"),
            )
            .await;
            assert_eq!(status, expected, "{body}");
        }
        assert_eq!(access(), Some(endpoint));
        let can_reach = |source: &[String]| {
            h.alb_can_reach_target("111", "us-east-1", &vpc, source, target.private_ip)
        };
        assert!(can_reach(&subnets[1..]));
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateRouteTable&VpcId={vpc}"),
        )
        .await;
        let table = id(&body, "routeTableId");
        let appliance = &lease.source_networks[1].eni_id;
        let route = format!(
            "Action=CreateRoute&RouteTableId={table}&DestinationCidrBlock={}%2F32&NetworkInterfaceId={appliance}",
            target.private_ip
        );
        assert_eq!(call(&h, "111", "us-east-1", &route).await.0, 200);
        let associate = format!(
            "Action=AssociateRouteTable&RouteTableId={table}&SubnetId={}",
            subnets[1]
        );
        let (_, body) = call(&h, "111", "us-east-1", &associate).await;
        let association = id(&body, "associationId");
        assert!(!can_reach(&subnets[1..]));
        assert!(can_reach(&subnets[..1]));
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateRouteTable&VpcId={vpc}"),
        )
        .await;
        let replacement = id(&body, "routeTableId");
        let replace = format!(
            "Action=ReplaceRouteTableAssociation&AssociationId={association}&RouteTableId={replacement}"
        );
        let (status, body) = call(&h, "111", "us-east-1", &replace).await;
        assert_eq!(status, 200, "{body}");
        let new_association = id(&body, "newAssociationId");
        assert_ne!(new_association, association);
        assert!(can_reach(&subnets[1..]));
        assert!(can_reach(&subnets[..1]));
        let disassociate = format!("Action=DisassociateRouteTable&AssociationId={new_association}");
        assert_eq!(call(&h, "111", "us-east-1", &disassociate).await.0, 200);
        assert!(can_reach(&subnets[1..]));
        assert!(h
            .alb_connection_target(
                "111",
                "us-east-1",
                &lease,
                target.private_ip,
                8080,
                Some("i-0123456789abcdef0"),
            )
            .is_none());
        let source = lease.source_networks[0].as_ref();
        let connection =
            || h.private_connection_target("111", "us-east-1", source, target.private_ip, 8080);
        assert_eq!(
            connection(),
            Some(PrivateConnectionTarget {
                endpoint,
                owner: PrivateTargetOwner::Task("ecs-task".into())
            })
        );
        assert!(h
            .private_connection_target("222", "us-east-1", source, target.private_ip, 8080)
            .is_none());
        assert!(h
            .private_connection_target("111", "us-west-2", source, target.private_ip, 8080)
            .is_none());
        assert!(Ec2Handler::default()
            .private_connection_target("111", "us-east-1", source, target.private_ip, 8080)
            .is_none());
        assert!(target.set_endpoint(8080, endpoint));
        assert_eq!(
            connection(),
            Some(PrivateConnectionTarget {
                endpoint,
                owner: PrivateTargetOwner::HostSocket
            })
        );
        assert!(target.set_isolated_endpoint(8080, endpoint));
        let source_owner = h
            .scopes
            .lock()
            .unwrap()
            .get_mut(&("111".into(), "us-east-1".into()))
            .unwrap()
            .task_networks
            .remove(&source.eni_id)
            .unwrap();
        assert_eq!(connection(), None);
        h.scopes
            .lock()
            .unwrap()
            .get_mut(&("111".into(), "us-east-1".into()))
            .unwrap()
            .task_networks
            .insert(source.eni_id.clone(), source_owner);
        assert!(connection().is_some());
        assert_eq!(
            h.private_target_owner("111", "us-east-1", &vpc, target.private_ip, 8080),
            Some(PrivateTargetOwner::Task("ecs-task".into()))
        );
        assert_eq!(
            h.alb_target_access("222", "us-east-1", &lease, target.private_ip, 8080),
            None
        );
        assert_eq!(
            h.alb_target_access("111", "us-west-2", &lease, target.private_ip, 8080),
            None
        );
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DescribeSecurityGroups&GroupId.1={}", groups[1]),
        )
        .await;
        assert!(body.contains(&format!(
            "<groups><item><userId>111</userId><groupId>{}</groupId>",
            groups[0]
        )));
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DeleteSecurityGroup&GroupId={}", groups[0]),
        )
        .await;
        assert!(body.contains("DependencyViolation"));
        let default_egress = format!("GroupId={}&IpPermissions.1.IpProtocol=-1&IpPermissions.1.IpRanges.1.CidrIp=0.0.0.0%2F0",groups[0]);
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=RevokeSecurityGroupEgress&{default_egress}")
            )
            .await
            .0,
            200
        );
        assert_eq!(access(), None);
        assert_eq!(connection(), None);
        let egress = format!("GroupId={}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=8080&IpPermissions.1.ToPort=8080&IpPermissions.1.Groups.1.GroupId={}",groups[0],groups[1]);
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=AuthorizeSecurityGroupEgress&{egress}")
            )
            .await
            .0,
            200
        );
        assert_eq!(access(), Some(endpoint));
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=RevokeSecurityGroupIngress&{reference}")
            )
            .await
            .0,
            200
        );
        assert_eq!(access(), None);
        let wrong_owner = reference.replace("UserId=111", "UserId=222");
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=AuthorizeSecurityGroupIngress&{wrong_owner}")
            )
            .await
            .0,
            400
        );
        // A second VPC's group cannot be referenced through same-account access.
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.56.0.0%2F16",
        )
        .await;
        let other_vpc = id(&body, "vpcId");
        let (_, body) = call(&h,"111","us-east-1",&format!("Action=CreateSecurityGroup&VpcId={other_vpc}&GroupName=other&GroupDescription=other")).await;
        let foreign = reference.replace(&groups[0], &id(&body, "groupId"));
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=AuthorizeSecurityGroupIngress&{foreign}")
            )
            .await
            .0,
            400
        );
        // ALB ENIs live until the last lease clone is dropped.
        let source_ids: Vec<_> = lease
            .source_networks
            .iter()
            .map(|network| network.eni_id.clone())
            .collect();
        let clone = lease.clone();
        drop(lease);
        {
            let state = h.scopes.lock().unwrap();
            let scope = &state[&("111".into(), "us-east-1".into())];
            assert!(source_ids
                .iter()
                .all(|id| scope.network_interfaces.contains_key(id)));
        }
        drop(clone);
        {
            let state = h.scopes.lock().unwrap();
            let scope = &state[&("111".into(), "us-east-1".into())];
            assert!(source_ids
                .iter()
                .all(|id| !scope.network_interfaces.contains_key(id)));
        }
        // Rule references alone protect a group even with no ENI/lease remaining.
        let unused = reference.replace(&groups[1], &groups[2]);
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=AuthorizeSecurityGroupIngress&{unused}")
            )
            .await
            .0,
            200
        );
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DeleteSecurityGroup&GroupId={}", groups[0]),
        )
        .await;
        assert!(body.contains("DependencyViolation"));
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=RevokeSecurityGroupIngress&{unused}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSecurityGroup&GroupId={}", groups[0])
            )
            .await
            .0,
            200
        );
    }

    #[tokio::test]
    async fn alb_network_lease_validates_and_blocks_deletion() {
        let h = Ec2Handler::default();
        let (_, vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.5.0.0%2F16",
        )
        .await;
        let vpc = id(&vpc_body, "vpcId");
        let (_, a_body) = call(&h, "111", "us-east-1", &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.5.1.0%2F24&AvailabilityZone=us-east-1a")).await;
        let a = id(&a_body, "subnetId");
        let (_, b_body) = call(&h, "111", "us-east-1", &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.5.2.0%2F24&AvailabilityZone=us-east-1b")).await;
        let b = id(&b_body, "subnetId");
        let (_, c_body) = call(&h, "111", "us-east-1", &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.5.3.0%2F24&AvailabilityZone=us-east-1a")).await;
        let c = id(&c_body, "subnetId");
        let (_, sg_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName=alb&GroupDescription=ALB"),
        )
        .await;
        let sg = id(&sg_body, "groupId");
        assert!(h
            .alb_network_lease(
                "111",
                "us-east-1",
                std::slice::from_ref(&a),
                std::slice::from_ref(&sg)
            )
            .is_none());
        assert!(h
            .alb_network_lease(
                "111",
                "us-east-1",
                &[a.clone(), c.clone()],
                std::slice::from_ref(&sg)
            )
            .is_none());
        assert!(h
            .alb_network_lease(
                "222",
                "us-east-1",
                &[a.clone(), b.clone()],
                std::slice::from_ref(&sg)
            )
            .is_none());
        assert!(h
            .alb_network_lease(
                "111",
                "us-west-2",
                &[a.clone(), b.clone()],
                std::slice::from_ref(&sg)
            )
            .is_none());
        let subnets = [a.clone(), b.clone()];
        let groups = std::slice::from_ref(&sg);
        let (status, gateway_body) =
            call(&h, "111", "us-east-1", "Action=CreateInternetGateway").await;
        assert_eq!(status, 200);
        let gateway = id(&gateway_body, "internetGatewayId");
        assert!(matches!(
            h.public_alb_network_lease("111", "us-east-1", &subnets, groups),
            Err(AlbNetworkError::InternetGatewayMissing(vpc_id)) if vpc_id == vpc
        ));
        let (_, interfaces) =
            call(&h, "111", "us-east-1", "Action=DescribeNetworkInterfaces").await;
        assert!(!interfaces.contains("Managed ALB source network interface"));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=AttachInternetGateway&InternetGatewayId={gateway}&VpcId={vpc}"),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let lease = h
            .public_alb_network_lease("111", "us-east-1", &subnets, groups)
            .unwrap();
        assert_eq!(lease.vpc_id, vpc);
        assert_eq!(
            lease.subnets,
            vec![
                (a.clone(), "us-east-1a".into()),
                (b.clone(), "us-east-1b".into())
            ]
        );
        let second = lease.clone();
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DeleteSubnet&SubnetId={a}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("DependencyViolation"));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DeleteSecurityGroup&GroupId={sg}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("DependencyViolation"));
        drop(lease);
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSubnet&SubnetId={b}")
            )
            .await
            .0,
            400
        );
        drop(second);
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSecurityGroup&GroupId={sg}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSubnet&SubnetId={a}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSubnet&SubnetId={b}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSubnet&SubnetId={c}")
            )
            .await
            .0,
            200
        );
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DetachInternetGateway&InternetGatewayId={gateway}&VpcId={vpc}"),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DeleteInternetGateway&InternetGatewayId={gateway}"),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteVpc&VpcId={vpc}")
            )
            .await
            .0,
            200
        );
    }

    #[tokio::test]
    async fn ingress_evaluator_changes_after_authorize_and_revoke() {
        let h = Ec2Handler::default();
        let (_, vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.6.0.0%2F16",
        )
        .await;
        let vpc = id(&vpc_body, "vpcId");
        let (_, sg_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName=alb&GroupDescription=ALB"),
        )
        .await;
        let sg = id(&sg_body, "groupId");
        let source: Ipv4Addr = "192.0.2.17".parse().unwrap();
        assert!(!h.security_groups_allow_ingress(
            "111",
            "us-east-1",
            std::slice::from_ref(&sg),
            source,
            8080
        ));
        let rule = format!("GroupId={sg}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=8000&IpPermissions.1.ToPort=9000&IpPermissions.1.IpRanges.1.CidrIp=192.0.2.0%2F24");
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=AuthorizeSecurityGroupIngress&{rule}")
            )
            .await
            .0,
            200
        );
        assert!(h.security_groups_allow_ingress(
            "111",
            "us-east-1",
            std::slice::from_ref(&sg),
            source,
            8080
        ));
        assert!(!h.security_groups_allow_ingress(
            "111",
            "us-east-1",
            std::slice::from_ref(&sg),
            source,
            443
        ));
        assert!(!h.security_groups_allow_ingress(
            "111",
            "us-east-1",
            std::slice::from_ref(&sg),
            "198.51.100.5".parse().unwrap(),
            8080
        ));
        assert!(!h.security_groups_allow_ingress(
            "222",
            "us-east-1",
            std::slice::from_ref(&sg),
            source,
            8080
        ));
        assert!(!h.security_groups_allow_ingress(
            "111",
            "us-west-2",
            std::slice::from_ref(&sg),
            source,
            8080
        ));
        assert!(!h.security_groups_allow_ingress(
            "111",
            "us-east-1",
            &[sg.clone(), "sg-missing".into()],
            source,
            8080
        ));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=RevokeSecurityGroupIngress&{rule}"),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(!h.security_groups_allow_ingress(
            "111",
            "us-east-1",
            std::slice::from_ref(&sg),
            source,
            8080
        ));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=RevokeSecurityGroupIngress&{rule}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("InvalidPermission.NotFound"));
    }
    #[tokio::test]
    async fn route_table_lifecycle_and_dependencies() {
        let h = Ec2Handler::default();
        let (_, vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.8.0.0%2F16",
        )
        .await;
        let vpc = id(&vpc_body, "vpcId");
        let (_, main_body) = call(&h, "111", "us-east-1", &format!("Action=DescribeRouteTables&Filter.1.Name=vpc-id&Filter.1.Value.1={vpc}&Filter.2.Name=association.main&Filter.2.Value.1=true")).await;
        let main = id(&main_body, "routeTableId");
        assert!(main_body.contains("<gatewayId>local</gatewayId>"));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DeleteRouteTable&RouteTableId={main}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("DependencyViolation"));
        let (_, table_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateRouteTable&VpcId={vpc}"),
        )
        .await;
        let table = id(&table_body, "routeTableId");
        assert!(table_body.contains("<associationSet></associationSet>"));
        let (_, sub_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.8.1.0%2F24"),
        )
        .await;
        let subnet = id(&sub_body, "subnetId");
        let (_, eni_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateNetworkInterface&SubnetId={subnet}"),
        )
        .await;
        let eni = id(&eni_body, "networkInterfaceId");
        let route = format!(
            "RouteTableId={table}&DestinationCidrBlock=192.0.2.0%2F24&NetworkInterfaceId={eni}"
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=CreateRoute&{route}")
            )
            .await
            .0,
            200
        );
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateRoute&{route}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("RouteAlreadyExists"));
        let (_, assoc_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=AssociateRouteTable&RouteTableId={table}&SubnetId={subnet}"),
        )
        .await;
        let assoc = id(&assoc_body, "associationId");
        assert!(assoc_body.contains("<state>associated</state>"));
        let (_, described) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DescribeRouteTables&RouteTableId.1={table}"),
        )
        .await;
        assert!(described.contains(&format!("<networkInterfaceId>{eni}</networkInterfaceId>")));
        assert!(described.contains(&format!("<subnetId>{subnet}</subnetId>")));
        for form in [
            format!("Action=DeleteRouteTable&RouteTableId={table}"),
            format!("Action=DeleteNetworkInterface&NetworkInterfaceId={eni}"),
            format!("Action=DeleteVpc&VpcId={vpc}"),
        ] {
            let (status, body) = call(&h, "111", "us-east-1", &form).await;
            assert_eq!(status, 400, "{body}");
            assert!(body.contains("DependencyViolation"));
        }
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DisassociateRouteTable&AssociationId={assoc}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!(
                    "Action=DeleteRoute&RouteTableId={table}&DestinationCidrBlock=192.0.2.0%2F24"
                )
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteNetworkInterface&NetworkInterfaceId={eni}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteRouteTable&RouteTableId={table}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSubnet&SubnetId={subnet}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteVpc&VpcId={vpc}")
            )
            .await
            .0,
            200
        );
    }

    #[tokio::test]
    async fn route_table_client_token_is_scoped_and_idempotent() {
        let h = Ec2Handler::default();
        let (_, first_vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.10.0.0%2F16",
        )
        .await;
        let first_vpc = id(&first_vpc_body, "vpcId");
        let (_, second_vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.11.0.0%2F16",
        )
        .await;
        let second_vpc = id(&second_vpc_body, "vpcId");
        let create = format!("Action=CreateRouteTable&VpcId={first_vpc}&ClientToken=route-token-1");
        let (status, first) = call(&h, "111", "us-east-1", &create).await;
        assert_eq!(status, 200, "{first}");
        assert!(first.contains("<clientToken>route-token-1</clientToken>"));
        let table = id(&first, "routeTableId");
        let (status, second) = call(&h, "111", "us-east-1", &create).await;
        assert_eq!(status, 200, "{second}");
        assert_eq!(id(&second, "routeTableId"), table);
        let (status, mismatch) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateRouteTable&VpcId={second_vpc}&ClientToken=route-token-1"),
        )
        .await;
        assert_eq!(status, 400, "{mismatch}");
        assert!(mismatch.contains("IdempotentParameterMismatch"));
        let (_, listed) = call(
            &h,
            "111",
            "us-east-1",
            &format!(
                "Action=DescribeRouteTables&Filter.1.Name=vpc-id&Filter.1.Value.1={first_vpc}"
            ),
        )
        .await;
        assert_eq!(
            listed
                .matches(&format!("<routeTableId>{table}</routeTableId>"))
                .count(),
            1
        );
        let (status, other_account) = call(&h, "222", "us-east-1", &create).await;
        assert_eq!(status, 400, "{other_account}");
        assert!(other_account.contains("InvalidVpcID.NotFound"));
        let (status, other_region) = call(&h, "111", "us-west-2", &create).await;
        assert_eq!(status, 400, "{other_region}");
        assert!(other_region.contains("InvalidVpcID.NotFound"));
    }

    #[tokio::test]
    async fn route_table_scope_and_rejections_preserve_state() {
        let h = Ec2Handler::default();
        let (_, vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.9.0.0%2F16",
        )
        .await;
        let vpc = id(&vpc_body, "vpcId");
        let (_, table_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateRouteTable&VpcId={vpc}"),
        )
        .await;
        let table = id(&table_body, "routeTableId");
        let (_, sub_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.9.1.0%2F24"),
        )
        .await;
        let subnet = id(&sub_body, "subnetId");
        let (_, eni_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateNetworkInterface&SubnetId={subnet}"),
        )
        .await;
        let eni = id(&eni_body, "networkInterfaceId");
        let (status, body) = call(
            &h,
            "222",
            "us-east-1",
            &format!("Action=DescribeRouteTables&RouteTableId.1={table}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("InvalidRouteTableID.NotFound"));
        let (status, body) = call(
            &h,
            "111",
            "us-west-2",
            &format!("Action=AssociateRouteTable&RouteTableId={table}&SubnetId={subnet}"),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        let (status, body) = call(&h, "111", "us-east-1", &format!("Action=CreateRoute&RouteTableId={table}&DestinationCidrBlock=0.0.0.0%2F0&GatewayId=igw-fake")).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("InvalidInternetGatewayID.NotFound"));
        let (status, body) = call(&h, "111", "us-east-1", &format!("Action=CreateRoute&RouteTableId={table}&DestinationCidrBlock=0.0.0.0%2F0&NetworkInterfaceId={eni}&DryRun=true")).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("DryRunOperation"));
        let (_, described) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DescribeRouteTables&RouteTableId.1={table}"),
        )
        .await;
        assert!(!described.contains("<destinationCidrBlock>0.0.0.0/0</destinationCidrBlock>"));
        assert_eq!(described.matches("<item><destinationCidrBlock>").count(), 1);
    }
    #[tokio::test]
    async fn alb_lease_and_subnet_delete_are_atomic_under_race() {
        let h = Arc::new(Ec2Handler::default());
        let (_, vpc_body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.7.0.0%2F16",
        )
        .await;
        let vpc = id(&vpc_body, "vpcId");
        let (_, a_body) = call(&h, "111", "us-east-1", &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.7.1.0%2F24&AvailabilityZone=us-east-1a")).await;
        let a = id(&a_body, "subnetId");
        let (_, b_body) = call(&h, "111", "us-east-1", &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.7.2.0%2F24&AvailabilityZone=us-east-1b")).await;
        let b = id(&b_body, "subnetId");
        let (_, sg_body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName=alb&GroupDescription=ALB"),
        )
        .await;
        let sg = id(&sg_body, "groupId");
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let (lease, deletion) = std::thread::scope(|scope| {
            let a_ids = [a.clone(), b.clone()];
            let sg_ids = [sg.clone()];
            let h1 = h.clone();
            let first_barrier = barrier.clone();
            let first = scope.spawn(move || {
                first_barrier.wait();
                h1.alb_network_lease("111", "us-east-1", &a_ids, &sg_ids)
            });
            let h2 = h.clone();
            let second_barrier = barrier.clone();
            let a_id = a.clone();
            let second = scope.spawn(move || {
                let req = request(
                    "111",
                    "us-east-1",
                    &format!("Action=DeleteSubnet&SubnetId={a_id}"),
                );
                let input = Input::parse(&req).unwrap();
                second_barrier.wait();
                h2.dispatch(&req, &input)
            });
            (first.join().unwrap(), second.join().unwrap())
        });
        match (lease, deletion) {
            (Some(lease), Err(error)) => {
                assert_eq!(error.code, "DependencyViolation");
                drop(lease);
                assert_eq!(
                    call(
                        &h,
                        "111",
                        "us-east-1",
                        &format!("Action=DeleteSubnet&SubnetId={a}")
                    )
                    .await
                    .0,
                    200
                );
            }
            (None, Ok(_)) => {}
            _ => panic!("lease and subnet deletion must not both succeed or both fail"),
        }
    }
    pub(super) struct MockInstanceRuntime {
        addr: SocketAddr,
        running: Mutex<std::collections::HashSet<String>>,
        pub(super) fail_start: std::sync::atomic::AtomicBool,
        pub(super) starts: std::sync::atomic::AtomicUsize,
        pub(super) committed_boots: Mutex<Vec<String>>,
        pub(super) started_capacities: Mutex<Vec<InstanceCapacity>>,
        pub(super) applied_metadata: Arc<Mutex<Option<InstanceMetadataOptions>>>,
        pub(super) profile: Mutex<Option<Ec2InstanceProfile>>,
        pub(super) fail_stop: std::sync::atomic::AtomicBool,
        pub(super) persistence_failure: Mutex<Option<Arc<StateDb>>>,
    }

    impl MockInstanceRuntime {
        pub(super) fn has_running_instances(&self) -> bool {
            !self.running.lock().unwrap().is_empty()
        }
    }

    #[async_trait]
    impl InstanceRuntime for MockInstanceRuntime {
        async fn start_instance(
            &self,
            spec: &InstanceSpec,
            identity: InstanceLaunchIdentity<'_>,
        ) -> Result<(), InstanceStartError> {
            self.starts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.started_capacities.lock().unwrap().push(spec.capacity);
            *self.profile.lock().unwrap() = identity.profile.cloned();
            if self.fail_start.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(InstanceStartError::BuiltinRootfsUnavailable);
            }
            let database = self.persistence_failure.lock().unwrap().clone();
            if let Some(database) = database {
                tokio::task::spawn_blocking(move || database.connection().unwrap().execute_batch("CREATE TRIGGER reject_instance_commit BEFORE UPDATE ON ec2_records WHEN NEW.kind='instance' BEGIN SELECT RAISE(FAIL,'test instance commit failure'); END;").unwrap()).await.unwrap();
            }
            self.running
                .lock()
                .unwrap()
                .insert(spec.instance_id.clone());
            Ok(())
        }
        async fn instance_started(&self, spec: &InstanceSpec) {
            self.committed_boots
                .lock()
                .unwrap()
                .push(spec.instance_id.clone());
        }
        async fn connect_instance(&self, _: &str, _: u16) -> Result<TcpStream, String> {
            TcpStream::connect(self.addr)
                .await
                .map_err(|e| e.to_string())
        }
        async fn prepare_metadata_update(
            &self,
            _: &str,
            options: InstanceMetadataOptions,
        ) -> Result<PreparedMetadataUpdate, InstanceStartError> {
            let observed = self.applied_metadata.clone();
            Ok(Box::new(move || *observed.lock().unwrap() = Some(options)))
        }
        async fn stop_instance(&self, id: &str) -> Result<(), String> {
            if self.fail_stop.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("test stop failure".into());
            }
            self.running.lock().unwrap().remove(id);
            Ok(())
        }
        async fn instance_running(&self, id: &str) -> bool {
            self.running.lock().unwrap().contains(id)
        }
    }

    pub(super) async fn mock_runtime(fail_start: bool) -> Arc<MockInstanceRuntime> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 256];
                    let _ = socket.read(&mut buf).await;
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        Arc::new(MockInstanceRuntime {
            addr,
            profile: Mutex::new(None),
            applied_metadata: Arc::new(Mutex::new(None)),
            running: Mutex::default(),
            fail_start: std::sync::atomic::AtomicBool::new(fail_start),
            starts: std::sync::atomic::AtomicUsize::new(0),
            committed_boots: Mutex::new(Vec::new()),
            started_capacities: Mutex::new(Vec::new()),
            fail_stop: std::sync::atomic::AtomicBool::new(false),
            persistence_failure: Mutex::new(None),
        })
    }

    pub(super) async fn instance_network(h: &Ec2Handler) -> (String, String, String) {
        let (_, body) = call(
            h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.20.0.0%2F16",
        )
        .await;
        let vpc = id(&body, "vpcId");
        let (_, body) = call(
            h,
            "111",
            "us-east-1",
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.20.1.0%2F24"),
        )
        .await;
        let subnet = id(&body, "subnetId");
        let (_, body) = call(
            h,
            "111",
            "us-east-1",
            &format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName=web&GroupDescription=web"),
        )
        .await;
        (vpc, subnet, id(&body, "groupId"))
    }

    #[tokio::test]
    async fn describe_instances_returns_one_result_for_a_repeated_id() {
        let h = Ec2Handler::with_instance_runtime(mock_runtime(false).await);
        let (_, subnet, _) = instance_network(&h).await;
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}"),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let instance = id(&body, "instanceId");
        let request =
            format!("Action=DescribeInstances&InstanceId.1={instance}&InstanceId.2={instance}");
        let (status, body) = call(&h, "111", "us-east-1", &request).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body.matches("<instanceId>").count(), 1);
        assert_eq!(id(&body, "instanceId"), instance);

        let request = format!("{request}&InstanceId.3=i-00000000000000000");
        let (status, body) = call(&h, "111", "us-east-1", &request).await;
        assert_eq!(status, 400, "{body}");
        assert!(
            body.contains("<Code>InvalidInstanceID.NotFound</Code>"),
            "{body}"
        );
        assert!(body.contains("i-00000000000000000"), "{body}");
    }

    #[tokio::test]
    async fn describe_instances_paginates_filtered_tags_and_rejects_foreign_cursors() {
        let h = Ec2Handler::with_instance_runtime(mock_runtime(false).await);
        let (_, subnet, _) = instance_network(&h).await;
        let launch = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}&TagSpecification.1.ResourceType=instance&TagSpecification.1.Tag.1.Key=Name&TagSpecification.1.Tag.1.Value=");
        let mut expected = Vec::new();
        for name in [
            "match", "match", "match", "other", "match", "match", "match",
        ] {
            let (status, body) = call(&h, "111", "us-east-1", &format!("{launch}{name}")).await;
            assert_eq!(status, 200, "{body}");
            assert!(body.contains(&format!("<value>{name}</value>")));
            if name == "match" {
                expected.push(id(&body, "instanceId"));
            }
        }
        expected.sort();
        let describe =
            "Action=DescribeInstances&Filter.1.Name=tag%3AName&Filter.1.Value.1=match&MaxResults=5";
        let (status, first) = call(&h, "111", "us-east-1", describe).await;
        assert_eq!(status, 200, "{first}");
        assert_eq!(first.matches("<instanceId>").count(), 5);
        for id in &expected[..5] {
            assert!(first.contains(id));
        }
        let next = id(&first, "nextToken");
        let request = format!("{describe}&NextToken={next}");
        let (status, last) = call(&h, "111", "us-east-1", &request).await;
        assert_eq!(status, 200, "{last}");
        assert_eq!(last.matches("<instanceId>").count(), 1);
        assert_eq!(id(&last, "instanceId"), expected[5]);
        assert!(!last.contains("<nextToken>"));
        for (account, region) in [("222", "us-east-1"), ("111", "us-east-2")] {
            let (status, error) = call(&h, account, region, &request).await;
            assert_eq!(status, 400);
            assert!(error.contains("<Code>InvalidNextToken</Code>"));
        }
        let empty = describe.replace("Value.1=match", "Value.1=absent");
        let (status, body) = call(&h, "111", "us-east-1", &empty).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<reservationSet></reservationSet>"));

        let credits = "Action=DescribeInstanceCreditSpecifications&Filter.1.Name=instance-id&Filter.1.Value.1=i-*&MaxResults=5";
        let (status, first) = call(&h, "111", "us-east-1", credits).await;
        assert_eq!(status, 200, "{first}");
        assert_eq!(
            first.matches("<cpuCredits>unlimited</cpuCredits>").count(),
            5
        );
        let token = id(&first, "nextToken");
        let (status, last) = call(
            &h,
            "111",
            "us-east-1",
            &format!("{credits}&NextToken={token}"),
        )
        .await;
        assert_eq!(status, 200, "{last}");
        assert_eq!(
            last.matches("<cpuCredits>unlimited</cpuCredits>").count(),
            2
        );
        assert!(!last.contains("<nextToken>"));
    }

    #[tokio::test]
    async fn describe_regions_supports_named_regions_and_opt_in_filter() {
        let h = Ec2Handler::default();
        let (status, body) = call(
            &h,
            "111",
            "us-east-2",
            "Action=DescribeRegions&RegionName.1=us-east-1",
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body.matches("<regionName>").count(), 1);
        assert_eq!(id(&body, "regionName"), "us-east-1");
        assert_eq!(id(&body, "regionEndpoint"), "ec2.us-east-1.amazonaws.com");
        assert_eq!(id(&body, "optInStatus"), "opt-in-not-required");

        let filter =
            "Action=DescribeRegions&Filter.1.Name=opt-in-status&Filter.1.Value.1=not-opted-in";
        let (_, default) = call(&h, "111", "us-east-1", filter).await;
        assert!(default.contains("<regionInfo></regionInfo>"));
        let (status, all) =
            call(&h, "111", "us-east-1", &format!("{filter}&AllRegions=true")).await;
        assert_eq!(status, 200, "{all}");
        assert!(all.contains("<regionName>af-south-1</regionName>"));
        assert!(!all.contains("<regionName>us-east-1</regionName>"));
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=DescribeRegions&RegionName.1=us-test-99",
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("<Code>InvalidParameterValue</Code>"));
    }

    #[tokio::test]
    async fn instance_run_is_scoped_idempotent_and_cleans_up() {
        let runtime = mock_runtime(false).await;
        let h = Ec2Handler::with_instance_runtime(runtime);
        let (vpc, subnet, sg) = instance_network(&h).await;
        let request = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}&SecurityGroupId.1={sg}&ClientToken=once");
        let (status, body) = call(&h, "111", "us-east-1", &request).await;
        assert_eq!(status, 200, "{body}");
        let instance = id(&body, "instanceId");
        let ip: Ipv4Addr = id(&body, "privateIpAddress").parse().unwrap();
        let zone = id(&body, "availabilityZone");
        assert!(body.contains("<name>running</name>"));
        let primary = request
            .replace("&SubnetId=", "&NetworkInterface.1.SubnetId=")
            .replace(
                "&SecurityGroupId.1=",
                "&NetworkInterface.1.SecurityGroupId.1=",
            );
        let primary = format!(
            "{primary}&NetworkInterface.1.DeviceIndex=0&NetworkInterface.1.AssociatePublicIpAddress=false"
        );
        let (status, body) = call(&h, "111", "us-east-1", &primary).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(id(&body, "instanceId"), instance);
        assert!(!body.contains("<publicIp>"), "{body}");
        let credits =
            format!("Action=DescribeInstanceCreditSpecifications&InstanceId.1={instance}");
        let (status, body) = call(&h, "111", "us-east-1", &credits).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<instanceCreditSpecificationSet>"), "{body}");
        assert_eq!(id(&body, "cpuCredits"), "unlimited");
        assert_eq!(id(&body, "instanceId"), instance);
        let (status, body) = call(&h, "222", "us-east-1", &credits).await;
        assert_eq!(status, 400, "{body}");
        assert!(
            body.contains("<Code>InvalidInstanceID.NotFound</Code>"),
            "{body}"
        );
        for (bad, code) in [
            (
                primary.replace(
                    "AssociatePublicIpAddress=false",
                    "AssociatePublicIpAddress=true",
                ),
                "IdempotentParameterMismatch",
            ),
            (
                primary.replace(
                    "AssociatePublicIpAddress=false",
                    "AssociatePublicIpAddress=no",
                ),
                "InvalidParameterValue",
            ),
            (
                format!("{primary}&NetworkInterface.2.DeviceIndex=1"),
                "UnsupportedOperation",
            ),
            (
                format!("{primary}&SubnetId={subnet}"),
                "InvalidParameterCombination",
            ),
        ] {
            let (status, body) = call(&h, "111", "us-east-1", &bad).await;
            assert_eq!(status, 400, "{body}");
            assert!(body.contains(&format!("<Code>{code}</Code>")), "{body}");
        }
        for placement in [
            &request,
            &format!("{request}&Placement.AvailabilityZone="),
            &format!("{request}&Placement.AvailabilityZone={zone}"),
        ] {
            let (status, body) = call(&h, "111", "us-east-1", placement).await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(id(&body, "instanceId"), instance);
        }
        let mismatched = format!("{request}&Placement.AvailabilityZone=us-west-2a");
        let (status, body) = call(&h, "111", "us-east-1", &mismatched).await;
        assert_eq!(status, 400);
        assert!(body.contains("<Code>InvalidParameterCombination</Code>"));
        assert!(h
            .resolve_target("111", "us-east-1", &vpc, ip, 8080)
            .is_some());
        assert!(h
            .resolve_target("222", "us-east-1", &vpc, ip, 8080)
            .is_none());
        assert!(h.resolve_target("111", "us-east-1", &vpc, ip, 80).is_none());
        let (status, body) = call(&h, "111", "us-east-1", &format!("{request}&MaxCount=2")).await;
        assert_eq!(status, 400);
        assert!(body.contains("InvalidParameterValue") || body.contains("UnsupportedOperation"));
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSubnet&SubnetId={subnet}")
            )
            .await
            .0,
            400
        );
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=TerminateInstances&InstanceId.1={instance}"),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(h
            .resolve_target("111", "us-east-1", &vpc, ip, 8080)
            .is_none());
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSubnet&SubnetId={subnet}")
            )
            .await
            .0,
            200
        );
    }

    #[tokio::test]
    async fn instance_runtime_failure_rolls_back_eni_and_token() {
        use std::sync::atomic::Ordering;

        let runtime = mock_runtime(true).await;
        let h = Ec2Handler::with_instance_runtime(runtime.clone());
        let (_, subnet, _) = instance_network(&h).await;
        let request = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}&ClientToken=failed");
        let (status, error) = call(&h, "111", "us-east-1", &request).await;
        assert_eq!(status, 500);
        assert!(error.contains("<Code>InternalError</Code>"));
        assert!(error.contains("LocallyCloud could not prepare the built-in EC2 image"));
        let (_, body) = call(&h, "111", "us-east-1", "Action=DescribeNetworkInterfaces").await;
        assert!(body.contains("<networkInterfaceSet></networkInterfaceSet>"));

        runtime.fail_start.store(false, Ordering::SeqCst);
        let (status, body) = call(&h, "111", "us-east-1", &request).await;
        assert_eq!(status, 200, "{body}");
        let instance = id(&body, "instanceId");
        let (status, replay) = call(&h, "111", "us-east-1", &request).await;
        assert_eq!(status, 200, "{replay}");
        assert_eq!(id(&replay, "instanceId"), instance);
        assert_eq!(runtime.starts.load(Ordering::SeqCst), 2);
        let (status, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=TerminateInstances&InstanceId.1={instance}"),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteSubnet&SubnetId={subnet}")
            )
            .await
            .0,
            200
        );
    }

    #[tokio::test]
    async fn public_nat_routes_require_igw_eip_and_egress_then_clean_up() {
        use locallycloud_state::resource_lifetimes::{self, ResourceKind as BillingKind};
        let directory = std::env::temp_dir().join(resource_id("ec2-nat-billing"));
        let db = Arc::new(StateDb::open(directory.join("state.sqlite3")).unwrap());
        let persistence = Arc::new(
            persistence::Persistence::new(
                db.clone(),
                locallycloud_state::StateCipher::with_key(&[3; 32]),
            )
            .unwrap(),
        );
        let h = Ec2Handler {
            persistence: Some(persistence.clone()),
            ..Ec2Handler::default()
        };
        let intervals = |kind| {
            resource_lifetimes::load(&db.connection().unwrap(), "111", "us-east-1", kind, 0, 10)
                .unwrap()
        };
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=198.18.0.0%2F16",
        )
        .await;
        let vpc = id(&body, "vpcId");
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=198.18.1.0%2F24"),
        )
        .await;
        let public_subnet = id(&body, "subnetId");
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=198.18.2.0%2F24"),
        )
        .await;
        let private_subnet = id(&body, "subnetId");
        let (_, body) = call(&h, "111", "us-east-1", "Action=CreateInternetGateway").await;
        let igw = id(&body, "internetGatewayId");
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=AttachInternetGateway&InternetGatewayId={igw}&VpcId={vpc}")
            )
            .await
            .0,
            200
        );
        let (_, body) = call(&h, "111", "us-east-1", "Action=AllocateAddress&Domain=vpc").await;
        let eip = id(&body, "allocationId");
        let create_nat = format!("Action=CreateNatGateway&SubnetId={public_subnet}&AllocationId={eip}&ClientToken=nat-once");
        let (_, body) = call(&h, "111", "us-east-1", &create_nat).await;
        let nat = id(&body, "natGatewayId");
        assert!(body.contains("<availabilityMode>zonal</availabilityMode>"));
        assert_eq!(intervals(BillingKind::ElasticIpv4).len(), 1);
        assert_eq!(intervals(BillingKind::ZonalNatGateway).len(), 1);
        let (_, retry) = call(&h, "111", "us-east-1", &create_nat).await;
        assert_eq!(id(&retry, "natGatewayId"), nat);
        let (_, mismatch) = call(&h, "111", "us-east-1", &format!("Action=CreateNatGateway&SubnetId={private_subnet}&AllocationId={eip}&ClientToken=nat-once")).await;
        assert!(mismatch.contains("IdempotentParameterMismatch"));
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateRouteTable&VpcId={vpc}"),
        )
        .await;
        let public_table = id(&body, "routeTableId");
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateRouteTable&VpcId={vpc}"),
        )
        .await;
        let private_table = id(&body, "routeTableId");
        assert_eq!(call(&h, "111", "us-east-1", &format!("Action=AssociateRouteTable&RouteTableId={public_table}&SubnetId={public_subnet}")).await.0, 200);
        assert_eq!(call(&h, "111", "us-east-1", &format!("Action=AssociateRouteTable&RouteTableId={private_table}&SubnetId={private_subnet}")).await.0, 200);
        assert_eq!(call(&h, "111", "us-east-1", &format!("Action=CreateRoute&RouteTableId={private_table}&DestinationCidrBlock=0.0.0.0%2F0&NatGatewayId={nat}")).await.0, 200);
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateNetworkInterface&SubnetId={private_subnet}"),
        )
        .await;
        let eni = id(&body, "networkInterfaceId");
        let destination = "1.1.1.1".parse().unwrap();
        assert!(!h.public_tcp_access("111", "us-east-1", &eni, destination, 443));
        assert_eq!(call(&h, "111", "us-east-1", &format!("Action=CreateRoute&RouteTableId={public_table}&DestinationCidrBlock=0.0.0.0%2F0&GatewayId={igw}")).await.0, 200);
        assert!(h.public_tcp_access("111", "us-east-1", &eni, destination, 443));
        let local_route =
            format!("RouteTableId={private_table}&DestinationCidrBlock=198.18.0.0%2F16");
        let redirect = format!("Action=ReplaceRoute&{local_route}&NatGatewayId={nat}");
        assert_eq!(call(&h, "111", "us-east-1", &redirect).await.0, 200);
        let internal_address = "198.18.2.10".parse().unwrap();
        assert!(!h.public_tcp_access("111", "us-east-1", &eni, internal_address, 443));
        assert!(h.public_tcp_access("111", "us-east-1", &eni, destination, 443));
        let restore = format!("Action=ReplaceRoute&{local_route}&LocalTarget=true");
        assert_eq!(call(&h, "111", "us-east-1", &restore).await.0, 200);
        assert!(!h.public_tcp_access("111", "us-east-1", &eni, "127.0.0.1".parse().unwrap(), 443));
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=ReleaseAddress&AllocationId={eip}")
            )
            .await
            .0,
            400
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteNatGateway&NatGatewayId={nat}")
            )
            .await
            .0,
            200
        );
        let (_, routes) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=DescribeRouteTables&RouteTableId.1={private_table}"),
        )
        .await;
        assert!(routes.contains(&format!(
            "<natGatewayId>{nat}</natGatewayId><state>blackhole</state>"
        )));
        assert!(!h.public_tcp_access("111", "us-east-1", &eni, destination, 443));
        assert!(!h.public_nat_route("111", "us-east-1", &eni));
        let address_intervals = intervals(BillingKind::ElasticIpv4);
        assert_eq!(address_intervals.len(), 1);
        assert!(address_intervals[0].ended_ms.is_none());
        assert!(intervals(BillingKind::ZonalNatGateway)[0]
            .ended_ms
            .is_some());
        assert_eq!(call(&h, "111", "us-east-1", &format!("Action=DeleteRoute&RouteTableId={private_table}&DestinationCidrBlock=0.0.0.0%2F0")).await.0, 200);
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=ReleaseAddress&AllocationId={eip}")
            )
            .await
            .0,
            200
        );
        drop(h);
        persistence.restore(&Ec2Handler::default()).unwrap();
        let addresses = intervals(BillingKind::ElasticIpv4);
        assert_eq!(addresses.len(), 1);
        assert!(addresses[0].ended_ms.is_some());
        assert_eq!(intervals(BillingKind::ZonalNatGateway).len(), 1);
        drop((persistence, db));
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }

    #[tokio::test]
    async fn regional_nat_uses_vpc_and_automatic_addressing() {
        let h = Ec2Handler::default();
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.60.0.0%2F16",
        )
        .await;
        let vpc = id(&body, "vpcId");
        let (_, body) = call(&h, "111", "us-east-1", "Action=CreateInternetGateway").await;
        let igw = id(&body, "internetGatewayId");
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=AttachInternetGateway&InternetGatewayId={igw}&VpcId={vpc}")
            )
            .await
            .0,
            200
        );
        let (_, body) = call(
            &h,
            "111",
            "us-east-1",
            &format!("Action=CreateNatGateway&AvailabilityMode=regional&VpcId={vpc}"),
        )
        .await;
        assert!(body.contains("<availabilityMode>regional</availabilityMode>"));
        let nat = id(&body, "natGatewayId");
        let (status, body) = call(&h, "111", "us-east-1", &format!("Action=CreateNatGateway&AvailabilityMode=regional&VpcId={vpc}&SubnetId=subnet-fake")).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("InvalidParameterCombination"));
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DetachInternetGateway&InternetGatewayId={igw}&VpcId={vpc}")
            )
            .await
            .0,
            400
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DeleteNatGateway&NatGatewayId={nat}")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            call(
                &h,
                "111",
                "us-east-1",
                &format!("Action=DetachInternetGateway&InternetGatewayId={igw}&VpcId={vpc}")
            )
            .await
            .0,
            200
        );
    }
    #[tokio::test]
    async fn elastic_addresses_are_unique_across_scopes_and_reusable_after_release() {
        let handler = Ec2Handler::default();
        let mut addresses = std::collections::HashSet::new();
        let mut first_allocation = String::new();
        let mut first_ip = String::new();
        for index in 0..254 {
            let account = if index % 2 == 0 { "111" } else { "222" };
            let region = if index % 3 == 0 {
                "us-east-1"
            } else {
                "us-west-2"
            };
            let (status, xml) = call(
                &handler,
                account,
                region,
                "Action=AllocateAddress&Domain=vpc",
            )
            .await;
            assert_eq!(status, 200);
            let ip = id(&xml, "publicIp");
            assert!(
                addresses.insert(ip.clone()),
                "duplicate public address {ip}"
            );
            if index == 0 {
                first_allocation = id(&xml, "allocationId");
                first_ip = ip;
            }
        }
        let (status, xml) = call(
            &handler,
            "333",
            "us-east-1",
            "Action=AllocateAddress&Domain=vpc",
        )
        .await;
        assert_eq!(status, 400);
        assert!(xml.contains("AddressLimitExceeded"));
        assert_eq!(
            call(
                &handler,
                "111",
                "us-east-1",
                &format!("Action=ReleaseAddress&AllocationId={first_allocation}")
            )
            .await
            .0,
            200
        );
        let (_, xml) = call(
            &handler,
            "333",
            "us-east-1",
            "Action=AllocateAddress&Domain=vpc",
        )
        .await;
        assert_eq!(id(&xml, "publicIp"), first_ip);
    }
}
