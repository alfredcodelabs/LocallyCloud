use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, Weak};
#[cfg(test)]
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::AuthorizationRequest;
use locallycloud_core::integration::secretsmanager::{RdsManagedSecretError, RdsManagedSecrets};
use locallycloud_core::integration::{identity, request_context, RequestIdentity};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use locallycloud_ec2::{Ec2Handler, TaskNetworkLease};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use tokio::process::Command;
use tokio::sync::{oneshot, Mutex};
use tokio::task::{JoinHandle, JoinSet};

use crate::runtime::{self, PostgresRuntime};
use crate::version::EngineVersion;
#[path = "oci.rs"]
mod oci;
use oci::{Command as DatabaseCommand, Engine as OciEngine, Runtime as DatabaseRuntime};

#[path = "storage_maintenance.rs"]
mod storage_maintenance;
use storage_maintenance::{
    Maintenance, PendingModification, StorageSettings, Window, MINIMUM_WINDOW_MINUTES,
};

const XMLNS: &str = "http://rds.amazonaws.com/doc/2014-10-31/";
const DEFAULT_POSTGRES_CLASS: &str = "db.t3.micro";
const GRAVITON_POSTGRES_CLASS: &str = "db.t4g.micro";
const MIN_LOCAL_STORAGE_GIB: u32 = 20;
const MAX_LOCAL_STORAGE_GIB: u32 = 100;
const MIN_STORAGE_INCREASE_PERCENT: u32 = 10;
const INTERNAL_POSTGRES_ROLE: &str = "__locallycloud_admin";
const RDS_SUPERUSER_ROLE: &str = "rds_superuser";
type Key = (String, String, String);
const MAX_RESTORING_INSTANCES: usize = 2;
const RESTARTING: &str = "restarting";

#[derive(Default)]
enum InstanceRecovery {
    #[default]
    Idle,
    Running {
        stop: oneshot::Sender<()>,
        worker: JoinHandle<()>,
    },
    Stopped,
}

struct PasswordFile(PathBuf);
impl Drop for PasswordFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Instance {
    id: String,
    #[serde(default)]
    engine_version: Option<EngineVersion>,
    account: String,
    region: String,
    username: String,
    #[serde(default)]
    separate_admin: bool,
    db_name: String,
    class: String,
    storage: u32,
    #[serde(default)]
    storage_settings: StorageSettings,
    port: u16,
    status: String,
    error: Option<String>,
    #[serde(default)]
    replica_source: Option<String>,
    #[serde(default)]
    cluster_id: Option<String>,
    #[serde(default)]
    vpc: Option<VpcAttachment>,
    #[serde(default)]
    socket_token: String,
    #[serde(default)]
    dbi_resource_id: String,
    #[serde(default = "enabled")]
    auto_minor_version_upgrade: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preferred_maintenance_window: Option<String>,
    #[serde(
        default,
        alias = "pending_storage",
        skip_serializing_if = "Option::is_none"
    )]
    pending_modification: Option<PendingModification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    master_user_secret: Option<ManagedPassword>,
}

impl Instance {
    fn admin_username(&self) -> &str {
        if self.separate_admin {
            INTERNAL_POSTGRES_ROLE
        } else {
            &self.username
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct ManagedPassword {
    ownership_token: String,
    state: ManagedPasswordState,
}

#[derive(Clone, Serialize, Deserialize)]
enum ManagedPasswordState {
    Provisioning(Option<MasterUserSecret>),
    Active(MasterUserSecret),
}

#[derive(Clone, Serialize, Deserialize)]
struct MasterUserSecret {
    arn: String,
    kms_key_id: Option<String>,
}

enum MasterPasswordInput {
    Provided(String),
    Managed(Arc<dyn RdsManagedSecrets>),
}

enum ManagedPasswordOperation {
    Create { managed: bool },
    Delete,
}

fn enabled() -> bool {
    true
}

/// `AutoMinorVersionUpgrade` is recorded and reported; the emulator never upgrades by itself.
fn auto_minor_version_upgrade(input: &Input) -> Result<Option<bool>, Error> {
    match input.get("AutoMinorVersionUpgrade") {
        None => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some(_) => Err(Error::invalid(
            "AutoMinorVersionUpgrade must be true or false",
        )),
    }
}

// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBInstance.html
fn preferred_maintenance_window(input: &Input) -> Result<Option<&str>, Error> {
    const PARAMETER: &str = "PreferredMaintenanceWindow";
    let Some(raw) = input.get(PARAMETER) else {
        return Ok(None);
    };
    if input.get("PreferredBackupWindow").is_some() {
        return Err(Error::unsupported("PreferredBackupWindow"));
    }
    if Window::parse(raw).is_some() {
        Ok(Some(raw))
    } else {
        Err(Error::invalid(format!(
            "{PARAMETER} must be a UTC window in ddd:hh24:mi-ddd:hh24:mi format lasting at least {MINIMUM_WINDOW_MINUTES} minutes"
        )))
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct VpcAttachment {
    subnet_group: String,
    subnet_id: String,
    security_group_ids: Vec<String>,
    private_ip: Ipv4Addr,
    client_port: u16,
}

#[derive(Clone, Serialize, Deserialize)]
struct DbSubnetGroup {
    name: String,
    description: String,
    account: String,
    region: String,
    vpc_id: String,
    subnets: Vec<(String, String)>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Cluster {
    id: String,
    #[serde(default)]
    engine_version: Option<EngineVersion>,
    account: String,
    region: String,
    username: String,
    db_name: String,
    writer_id: Option<String>,
    #[serde(default)]
    last_writer_port: Option<u16>,
    http_endpoint_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct RdsClusterEndpoint {
    pub socket_dir: PathBuf,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub http_endpoint_enabled: bool,
    pub status: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Snapshot {
    id: String,
    source: Instance,
    status: String,
    #[serde(default)]
    error: Option<String>,
}

pub struct RdsHandler {
    root: PathBuf,
    root_lease: Arc<locallycloud_state::StateLease>,
    engine: Arc<OciEngine>,
    #[cfg(test)]
    host_override: Option<PostgresRuntime>,
    pg_bin_dir: Option<PathBuf>,
    runtime_config: crate::RdsRuntimeConfig,
    instances: Arc<Mutex<HashMap<Key, Instance>>>,
    snapshots: Arc<Mutex<HashMap<Key, Snapshot>>>,
    clusters: Arc<Mutex<HashMap<Key, Cluster>>>,
    subnet_groups: Mutex<HashMap<Key, DbSubnetGroup>>,
    network_leases: Arc<Mutex<HashMap<Key, TaskNetworkLease>>>,
    ec2: RwLock<Option<Arc<Ec2Handler>>>,
    managed_secrets: Option<Arc<dyn RdsManagedSecrets>>,
    registry: Weak<ServiceRegistry>,
    jobs: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    instance_recovery: std::sync::Mutex<InstanceRecovery>,
    maintenance: Maintenance,
}

impl RdsHandler {
    #[cfg(test)]
    pub fn new(root: PathBuf) -> Result<Self, locallycloud_state::StateError> {
        let packs = root.join("runtime-packs");
        Self::with_runtime_configuration(root, None, packs, Default::default())
    }

    pub fn with_runtime_configuration(
        root: PathBuf,
        pg_bin_dir: Option<PathBuf>,
        runtime_packs: PathBuf,
        runtime_config: crate::RdsRuntimeConfig,
    ) -> Result<Self, locallycloud_state::StateError> {
        let root_lease = Arc::new(locallycloud_state::StateDb::lock_directory(&root)?);
        let pending_oci = oci::pending(&root);
        let mut instances = HashMap::new();
        let mut snapshots = HashMap::new();
        let mut clusters = HashMap::new();
        if let Ok(accounts) = std::fs::read_dir(&root) {
            for account in accounts.flatten() {
                if let Ok(regions) = std::fs::read_dir(account.path()) {
                    for region in regions.flatten() {
                        if let Ok(entries) = std::fs::read_dir(region.path().join("instances")) {
                            for entry in entries.flatten() {
                                let metadata = entry.path().join("meta.json");
                                if let Ok(bytes) = std::fs::read(metadata) {
                                    if let Ok(mut instance) =
                                        serde_json::from_slice::<Instance>(&bytes)
                                    {
                                        if instance.cluster_id.is_some()
                                            && !entry.path().join("data").exists()
                                        {
                                            instance.status = "failed".to_owned();
                                            instance.error = Some("Aurora writer data is retained by cluster or missing".to_owned());
                                            if let Ok(serialized) = serde_json::to_vec(&instance) {
                                                let _ = std::fs::write(
                                                    entry.path().join("meta.json"),
                                                    serialized,
                                                );
                                            }
                                        } else if instance.status == "available"
                                            || instance.status == "backing-up"
                                        {
                                            instance.status = RESTARTING.to_owned();
                                        } else if instance.status == "creating"
                                            || instance.status == "restoring"
                                            || instance.status == "modifying"
                                            || instance.status == "deleting"
                                        {
                                            let _ =
                                                std::fs::remove_file(entry.path().join("password"));
                                            instance.status = "failed".to_owned();
                                            instance.error = Some(
                                                "Operation interrupted by server restart"
                                                    .to_owned(),
                                            );
                                            if let Ok(serialized) = serde_json::to_vec(&instance) {
                                                let _ = std::fs::write(
                                                    entry.path().join("meta.json"),
                                                    serialized,
                                                );
                                            }
                                        }
                                        if !valid_socket_token(&instance.socket_token)
                                            || instance.dbi_resource_id.is_empty()
                                        {
                                            if !valid_socket_token(&instance.socket_token) {
                                                instance.socket_token = new_socket_token();
                                            }
                                            if instance.dbi_resource_id.is_empty() {
                                                instance.dbi_resource_id = new_dbi_resource_id();
                                            }
                                            if let Ok(serialized) = serde_json::to_vec(&instance) {
                                                let _ = std::fs::write(
                                                    entry.path().join("meta.json"),
                                                    serialized,
                                                );
                                            }
                                        }
                                        instances.insert(
                                            (
                                                instance.account.clone(),
                                                instance.region.clone(),
                                                instance.id.clone(),
                                            ),
                                            instance,
                                        );
                                    }
                                }
                            }
                        }
                        if let Ok(entries) = std::fs::read_dir(region.path().join("clusters")) {
                            for entry in entries.flatten() {
                                if let Ok(bytes) = std::fs::read(entry.path().join("cluster.json"))
                                {
                                    if let Ok(cluster) = serde_json::from_slice::<Cluster>(&bytes) {
                                        clusters.insert(
                                            (
                                                cluster.account.clone(),
                                                cluster.region.clone(),
                                                cluster.id.clone(),
                                            ),
                                            cluster,
                                        );
                                    }
                                }
                            }
                        }
                        if let Ok(entries) = std::fs::read_dir(region.path().join("snapshots")) {
                            for entry in entries.flatten() {
                                if let Ok(bytes) = std::fs::read(entry.path().join("snapshot.json"))
                                {
                                    if let Ok(mut snapshot) =
                                        serde_json::from_slice::<Snapshot>(&bytes)
                                    {
                                        if snapshot.status == "creating" {
                                            snapshot.status = "failed".to_owned();
                                            snapshot.error = Some(
                                                "Snapshot interrupted by server restart".to_owned(),
                                            );
                                            if let Ok(serialized) = serde_json::to_vec(&snapshot) {
                                                let _ = std::fs::write(
                                                    entry.path().join("snapshot.json"),
                                                    serialized,
                                                );
                                            }
                                            if !pending_oci {
                                                if let Ok(partials) =
                                                    std::fs::read_dir(entry.path())
                                                {
                                                    for partial in partials.flatten() {
                                                        if partial
                                                            .file_name()
                                                            .to_string_lossy()
                                                            .starts_with("data.tmp-")
                                                        {
                                                            let _ = std::fs::remove_dir_all(
                                                                partial.path(),
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        snapshots.insert(
                                            (
                                                snapshot.source.account.clone(),
                                                snapshot.source.region.clone(),
                                                snapshot.id.clone(),
                                            ),
                                            snapshot,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for cluster in clusters.values_mut() {
            if let Some(writer_id) = &cluster.writer_id {
                let writer = instances.get(&(
                    cluster.account.clone(),
                    cluster.region.clone(),
                    writer_id.clone(),
                ));
                let cluster_dir = root
                    .join(&cluster.account)
                    .join(&cluster.region)
                    .join("clusters")
                    .join(&cluster.id);
                if writer.is_some_and(|writer| {
                    writer.status == RESTARTING || writer.status == "available"
                }) {
                    let _ = std::fs::remove_file(cluster_dir.join("master-password"));
                } else if writer.is_none() {
                    cluster.writer_id = None;
                    if let Ok(bytes) = serde_json::to_vec(cluster) {
                        let temp = cluster_dir.join("cluster.json.tmp");
                        if std::fs::write(&temp, bytes).is_ok() {
                            let _ = std::fs::rename(temp, cluster_dir.join("cluster.json"));
                        }
                    }
                }
            }
        }
        let subnet_groups = load_subnet_groups(&root);
        let engine = Arc::new(OciEngine::new(
            root.clone(),
            root_lease.clone(),
            runtime_packs,
            runtime_config,
        ));
        Ok(Self {
            root,
            engine,
            #[cfg(test)]
            host_override: None,
            pg_bin_dir,
            runtime_config,
            root_lease,
            instances: Arc::new(Mutex::new(instances)),
            snapshots: Arc::new(Mutex::new(snapshots)),
            clusters: Arc::new(Mutex::new(clusters)),
            subnet_groups: Mutex::new(subnet_groups),
            network_leases: Arc::new(Mutex::new(HashMap::new())),
            ec2: RwLock::new(None),
            managed_secrets: None,
            registry: Weak::new(),
            jobs: std::sync::Mutex::new(Vec::new()),
            instance_recovery: Default::default(),
            maintenance: Maintenance::default(),
        })
    }

    #[cfg(test)]
    pub fn with_postgres(
        root: PathBuf,
        runtime: PostgresRuntime,
    ) -> Result<Self, locallycloud_state::StateError> {
        let mut handler = Self::new(root)?;
        handler.host_override = Some(runtime);
        Ok(handler)
    }

    pub async fn recover_runtime(&self) -> Result<(), String> {
        self.engine.ensure_recovered().await
    }

    /// Schedule persisted running instances after their network leases have been restored.
    pub async fn resume_instances(self: &Arc<Self>) {
        let pending: Vec<_> = self
            .instances
            .lock()
            .await
            .iter()
            .filter(|(_, instance)| instance.status == RESTARTING)
            .map(|(key, instance)| (key.clone(), instance.dbi_resource_id.clone()))
            .collect();
        if pending.is_empty() {
            return;
        }
        let mut recovery = self
            .instance_recovery
            .lock()
            .expect("RDS instance recovery lock");
        if !matches!(*recovery, InstanceRecovery::Idle) {
            return;
        }
        let (stop, mut stopping) = oneshot::channel();
        let handler = self.clone();
        let worker = tokio::spawn(async move {
            let mut active = JoinSet::new();
            for (key, incarnation) in pending {
                if !matches!(
                    stopping.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ) {
                    break;
                }
                if active.len() == MAX_RESTORING_INSTANCES {
                    tokio::select! {
                        biased;
                        _ = &mut stopping => break,
                        _ = active.join_next() => {}
                    }
                }
                let handler = handler.clone();
                active.spawn(async move { handler.restore_instance(&key, &incarnation).await });
            }
            while active.join_next().await.is_some() {}
        });
        *recovery = InstanceRecovery::Running { stop, worker };
    }

    pub async fn recover_managed_passwords(&self) -> Result<(), String> {
        let Some(secrets) = &self.managed_secrets else {
            return Ok(());
        };
        let interrupted = self
            .instances
            .lock()
            .await
            .iter()
            .filter(|(_, instance)| {
                instance.status == "failed"
                    && matches!(
                        instance
                            .master_user_secret
                            .as_ref()
                            .map(|secret| &secret.state),
                        Some(ManagedPasswordState::Provisioning(_))
                    )
            })
            .map(|(key, instance)| (key.clone(), instance.clone()))
            .collect::<Vec<_>>();
        let mut recovery = Ok(());
        for (key, mut instance) in interrupted {
            let directory = self.directory(&instance);
            if remove_managed_password(secrets.as_ref(), &mut instance)
                .await
                .is_err()
                || persist(&directory, &instance).await.is_err()
            {
                recovery = Err("Could not recover an interrupted RDS managed secret".to_owned());
            } else {
                self.instances.lock().await.insert(key, instance);
            }
        }
        recovery
    }

    fn master_password_input(&self, input: &Input) -> Result<MasterPasswordInput, Error> {
        let manage = input.get("ManageMasterUserPassword");
        let supplied = input.get("MasterUserPassword");
        if input.get("MasterUserSecretKmsKeyId").is_some() {
            return Err(Error::unsupported("MasterUserSecretKmsKeyId"));
        }
        match (manage, supplied) {
            (Some("true"), Some(_)) => Err(Error::new(
                "InvalidParameterCombination",
                "MasterUserPassword cannot be specified when ManageMasterUserPassword is true",
                400,
            )),
            (Some("true"), None) => self
                .managed_secrets
                .clone()
                .map(MasterPasswordInput::Managed)
                .ok_or_else(|| Error::unsupported("ManageMasterUserPassword")),
            (None | Some("false"), Some(password)) if !password.contains(['\n', '\r']) => {
                Ok(MasterPasswordInput::Provided(password.to_owned()))
            }
            (None | Some("false"), Some(_)) => {
                Err(Error::invalid("MasterUserPassword contains a newline"))
            }
            (None | Some("false"), None) => Err(Error::invalid("Missing MasterUserPassword")),
            (Some(_), _) => Err(Error::invalid(
                "ManageMasterUserPassword must be true or false",
            )),
        }
    }

    fn authorize_managed_password_operation(
        &self,
        request: &ServiceRequest,
        id: &str,
        operation: ManagedPasswordOperation,
    ) -> Result<(), Error> {
        let dispatcher = self
            .registry
            .upgrade()
            .and_then(|registry| registry.internal_dispatcher())
            .ok_or_else(|| Error::internal("RDS authorization is unavailable"))?;
        let mut context = request_context::verified_request_context(request);
        context.insert(
            "aws:ResourceAccount".to_owned(),
            vec![request.account_id.clone()],
        );
        let action = match operation {
            ManagedPasswordOperation::Create { managed } => {
                context.insert(
                    "rds:ManageMasterUserPassword".to_owned(),
                    vec![managed.to_string()],
                );
                "rds:CreateDBInstance"
            }
            ManagedPasswordOperation::Delete => "rds:DeleteDBInstance",
        };
        dispatcher
            .authorize_explained(AuthorizationRequest {
                request_identity: RequestIdentity {
                    account_id: request.account_id.clone(),
                    access_key_id: request
                        .headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .and_then(RequestIdentity::access_key_from_authorization),
                    arn: None,
                },
                delegated_identity: identity::trusted_role(request),
                source_service: "rds".to_owned(),
                action: action.to_owned(),
                resource: instance_arn(&request.region, &request.account_id, id),
                context,
            })
            .map_err(|refusal| Error::new("AccessDenied", refusal.message_or("Access denied"), 403))
    }

    async fn resolve_runtime(&self) -> Result<DatabaseRuntime, String> {
        #[cfg(test)]
        if let Some(runtime) = &self.host_override {
            return Ok(DatabaseRuntime::Host(runtime.clone(), self.runtime_config));
        }
        if let Some(directory) = &self.pg_bin_dir {
            return runtime::validate(directory, self.runtime_config.tool_check_timeout())
                .await
                .map(|runtime| DatabaseRuntime::Host(runtime, self.runtime_config))
                .map_err(|error| error.host_toolchain_message());
        }
        Ok(DatabaseRuntime::Oci(self.engine.clone()))
    }

    fn spawn_job(&self, job: impl std::future::Future<Output = ()> + Send + 'static) {
        let root_lease = self.root_lease.clone();
        let maintenance_changed = self.maintenance.changed.clone();
        let mut jobs = self.jobs.lock().expect("RDS jobs lock");
        jobs.retain(|job| !job.is_finished());
        jobs.push(tokio::spawn(async move {
            let _root_lease = root_lease;
            job.await;
            maintenance_changed.notify_one();
        }));
    }

    pub async fn attach_ec2(&self, ec2: Arc<Ec2Handler>) {
        *self.ec2.write().expect("RDS EC2 lock") = Some(ec2.clone());
        let instances: Vec<_> = self.instances.lock().await.values().cloned().collect();
        for mut instance in instances {
            let Some(vpc) = instance.vpc.as_mut() else {
                continue;
            };
            let Some(lease) = ec2.reserve_existing_task_network(
                &instance.account,
                &instance.region,
                &vpc.subnet_id,
                &vpc.security_group_ids,
                &instance.id,
            ) else {
                continue;
            };
            vpc.private_ip = lease.private_ip;
            let _ = lease.set_dns_name(&rds_hostname(&instance));
            let key = (
                instance.account.clone(),
                instance.region.clone(),
                instance.id.clone(),
            );
            if persist(&self.directory(&instance), &instance).await.is_ok() {
                self.instances.lock().await.insert(key.clone(), instance);
                self.network_leases.lock().await.insert(key, lease);
            }
        }
        if self
            .instances
            .lock()
            .await
            .values()
            .any(|instance| instance.pending_modification.is_some())
        {
            self.maintenance.start(self);
        }
    }

    fn ec2(&self) -> Result<Arc<Ec2Handler>, Error> {
        self.ec2
            .read()
            .expect("RDS EC2 lock")
            .clone()
            .ok_or_else(|| Error::internal("EC2 VPC service unavailable"))
    }

    async fn create_subnet_group(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Error> {
        let name = input.required("DBSubnetGroupName")?;
        validate_id(name)?;
        let description = input.required("DBSubnetGroupDescription")?;
        let subnet_ids = input.rds_members("SubnetIds", "SubnetIdentifier");
        if subnet_ids.len() < 2 {
            return Err(Error::invalid(
                "DB subnet group requires subnets in at least two Availability Zones",
            ));
        }
        let ec2 = self.ec2()?;
        let mut vpc_id = None;
        let mut subnets = Vec::new();
        for subnet_id in subnet_ids {
            let (subnet_vpc, zone, _) = ec2
                .subnet_description(&req.account_id, &req.region, &subnet_id)
                .ok_or_else(|| {
                    Error::new(
                        "DBSubnetGroupDoesNotCoverEnoughAZs",
                        "Subnet not found",
                        400,
                    )
                })?;
            if vpc_id.as_ref().is_some_and(|id| id != &subnet_vpc)
                || subnets.iter().any(|(id, _)| id == &subnet_id)
            {
                return Err(Error::invalid(
                    "DB subnet group subnets must be unique and in one VPC",
                ));
            }
            vpc_id = Some(subnet_vpc);
            subnets.push((subnet_id, zone));
        }
        if subnets
            .iter()
            .map(|(_, zone)| zone)
            .collect::<std::collections::HashSet<_>>()
            .len()
            < 2
        {
            return Err(Error::new(
                "DBSubnetGroupDoesNotCoverEnoughAZs",
                "DB subnet group requires two Availability Zones",
                400,
            ));
        }
        let group = DbSubnetGroup {
            name: name.to_owned(),
            description: description.to_owned(),
            account: req.account_id.clone(),
            region: req.region.clone(),
            vpc_id: vpc_id.expect("nonempty subnets"),
            subnets,
        };
        let key = (req.account_id.clone(), req.region.clone(), name.to_owned());
        let mut groups = self.subnet_groups.lock().await;
        if groups.contains_key(&key) {
            return Err(Error::new(
                "DBSubnetGroupAlreadyExists",
                "DB subnet group already exists",
                400,
            ));
        }
        persist_subnet_group(&self.root, &group)
            .await
            .map_err(Error::internal)?;
        let xml = subnet_group_xml(&group);
        groups.insert(key, group);
        Ok(format!("<DBSubnetGroup>{xml}</DBSubnetGroup>"))
    }

    async fn describe_subnet_groups(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Error> {
        let wanted = input.get("DBSubnetGroupName");
        let groups = self.subnet_groups.lock().await;
        let selected: Vec<_> = groups
            .values()
            .filter(|group| {
                group.account == req.account_id
                    && group.region == req.region
                    && wanted.is_none_or(|name| name == group.name)
            })
            .collect();
        if selected.is_empty() && wanted.is_some() {
            return Err(Error::new(
                "DBSubnetGroupNotFoundFault",
                "DB subnet group not found",
                404,
            ));
        }
        let mut xml = String::from("<DBSubnetGroups>");
        for group in selected {
            xml.push_str(&format!(
                "<DBSubnetGroup>{}</DBSubnetGroup>",
                subnet_group_xml(group)
            ));
        }
        xml.push_str("</DBSubnetGroups>");
        Ok(xml)
    }

    async fn delete_subnet_group(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Error> {
        let name = input.required("DBSubnetGroupName")?;
        let key = (req.account_id.clone(), req.region.clone(), name.to_owned());
        if self.instances.lock().await.values().any(|instance| {
            instance.account == req.account_id
                && instance.region == req.region
                && instance
                    .vpc
                    .as_ref()
                    .is_some_and(|vpc| vpc.subnet_group == name)
        }) {
            return Err(Error::new(
                "InvalidDBSubnetGroupStateFault",
                "DB subnet group is in use",
                400,
            ));
        }
        let mut groups = self.subnet_groups.lock().await;
        let group = groups.get(&key).ok_or_else(|| {
            Error::new(
                "DBSubnetGroupNotFoundFault",
                "DB subnet group not found",
                404,
            )
        })?;
        tokio::fs::remove_file(subnet_group_path(&self.root, group))
            .await
            .map_err(|error| Error::internal(error.to_string()))?;
        groups.remove(&key);
        Ok(String::new())
    }

    async fn list_tags(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        let arn = input.required("ResourceName")?;
        let prefix = format!("arn:aws:rds:{}:{}:", req.region, req.account_id);
        let resource = arn.strip_prefix(&prefix).ok_or_else(|| {
            Error::invalid("ResourceName must be an RDS ARN in the request account and Region")
        })?;
        if let Some(name) = resource.strip_prefix("subgrp:") {
            let key = (req.account_id.clone(), req.region.clone(), name.to_owned());
            if !self.subnet_groups.lock().await.contains_key(&key) {
                return Err(Error::new(
                    "DBSubnetGroupNotFoundFault",
                    "DB subnet group not found",
                    404,
                ));
            }
        } else if let Some(name) = resource.strip_prefix("db:") {
            let key = (req.account_id.clone(), req.region.clone(), name.to_owned());
            if !self.instances.lock().await.contains_key(&key) {
                return Err(Error::new(
                    "DBInstanceNotFound",
                    "DB instance not found",
                    404,
                ));
            }
        } else {
            return Err(Error::invalid(
                "ResourceName must identify a DB instance or DB subnet group",
            ));
        }
        Ok("<TagList/>".to_owned())
    }

    fn directory(&self, instance: &Instance) -> PathBuf {
        instance_directory(&self.root, instance)
    }

    fn cluster_directory(&self, cluster: &Cluster) -> PathBuf {
        self.root
            .join(&cluster.account)
            .join(&cluster.region)
            .join("clusters")
            .join(&cluster.id)
    }

    pub async fn resolve_cluster(
        &self,
        account: &str,
        region: &str,
        resource_arn: &str,
    ) -> Option<RdsClusterEndpoint> {
        let id = resource_arn.strip_prefix(&format!("arn:aws:rds:{region}:{account}:cluster:"))?;
        let key = (account.to_owned(), region.to_owned(), id.to_owned());
        let cluster = self.clusters.lock().await.get(&key).cloned()?;
        let writer_id = cluster.writer_id?;
        let writer_key = (account.to_owned(), region.to_owned(), writer_id);
        let writer = self.instances.lock().await.get(&writer_key).cloned()?;
        let status = writer.status.clone();
        Some(RdsClusterEndpoint {
            socket_dir: socket_dir(&writer),
            port: writer.port,
            database: cluster.db_name,
            username: cluster.username,
            http_endpoint_enabled: cluster.http_endpoint_enabled,
            status,
        })
    }

    fn snapshot_directory(&self, snapshot: &Snapshot) -> PathBuf {
        self.root
            .join(&snapshot.source.account)
            .join(&snapshot.source.region)
            .join("snapshots")
            .join(&snapshot.id)
    }

    async fn create_cluster(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        let id = input.required("DBClusterIdentifier")?;
        validate_id(id)?;
        if input.required("Engine")? != "aurora-postgresql" {
            return Err(Error::invalid(
                "Only Engine=aurora-postgresql is supported for DB clusters",
            ));
        }
        for field in [
            "DBSubnetGroupName",
            "VpcSecurityGroupIds.member.1",
            "KmsKeyId",
            "GlobalClusterIdentifier",
            "ReplicationSourceIdentifier",
            "ServerlessV2ScalingConfiguration.MinCapacity",
            "ManageMasterUserPassword",
        ] {
            if input.get(field).is_some() {
                return Err(Error::invalid(format!("{field} is unsupported")));
            }
        }
        if input.get("StorageEncrypted") == Some("true") {
            return Err(Error::invalid("StorageEncrypted is unsupported"));
        }
        validate_scope(&req.account_id, &req.region)?;
        let username = input.required("MasterUsername")?;
        validate_user(username)?;
        let password = input.required("MasterUserPassword")?;
        if password.contains(['\n', '\r']) {
            return Err(Error::invalid("Invalid MasterUserPassword"));
        }
        let db_name = input.get("DatabaseName").unwrap_or("postgres");
        validate_user(db_name)?;
        let engine_version = requested_version(input)?;
        let cluster = Cluster {
            id: id.to_owned(),
            engine_version: Some(engine_version),
            account: req.account_id.clone(),
            region: req.region.clone(),
            username: username.to_owned(),
            db_name: db_name.to_owned(),
            writer_id: None,
            last_writer_port: None,
            http_endpoint_enabled: input.get("EnableHttpEndpoint") == Some("true"),
        };
        let key = (
            cluster.account.clone(),
            cluster.region.clone(),
            cluster.id.clone(),
        );
        let directory = self.cluster_directory(&cluster);
        let mut clusters = self.clusters.lock().await;
        if clusters.contains_key(&key) {
            return Err(Error::new(
                "DBClusterAlreadyExistsFault",
                "DB cluster already exists",
                400,
            ));
        }
        tokio::fs::create_dir_all(&directory)
            .await
            .map_err(|e| Error::internal(e.to_string()))?;
        let secret_path = directory.join("master-password");
        use tokio::io::AsyncWriteExt;
        let written = async {
            let mut secret = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&secret_path)
                .await
                .map_err(|e| e.to_string())?;
            secret
                .write_all(password.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            persist_cluster(&directory, &cluster).await
        }
        .await;
        if let Err(error) = written {
            let _ = tokio::fs::remove_dir_all(&directory).await;
            return Err(Error::internal(error));
        }
        let response = format!("<DBCluster>{}</DBCluster>", cluster_xml(&cluster, None));
        clusters.insert(key, cluster);
        Ok(response)
    }

    async fn delete_cluster(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        let id = input.required("DBClusterIdentifier")?;
        let key = (req.account_id.clone(), req.region.clone(), id.to_owned());
        let mut clusters = self.clusters.lock().await;
        let cluster = clusters
            .get(&key)
            .cloned()
            .ok_or_else(|| Error::new("DBClusterNotFoundFault", "DB cluster not found", 404))?;
        let member_exists = self.instances.lock().await.values().any(|instance| {
            instance.account == req.account_id
                && instance.region == req.region
                && instance.cluster_id.as_deref() == Some(id)
        });
        if member_exists {
            return Err(Error::new(
                "InvalidDBClusterStateFault",
                "Delete DB instances first",
                400,
            ));
        }
        tokio::fs::remove_dir_all(self.cluster_directory(&cluster))
            .await
            .map_err(|e| Error::internal(e.to_string()))?;
        clusters.remove(&key);
        Ok(format!(
            "<DBCluster>{}</DBCluster>",
            cluster_xml(&cluster, None)
        ))
    }

    async fn describe_clusters(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Error> {
        let wanted = input.get("DBClusterIdentifier");
        let clusters: Vec<Cluster> = self
            .clusters
            .lock()
            .await
            .values()
            .filter(|cluster| {
                cluster.account == req.account_id
                    && cluster.region == req.region
                    && wanted.is_none_or(|id| id == cluster.id)
            })
            .cloned()
            .collect();
        if wanted.is_some() && clusters.is_empty() {
            return Err(Error::new(
                "DBClusterNotFoundFault",
                "DB cluster not found",
                404,
            ));
        }
        let instances = self.instances.lock().await;
        let mut xml = String::from("<DBClusters>");
        for cluster in clusters {
            let writer = cluster.writer_id.as_ref().and_then(|id| {
                instances.get(&(cluster.account.clone(), cluster.region.clone(), id.clone()))
            });
            xml.push_str("<DBCluster>");
            xml.push_str(&cluster_xml(&cluster, writer));
            xml.push_str("</DBCluster>");
        }
        xml.push_str("</DBClusters>");
        Ok(xml)
    }

    async fn create_aurora_writer(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Error> {
        reject_managed_password_options(input)?;
        let auto_upgrade = auto_minor_version_upgrade(input)?.unwrap_or(true);
        let id = input.required("DBInstanceIdentifier")?;
        validate_id(id)?;
        let cluster_id = input.required("DBClusterIdentifier")?;
        validate_id(cluster_id)?;
        for field in [
            "MasterUsername",
            "MasterUserPassword",
            "DBName",
            "AllocatedStorage",
            "DBSubnetGroupName",
            "VpcSecurityGroupIds.member.1",
            "KmsKeyId",
        ] {
            if input.get(field).is_some() {
                return Err(Error::invalid(format!(
                    "{field} is unsupported for an Aurora instance"
                )));
            }
        }
        let class = match input.get("DBInstanceClass") {
            None => {
                return Err(Error::new(
                    "MissingParameter",
                    "Missing DBInstanceClass",
                    400,
                ))
            }
            Some("db.t3.medium") => "db.t3.medium",
            Some("db.t3.micro") => {
                return Err(Error::invalid(
                    "DBInstanceClass=db.t3.micro is not compatible with Engine=aurora-postgresql",
                ));
            }
            Some(_) => {
                return Err(Error::invalid(
                    "Local implementation supports only DBInstanceClass=db.t3.medium for Aurora PostgreSQL",
                ));
            }
        };
        validate_scope(&req.account_id, &req.region)?;
        let cluster_key = (
            req.account_id.clone(),
            req.region.clone(),
            cluster_id.to_owned(),
        );
        let key = (req.account_id.clone(), req.region.clone(), id.to_owned());
        let runtime = self
            .resolve_runtime()
            .await
            .map_err(Error::runtime_unavailable)?;
        let preparing_cluster = self
            .clusters
            .lock()
            .await
            .get(&cluster_key)
            .cloned()
            .ok_or_else(|| Error::new("DBClusterNotFoundFault", "DB cluster not found", 404))?;
        let preparing_dir = self.cluster_directory(&preparing_cluster);
        let preparing_data = tokio::fs::try_exists(preparing_dir.join("data"))
            .await
            .map_err(|error| Error::internal(error.to_string()))?;
        let requested = match preparing_cluster.engine_version {
            Some(version) => version,
            None if preparing_data => oci::data_version(&preparing_dir)
                .await
                .map_err(Error::internal)?,
            None => EngineVersion::default(),
        };
        let writer_version = input
            .get("EngineVersion")
            .map(str::parse::<EngineVersion>)
            .transpose()
            .map_err(Error::invalid)?;
        let engine_version = runtime
            .prepare(requested)
            .await
            .map_err(Error::runtime_unavailable)?;
        if writer_version.is_some_and(|version| !version.matches(engine_version)) {
            return Err(Error::invalid(
                "Writer EngineVersion must match its DB cluster",
            ));
        }
        let mut clusters = self.clusters.lock().await;
        let cluster = clusters
            .get_mut(&cluster_key)
            .ok_or_else(|| Error::new("DBClusterNotFoundFault", "DB cluster not found", 404))?;
        if cluster.engine_version != preparing_cluster.engine_version {
            return Err(Error::new(
                "InvalidDBClusterStateFault",
                "Cluster changed during runtime preparation; retry",
                400,
            ));
        }
        if cluster.writer_id.is_some() {
            return Err(Error::new(
                "InvalidDBClusterStateFault",
                "DB cluster already has a writer",
                400,
            ));
        }
        let cluster_dir = self.cluster_directory(cluster);
        let mut port = free_port().await.map_err(Error::internal)?;
        for _ in 0..8 {
            if Some(port) != cluster.last_writer_port {
                break;
            }
            port = free_port().await.map_err(Error::internal)?;
        }
        if Some(port) == cluster.last_writer_port {
            return Err(Error::internal(
                "Unable to allocate a new Aurora writer port".to_owned(),
            ));
        }
        let retained_data = tokio::fs::try_exists(cluster_dir.join("data"))
            .await
            .map_err(|error| Error::internal(error.to_string()))?;
        let password = if retained_data {
            None
        } else {
            Some(
                tokio::fs::read_to_string(cluster_dir.join("master-password"))
                    .await
                    .map_err(|error| Error::internal(error.to_string()))?,
            )
        };
        let instance = Instance {
            id: id.to_owned(),
            engine_version: Some(engine_version),
            account: req.account_id.clone(),
            region: req.region.clone(),
            username: cluster.username.clone(),
            separate_admin: false,
            db_name: cluster.db_name.clone(),
            class: class.to_owned(),
            storage: 20,
            storage_settings: StorageSettings::default(),
            port,
            status: "creating".to_owned(),
            error: None,
            replica_source: None,
            cluster_id: Some(cluster_id.to_owned()),
            vpc: None,
            socket_token: new_socket_token(),
            dbi_resource_id: new_dbi_resource_id(),
            auto_minor_version_upgrade: auto_upgrade,
            preferred_maintenance_window: None,
            pending_modification: None,
            master_user_secret: None,
        };
        let directory = self.directory(&instance);
        {
            let mut state = self.instances.lock().await;
            if state.contains_key(&key) {
                return Err(Error::new(
                    "DBInstanceAlreadyExists",
                    "DB instance already exists",
                    400,
                ));
            }
            state.insert(key.clone(), instance.clone());
        }
        let prepared = async {
            tokio::fs::create_dir_all(&directory)
                .await
                .map_err(|e| e.to_string())?;
            persist(&directory, &instance).await
        }
        .await;
        if let Err(error) = prepared {
            self.instances.lock().await.remove(&key);
            let _ = tokio::fs::remove_dir_all(&directory).await;
            return Err(Error::internal(error));
        }
        let previous_version = cluster.engine_version;
        cluster.engine_version = Some(engine_version);
        cluster.writer_id = Some(id.to_owned());
        let previous_port = cluster.last_writer_port;
        cluster.last_writer_port = Some(port);
        if let Err(error) = persist_cluster(&cluster_dir, cluster).await {
            cluster.writer_id = None;
            cluster.engine_version = previous_version;
            cluster.last_writer_port = previous_port;
            self.instances.lock().await.remove(&key);
            let _ = tokio::fs::remove_dir_all(&directory).await;
            return Err(Error::internal(error));
        }
        drop(clusters);
        let response = format!("<DBInstance>{}</DBInstance>", instance_xml(&instance));
        let state = self.instances.clone();
        self.spawn_job(async move {
            let result = if retained_data {
                reopen_cluster_writer(&runtime, &cluster_dir, &directory, &instance).await
            } else {
                provision(
                    &runtime,
                    &directory,
                    &instance,
                    password.as_deref().expect("first writer password"),
                )
                .await
            };
            let mut completed = instance;
            match result {
                Ok(()) => {
                    completed.status = "available".to_owned();
                    if let Err(reason) = persist(&directory, &completed).await {
                        let _ = stop_instance(&runtime, &directory).await;
                        completed.status = "failed".to_owned();
                        completed.error =
                            Some(format!("Unable to persist instance metadata: {reason}"));
                        let _ = persist(&directory, &completed).await;
                    } else {
                        let _ = tokio::fs::remove_file(cluster_dir.join("master-password")).await;
                    }
                }
                Err(reason) => {
                    let _ = stop_instance(&runtime, &directory).await;
                    completed.status = "failed".to_owned();
                    completed.error = Some(reason);
                    let _ = persist(&directory, &completed).await;
                }
            }
            state.lock().await.insert(key, completed);
        });
        Ok(response)
    }

    async fn create(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        let id = input.required("DBInstanceIdentifier")?;
        validate_id(id)?;
        let engine = input.required("Engine")?;
        if engine == "aurora-postgresql" {
            if input.get("PreferredMaintenanceWindow").is_some() {
                return Err(Error::unsupported(
                    "PreferredMaintenanceWindow for Aurora DB instances",
                ));
            }
            return self.create_aurora_writer(req, input).await;
        }
        let auto_upgrade = auto_minor_version_upgrade(input)?.unwrap_or(true);
        if engine != "postgres" {
            return Err(Error::invalid("Only Engine=postgres is supported"));
        }
        let storage_settings = StorageSettings::create(input)?;
        let preferred_maintenance_window = preferred_maintenance_window(input)?.map(str::to_owned);
        let requested = requested_version(input)?;
        for field in ["KmsKeyId", "DBClusterIdentifier"] {
            if input.get(field).is_some() {
                return Err(Error::invalid(format!("{field} is unsupported")));
            }
        }
        if input.get("StorageEncrypted") == Some("true")
            || input.get("EnableIAMDatabaseAuthentication") == Some("true")
            || input.get("MultiAZ") == Some("true")
        {
            return Err(Error::invalid(
                "Encryption, IAM database authentication and MultiAZ are unsupported",
            ));
        }
        let username = input.required("MasterUsername")?;
        validate_user(username)?;
        if username.eq_ignore_ascii_case(RDS_SUPERUSER_ROLE) {
            return Err(Error::invalid("MasterUsername is reserved"));
        }
        let password = self.master_password_input(input)?;
        let managed = matches!(password, MasterPasswordInput::Managed(_));
        if self.managed_secrets.is_some() {
            self.authorize_managed_password_operation(
                req,
                id,
                ManagedPasswordOperation::Create { managed },
            )?;
        }
        let db_name = input.get("DBName").unwrap_or("postgres");
        validate_user(db_name)?;
        let class = postgres_class(
            input
                .get("DBInstanceClass")
                .unwrap_or(DEFAULT_POSTGRES_CLASS),
        )?;
        let storage = input
            .get("AllocatedStorage")
            .map(str::parse::<u32>)
            .transpose()
            .map_err(|_| Error::invalid("AllocatedStorage must be an integer"))?
            .unwrap_or(MIN_LOCAL_STORAGE_GIB);
        if !(MIN_LOCAL_STORAGE_GIB..=MAX_LOCAL_STORAGE_GIB).contains(&storage) {
            return Err(Error::invalid(format!(
                "AllocatedStorage must be {MIN_LOCAL_STORAGE_GIB}..{MAX_LOCAL_STORAGE_GIB} GiB"
            )));
        }
        if input.get("PubliclyAccessible") == Some("true") {
            return Err(Error::invalid(
                "PubliclyAccessible=true is unsupported for private RDS",
            ));
        }
        let client_port = input
            .get("Port")
            .unwrap_or("5432")
            .parse::<u16>()
            .map_err(|_| Error::invalid("Port must be 1..65535"))?;
        if client_port == 0 {
            return Err(Error::invalid("Port must be 1..65535"));
        }
        let runtime = self
            .resolve_runtime()
            .await
            .map_err(Error::runtime_unavailable)?;
        let engine_version = runtime
            .prepare(requested)
            .await
            .map_err(Error::runtime_unavailable)?;
        let mut lease = None;
        let mut vpc = None;
        if let Some(group_name) = input.get("DBSubnetGroupName") {
            let group_key = (
                req.account_id.clone(),
                req.region.clone(),
                group_name.to_owned(),
            );
            let group = self
                .subnet_groups
                .lock()
                .await
                .get(&group_key)
                .cloned()
                .ok_or_else(|| {
                    Error::new(
                        "DBSubnetGroupNotFoundFault",
                        "DB subnet group not found",
                        404,
                    )
                })?;
            let ec2 = self.ec2()?;
            let security_group_ids = input.rds_members("VpcSecurityGroupIds", "VpcSecurityGroupId");
            let security_group_ids = if security_group_ids.is_empty() {
                vec![ec2
                    .default_security_group_id(&req.account_id, &req.region, &group.vpc_id)
                    .ok_or_else(|| Error::invalid("Default VPC security group is unavailable"))?]
            } else {
                security_group_ids
            };
            if security_group_ids.iter().any(|id| {
                ec2.security_group_vpc_id(&req.account_id, &req.region, id)
                    .as_deref()
                    != Some(&group.vpc_id)
            }) {
                return Err(Error::invalid(
                    "VpcSecurityGroupIds must belong to the DB subnet group VPC",
                ));
            }
            let subnet_id = group.subnets[0].0.clone();
            let reserved = ec2
                .reserve_task_network(
                    &req.account_id,
                    &req.region,
                    &subnet_id,
                    &security_group_ids,
                    id,
                )
                .ok_or_else(|| {
                    Error::new(
                        "InvalidVPCNetworkStateFault",
                        "Unable to reserve private RDS network interface",
                        400,
                    )
                })?;
            vpc = Some(VpcAttachment {
                subnet_group: group_name.to_owned(),
                subnet_id,
                security_group_ids,
                private_ip: reserved.private_ip,
                client_port,
            });
            lease = Some(reserved);
        } else if !input
            .rds_members("VpcSecurityGroupIds", "VpcSecurityGroupId")
            .is_empty()
        {
            return Err(Error::invalid(
                "VpcSecurityGroupIds requires DBSubnetGroupName",
            ));
        }
        validate_scope(&req.account_id, &req.region)?;
        let key = (req.account_id.clone(), req.region.clone(), id.to_owned());
        let port = free_port().await.map_err(Error::internal)?;
        let instance = Instance {
            id: id.to_owned(),
            engine_version: Some(engine_version),
            account: req.account_id.clone(),
            region: req.region.clone(),
            username: username.to_owned(),
            separate_admin: true,
            db_name: db_name.to_owned(),
            class: class.to_owned(),
            storage,
            storage_settings,
            port,
            status: "creating".to_owned(),
            error: None,
            replica_source: None,
            cluster_id: None,
            vpc,
            socket_token: new_socket_token(),
            dbi_resource_id: new_dbi_resource_id(),
            auto_minor_version_upgrade: auto_upgrade,
            preferred_maintenance_window,
            pending_modification: None,
            master_user_secret: managed.then(|| ManagedPassword {
                ownership_token: uuid::Uuid::new_v4().to_string(),
                state: ManagedPasswordState::Provisioning(None),
            }),
        };
        let directory = self.directory(&instance);
        let network_leases = self.network_leases.clone();
        let state = self.instances.clone();
        let managed_secrets = self.managed_secrets.clone();
        let request = req.clone();
        let (respond, response) = oneshot::channel();
        self.spawn_job(async move {
            let mut instance = instance;
            {
                let mut state = state.lock().await;
                if state.contains_key(&key) {
                    let _ = respond.send(Err(Error::new(
                        "DBInstanceAlreadyExists",
                        "DB instance already exists",
                        400,
                    )));
                    return;
                }
                state.insert(key.clone(), instance.clone());
            }
            let prepared = async {
                tokio::fs::create_dir_all(&directory)
                    .await
                    .map_err(|error| Error::internal(error.to_string()))?;
                persist(&directory, &instance)
                    .await
                    .map_err(Error::internal)?;
                if let Some(lease) = lease {
                    if !lease.set_dns_name(&rds_hostname(&instance)) {
                        return Err(Error::internal("Unable to register RDS private DNS"));
                    }
                    network_leases.lock().await.insert(key.clone(), lease);
                }
                Ok(())
            }
            .await;
            if let Err(error) = prepared {
                let _ = tokio::fs::remove_dir_all(&directory).await;
                state.lock().await.remove(&key);
                let _ = respond.send(Err(error));
                return;
            }
            let password = match password {
                MasterPasswordInput::Provided(password) => password,
                MasterPasswordInput::Managed(secrets) => {
                    let ownership = instance
                        .master_user_secret
                        .as_mut()
                        .expect("managed secret intent");
                    match secrets
                        .create(
                            &request,
                            &instance.dbi_resource_id,
                            &ownership.ownership_token,
                            &instance.username,
                        )
                        .await
                    {
                        Ok(secret) => {
                            ownership.state =
                                ManagedPasswordState::Provisioning(Some(MasterUserSecret {
                                    arn: secret.arn,
                                    kms_key_id: secret.kms_key_id,
                                }));
                            state.lock().await.insert(key.clone(), instance.clone());
                            secret.password
                        }
                        Err(error) => {
                            network_leases.lock().await.remove(&key);
                            let cleanup = remove_managed_password(secrets.as_ref(), &mut instance)
                                .await
                                .is_ok();
                            if cleanup && tokio::fs::remove_dir_all(&directory).await.is_ok() {
                                state.lock().await.remove(&key);
                            } else {
                                instance.status = "failed".to_owned();
                                let _ = persist(&directory, &instance).await;
                                state.lock().await.insert(key, instance);
                            }
                            let _ = respond.send(Err(Error::managed_secret(error)));
                            return;
                        }
                    }
                }
            };
            let _ = respond.send(Ok(format!(
                "<DBInstance>{}</DBInstance>",
                instance_xml(&instance)
            )));
            drop(request);
            let result = async {
                provision(&runtime, &directory, &instance, &password).await?;
                if let Some(vpc) = &instance.vpc {
                    let backend = SocketAddr::from(([127, 0, 0, 1], instance.port));
                    let published = network_leases
                        .lock()
                        .await
                        .get(&key)
                        .is_some_and(|lease| lease.set_endpoint(vpc.client_port, backend));
                    if !published {
                        return Err("Unable to publish private RDS endpoint".to_owned());
                    }
                }
                let mut ready = instance.clone();
                ready.status = "available".to_owned();
                if let Some(managed) = &mut ready.master_user_secret {
                    if let ManagedPasswordState::Provisioning(Some(secret)) = &managed.state {
                        managed.state = ManagedPasswordState::Active(secret.clone());
                    }
                }
                persist(&directory, &ready)
                    .await
                    .map_err(|reason| format!("Unable to persist instance metadata: {reason}"))?;
                Ok(ready)
            }
            .await;
            drop(password);
            let completed = match result {
                Ok(ready) => ready,
                Err(reason) => {
                    let _ = stop_instance(&runtime, &directory).await;
                    network_leases.lock().await.remove(&key);
                    if let Some(secrets) = managed_secrets {
                        let _ = remove_managed_password(secrets.as_ref(), &mut instance).await;
                    }
                    instance.status = "failed".to_owned();
                    instance.error = Some(reason);
                    let _ = persist(&directory, &instance).await;
                    instance
                }
            };
            state.lock().await.insert(key, completed);
        });
        response.await.map_err(|_| {
            Error::internal("DB instance provisioning stopped before accepting the request")
        })?
    }

    async fn create_replica(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        let id = input.required("DBInstanceIdentifier")?;
        let source_id = input.required("SourceDBInstanceIdentifier")?;
        validate_id(id)?;
        validate_id(source_id)?;
        if id == source_id {
            return Err(Error::invalid("A replica cannot be its own source"));
        }
        let class_override = input
            .get("DBInstanceClass")
            .map(postgres_class)
            .transpose()?;
        for field in [
            "DBClusterIdentifier",
            "SourceDBClusterIdentifier",
            "KmsKeyId",
            "DBSubnetGroupName",
            "VpcSecurityGroupIds.member.1",
            "AvailabilityZone",
        ] {
            if input.get(field).is_some() {
                return Err(Error::invalid(format!("{field} is unsupported")));
            }
        }
        validate_scope(&req.account_id, &req.region)?;
        let source_key = (
            req.account_id.clone(),
            req.region.clone(),
            source_id.to_owned(),
        );
        let key = (req.account_id.clone(), req.region.clone(), id.to_owned());
        let runtime = self
            .resolve_runtime()
            .await
            .map_err(Error::runtime_unavailable)?;
        let preparing_source = self
            .instances
            .lock()
            .await
            .get(&source_key)
            .cloned()
            .ok_or_else(|| Error::new("DBInstanceNotFound", "Source DB instance not found", 404))?;
        if preparing_source.cluster_id.is_some() || preparing_source.vpc.is_some() {
            return Err(Error::invalid(
                "VPC and Aurora read replicas require dedicated network provisioning",
            ));
        }
        if preparing_source.status != "available" || preparing_source.replica_source.is_some() {
            return Err(Error::new(
                "InvalidDBInstanceState",
                "Source must be an available writer",
                400,
            ));
        }
        if preparing_source.master_user_secret.is_some() {
            return Err(Error::unsupported(
                "Read replica of an instance with a managed master password",
            ));
        }
        let requested =
            oci::instance_version(&self.directory(&preparing_source), &preparing_source)
                .await
                .map_err(Error::internal)?;
        let engine_version = runtime
            .prepare(requested)
            .await
            .map_err(Error::runtime_unavailable)?;
        let port = free_port().await.map_err(Error::internal)?;
        let (instance, source) = {
            let mut state = self.instances.lock().await;
            let source = state.get(&source_key).cloned().ok_or_else(|| {
                Error::new("DBInstanceNotFound", "Source DB instance not found", 404)
            })?;
            if source.dbi_resource_id != preparing_source.dbi_resource_id
                || source.status != "available"
            {
                return Err(Error::new(
                    "InvalidDBInstanceState",
                    "Source changed during runtime preparation; retry",
                    400,
                ));
            }
            let mut replica = source.clone();
            if let Some(class) = class_override {
                replica.class = class.to_owned();
            }
            replica.engine_version = Some(engine_version);
            replica.id = id.to_owned();
            replica.port = port;
            replica.socket_token = new_socket_token();
            replica.dbi_resource_id = new_dbi_resource_id();
            replica.status = "creating".to_owned();
            replica.error = None;
            replica.replica_source = Some(source_id.to_owned());
            replica.preferred_maintenance_window = None;
            replica.pending_modification = None;
            if state.contains_key(&key) {
                return Err(Error::new(
                    "DBInstanceAlreadyExists",
                    "DB instance already exists",
                    400,
                ));
            }
            state.insert(key.clone(), replica.clone());
            (replica, source.clone())
        };
        let directory = self.directory(&instance);
        if let Err(error) = tokio::fs::create_dir_all(&directory).await {
            self.instances.lock().await.remove(&key);
            return Err(Error::internal(error.to_string()));
        }
        if let Err(reason) = persist(&directory, &instance).await {
            self.instances.lock().await.remove(&key);
            let _ = tokio::fs::remove_dir_all(&directory).await;
            return Err(Error::internal(reason));
        }
        let state = self.instances.clone();
        let response = format!("<DBInstance>{}</DBInstance>", instance_xml(&instance));
        self.spawn_job(async move {
            let result = provision_replica(&runtime, &source, &directory, &instance).await;
            let mut completed = instance;
            match result {
                Ok(()) => {
                    completed.status = "available".to_owned();
                    if let Err(reason) = persist(&directory, &completed).await {
                        let _ = stop_instance(&runtime, &directory).await;
                        completed.status = "failed".to_owned();
                        completed.error =
                            Some(format!("Unable to persist replica metadata: {reason}"));
                        let _ = persist(&directory, &completed).await;
                    }
                }
                Err(reason) => {
                    let _ = stop_instance(&runtime, &directory).await;
                    completed.status = "failed".to_owned();
                    completed.error = Some(reason);
                    let _ = persist(&directory, &completed).await;
                }
            }
            state.lock().await.insert(key, completed);
        });
        Ok(response)
    }

    async fn promote_replica(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        let id = input.required("DBInstanceIdentifier")?;
        let key = (req.account_id.clone(), req.region.clone(), id.to_owned());
        let mut instance = self
            .instances
            .lock()
            .await
            .get(&key)
            .cloned()
            .ok_or_else(|| Error::new("DBInstanceNotFound", "DB instance not found", 404))?;
        if instance.status != "available" || instance.replica_source.is_none() {
            return Err(Error::new(
                "InvalidDBInstanceState",
                "DB instance is not an available read replica",
                400,
            ));
        }
        let runtime = self
            .resolve_runtime()
            .await
            .map_err(Error::runtime_unavailable)?;
        let directory = self.directory(&instance);
        let data = directory.join("data");
        command(
            &runtime,
            "pg_ctl",
            &["-D", &data.to_string_lossy(), "promote", "-w"],
        )
        .await
        .map_err(Error::internal)?;
        let recovery = sql_query(
            &runtime,
            &instance,
            "SELECT pg_is_in_recovery()",
            &directory,
        )
        .await
        .map_err(Error::internal)?;
        if recovery.trim() != "f" {
            return Err(Error::internal(
                "PostgreSQL standby is still in recovery".to_owned(),
            ));
        }
        instance.replica_source = None;
        persist(&directory, &instance)
            .await
            .map_err(Error::internal)?;
        self.instances.lock().await.insert(key, instance.clone());
        Ok(format!(
            "<DBInstance>{}</DBInstance>",
            instance_xml(&instance)
        ))
    }

    async fn restore_instance(&self, key: &Key, incarnation: &str) {
        let restarting = |instance: &Instance| {
            instance.status == RESTARTING && instance.dbi_resource_id == incarnation
        };
        let Some(mut instance) = self
            .instances
            .lock()
            .await
            .get(key)
            .filter(|instance| restarting(instance))
            .cloned()
        else {
            return;
        };
        let directory = self.directory(&instance);
        let runtime = self.resolve_runtime().await;
        let result = async {
            let runtime = runtime.as_ref().map_err(Clone::clone)?;
            start_and_probe(runtime, &directory, &instance, None).await?;
            inspect_instance(runtime, &directory, &mut instance).await
        }
        .await;
        // A busy instance keeps its incarnation until recovery completes or shutdown drains it.
        if !self.instances.lock().await.get(key).is_some_and(restarting) {
            return;
        }
        let result = async {
            result?;
            instance.status = "available".to_owned();
            instance.error = None;
            persist(&directory, &instance).await?;
            if let Some(vpc) = &instance.vpc {
                let backend = SocketAddr::from((Ipv4Addr::LOCALHOST, instance.port));
                let published = self
                    .network_leases
                    .lock()
                    .await
                    .get(key)
                    .is_some_and(|lease| lease.set_endpoint(vpc.client_port, backend));
                if !published {
                    return Err("Private RDS network interface is unavailable".to_owned());
                }
            }
            Ok::<_, String>(())
        }
        .await;
        if let Err(error) = result {
            if let Ok(runtime) = &runtime {
                if stop_instance(runtime, &directory).await.is_ok() {
                    let _ = cleanup_socket_dir(&instance).await;
                }
            }
            self.network_leases.lock().await.remove(key);
            instance.status = "failed".to_owned();
            instance.error = Some(error);
            if persist(&directory, &instance).await.is_err() {
                instance.error = Some("Unable to persist DB instance recovery status".to_owned());
            }
        }
        // Lifecycle requests reject busy instances, and shutdown drains this worker before cleanup.
        let mut state = self.instances.lock().await;
        if let Some(current) = state.get_mut(key).filter(|current| restarting(current)) {
            *current = instance;
            self.maintenance.changed.notify_one();
        }
    }

    async fn probe_available_instance(&self, key: &Key) -> Option<Instance> {
        let mut state = self.instances.lock().await;
        let instance = state.get_mut(key)?;
        if instance.status != "available" {
            return Some(instance.clone());
        }
        let directory = self.directory(instance);
        let result = match self.resolve_runtime().await {
            Ok(runtime) => inspect_instance(&runtime, &directory, instance).await,
            Err(error) => Err(error),
        };
        instance.status = if result.is_ok() {
            "available"
        } else {
            "failed"
        }
        .to_owned();
        instance.error = result.err();
        if let Some(vpc) = &instance.vpc {
            if instance.status == "available" {
                let backend = SocketAddr::from(([127, 0, 0, 1], instance.port));
                let published = self
                    .network_leases
                    .lock()
                    .await
                    .get(key)
                    .is_some_and(|lease| lease.set_endpoint(vpc.client_port, backend));
                if !published {
                    instance.status = "failed".to_owned();
                    instance.error =
                        Some("Private RDS network interface is unavailable".to_owned());
                }
            }
            if instance.status == "failed" {
                self.network_leases.lock().await.remove(key);
            }
        }
        if let Err(error) = persist(&directory, instance).await {
            instance.status = "failed".to_owned();
            instance.error = Some(format!("Unable to persist DB instance status: {error}"));
        }
        self.maintenance.changed.notify_one();
        Some(instance.clone())
    }

    async fn describe(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        let wanted = input.get("DBInstanceIdentifier");
        let resource_ids = match input
            .get("Filters.Filter.1.Name")
            .or_else(|| input.get("Filters.member.1.Name"))
        {
            Some("dbi-resource-id") => {
                let mut values = input.members("Filters.Filter.1.Values.Value.");
                if values.is_empty() {
                    values = input.members("Filters.Filter.1.Values.member.");
                }
                if values.is_empty() {
                    values = input.members("Filters.Filter.1.Value.");
                }
                Some(values)
            }
            Some(_) => return Err(Error::invalid("Unsupported DB instance filter")),
            None => None,
        };
        let instances: Vec<Instance> = self
            .instances
            .lock()
            .await
            .values()
            .filter(|instance| {
                instance.account == req.account_id
                    && instance.region == req.region
                    && wanted.is_none_or(|id| {
                        id == instance.id
                            || id == instance.dbi_resource_id
                            || id
                                == format!(
                                    "arn:aws:rds:{}:{}:db:{}",
                                    instance.region, instance.account, instance.id
                                )
                    })
                    && resource_ids
                        .as_ref()
                        .is_none_or(|ids| ids.contains(&instance.dbi_resource_id))
            })
            .cloned()
            .collect();
        if wanted.is_some() && instances.is_empty() {
            return Err(Error::new(
                "DBInstanceNotFound",
                "DB instance not found",
                404,
            ));
        }
        let mut rendered = String::from("<DBInstances>");
        for instance in instances {
            let key = (
                instance.account.clone(),
                instance.region.clone(),
                instance.id.clone(),
            );
            let instance = self
                .probe_available_instance(&key)
                .await
                .unwrap_or(instance);
            rendered.push_str("<DBInstance>");
            rendered.push_str(&instance_xml(&instance));
            rendered.push_str("</DBInstance>");
        }
        rendered.push_str("</DBInstances>");
        Ok(rendered)
    }

    async fn delete(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        let id = input.required("DBInstanceIdentifier")?;
        let key = (req.account_id.clone(), req.region.clone(), id.to_owned());
        if input.get("SkipFinalSnapshot") != Some("true") {
            return Err(Error::invalid("SkipFinalSnapshot=true is required"));
        }
        let runtime = self.resolve_runtime().await;
        let (instance, runtime) = {
            let mut state = self.instances.lock().await;
            if state.values().any(|replica| {
                replica.account == req.account_id
                    && replica.region == req.region
                    && replica.replica_source.as_deref() == Some(id)
                    && replica.status != "failed"
            }) {
                return Err(Error::new(
                    "InvalidDBInstanceState",
                    "Promote or delete read replicas before deleting their source",
                    400,
                ));
            }
            let current = state
                .get_mut(&key)
                .ok_or_else(|| Error::new("DBInstanceNotFound", "DB instance not found", 404))?;
            if current.master_user_secret.is_some() {
                self.authorize_managed_password_operation(
                    req,
                    id,
                    ManagedPasswordOperation::Delete,
                )?;
            }
            if current.status != "available" && current.status != "failed" {
                return Err(Error::new(
                    "InvalidDBInstanceState",
                    "DB instance is busy",
                    400,
                ));
            }
            let runtime = runtime.map_err(Error::runtime_unavailable)?;
            let original = current.clone();
            current.status = "deleting".to_owned();
            (original, runtime)
        };
        let directory = self.directory(&instance);
        if let Some(cluster_id) = &instance.cluster_id {
            if let Err(error) = stop_for_delete(&runtime, &directory).await {
                self.instances.lock().await.insert(key, instance);
                return Err(error);
            }
            let data = directory.join("data");
            let result: Result<(), String> = async {
                let cluster_key = (
                    instance.account.clone(),
                    instance.region.clone(),
                    cluster_id.clone(),
                );
                let mut clusters = self.clusters.lock().await;
                let cluster = clusters
                    .get_mut(&cluster_key)
                    .ok_or_else(|| "Aurora cluster metadata is missing".to_owned())?;
                let cluster_dir = self.cluster_directory(cluster);
                let retained = cluster_dir.join("data");
                let secret_exists = tokio::fs::try_exists(cluster_dir.join("master-password"))
                    .await
                    .map_err(|error| error.to_string())?;
                let data_exists = tokio::fs::try_exists(&data)
                    .await
                    .map_err(|error| error.to_string())?;
                let retained_exists = tokio::fs::try_exists(&retained)
                    .await
                    .map_err(|error| error.to_string())?;
                if !secret_exists {
                    if data_exists && retained_exists {
                        return Err("Aurora cluster already has retained data".to_owned());
                    }
                    if data_exists {
                        tokio::fs::rename(&data, &retained)
                            .await
                            .map_err(|error| error.to_string())?;
                    } else if !retained_exists {
                        return Err("Aurora writer data is missing".to_owned());
                    }
                }
                tokio::fs::remove_dir_all(&directory)
                    .await
                    .map_err(|error| error.to_string())?;
                cluster.writer_id = None;
                persist_cluster(&cluster_dir, cluster).await?;
                Ok(())
            }
            .await;
            if let Err(error) = result {
                let mut failed = instance.clone();
                failed.status = "failed".to_owned();
                failed.error = Some(format!("Unable to retain Aurora cluster data: {error}"));
                self.instances.lock().await.insert(key.clone(), failed);
                return Err(Error::internal(error));
            }
            self.instances.lock().await.remove(&key);
            let _ = cleanup_socket_dir(&instance).await;
            return Ok(format!(
                "<DBInstance>{}</DBInstance>",
                instance_xml(&Instance {
                    status: "deleting".to_owned(),
                    ..instance
                })
            ));
        }
        let instances = self.instances.clone();
        let network_leases = self.network_leases.clone();
        let managed_secrets = self.managed_secrets.clone();
        let (respond, response) = oneshot::channel();
        self.spawn_job(async move {
            let result = async {
                let mut instance = instance;
                if let Err(error) = stop_for_delete(&runtime, &directory).await {
                    instances.lock().await.insert(key, instance);
                    return Err(error);
                }
                if let Some(managed) = &instance.master_user_secret {
                    let mut deleting = instance.clone();
                    deleting.status = "deleting".to_owned();
                    if let Err(error) = persist(&directory, &deleting).await {
                        instances.lock().await.insert(key, instance);
                        return Err(Error::internal(error));
                    }
                    let result = match &managed_secrets {
                        Some(secrets) => {
                            secrets
                                .delete(
                                    &instance.account,
                                    &instance.region,
                                    &instance.dbi_resource_id,
                                    &managed.ownership_token,
                                )
                                .await
                        }
                        None => Err(RdsManagedSecretError::Internal),
                    };
                    if let Err(error) = result {
                        instance.status = "failed".to_owned();
                        let _ = persist(&directory, &instance).await;
                        instances.lock().await.insert(key, instance);
                        return Err(Error::managed_secret(error));
                    }
                }
                if let Err(error) = tokio::fs::remove_dir_all(&directory).await {
                    let mut failed = instance.clone();
                    failed.status = "failed".to_owned();
                    failed.error = Some(format!("Unable to remove DB instance directory: {error}"));
                    instances.lock().await.insert(key.clone(), failed);
                    return Err(Error::internal(error.to_string()));
                }
                instances.lock().await.remove(&key);
                network_leases.lock().await.remove(&key);
                let _ = cleanup_socket_dir(&instance).await;
                Ok(format!(
                    "<DBInstance>{}</DBInstance>",
                    instance_xml(&Instance {
                        status: "deleting".to_owned(),
                        ..instance
                    })
                ))
            }
            .await;
            let _ = respond.send(result);
        });
        response
            .await
            .map_err(|_| Error::internal("DB instance deletion was interrupted"))?
    }

    async fn create_snapshot(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        let id = input.required("DBSnapshotIdentifier")?;
        validate_id(id)?;
        let source_id = input.required("DBInstanceIdentifier")?;
        validate_id(source_id)?;
        let source_key = (
            req.account_id.clone(),
            req.region.clone(),
            source_id.to_owned(),
        );
        let snapshot_key = (req.account_id.clone(), req.region.clone(), id.to_owned());
        let runtime = self
            .resolve_runtime()
            .await
            .map_err(Error::runtime_unavailable)?;
        let source = {
            let mut instances = self.instances.lock().await;
            let instance = instances
                .get_mut(&source_key)
                .ok_or_else(|| Error::new("DBInstanceNotFound", "DB instance not found", 404))?;
            if instance.cluster_id.is_some() {
                return Err(Error::invalid("Use a DB cluster snapshot for Aurora"));
            }
            if instance.status != "available" {
                return Err(Error::new(
                    "InvalidDBInstanceState",
                    "DB instance is not available",
                    400,
                ));
            }
            let source = instance.clone();
            instance.status = "backing-up".to_owned();
            source
        };
        let snapshot = Snapshot {
            id: id.to_owned(),
            source: source.clone(),
            status: "creating".to_owned(),
            error: None,
        };
        {
            let mut snapshots = self.snapshots.lock().await;
            if snapshots.contains_key(&snapshot_key) {
                self.instances
                    .lock()
                    .await
                    .insert(source_key.clone(), source);
                self.maintenance.changed.notify_one();
                return Err(Error::new(
                    "DBSnapshotAlreadyExists",
                    "DB snapshot already exists",
                    400,
                ));
            }
            snapshots.insert(snapshot_key.clone(), snapshot.clone());
        }
        let source_dir = self.directory(&source);
        let target_dir = self.snapshot_directory(&snapshot);
        let prepared = async {
            tokio::fs::create_dir_all(&target_dir)
                .await
                .map_err(|error| error.to_string())?;
            tokio::fs::set_permissions(&target_dir, std::fs::Permissions::from_mode(0o700))
                .await
                .map_err(|error| error.to_string())?;
            persist_snapshot(&target_dir, &snapshot).await?;
            let mut backing_up = source.clone();
            backing_up.status = "backing-up".to_owned();
            persist(&source_dir, &backing_up).await?;
            Ok::<(), String>(())
        }
        .await;
        if let Err(reason) = prepared {
            self.snapshots.lock().await.remove(&snapshot_key);
            self.instances.lock().await.insert(source_key, source);
            self.maintenance.changed.notify_one();
            let _ = tokio::fs::remove_dir_all(&target_dir).await;
            return Err(Error::internal(reason));
        }
        let response = format!("<DBSnapshot>{}</DBSnapshot>", snapshot_xml(&snapshot));
        let instances = self.instances.clone();
        let snapshots = self.snapshots.clone();
        self.spawn_job(async move {
            let result = backup_snapshot(&runtime, &source, &source_dir, &target_dir).await;
            let mut completed = snapshot;
            match result {
                Ok(()) => {
                    completed.status = "available".to_owned();
                    if let Err(reason) = persist_snapshot(&target_dir, &completed).await {
                        completed.status = "failed".to_owned();
                        completed.error =
                            Some(format!("Unable to persist snapshot metadata: {reason}"));
                        let _ = tokio::fs::remove_dir_all(target_dir.join("data")).await;
                        let _ = persist_snapshot(&target_dir, &completed).await;
                    }
                }
                Err(reason) => {
                    completed.status = "failed".to_owned();
                    completed.error = Some(reason);
                    let _ = persist_snapshot(&target_dir, &completed).await;
                }
            }
            snapshots.lock().await.insert(snapshot_key, completed);
            let mut source_status = source;
            source_status.status = if probe(&runtime, &source_dir, &source_status).await.is_ok() {
                "available"
            } else {
                "failed"
            }
            .to_owned();
            let _ = persist(&source_dir, &source_status).await;
            instances.lock().await.insert(source_key, source_status);
        });
        Ok(response)
    }

    async fn describe_snapshots(
        &self,
        req: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Error> {
        let wanted = input.get("DBSnapshotIdentifier");
        let source = input.get("DBInstanceIdentifier");
        let mut snapshots: Vec<Snapshot> = self
            .snapshots
            .lock()
            .await
            .values()
            .filter(|snapshot| {
                snapshot.source.account == req.account_id
                    && snapshot.source.region == req.region
                    && wanted.is_none_or(|id| id == snapshot.id)
                    && source.is_none_or(|id| id == snapshot.source.id)
            })
            .cloned()
            .collect();
        if wanted.is_some() && snapshots.is_empty() {
            return Err(Error::new(
                "DBSnapshotNotFound",
                "DB snapshot not found",
                404,
            ));
        }
        snapshots.sort_by(|a, b| a.id.cmp(&b.id));
        let mut xml = String::from("<DBSnapshots>");
        for snapshot in snapshots {
            xml.push_str("<DBSnapshot>");
            xml.push_str(&snapshot_xml(&snapshot));
            xml.push_str("</DBSnapshot>");
        }
        xml.push_str("</DBSnapshots>");
        Ok(xml)
    }

    async fn delete_snapshot(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        let id = input.required("DBSnapshotIdentifier")?;
        let key = (req.account_id.clone(), req.region.clone(), id.to_owned());
        let snapshot = {
            let mut snapshots = self.snapshots.lock().await;
            let current = snapshots
                .get_mut(&key)
                .ok_or_else(|| Error::new("DBSnapshotNotFound", "DB snapshot not found", 404))?;
            if current.status != "available" && current.status != "failed" {
                return Err(Error::new(
                    "InvalidDBSnapshotState",
                    "DB snapshot is busy",
                    400,
                ));
            }
            let snapshot = current.clone();
            current.status = "deleting".to_owned();
            snapshot
        };
        let directory = self.snapshot_directory(&snapshot);
        if let Err(error) = self.engine.recover(Some(&directory)).await {
            self.snapshots.lock().await.insert(key, snapshot);
            return Err(Error::internal(format!(
                "RDS snapshot cleanup is not confirmed; data retained: {error}"
            )));
        }
        if let Err(error) = tokio::fs::remove_dir_all(directory).await {
            self.snapshots.lock().await.insert(key, snapshot);
            return Err(Error::internal(error.to_string()));
        }
        self.snapshots.lock().await.remove(&key);
        Ok(format!(
            "<DBSnapshot>{}</DBSnapshot>",
            snapshot_xml(&snapshot)
        ))
    }

    async fn restore_snapshot(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        reject_managed_password_options(input)?;
        let id = input.required("DBInstanceIdentifier")?;
        validate_id(id)?;
        let snapshot_id = input.required("DBSnapshotIdentifier")?;
        let snapshot_key = (
            req.account_id.clone(),
            req.region.clone(),
            snapshot_id.to_owned(),
        );
        let snapshot = self
            .snapshots
            .lock()
            .await
            .get(&snapshot_key)
            .cloned()
            .ok_or_else(|| Error::new("DBSnapshotNotFound", "DB snapshot not found", 404))?;
        if snapshot.status != "available" {
            return Err(Error::new(
                "InvalidDBSnapshotState",
                "DB snapshot is not available",
                400,
            ));
        }
        if snapshot.source.vpc.is_some() {
            return Err(Error::invalid(
                "Restoring a VPC DB snapshot requires private network provisioning",
            ));
        }
        for field in [
            "DBSubnetGroupName",
            "VpcSecurityGroupIds.member.1",
            "KmsKeyId",
        ] {
            if input.get(field).is_some() {
                return Err(Error::invalid(format!("{field} is unsupported")));
            }
        }
        let class = postgres_class(
            input
                .get("DBInstanceClass")
                .unwrap_or(&snapshot.source.class),
        )?;
        let runtime = self
            .resolve_runtime()
            .await
            .map_err(Error::runtime_unavailable)?;
        let requested =
            oci::instance_version(&self.snapshot_directory(&snapshot), &snapshot.source)
                .await
                .map_err(Error::internal)?;
        let engine_version = runtime
            .prepare(requested)
            .await
            .map_err(Error::runtime_unavailable)?;
        let key = (req.account_id.clone(), req.region.clone(), id.to_owned());
        let mut instance = snapshot.source.clone();
        instance.engine_version = Some(engine_version);
        instance.id = id.to_owned();
        instance.class = class.to_owned();
        instance.socket_token = new_socket_token();
        instance.dbi_resource_id = new_dbi_resource_id();
        instance.port = free_port().await.map_err(Error::internal)?;
        instance.preferred_maintenance_window = None;
        instance.pending_modification = None;
        instance.status = "restoring".to_owned();
        instance.error = None;
        instance.master_user_secret = None;
        {
            let mut instances = self.instances.lock().await;
            if instances.contains_key(&key) {
                return Err(Error::new(
                    "DBInstanceAlreadyExists",
                    "DB instance already exists",
                    400,
                ));
            }
            instances.insert(key.clone(), instance.clone());
        }
        {
            let mut snapshots = self.snapshots.lock().await;
            let Some(current) = snapshots.get_mut(&snapshot_key) else {
                self.instances.lock().await.remove(&key);
                return Err(Error::new(
                    "DBSnapshotNotFound",
                    "DB snapshot not found",
                    404,
                ));
            };
            if current.status != "available" {
                self.instances.lock().await.remove(&key);
                return Err(Error::new(
                    "InvalidDBSnapshotState",
                    "DB snapshot is busy",
                    400,
                ));
            }
            current.status = "restoring".to_owned();
        }
        let directory = self.directory(&instance);
        let prepared = async {
            tokio::fs::create_dir_all(&directory)
                .await
                .map_err(|error| error.to_string())?;
            persist(&directory, &instance).await
        }
        .await;
        if let Err(reason) = prepared {
            self.instances.lock().await.remove(&key);
            if let Some(current) = self.snapshots.lock().await.get_mut(&snapshot_key) {
                current.status = "available".to_owned();
            }
            let _ = tokio::fs::remove_dir_all(&directory).await;
            return Err(Error::internal(reason));
        }
        let response = format!("<DBInstance>{}</DBInstance>", instance_xml(&instance));
        let instances = self.instances.clone();
        let snapshots = self.snapshots.clone();
        let snapshot_dir = self.snapshot_directory(&snapshot);
        self.spawn_job(async move {
            let result = restore(&runtime, &snapshot_dir, &directory, &instance).await;
            let mut completed = instance;
            let failure = match result {
                Ok(()) => {
                    completed.status = "available".to_owned();
                    persist(&directory, &completed)
                        .await
                        .err()
                        .map(|reason| format!("Unable to persist restored instance: {reason}"))
                }
                Err(reason) => Some(reason),
            };
            if let Some(mut reason) = failure {
                match remove_stopped_data(&runtime, &directory).await {
                    Ok(()) => {
                        let _ = cleanup_socket_dir(&completed).await;
                    }
                    Err(error) => {
                        reason.push_str(&format!("; PostgreSQL data retained: {error}"));
                    }
                }
                completed.status = "failed".to_owned();
                completed.error = Some(reason);
                let _ = persist(&directory, &completed).await;
            }
            instances.lock().await.insert(key, completed);
            if let Some(current) = snapshots.lock().await.get_mut(&snapshot_key) {
                current.status = "available".to_owned();
            }
        });
        Ok(response)
    }

    async fn modify(&self, req: &ServiceRequest, input: &Input) -> Result<String, Error> {
        if input.get("ManageMasterUserPassword").is_some() {
            return Err(Error::unsupported("ManageMasterUserPassword"));
        }
        reject_managed_password_options(input)?;
        let id = input.required("DBInstanceIdentifier")?;
        let key = (req.account_id.clone(), req.region.clone(), id.to_owned());
        let mut state = self.instances.lock().await;
        let current = state
            .get_mut(&key)
            .ok_or_else(|| Error::new("DBInstanceNotFound", "DB instance not found", 404))?;
        let original = current.clone();
        if original.cluster_id.is_some() {
            return Err(Error::invalid("ModifyDBInstance for Aurora is unsupported"));
        }
        if original.status != "available" {
            return Err(Error::new(
                "InvalidDBInstanceState",
                "DB instance is not available",
                400,
            ));
        }
        let apply_immediately = match input.get("ApplyImmediately") {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => return Err(Error::invalid("ApplyImmediately must be true or false")),
        };
        for field in [
            "DBSubnetGroupName",
            "VpcSecurityGroupIds.member.1",
            "KmsKeyId",
            "MasterUserPassword",
            "EngineVersion",
        ] {
            if input.get(field).is_some() {
                return Err(Error::invalid(format!("{field} is unsupported")));
            }
        }
        let window = preferred_maintenance_window(input)?;
        let mut updated = original.clone();
        if let Some(window) = window {
            updated.preferred_maintenance_window = Some(window.to_owned());
        }
        let class = input
            .get("DBInstanceClass")
            .map(postgres_class)
            .transpose()?;
        let storage = input
            .get("AllocatedStorage")
            .map(|value| -> Result<u32, Error> {
                let storage = value
                    .parse::<u32>()
                    .map_err(|_| Error::invalid("AllocatedStorage must be an integer"))?;
                if !(MIN_LOCAL_STORAGE_GIB..=MAX_LOCAL_STORAGE_GIB).contains(&storage)
                    || storage < original.storage
                {
                    return Err(Error::invalid(format!(
                        "AllocatedStorage must be {MIN_LOCAL_STORAGE_GIB}..{MAX_LOCAL_STORAGE_GIB} GiB and cannot decrease"
                    )));
                }
                if storage == original.storage {
                    return Ok(storage);
                }
                let minimum_increase = (original.storage * MIN_STORAGE_INCREASE_PERCENT).div_ceil(100);
                let storage = storage.max(original.storage + minimum_increase);
                if storage > MAX_LOCAL_STORAGE_GIB {
                    return Err(Error::invalid(format!(
                        "AllocatedStorage exceeds the local {MAX_LOCAL_STORAGE_GIB} GiB limit after rounding"
                    )));
                }
                Ok(storage)
            })
            .transpose()?;
        let mut pending = updated.pending_modification.take().unwrap_or_default();
        let settings_requested = pending.update_settings(input, original.storage_settings)?;
        if let Some(class) = class {
            pending.class = (class != original.class).then(|| class.to_owned());
        }
        if let Some(storage) = storage {
            pending.storage = (storage != original.storage).then_some(storage);
        }

        if apply_immediately {
            pending.apply(&mut updated);
        } else if !pending.is_empty() {
            let field = pending.field();
            if original.replica_source.is_some() {
                return Err(Error::unsupported(&format!(
                    "Deferred {field} for read replicas"
                )));
            }
            let selected = updated
                .preferred_maintenance_window
                .as_deref()
                .and_then(Window::parse)
                .ok_or_else(|| {
                    Error::unsupported(&format!(
                        "Deferred {field} requires PreferredMaintenanceWindow"
                    ))
                })?;
            let window_changed =
                updated.preferred_maintenance_window != original.preferred_maintenance_window;
            if original.pending_modification.is_none() || window_changed {
                let include_current = original.pending_modification.is_some();
                pending.apply_at = selected.next(storage_maintenance::unix_now(), include_current);
            }
            updated.pending_modification = Some(pending);
        }
        if let Some(enabled) = auto_minor_version_upgrade(input)? {
            updated.auto_minor_version_upgrade = enabled;
        }
        if updated.class == original.class
            && updated.storage == original.storage
            && updated.storage_settings == original.storage_settings
            && updated.pending_modification == original.pending_modification
            && updated.auto_minor_version_upgrade == original.auto_minor_version_upgrade
            && updated.preferred_maintenance_window == original.preferred_maintenance_window
        {
            return if settings_requested
                || window.is_some()
                || ((class.is_some() || storage.is_some())
                    && updated.pending_modification.is_some())
            {
                Ok(format!(
                    "<DBInstance>{}</DBInstance>",
                    instance_xml(&original)
                ))
            } else {
                Err(Error::invalid("No supported modification requested"))
            };
        }
        let directory = self.directory(&updated);
        let instances = self.instances.clone();
        let root_lease = self.root_lease.clone();
        let changed = self.maintenance.changed.clone();
        let (respond, response) = oneshot::channel();
        if updated.pending_modification.is_some() {
            self.maintenance.start(self);
        }
        // Keep the status reservation and atomic write owned by the service even if
        // the client drops the response. Shutdown waits for submitted commits.
        let submitted = self.maintenance.spawn_commit(async move {
            let _root_lease = root_lease;
            let result = persist(&directory, &updated).await;
            let body = match result {
                Ok(()) => {
                    let xml = format!("<DBInstance>{}</DBInstance>", instance_xml(&updated));
                    instances.lock().await.insert(key, updated);
                    Ok(xml)
                }
                Err(reason) => {
                    instances.lock().await.insert(key, original);
                    Err(Error::internal(reason))
                }
            };
            changed.notify_one();
            let _ = respond.send(body);
        });
        if !submitted {
            return Err(Error::new(
                "InvalidDBInstanceState",
                "RDS is shutting down",
                400,
            ));
        }
        current.status = "modifying".to_owned();
        drop(state);
        response
            .await
            .map_err(|_| Error::internal("RDS modification did not complete"))?
    }

    pub async fn shutdown(&self) {
        let recovery = std::mem::replace(
            &mut *self
                .instance_recovery
                .lock()
                .expect("RDS instance recovery lock"),
            InstanceRecovery::Stopped,
        );
        if let InstanceRecovery::Running { stop, worker } = recovery {
            let _ = stop.send(());
            let _ = worker.await;
        }
        self.maintenance.shutdown().await;
        let jobs = std::mem::take(&mut *self.jobs.lock().expect("RDS jobs lock"));
        for job in &jobs {
            job.abort();
        }
        for job in jobs {
            let _ = job.await;
        }

        let instances: Vec<Instance> = {
            let mut state = self.instances.lock().await;
            state
                .values_mut()
                .map(|instance| {
                    if instance.status == "creating" || instance.status == "restoring" {
                        instance.status = "failed".to_owned();
                        instance.error =
                            Some("Operation interrupted by server shutdown".to_owned());
                    } else if instance.status == "backing-up" {
                        instance.status = "available".to_owned();
                    }
                    instance.clone()
                })
                .collect()
        };
        for instance in &instances {
            let _ = tokio::fs::remove_file(self.directory(instance).join("password")).await;
        }
        if let Ok(runtime) = self.resolve_runtime().await {
            for instance in &instances {
                let data = self.directory(instance).join("data");
                let _ = command(
                    &runtime,
                    "pg_ctl",
                    &["-D", &data.to_string_lossy(), "stop", "-m", "fast", "-w"],
                )
                .await;
            }
        }
        if let Err(error) = self.engine.recover(None).await {
            eprintln!("RDS OCI cleanup is not confirmed; data retained: {error}");
            return;
        }
        for instance in &instances {
            let _ = cleanup_socket_dir(instance).await;
            let _ = persist(&self.directory(instance), instance).await;
        }
        self.network_leases.lock().await.clear();
        let snapshots: Vec<Snapshot> = {
            let mut state = self.snapshots.lock().await;
            state
                .values_mut()
                .map(|snapshot| {
                    if snapshot.status == "creating" {
                        snapshot.status = "failed".to_owned();
                        snapshot.error = Some("Snapshot interrupted by server shutdown".to_owned());
                    } else if snapshot.status == "restoring" {
                        snapshot.status = "available".to_owned();
                    }
                    snapshot.clone()
                })
                .collect()
        };
        for snapshot in &snapshots {
            let directory = self.snapshot_directory(snapshot);
            if snapshot.status == "failed" {
                if let Ok(mut entries) = tokio::fs::read_dir(&directory).await {
                    while let Ok(Some(entry)) = entries.next_entry().await {
                        if entry.file_name().to_string_lossy().starts_with("data.tmp-") {
                            let _ = tokio::fs::remove_dir_all(entry.path()).await;
                        }
                    }
                }
            }
            let _ = persist_snapshot(&directory, snapshot).await;
        }
    }
}

#[async_trait]
impl NativeHandler for RdsHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let mut regions = Vec::new();
        let instances = self
            .instances
            .lock()
            .await
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        let snapshots = self
            .snapshots
            .lock()
            .await
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        let clusters = self
            .clusters
            .lock()
            .await
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        let subnet_groups = self
            .subnet_groups
            .lock()
            .await
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        for map in [instances, snapshots, clusters, subnet_groups] {
            regions.extend(map.into_iter().filter(|k| k.0 == account).map(|k| k.1));
        }
        Ok(regions)
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        if let Err(error) = self.recover_runtime().await {
            return Error::internal(format!(
                "RDS runtime recovery failed; data retained: {error}"
            ))
            .response(&request.request_id);
        }
        let input = Input::parse(&request);
        let action = input.get("Action").unwrap_or("Unknown");
        let result = match action {
            "CreateDBCluster" => self.create_cluster(&request, &input).await,
            "DescribeDBClusters" => self.describe_clusters(&request, &input).await,
            "DeleteDBCluster" => self.delete_cluster(&request, &input).await,
            "ListTagsForResource" => self.list_tags(&request, &input).await,
            "CreateDBSubnetGroup" => self.create_subnet_group(&request, &input).await,
            "DescribeDBSubnetGroups" => self.describe_subnet_groups(&request, &input).await,
            "DeleteDBSubnetGroup" => self.delete_subnet_group(&request, &input).await,
            "CreateDBInstance" => self.create(&request, &input).await,
            "DescribeDBInstances" => self.describe(&request, &input).await,
            "CreateDBInstanceReadReplica" => self.create_replica(&request, &input).await,
            "PromoteReadReplica" => self.promote_replica(&request, &input).await,
            "DeleteDBInstance" => self.delete(&request, &input).await,
            "ModifyDBInstance" => self.modify(&request, &input).await,
            "CreateDBSnapshot" => self.create_snapshot(&request, &input).await,
            "DescribeDBSnapshots" => self.describe_snapshots(&request, &input).await,
            "DeleteDBSnapshot" => self.delete_snapshot(&request, &input).await,
            "RestoreDBInstanceFromDBSnapshot" => self.restore_snapshot(&request, &input).await,
            _ => Err(Error::new(
                "InvalidAction",
                "Operation is not implemented",
                400,
            )),
        };
        match result {
            Ok(inner) => {
                let body = format!("<{action}Response xmlns=\"{XMLNS}\"><{action}Result>{inner}</{action}Result><ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata></{action}Response>", escape(&request.request_id));
                Response::builder()
                    .status(200)
                    .header("content-type", "text/xml")
                    .body(Body::from(body))
                    .expect("valid RDS response")
            }
            Err(error) => error.response(&request.request_id),
        }
    }
}

pub fn register(
    registry: &Arc<ServiceRegistry>,
    config: crate::ResolvedRdsConfig,
    runtime_packs: PathBuf,
    managed_secrets: Arc<dyn RdsManagedSecrets>,
) -> Result<Arc<RdsHandler>, locallycloud_state::StateError> {
    let mut handler = RdsHandler::with_runtime_configuration(
        config.data_dir,
        config.pg_bin_dir,
        runtime_packs,
        config.runtime,
    )?;
    handler.managed_secrets = Some(managed_secrets);
    handler.registry = Arc::downgrade(registry);
    let handler = Arc::new(handler);
    let mut metadata = ServiceMetadata::new(AwsProtocol::Query, None);
    metadata.known_actions = [
        "CreateDBCluster",
        "DescribeDBClusters",
        "DeleteDBCluster",
        "ListTagsForResource",
        "CreateDBSubnetGroup",
        "DescribeDBSubnetGroups",
        "DeleteDBSubnetGroup",
        "CreateDBInstance",
        "DescribeDBInstances",
        "CreateDBInstanceReadReplica",
        "PromoteReadReplica",
        "DeleteDBInstance",
        "ModifyDBInstance",
        "CreateDBSnapshot",
        "DescribeDBSnapshots",
        "DeleteDBSnapshot",
        "RestoreDBInstanceFromDBSnapshot",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    registry.register_native(ServiceName::new("rds"), metadata, handler.clone());
    Ok(handler)
}

async fn backup_snapshot(
    runtime: &DatabaseRuntime,
    source: &Instance,
    source_dir: &Path,
    target_dir: &Path,
) -> Result<(), String> {
    probe(runtime, source_dir, source).await?;
    let temporary = target_dir.join(format!("data.tmp-{}", uuid::Uuid::new_v4()));
    let mut cmd = runtime.command("pg_basebackup");
    cmd.args([
        "-h",
        &socket_dir(source).to_string_lossy(),
        "-p",
        &source.port.to_string(),
        "-U",
        source.admin_username(),
        "-D",
        &temporary.to_string_lossy(),
        "-X",
        "stream",
        "--checkpoint=fast",
    ]);
    if let Err(reason) = execute(cmd).await {
        runtime
            .quiesce(target_dir)
            .await
            .map_err(|error| format!("{reason}; backup data retained: {error}"))?;
        let _ = tokio::fs::remove_dir_all(&temporary).await;
        return Err(reason);
    }
    tokio::fs::rename(&temporary, target_dir.join("data"))
        .await
        .map_err(|error| error.to_string())
}

async fn persist_snapshot(directory: &Path, snapshot: &Snapshot) -> Result<(), String> {
    let bytes = serde_json::to_vec(snapshot).map_err(|error| error.to_string())?;
    let temp = directory.join("snapshot.json.tmp");
    tokio::fs::write(&temp, bytes)
        .await
        .map_err(|error| error.to_string())?;
    tokio::fs::rename(temp, directory.join("snapshot.json"))
        .await
        .map_err(|error| error.to_string())
}

async fn restore(
    runtime: &DatabaseRuntime,
    snapshot: &Path,
    directory: &Path,
    instance: &Instance,
) -> Result<(), String> {
    tokio::fs::create_dir_all(directory)
        .await
        .map_err(|error| error.to_string())?;
    let socket = prepare_socket_dir(instance).await?;
    copy_tree(&snapshot.join("data"), &directory.join("data")).await?;
    let settings = format!(
        "\nlisten_addresses = '127.0.0.1'\nport = {}\nunix_socket_directories = '{}'\n",
        instance.port,
        socket.to_string_lossy().replace('\'', "''")
    );
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::OpenOptions::new()
        .append(true)
        .open(directory.join("data/postgresql.conf"))
        .await
        .map_err(|error| error.to_string())?;
    file.write_all(settings.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    start_and_probe(runtime, directory, instance, None).await?;
    probe(runtime, directory, instance).await
}

async fn copy_tree(source: &Path, target: &Path) -> Result<(), String> {
    let mut pending = vec![(source.to_path_buf(), target.to_path_buf())];
    while let Some((from, to)) = pending.pop() {
        let metadata = tokio::fs::symlink_metadata(&from)
            .await
            .map_err(|error| error.to_string())?;
        if !metadata.is_dir() {
            return Err("Snapshot data contains a non-directory root".to_owned());
        }
        tokio::fs::create_dir_all(&to)
            .await
            .map_err(|error| error.to_string())?;
        tokio::fs::set_permissions(&to, metadata.permissions())
            .await
            .map_err(|error| error.to_string())?;
        let mut entries = tokio::fs::read_dir(&from)
            .await
            .map_err(|error| error.to_string())?;
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|error| error.to_string())?
        {
            let source_path = entry.path();
            let target_path = to.join(entry.file_name());
            let metadata = tokio::fs::symlink_metadata(&source_path)
                .await
                .map_err(|error| error.to_string())?;
            if metadata.is_dir() {
                pending.push((source_path, target_path));
            } else if metadata.is_file() {
                tokio::fs::copy(&source_path, &target_path)
                    .await
                    .map_err(|error| error.to_string())?;
                tokio::fs::set_permissions(&target_path, metadata.permissions())
                    .await
                    .map_err(|error| error.to_string())?;
            } else {
                return Err("Snapshot data contains a symlink or unsupported entry".to_owned());
            }
        }
    }
    Ok(())
}

fn snapshot_xml(snapshot: &Snapshot) -> String {
    let mut xml = format!("<DBSnapshotIdentifier>{}</DBSnapshotIdentifier><DBInstanceIdentifier>{}</DBInstanceIdentifier><Status>{}</Status><Engine>postgres</Engine><AllocatedStorage>{}</AllocatedStorage><SnapshotType>manual</SnapshotType><Port>{}</Port>", escape(&snapshot.id), escape(&snapshot.source.id), escape(&snapshot.status), snapshot.source.storage, snapshot.source.port);
    if let Some(version) = snapshot.source.engine_version {
        xml.push_str(&format!("<EngineVersion>{version}</EngineVersion>"));
    }
    xml
}

async fn reopen_cluster_writer(
    runtime: &DatabaseRuntime,
    cluster_dir: &Path,
    directory: &Path,
    instance: &Instance,
) -> Result<(), String> {
    let socket = prepare_socket_dir(instance).await?;
    tokio::fs::rename(cluster_dir.join("data"), directory.join("data"))
        .await
        .map_err(|error| error.to_string())?;
    let settings = format!(
        "\nlisten_addresses = '127.0.0.1'\nport = {}\nunix_socket_directories = '{}'\n",
        instance.port,
        socket.to_string_lossy().replace('\'', "''")
    );
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::OpenOptions::new()
        .append(true)
        .open(directory.join("data/postgresql.conf"))
        .await
        .map_err(|error| error.to_string())?;
    file.write_all(settings.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    start_and_probe(runtime, directory, instance, None).await?;
    probe(runtime, directory, instance).await
}

async fn init_legacy_postgres(
    runtime: &DatabaseRuntime,
    directory: &Path,
    instance: &Instance,
    password: &str,
) -> Result<(), String> {
    let data = directory.join("data");
    let pwfile = directory.join("password");
    let _password_file_guard = PasswordFile(pwfile.clone());
    use tokio::io::AsyncWriteExt;
    let mut secret_file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&pwfile)
        .await
        .map_err(|error| error.to_string())?;
    secret_file
        .write_all(format!("{password}\n").as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    drop(secret_file);
    command(
        runtime,
        "initdb",
        &[
            "-D",
            &data.to_string_lossy(),
            "-U",
            &instance.username,
            "--auth-host=scram-sha-256",
            "--auth-local=trust",
            "--pwfile",
            &pwfile.to_string_lossy(),
        ],
    )
    .await
    .map(|_| ())
}

async fn init_postgres_admin(
    runtime: &DatabaseRuntime,
    instance: &Instance,
    data: &Path,
) -> Result<(), String> {
    let admin = instance.admin_username();
    command(
        runtime,
        "initdb",
        &[
            "-D",
            &data.to_string_lossy(),
            "-U",
            admin,
            "--auth-host=reject",
            "--auth-local=trust",
        ],
    )
    .await?;
    // Socket directories are 0700 and are never routed through the TCP endpoint.
    let hba = format!(
        "local all {admin} trust\nlocal replication {admin} trust\n\
         host all {admin} 127.0.0.1/32 reject\nhost all all 127.0.0.1/32 scram-sha-256\n"
    );
    tokio::fs::write(data.join("pg_hba.conf"), hba)
        .await
        .map_err(|error| error.to_string())
}

async fn create_master_role(
    runtime: &DatabaseRuntime,
    instance: &Instance,
    password: &str,
) -> Result<(), String> {
    let settings = runtime.timeouts();
    let mut config = tokio_postgres::Config::new();
    config
        .host_path(socket_dir(instance))
        .port(instance.port)
        .user(instance.admin_username())
        .dbname("postgres")
        .connect_timeout(settings.connect_timeout());
    let (mut client, connection) = tokio::time::timeout(
        settings.connect_timeout(),
        config.connect(tokio_postgres::NoTls),
    )
    .await
    .map_err(|_| "PostgreSQL master setup connection timed out")?
    .map_err(|_| "PostgreSQL master setup connection failed")?;
    let connection = tokio::spawn(connection);
    let result = tokio::time::timeout(settings.command_timeout(), async {
        let transaction = client.transaction().await?;
        transaction
            .query_one(
                "SELECT set_config('locallycloud.master_user', $1, true), \
                        set_config('locallycloud.master_password', $2, true)",
                &[&instance.username, &password],
            )
            .await?;
        transaction
            .batch_execute(&format!(
                "CREATE ROLE {RDS_SUPERUSER_ROLE} NOLOGIN; \
                 GRANT pg_monitor, pg_signal_backend TO {RDS_SUPERUSER_ROLE}; \
                 DO $setup$ DECLARE master text := current_setting('locallycloud.master_user'); \
                 BEGIN \
                   EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER CREATEDB CREATEROLE NOREPLICATION PASSWORD %L', \
                                  master, current_setting('locallycloud.master_password')); \
                   EXECUTE format('GRANT {RDS_SUPERUSER_ROLE} TO %I WITH ADMIN OPTION', master); \
                   EXECUTE format('ALTER DATABASE postgres OWNER TO %I', master); \
                 END; $setup$;"
            ))
            .await?;
        transaction.commit().await
    })
    .await;
    drop(client);
    connection.abort();
    let _ = connection.await;
    result
        .map_err(|_| "PostgreSQL master setup timed out".to_owned())?
        .map_err(|_| "PostgreSQL master setup failed".to_owned())
}

async fn provision(
    runtime: &DatabaseRuntime,
    directory: &Path,
    instance: &Instance,
    password: &str,
) -> Result<(), String> {
    tokio::fs::create_dir_all(directory)
        .await
        .map_err(|error| error.to_string())?;
    let data = directory.join("data");
    let socket_dir = prepare_socket_dir(instance).await?;
    if instance.separate_admin {
        init_postgres_admin(runtime, instance, &data).await?;
    } else {
        init_legacy_postgres(runtime, directory, instance, password).await?;
    }
    let config = data.join("postgresql.conf");
    let socket_path = socket_dir.to_string_lossy().replace('\'', "''");
    let settings = format!(
        "\nlisten_addresses = '127.0.0.1'\nport = {}\nunix_socket_directories = '{}'\n",
        instance.port, socket_path
    );
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::OpenOptions::new()
        .append(true)
        .open(config)
        .await
        .map_err(|error| error.to_string())?;
    file.write_all(settings.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    start_and_probe(
        runtime,
        directory,
        instance,
        (!instance.separate_admin).then_some(password),
    )
    .await?;
    if instance.separate_admin {
        create_master_role(runtime, instance, password).await?;
        sql_command(
            runtime,
            instance,
            "postgres",
            Some(password),
            "SELECT 1",
            directory,
        )
        .await?;
    }
    if instance.db_name != "postgres" {
        let sql = format!(
            "CREATE DATABASE \"{}\"",
            instance.db_name.replace('"', "\"\"")
        );
        sql_command(
            runtime,
            instance,
            "postgres",
            Some(password),
            &sql,
            directory,
        )
        .await?;
        sql_command(
            runtime,
            instance,
            &instance.db_name,
            Some(password),
            "SELECT 1",
            directory,
        )
        .await?;
    }
    Ok(())
}

async fn provision_replica(
    runtime: &DatabaseRuntime,
    source: &Instance,
    directory: &Path,
    instance: &Instance,
) -> Result<(), String> {
    let socket = prepare_socket_dir(instance).await?;
    let data = directory.join("data");
    let mut cmd = runtime.command("pg_basebackup");
    cmd.args([
        "-h",
        &socket_dir(source).to_string_lossy(),
        "-p",
        &source.port.to_string(),
        "-U",
        source.admin_username(),
        "-D",
        &data.to_string_lossy(),
        "-X",
        "stream",
        "-R",
        "--checkpoint=fast",
    ]);
    execute(cmd).await?;
    let config = data.join("postgresql.conf");
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::OpenOptions::new()
        .append(true)
        .open(config)
        .await
        .map_err(|error| error.to_string())?;
    file.write_all(
        format!(
            "\nport = {}\nunix_socket_directories = '{}'\n",
            instance.port,
            socket.to_string_lossy().replace('\'', "''")
        )
        .as_bytes(),
    )
    .await
    .map_err(|error| error.to_string())?;
    start_and_probe(runtime, directory, instance, None).await?;
    let recovery = sql_query(runtime, instance, "SELECT pg_is_in_recovery()", directory).await?;
    if recovery.trim() != "t" {
        return Err("PostgreSQL replica did not enter recovery mode".to_owned());
    }
    Ok(())
}

async fn sql_query(
    runtime: &DatabaseRuntime,
    instance: &Instance,
    sql: &str,
    _directory: &Path,
) -> Result<String, String> {
    let mut cmd = runtime.command("psql");
    cmd.args([
        "-X",
        "-A",
        "-t",
        "-v",
        "ON_ERROR_STOP=1",
        "-h",
        &socket_dir(instance).to_string_lossy(),
        "-p",
        &instance.port.to_string(),
        "-U",
        instance.admin_username(),
        "-d",
        "postgres",
        "-c",
        sql,
    ]);
    execute(cmd).await
}

async fn start_and_probe(
    runtime: &DatabaseRuntime,
    directory: &Path,
    instance: &Instance,
    password: Option<&str>,
) -> Result<(), String> {
    prepare_socket_dir(instance).await?;
    let data = directory.join("data");
    let data_arg = data.to_string_lossy();
    if !postgres_running(runtime, directory).await? {
        command(
            runtime,
            "pg_ctl",
            &[
                "-D",
                &data_arg,
                "-l",
                &directory.join("postgres.log").to_string_lossy(),
                "start",
                "-w",
                "-t",
                "30",
            ],
        )
        .await?;
    }
    sql_command(
        runtime, instance, "postgres", password, "SELECT 1", directory,
    )
    .await
}

async fn probe(
    runtime: &DatabaseRuntime,
    directory: &Path,
    instance: &Instance,
) -> Result<(), String> {
    let data = directory.join("data");
    command(
        runtime,
        "pg_ctl",
        &["-D", &data.to_string_lossy(), "status"],
    )
    .await?;
    sql_command(
        runtime,
        instance,
        &instance.db_name,
        None,
        "SELECT 1",
        directory,
    )
    .await
}

async fn inspect_instance(
    runtime: &DatabaseRuntime,
    directory: &Path,
    instance: &mut Instance,
) -> Result<(), String> {
    probe(runtime, directory, instance).await?;
    if instance.engine_version.is_none() {
        instance.engine_version = Some(server_version(runtime, instance).await?);
    }
    Ok(())
}

async fn postgres_running(runtime: &DatabaseRuntime, directory: &Path) -> Result<bool, String> {
    let data = directory.join("data");
    match tokio::fs::symlink_metadata(&data).await {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err("PostgreSQL data path is not a directory".to_owned()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err("Unable to inspect PostgreSQL data directory".to_owned()),
    }
    let mut cmd = runtime.command("pg_ctl");
    cmd.args(["-D", &data.to_string_lossy(), "status"]);
    let output = execute_output(cmd).await?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(3) => Ok(false),
        _ => Err(format!(
            "Unable to inspect PostgreSQL status: {}",
            output.status
        )),
    }
}

async fn stop_instance(runtime: &DatabaseRuntime, directory: &Path) -> Result<(), String> {
    if !postgres_running(runtime, directory).await? {
        return Ok(());
    }
    let data = directory.join("data");
    command(
        runtime,
        "pg_ctl",
        &[
            "-D",
            &data.to_string_lossy(),
            "stop",
            "-m",
            "immediate",
            "-w",
        ],
    )
    .await
    .map(|_| ())
}

async fn remove_stopped_data(runtime: &DatabaseRuntime, directory: &Path) -> Result<(), String> {
    stop_instance(runtime, directory).await?;
    runtime.quiesce(directory).await?;
    match tokio::fs::remove_dir_all(directory.join("data")).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

async fn stop_for_delete(runtime: &DatabaseRuntime, directory: &Path) -> Result<(), Error> {
    stop_instance(runtime, directory)
        .await
        .map_err(|reason| Error::internal(format!("Unable to stop PostgreSQL safely: {reason}")))?;
    runtime.quiesce(directory).await.map_err(|reason| {
        Error::internal(format!(
            "RDS tool cleanup is not confirmed; data retained: {reason}"
        ))
    })
}

async fn sql_command(
    runtime: &DatabaseRuntime,
    instance: &Instance,
    db: &str,
    password: Option<&str>,
    sql: &str,
    _directory: &Path,
) -> Result<(), String> {
    let port = instance.port.to_string();
    let socket = socket_dir(instance);
    let host = if password.is_some() {
        "127.0.0.1"
    } else {
        socket
            .to_str()
            .ok_or_else(|| "Invalid socket path".to_owned())?
    };
    let mut cmd = runtime.command("psql");
    cmd.args([
        "-X",
        "-A",
        "-t",
        "-v",
        "ON_ERROR_STOP=1",
        "-h",
        host,
        "-p",
        &port,
        "-U",
        if password.is_some() {
            &instance.username
        } else {
            instance.admin_username()
        },
        "-d",
        db,
        "-c",
        sql,
    ]);
    if let Some(secret) = password {
        cmd.env("PGPASSWORD", secret);
    }
    execute(cmd).await.map(|_| ())
}

async fn command(runtime: &DatabaseRuntime, tool: &str, args: &[&str]) -> Result<String, String> {
    let mut cmd = runtime.command(tool);
    cmd.args(args);
    execute(cmd).await
}

async fn execute_output(cmd: DatabaseCommand) -> Result<std::process::Output, String> {
    cmd.output().await
}

fn command_failure(output: &std::process::Output) -> String {
    let message = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if message.is_empty() {
        format!("PostgreSQL command exited with {}", output.status)
    } else {
        message
    }
}

async fn execute(cmd: DatabaseCommand) -> Result<String, String> {
    let output = execute_output(cmd).await?;
    if !output.status.success() {
        return Err(command_failure(&output));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn instance_directory(root: &Path, instance: &Instance) -> PathBuf {
    root.join(&instance.account)
        .join(&instance.region)
        .join("instances")
        .join(&instance.id)
}

async fn persist(directory: &Path, instance: &Instance) -> Result<(), String> {
    let bytes = serde_json::to_vec(instance).map_err(|error| error.to_string())?;
    let temp = directory.join("meta.json.tmp");
    tokio::fs::write(&temp, bytes)
        .await
        .map_err(|error| error.to_string())?;
    tokio::fs::rename(temp, directory.join("meta.json"))
        .await
        .map_err(|error| error.to_string())
}

async fn remove_managed_password(
    secrets: &dyn RdsManagedSecrets,
    instance: &mut Instance,
) -> Result<(), RdsManagedSecretError> {
    if let Some(managed) = &instance.master_user_secret {
        secrets
            .delete(
                &instance.account,
                &instance.region,
                &instance.dbi_resource_id,
                &managed.ownership_token,
            )
            .await?;
        instance.master_user_secret = None;
    }
    Ok(())
}

async fn free_port() -> Result<u16, String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    listener
        .local_addr()
        .map(|addr| addr.port())
        .map_err(|error| error.to_string())
}

async fn persist_cluster(directory: &Path, cluster: &Cluster) -> Result<(), String> {
    let bytes = serde_json::to_vec(cluster).map_err(|e| e.to_string())?;
    let temp = directory.join("cluster.json.tmp");
    tokio::fs::write(&temp, bytes)
        .await
        .map_err(|e| e.to_string())?;
    tokio::fs::rename(temp, directory.join("cluster.json"))
        .await
        .map_err(|e| e.to_string())
}

fn requested_version(input: &Input) -> Result<EngineVersion, Error> {
    input
        .get("EngineVersion")
        .map(str::parse)
        .transpose()
        .map_err(Error::invalid)
        .map(|version| version.unwrap_or_default())
}
async fn server_version(
    runtime: &DatabaseRuntime,
    instance: &Instance,
) -> Result<EngineVersion, String> {
    let socket = socket_dir(instance);
    let version = command(
        runtime,
        "psql",
        &[
            "-X",
            "-A",
            "-t",
            "-h",
            &socket.to_string_lossy(),
            "-p",
            &instance.port.to_string(),
            "-U",
            instance.admin_username(),
            "-d",
            "postgres",
            "-c",
            "SHOW server_version_num",
        ],
    )
    .await?;
    EngineVersion::from_server_number(&version)
}

fn cluster_xml(cluster: &Cluster, writer: Option<&Instance>) -> String {
    let available = writer.is_some_and(|instance| instance.status == "available");
    let status = if available {
        "available"
    } else if writer.is_some_and(|instance| instance.status == "failed") {
        "failed"
    } else {
        "creating"
    };
    let mut xml = format!(
        "<DBClusterIdentifier>{}</DBClusterIdentifier><DBClusterArn>arn:aws:rds:{}:{}:cluster:{}</DBClusterArn><Engine>aurora-postgresql</Engine><Status>{}</Status><MasterUsername>{}</MasterUsername><DatabaseName>{}</DatabaseName><Port>{}</Port><HttpEndpointEnabled>{}</HttpEndpointEnabled>",
        escape(&cluster.id), escape(&cluster.region), escape(&cluster.account),
        escape(&cluster.id), status, escape(&cluster.username), escape(&cluster.db_name),
        writer.map_or(5432, |instance| instance.port), cluster.http_endpoint_enabled
    );
    if let Some(version) = writer
        .and_then(|writer| writer.engine_version)
        .or(cluster.engine_version)
    {
        xml.push_str(&format!("<EngineVersion>{version}</EngineVersion>"));
    }
    if let Some(writer) = writer {
        xml.push_str(&format!("<DBClusterMembers><DBClusterMember><DBInstanceIdentifier>{}</DBInstanceIdentifier><IsClusterWriter>true</IsClusterWriter></DBClusterMember></DBClusterMembers>", escape(&writer.id)));
        if available {
            xml.push_str(
                "<Endpoint>127.0.0.1</Endpoint><ReaderEndpoint>127.0.0.1</ReaderEndpoint>",
            );
        }
    }
    xml
}

fn new_dbi_resource_id() -> String {
    format!(
        "db-{}",
        uuid::Uuid::new_v4().simple().to_string()[..26].to_ascii_uppercase()
    )
}

fn new_socket_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn valid_socket_token(token: &str) -> bool {
    token.len() == 32 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn socket_dir(instance: &Instance) -> PathBuf {
    PathBuf::from(format!("/tmp/lc-rds-{}", instance.socket_token))
}

async fn prepare_socket_dir(instance: &Instance) -> Result<PathBuf, String> {
    if !valid_socket_token(&instance.socket_token) {
        return Err("Invalid RDS socket token".to_owned());
    }
    let path = socket_dir(instance);
    match tokio::fs::DirBuilder::new().mode(0o700).create(&path).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.to_string()),
    }
    let metadata = tokio::fs::symlink_metadata(&path)
        .await
        .map_err(|error| error.to_string())?;
    let owner = tokio::fs::metadata("/proc/self")
        .await
        .map_err(|error| error.to_string())?
        .uid();
    if !metadata.file_type().is_dir() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
        return Err("RDS socket directory is not private to this user".to_owned());
    }
    Ok(path)
}

async fn cleanup_socket_dir(instance: &Instance) -> Result<(), String> {
    if !valid_socket_token(&instance.socket_token) {
        return Err("Invalid RDS socket token".to_owned());
    }
    let path = socket_dir(instance);
    let owner = tokio::fs::metadata("/proc/self")
        .await
        .map_err(|error| error.to_string())?
        .uid();
    match tokio::fs::symlink_metadata(&path).await {
        Ok(metadata)
            if metadata.file_type().is_dir()
                && metadata.uid() == owner
                && metadata.mode() & 0o077 == 0 =>
        {
            tokio::fs::remove_dir_all(path)
                .await
                .map_err(|error| error.to_string())
        }
        Ok(_) => Err("RDS socket directory is not private".to_owned()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

fn rds_hostname(instance: &Instance) -> String {
    format!("{}.{}.rds.amazonaws.com", instance.id, instance.region)
}

fn subnet_group_path(root: &Path, group: &DbSubnetGroup) -> PathBuf {
    root.join(&group.account)
        .join(&group.region)
        .join("subnet-groups")
        .join(format!("{}.json", group.name))
}

async fn persist_subnet_group(root: &Path, group: &DbSubnetGroup) -> Result<(), String> {
    let path = subnet_group_path(root, group);
    tokio::fs::create_dir_all(path.parent().expect("subnet group parent"))
        .await
        .map_err(|error| error.to_string())?;
    let bytes = serde_json::to_vec(group).map_err(|error| error.to_string())?;
    let temp = path.with_extension("json.tmp");
    tokio::fs::write(&temp, bytes)
        .await
        .map_err(|error| error.to_string())?;
    tokio::fs::rename(temp, path)
        .await
        .map_err(|error| error.to_string())
}

fn load_subnet_groups(root: &Path) -> HashMap<Key, DbSubnetGroup> {
    let mut groups = HashMap::new();
    if let Ok(accounts) = std::fs::read_dir(root) {
        for account in accounts.flatten() {
            if let Ok(regions) = std::fs::read_dir(account.path()) {
                for region in regions.flatten() {
                    if let Ok(entries) = std::fs::read_dir(region.path().join("subnet-groups")) {
                        for entry in entries.flatten() {
                            if let Ok(bytes) = std::fs::read(entry.path()) {
                                if let Ok(group) = serde_json::from_slice::<DbSubnetGroup>(&bytes) {
                                    groups.insert(
                                        (
                                            group.account.clone(),
                                            group.region.clone(),
                                            group.name.clone(),
                                        ),
                                        group,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    groups
}

fn subnet_group_xml(group: &DbSubnetGroup) -> String {
    let mut xml = format!(
        "<DBSubnetGroupName>{}</DBSubnetGroupName><DBSubnetGroupDescription>{}</DBSubnetGroupDescription><SubnetGroupStatus>Complete</SubnetGroupStatus><VpcId>{}</VpcId><DBSubnetGroupArn>arn:aws:rds:{}:{}:subgrp:{}</DBSubnetGroupArn><SupportedNetworkTypes><member>IPV4</member></SupportedNetworkTypes><Subnets>",
        escape(&group.name), escape(&group.description), escape(&group.vpc_id),
        escape(&group.region), escape(&group.account), escape(&group.name)
    );
    for (id, zone) in &group.subnets {
        xml.push_str(&format!("<Subnet><SubnetIdentifier>{}</SubnetIdentifier><SubnetAvailabilityZone><Name>{}</Name></SubnetAvailabilityZone><SubnetStatus>Active</SubnetStatus></Subnet>", escape(id), escape(zone)));
    }
    xml.push_str("</Subnets>");
    xml
}

fn instance_xml(instance: &Instance) -> String {
    let visible_status = if instance.status == RESTARTING {
        "creating"
    } else {
        &instance.status
    };
    let engine = if instance.cluster_id.is_some() {
        "aurora-postgresql"
    } else {
        "postgres"
    };
    let visible_port = instance
        .vpc
        .as_ref()
        .map_or(instance.port, |vpc| vpc.client_port);
    let mut xml = format!("<DBInstanceIdentifier>{}</DBInstanceIdentifier><DBInstanceClass>{}</DBInstanceClass><Engine>{}</Engine><DBInstanceStatus>{}</DBInstanceStatus><MasterUsername>{}</MasterUsername><AllocatedStorage>{}</AllocatedStorage><DBName>{}</DBName><Port>{}</Port>", escape(&instance.id), escape(&instance.class), engine, escape(visible_status), escape(&instance.username), instance.storage, escape(&instance.db_name), visible_port);
    if instance.cluster_id.is_none() {
        instance.storage_settings.write_xml(&mut xml);
    }
    if let Some(version) = instance.engine_version {
        xml.push_str(&format!("<EngineVersion>{version}</EngineVersion>"));
    }
    if let Some(pending) = &instance.pending_modification {
        xml.push_str("<PendingModifiedValues>");
        if let Some(storage) = pending.storage {
            xml.push_str(&format!("<AllocatedStorage>{storage}</AllocatedStorage>"));
        }
        if let Some(class) = &pending.class {
            xml.push_str(&format!(
                "<DBInstanceClass>{}</DBInstanceClass>",
                escape(class)
            ));
        }
        pending.write_settings_xml(&mut xml);
        xml.push_str("</PendingModifiedValues>");
    }
    if let Some(window) = &instance.preferred_maintenance_window {
        xml.push_str(&format!(
            "<PreferredMaintenanceWindow>{}</PreferredMaintenanceWindow>",
            escape(window)
        ));
    }
    if let Some(vpc) = &instance.vpc {
        xml.push_str(&format!("<DBSubnetGroup><DBSubnetGroupName>{}</DBSubnetGroupName><SubnetGroupStatus>Complete</SubnetGroupStatus></DBSubnetGroup><VpcSecurityGroups>", escape(&vpc.subnet_group)));
        for id in &vpc.security_group_ids {
            xml.push_str(&format!("<VpcSecurityGroupMembership><VpcSecurityGroupId>{}</VpcSecurityGroupId><Status>active</Status></VpcSecurityGroupMembership>", escape(id)));
        }
        xml.push_str("</VpcSecurityGroups><PubliclyAccessible>false</PubliclyAccessible>");
    }
    if let Some(cluster_id) = &instance.cluster_id {
        xml.push_str(&format!(
            "<DBClusterIdentifier>{}</DBClusterIdentifier>",
            escape(cluster_id)
        ));
    }
    if instance.status == "available" || instance.status == "backing-up" {
        xml.push_str(&format!(
            "<Endpoint><Address>{}</Address><Port>{}</Port></Endpoint>",
            if instance.vpc.is_some() {
                rds_hostname(instance)
            } else {
                "127.0.0.1".to_owned()
            },
            visible_port
        ));
    }
    xml.push_str(&format!(
        "<DbiResourceId>{}</DbiResourceId><AutoMinorVersionUpgrade>{}</AutoMinorVersionUpgrade>",
        escape(&instance.dbi_resource_id),
        instance.auto_minor_version_upgrade
    ));
    xml.push_str(&format!(
        "<DBInstanceArn>{}</DBInstanceArn>",
        escape(&instance_arn(
            &instance.region,
            &instance.account,
            &instance.id
        ))
    ));
    if let Some(source) = &instance.replica_source {
        xml.push_str(&format!(
            "<ReadReplicaSourceDBInstanceIdentifier>{}</ReadReplicaSourceDBInstanceIdentifier>",
            escape(source)
        ));
    }
    if let Some(managed) = &instance.master_user_secret {
        let (status, secret) = match &managed.state {
            ManagedPasswordState::Provisioning(secret) => ("creating", secret.as_ref()),
            ManagedPasswordState::Active(secret) => ("active", Some(secret)),
        };
        xml.push_str(&format!(
            "<MasterUserSecret><SecretStatus>{status}</SecretStatus>"
        ));
        if let Some(secret) = secret {
            xml.push_str(&format!("<SecretArn>{}</SecretArn>", escape(&secret.arn)));
            if let Some(key_id) = &secret.kms_key_id {
                xml.push_str(&format!("<KmsKeyId>{}</KmsKeyId>", escape(key_id)));
            }
        }
        xml.push_str("</MasterUserSecret>");
    }
    xml
}

fn instance_arn(region: &str, account: &str, id: &str) -> String {
    format!("arn:aws:rds:{region}:{account}:db:{id}")
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn validate_scope(account: &str, region: &str) -> Result<(), Error> {
    let safe = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    if safe(account) && safe(region) {
        Ok(())
    } else {
        Err(Error::invalid("Invalid account or region"))
    }
}

fn validate_id(value: &str) -> Result<(), Error> {
    if (1..=63).contains(&value.len())
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        Ok(())
    } else {
        Err(Error::invalid("Invalid DBInstanceIdentifier"))
    }
}

fn postgres_class(value: &str) -> Result<&str, Error> {
    match value {
        DEFAULT_POSTGRES_CLASS | GRAVITON_POSTGRES_CLASS => Ok(value),
        _ => Err(Error::invalid(format!(
            "PostgreSQL supports DBInstanceClass={DEFAULT_POSTGRES_CLASS} or {GRAVITON_POSTGRES_CLASS}"
        ))),
    }
}

fn validate_user(value: &str) -> Result<(), Error> {
    if (1..=63).contains(&value.len())
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        Ok(())
    } else {
        Err(Error::invalid("Invalid PostgreSQL identifier"))
    }
}

struct Input(BTreeMap<String, Vec<String>>);
impl Input {
    fn parse(req: &ServiceRequest) -> Self {
        let mut fields = BTreeMap::<String, Vec<String>>::new();
        for (name, value) in form_urlencoded::parse(req.uri.query().unwrap_or("").as_bytes())
            .chain(form_urlencoded::parse(&req.body))
        {
            fields
                .entry(name.into_owned())
                .or_default()
                .push(value.into_owned());
        }
        Self(fields)
    }
    /// Query clients such as Terraform send unset optional members as `Key=`; AWS treats
    /// an empty value as absent.
    fn get(&self, key: &str) -> Option<&str> {
        self.0
            .get(key)?
            .first()
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    }
    fn members(&self, prefix: &str) -> Vec<String> {
        let mut members: Vec<_> = self
            .0
            .iter()
            .filter_map(|(key, values)| {
                let index = key.strip_prefix(prefix)?.parse::<usize>().ok()?;
                if index == 0 {
                    return None;
                }
                Some((index, values.first()?.clone()))
            })
            .collect();
        members.sort_by_key(|(index, _)| *index);
        members.into_iter().map(|(_, value)| value).collect()
    }
    fn rds_members(&self, name: &str, member: &str) -> Vec<String> {
        let named = self.members(&format!("{name}.{member}."));
        if named.is_empty() {
            self.members(&format!("{name}.member."))
        } else {
            named
        }
    }
    fn required(&self, key: &str) -> Result<&str, Error> {
        self.get(key)
            .ok_or_else(|| Error::invalid(format!("Missing {key}")))
    }
}

fn reject_managed_password_options(input: &Input) -> Result<(), Error> {
    for field in ["ManageMasterUserPassword", "RotateMasterUserPassword"] {
        if let Some(value) = input.get(field) {
            if value != "false" {
                return Err(Error::unsupported(field));
            }
        }
    }
    if input.get("MasterUserSecretKmsKeyId").is_some() {
        return Err(Error::unsupported("MasterUserSecretKmsKeyId"));
    }
    Ok(())
}

#[derive(Debug)]
struct Error {
    code: &'static str,
    message: String,
    status: u16,
}
impl Error {
    fn unsupported(field: &str) -> Self {
        Self::new(
            "UnsupportedOperation",
            format!("{field} is unsupported"),
            400,
        )
    }

    fn managed_secret(error: RdsManagedSecretError) -> Self {
        match error {
            RdsManagedSecretError::AccessDenied => Self::new(
                "AccessDenied",
                "Access to create the RDS managed secret was denied",
                403,
            ),
            RdsManagedSecretError::KmsKeyNotAccessible => Self::new(
                "KMSKeyNotAccessibleFault",
                "Cannot access the Secrets Manager KMS key",
                400,
            ),
            RdsManagedSecretError::Internal => {
                Self::internal("Could not manage the RDS master user secret")
            }
        }
    }

    fn new(code: &'static str, message: impl Into<String>, status: u16) -> Self {
        Self {
            code,
            message: message.into(),
            status,
        }
    }
    fn invalid(message: impl Into<String>) -> Self {
        Self::new("InvalidParameterCombination", message, 400)
    }
    fn internal(message: impl Into<String>) -> Self {
        Self::new("InternalFailure", message, 500)
    }
    /// A missing or mismatched PostgreSQL pack/toolchain is a terminal configuration
    /// problem: a 5xx would make SDKs and Terraform retry for minutes. AWS answers an
    /// unavailable engine version with InvalidParameterCombination 400.
    fn runtime_unavailable(message: impl Into<String>) -> Self {
        Self::invalid(message)
    }
    fn response(self, request_id: &str) -> Response {
        AwsError::new(self.code, self.message, self.status)
            .with_request_id(request_id.to_owned())
            .with_xml_namespace(XMLNS)
            .render(AwsProtocol::Query)
            .into_response()
    }
}

#[cfg(test)]
mod query_input_tests {
    use super::*;

    #[tokio::test]
    async fn injected_deadlines_bound_tool_validation_and_host_commands() {
        let root = std::env::temp_dir().join(format!("lc-rds-deadlines-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&root).await.unwrap();
        let binary = root.join("initdb");
        tokio::fs::write(&binary, b"#!/bin/sh\nexec sleep 5\n")
            .await
            .unwrap();
        tokio::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700))
            .await
            .unwrap();
        let settings = crate::RdsRuntimeConfig {
            tool_check_timeout_secs: 1,
            command_timeout_secs: 1,
            ..Default::default()
        };
        let failure = runtime::validate(&root, settings.tool_check_timeout())
            .await
            .unwrap_err();
        assert!(matches!(
            failure,
            runtime::RuntimeError::Execution { tool: "initdb", .. }
        ));
        let runtime = DatabaseRuntime::Host(
            PostgresRuntime {
                bin_dir: root.clone(),
                version: "18.3".into(),
            },
            settings,
        );
        assert_eq!(
            runtime.command("initdb").output().await.unwrap_err(),
            "PostgreSQL command timed out"
        );
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn injected_host_selection_fails_lazily_without_switching_to_oci() {
        let root = std::env::temp_dir().join(format!("lc-rds-selection-{}", uuid::Uuid::new_v4()));
        let handler = RdsHandler::with_runtime_configuration(
            root.clone(),
            Some(root.join("missing-tools")),
            root.join("missing-packs"),
            Default::default(),
        )
        .unwrap();
        let response = handler
            .handle(ServiceRequest {
                method: axum::http::Method::POST,
                uri: "/".parse().unwrap(),
                headers: Default::default(),
                body: "Action=CreateDBInstance&DBInstanceIdentifier=ledger&Engine=postgres\
                       &MasterUsername=app&MasterUserPassword=secret123"
                    .into(),
                account_id: "000000000000".into(),
                region: "us-east-1".into(),
                request_id: "rds-host-toolchain".into(),
            })
            .await;
        assert_eq!(response.status(), 400);
        let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(
            body.contains("<Code>InvalidParameterCombination</Code>"),
            "{body}"
        );
        assert!(body.contains("missing initdb"), "{body}");
        assert!(body.contains("LOCALLYCLOUD_PG_BIN_DIR"), "{body}");
        assert!(!body.contains(root.to_str().unwrap()), "{body}");
        assert!(handler.instances.lock().await.is_empty());
        drop(handler);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[test]
    fn empty_optional_members_are_absent() {
        let input = Input::parse(&ServiceRequest {
            method: axum::http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: Default::default(),
            body: "Action=CreateDBInstance&AllocatedStorage=20&DBInstanceClass=db.t3.micro\
                   &DBInstanceIdentifier=probe&DBName=&Engine=postgres&EngineVersion=\
                   &MasterUserPassword=&MasterUsername=probe"
                .into(),
            account_id: "000000000000".into(),
            region: "us-east-1".into(),
            request_id: "terraform-empty-members".into(),
        });
        assert_eq!(requested_version(&input).unwrap(), EngineVersion::default());
        assert_eq!(EngineVersion::default().major(), "18");
        assert_eq!(input.get("DBName"), None);
        assert_eq!(input.get("Engine"), Some("postgres"));
        assert_eq!(
            input.required("MasterUserPassword").unwrap_err().message,
            "Missing MasterUserPassword"
        );
    }
}

#[cfg(test)]
mod process_status_tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn failed_restore_cleanup_requires_a_confirmed_stop() {
        let root = std::env::temp_dir().join(format!("rds-stop-{}", uuid::Uuid::new_v4()));
        let bin = root.join("bin");
        tokio::fs::create_dir_all(&bin).await.unwrap();
        let runtime = DatabaseRuntime::Host(
            PostgresRuntime {
                bin_dir: bin.clone(),
                version: "16.4".into(),
            },
            Default::default(),
        );
        let directory = root.join("instance");
        let marker = directory.join("data/important");
        for (status, stop, permitted, stop_called) in [
            ("exit 4", "exit 0", false, false),
            ("exit 1", "exit 0", false, false),
            ("kill -TERM $$", "exit 0", false, false),
            ("exit 0", "exit 1", false, true),
            ("exit 3", "exit 1", true, false),
            ("exit 0", "exit 0", true, true),
        ] {
            tokio::fs::create_dir_all(marker.parent().unwrap())
                .await
                .unwrap();
            tokio::fs::write(&marker, b"database bytes").await.unwrap();
            let script = format!("#!/bin/sh\ncase \"$3\" in\n status) {status};;\n stop) : > \"$2/../stop-called\"; {stop};;\n *) exit 1;;\nesac\n");
            tokio::fs::write(bin.join("pg_ctl"), script).await.unwrap();
            tokio::fs::set_permissions(bin.join("pg_ctl"), std::fs::Permissions::from_mode(0o700))
                .await
                .unwrap();
            let result = remove_stopped_data(&runtime, &directory).await;
            assert_eq!(
                result.is_ok(),
                permitted,
                "status={status}, stop={stop}: {result:?}"
            );
            assert_eq!(tokio::fs::try_exists(&marker).await.unwrap(), !permitted);
            if !permitted {
                assert_eq!(tokio::fs::read(&marker).await.unwrap(), b"database bytes");
            }
            let stopped = directory.join("stop-called");
            assert_eq!(tokio::fs::try_exists(&stopped).await.unwrap(), stop_called);
            if stop_called {
                tokio::fs::remove_file(stopped).await.unwrap();
            }
        }
        tokio::fs::create_dir_all(marker.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(&marker, b"database bytes").await.unwrap();
        tokio::fs::remove_file(bin.join("pg_ctl")).await.unwrap();
        assert!(remove_stopped_data(&runtime, &directory).await.is_err());
        assert_eq!(tokio::fs::read(&marker).await.unwrap(), b"database bytes");
        tokio::fs::remove_dir_all(directory.join("data"))
            .await
            .unwrap();
        // A failed initialization with no data does not require a working pg_ctl.
        assert!(remove_stopped_data(&runtime, &directory).await.is_ok());
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn delete_preserves_data_when_postgres_status_is_unknown() {
        const CHILD: &str = "LOCALLYCLOUD_RDS_STATUS_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let root = std::env::temp_dir().join(format!("rds-status-{}", uuid::Uuid::new_v4()));
            tokio::fs::create_dir_all(&root).await.unwrap();
            let result = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "service::process_status_tests::delete_preserves_data_when_postgres_status_is_unknown", "--nocapture"])
                .env(CHILD, &root)
                .kill_on_drop(true)
                .output().await.unwrap();
            tokio::fs::remove_dir_all(root).await.unwrap();
            assert!(
                result.status.success(),
                "{}{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            return;
        }
        let root = PathBuf::from(std::env::var_os(CHILD).unwrap());
        let bin = root.join("bin");
        tokio::fs::create_dir_all(&bin).await.unwrap();
        for tool in ["initdb", "pg_ctl", "postgres", "psql", "pg_basebackup"] {
            let script = if tool == "pg_ctl" {
                "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'pg_ctl (PostgreSQL) 16.4'; exit 0; fi\nexit 4\n".to_owned()
            } else {
                format!("#!/bin/sh\necho '{tool} (PostgreSQL) 16.4'\n")
            };
            tokio::fs::write(bin.join(tool), script).await.unwrap();
            tokio::fs::set_permissions(bin.join(tool), std::fs::Permissions::from_mode(0o700))
                .await
                .unwrap();
        }
        let opening = root.join("rds");
        let packs = root.join("runtime-packs");
        let handler = tokio::task::spawn_blocking(move || {
            RdsHandler::with_runtime_configuration(opening, Some(bin), packs, Default::default())
        })
        .await
        .unwrap()
        .unwrap();
        let instance = Instance {
            engine_version: None,
            id: "protected".into(),
            account: "000000000000".into(),
            region: "us-east-1".into(),
            username: "app".into(),
            separate_admin: false,
            db_name: "app".into(),
            class: "db.t3.micro".into(),
            storage: 20,
            storage_settings: StorageSettings::default(),
            port: 12345,
            status: "available".into(),
            error: None,
            replica_source: None,
            cluster_id: None,
            vpc: None,
            socket_token: new_socket_token(),
            dbi_resource_id: new_dbi_resource_id(),
            auto_minor_version_upgrade: true,
            preferred_maintenance_window: None,
            pending_modification: None,
            master_user_secret: None,
        };
        let key = (
            instance.account.clone(),
            instance.region.clone(),
            instance.id.clone(),
        );
        let directory = handler.directory(&instance);
        tokio::fs::create_dir_all(directory.join("data"))
            .await
            .unwrap();
        let marker = directory.join("data/important");
        tokio::fs::write(&marker, b"database bytes").await.unwrap();
        persist(&directory, &instance).await.unwrap();
        handler.instances.lock().await.insert(key.clone(), instance);
        let response = handler
            .handle(ServiceRequest {
                method: axum::http::Method::POST,
                uri: "/".parse().unwrap(),
                headers: Default::default(),
                body:
                    "Action=DeleteDBInstance&DBInstanceIdentifier=protected&SkipFinalSnapshot=true"
                        .into(),
                account_id: key.0.clone(),
                region: key.1.clone(),
                request_id: "status-failure".into(),
            })
            .await;
        let status = response.status();
        let body = String::from_utf8(
            to_bytes(response.into_body(), 16 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            tokio::fs::try_exists(&marker).await.unwrap(),
            "status inspection failure deleted database bytes: {status}: {body}"
        );
        assert_eq!(tokio::fs::read(&marker).await.unwrap(), b"database bytes");
        assert_eq!(status, 500, "{body}");
        assert!(body.contains("<Code>InternalFailure</Code>"), "{body}");
        assert!(handler.instances.lock().await.contains_key(&key));
    }
}

#[cfg(test)]
mod ownership_tests {
    use super::*;

    pub(super) fn reopen_after_drop(root: PathBuf) -> RdsHandler {
        // Concurrent process-spawn tests can briefly inherit the lease before exec
        // closes its CLOEXEC descriptor. A persistent lease still fails this test.
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        loop {
            match RdsHandler::new(root.clone()) {
                Ok(handler) => return handler,
                Err(locallycloud_state::StateError::Io(_))
                    if std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("RDS lease was not released: {error}"),
            }
        }
    }

    #[tokio::test]
    async fn background_job_keeps_ownership_after_handler_is_dropped() {
        let root = std::env::temp_dir().join(format!("rds-job-lease-{}", uuid::Uuid::new_v4()));
        let opening = root.clone();
        let owner = tokio::task::spawn_blocking(move || RdsHandler::new(opening))
            .await
            .unwrap()
            .unwrap();
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        owner.spawn_job(async move {
            wait.await.unwrap();
        });
        let job = owner.jobs.lock().unwrap().pop().unwrap();
        drop(owner);
        let opening = root.clone();
        assert!(
            tokio::task::spawn_blocking(move || RdsHandler::new(opening))
                .await
                .unwrap()
                .is_err()
        );
        release.send(()).unwrap();
        job.await.unwrap();
        let opening = root.clone();
        let reopened = tokio::task::spawn_blocking(move || reopen_after_drop(opening))
            .await
            .unwrap();
        drop(reopened);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[test]
    fn second_owner_cannot_discard_an_active_snapshot() {
        let root = std::env::temp_dir().join(format!("rds-ownership-{}", uuid::Uuid::new_v4()));
        let owner = RdsHandler::new(root.clone()).unwrap();
        let snapshot = Snapshot {
            id: "active-snapshot".into(),
            source: Instance {
                engine_version: None,
                id: "source".into(),
                account: "000000000000".into(),
                region: "us-east-1".into(),
                username: "app".into(),
                separate_admin: false,
                db_name: "app".into(),
                class: "db.t3.micro".into(),
                storage: 20,
                storage_settings: StorageSettings::default(),
                port: 12345,
                status: "available".into(),
                error: None,
                replica_source: None,
                cluster_id: None,
                vpc: None,
                socket_token: new_socket_token(),
                dbi_resource_id: new_dbi_resource_id(),
                auto_minor_version_upgrade: true,
                preferred_maintenance_window: None,
                pending_modification: None,
                master_user_secret: None,
            },
            status: "creating".into(),
            error: None,
        };
        let directory = owner.snapshot_directory(&snapshot);
        let partial = directory.join("data.tmp-live").join("chunk");
        std::fs::create_dir_all(partial.parent().unwrap()).unwrap();
        std::fs::write(&partial, b"live snapshot bytes").unwrap();
        let metadata = serde_json::to_vec(&snapshot).unwrap();
        std::fs::write(directory.join("snapshot.json"), &metadata).unwrap();

        let second = RdsHandler::new(root.clone());
        assert!(second.is_err());
        assert!(
            partial.exists(),
            "second startup deleted another owner's active snapshot"
        );
        assert_eq!(
            std::fs::read(directory.join("snapshot.json")).unwrap(),
            metadata
        );
        drop(second);
        drop(owner);
        let recovered = reopen_after_drop(root.clone());
        assert!(!partial.exists());
        let saved: Snapshot =
            serde_json::from_slice(&std::fs::read(directory.join("snapshot.json")).unwrap())
                .unwrap();
        assert_eq!(saved.status, "failed");
        drop(recovered);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod aurora_class_tests {
    use super::*;
    use axum::body::to_bytes;

    fn request(class: &str) -> ServiceRequest {
        ServiceRequest {
            method: axum::http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: Default::default(),
            body: format!(
                "Action=CreateDBInstance&DBInstanceIdentifier=class-writer&DBClusterIdentifier=missing-cluster&Engine=aurora-postgresql{class}"
            ).into(),
            account_id: "000000000000".into(),
            region: "us-east-1".into(),
            request_id: "aurora-class-contract".into(),
        }
    }

    #[tokio::test]
    async fn rejected_aurora_classes_return_query_errors_without_resources() {
        let root =
            std::env::temp_dir().join(format!("locallycloud-rds-class-{}", uuid::Uuid::new_v4()));
        let handler = RdsHandler::new(root.clone()).unwrap();
        for (class, code, message) in [
            ("", "MissingParameter", "Missing DBInstanceClass"),
            (
                "&DBInstanceClass=",
                "MissingParameter",
                "Missing DBInstanceClass",
            ),
            (
                "&DBInstanceClass=db.t3.micro",
                "InvalidParameterCombination",
                "not compatible with Engine=aurora-postgresql",
            ),
            (
                "&DBInstanceClass=db.r6g.large",
                "InvalidParameterCombination",
                "Local implementation supports only",
            ),
        ] {
            let response = handler.handle(request(class)).await;
            assert_eq!(response.status(), 400);
            assert!(response.headers()["content-type"]
                .to_str()
                .unwrap()
                .contains("xml"));
            let body = String::from_utf8(
                to_bytes(response.into_body(), 16 * 1024)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(body.contains(&format!("<Code>{code}</Code>")), "{body}");
            assert!(body.contains(message), "{body}");
            assert!(body.contains("aurora-class-contract"), "{body}");
            assert!(handler.instances.lock().await.is_empty());
            assert!(handler.clusters.lock().await.is_empty());
            let mut entries = tokio::fs::read_dir(&root).await.unwrap();
            assert!(entries.next_entry().await.unwrap().is_none());
        }
        drop(handler);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn medium_aurora_class_reaches_cluster_lookup_when_runtime_is_available() {
        let Ok(host_runtime) = runtime::resolve_from_env().await else {
            return;
        };
        let root =
            std::env::temp_dir().join(format!("locallycloud-rds-medium-{}", uuid::Uuid::new_v4()));
        let handler = RdsHandler::with_postgres(root.clone(), host_runtime).unwrap();
        let response = handler
            .handle(request("&DBInstanceClass=db.t3.medium"))
            .await;
        assert_eq!(response.status(), 404);
        let body = String::from_utf8(
            to_bytes(response.into_body(), 16 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            body.contains("<Code>DBClusterNotFoundFault</Code>"),
            "{body}"
        );
        assert!(handler.instances.lock().await.is_empty());
        let mut entries = tokio::fs::read_dir(&root).await.unwrap();
        assert!(entries.next_entry().await.unwrap().is_none());
        drop(entries);
        drop(handler);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }
}

#[cfg(test)]
mod replica_tests {
    use super::*;
    use axum::body::Bytes;
    use axum::http::{HeaderMap, Method, Uri};

    fn input(fields: &[(&str, &str)]) -> Input {
        Input(
            fields
                .iter()
                .map(|(key, value)| (key.to_string(), vec![value.to_string()]))
                .collect(),
        )
    }

    async fn ready(handler: &RdsHandler, id: &str) -> Instance {
        for _ in 0..100 {
            if let Some(instance) = handler
                .instances
                .lock()
                .await
                .get(&(
                    "000000000000".to_owned(),
                    "us-east-1".to_owned(),
                    id.to_owned(),
                ))
                .cloned()
            {
                if instance.status == "available" {
                    return instance;
                }
                assert_ne!(instance.status, "failed", "{:?}", instance.error);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("instance {id} did not become available");
    }

    #[tokio::test]
    async fn aurora_restart_recreates_private_socket_and_preserves_rows() {
        let Ok(host_runtime) = runtime::resolve_from_env().await else {
            return;
        };
        let runtime = DatabaseRuntime::Host(host_runtime.clone(), Default::default());
        let root =
            std::env::temp_dir().join(format!("locallycloud-rds-restart-{}", uuid::Uuid::new_v4()));
        let handler = RdsHandler::with_postgres(root.clone(), host_runtime.clone()).unwrap();
        let req = ServiceRequest {
            method: Method::POST,
            uri: Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            region: "us-east-1".to_owned(),
            account_id: "000000000000".to_owned(),
            request_id: "restart".to_owned(),
        };
        handler
            .create_cluster(
                &req,
                &input(&[
                    ("DBClusterIdentifier", "restart-cluster"),
                    ("Engine", "aurora-postgresql"),
                    ("EngineVersion", &host_runtime.version),
                    ("MasterUsername", "releaseuser"),
                    ("MasterUserPassword", "ReleaseFixture9!"),
                    ("EnableHttpEndpoint", "true"),
                ]),
            )
            .await
            .unwrap();
        handler
            .create(
                &req,
                &input(&[
                    ("DBInstanceIdentifier", "restart-writer"),
                    ("DBClusterIdentifier", "restart-cluster"),
                    ("Engine", "aurora-postgresql"),
                    ("DBInstanceClass", "db.t3.medium"),
                ]),
            )
            .await
            .unwrap();
        let writer = ready(&handler, "restart-writer").await;
        sql_command(
            &runtime,
            &writer,
            "postgres",
            None,
            "CREATE TABLE restart_probe (value integer); INSERT INTO restart_probe VALUES (42)",
            &handler.directory(&writer),
        )
        .await
        .unwrap();
        handler.shutdown().await;
        assert!(!tokio::fs::try_exists(socket_dir(&writer)).await.unwrap());
        drop(handler);

        let restored =
            Arc::new(RdsHandler::with_postgres(root.clone(), host_runtime.clone()).unwrap());
        restored.resume_instances().await;
        let restored_writer = ready(&restored, "restart-writer").await;
        let rows = sql_query(
            &runtime,
            &restored_writer,
            "SELECT value FROM restart_probe",
            &restored.directory(&restored_writer),
        )
        .await;
        let endpoint = restored
            .resolve_cluster(
                &req.account_id,
                &req.region,
                "arn:aws:rds:us-east-1:000000000000:cluster:restart-cluster",
            )
            .await
            .unwrap();
        restored.shutdown().await;
        tokio::fs::remove_dir_all(root).await.unwrap();
        assert_eq!(endpoint.status, "available");
        assert!(endpoint.http_endpoint_enabled);
        assert_eq!(endpoint.socket_dir, socket_dir(&writer));
        assert_eq!(restored_writer.class, "db.t3.medium");
        assert_eq!(rows.unwrap().trim(), "42");
    }

    #[tokio::test]
    async fn streaming_replica_is_read_only_until_promoted() {
        let Ok(host_runtime) = runtime::resolve_from_env().await else {
            return;
        };
        let runtime = DatabaseRuntime::Host(host_runtime.clone(), Default::default());
        let root = std::env::temp_dir().join(format!(
            "lcr-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        let handler = RdsHandler::with_postgres(root.clone(), host_runtime.clone()).unwrap();
        let req = ServiceRequest {
            method: Method::POST,
            uri: Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            region: "us-east-1".to_owned(),
            account_id: "000000000000".to_owned(),
            request_id: "test".to_owned(),
        };
        let password = "local'pass\\word";
        handler
            .create(
                &req,
                &input(&[
                    ("DBInstanceIdentifier", "source"),
                    ("Engine", "postgres"),
                    ("EngineVersion", &host_runtime.version),
                    ("DBInstanceClass", "db.t4g.micro"),
                    ("MasterUsername", "localuser"),
                    ("MasterUserPassword", password),
                ]),
            )
            .await
            .unwrap();
        let source = ready(&handler, "source").await;
        assert_eq!(source.class, "db.t4g.micro");
        let source_dir = handler.directory(&source);
        sql_command(
            &runtime,
            &source,
            "postgres",
            Some(password),
            "DO $$ BEGIN IF (SELECT rolsuper OR rolreplication FROM pg_roles WHERE rolname = current_user) \
             OR NOT pg_has_role(current_user, 'rds_superuser', 'USAGE') THEN \
             RAISE EXCEPTION 'unexpected master privileges'; END IF; END; $$; \
             CREATE TABLE replica_probe (value integer); INSERT INTO replica_probe VALUES (42)",
            &source_dir,
        )
        .await
        .unwrap();
        let mut internal_connection = tokio_postgres::Config::new();
        internal_connection
            .host("127.0.0.1")
            .port(source.port)
            .user(source.admin_username())
            .dbname("postgres")
            .connect_timeout(Duration::from_secs(2));
        assert!(internal_connection
            .connect(tokio_postgres::NoTls)
            .await
            .is_err());

        handler
            .create_replica(
                &req,
                &input(&[
                    ("DBInstanceIdentifier", "replica"),
                    ("SourceDBInstanceIdentifier", "source"),
                    ("DBInstanceClass", "db.t3.micro"),
                ]),
            )
            .await
            .unwrap();
        let replica = ready(&handler, "replica").await;
        assert_eq!(replica.class, "db.t3.micro");
        let replica_dir = handler.directory(&replica);
        assert_eq!(
            sql_query(
                &runtime,
                &replica,
                "SELECT value FROM replica_probe",
                &replica_dir
            )
            .await
            .unwrap()
            .trim(),
            "42"
        );
        assert!(sql_command(
            &runtime,
            &replica,
            "postgres",
            None,
            "INSERT INTO replica_probe VALUES (43)",
            &replica_dir
        )
        .await
        .is_err());
        handler
            .promote_replica(&req, &input(&[("DBInstanceIdentifier", "replica")]))
            .await
            .unwrap();
        sql_command(
            &runtime,
            &replica,
            "postgres",
            None,
            "INSERT INTO replica_probe VALUES (43)",
            &replica_dir,
        )
        .await
        .unwrap();
        assert_eq!(
            sql_query(
                &runtime,
                &replica,
                "SELECT count(*) FROM replica_probe",
                &replica_dir
            )
            .await
            .unwrap()
            .trim(),
            "2"
        );
        handler.shutdown().await;
        let _ = tokio::fs::remove_dir_all(root).await;
    }
}

#[cfg(test)]
mod vpc_tests {
    use super::*;
    use axum::body::{to_bytes, Bytes};
    use axum::http::{HeaderMap, Method, Uri};

    fn request(body: String) -> ServiceRequest {
        ServiceRequest {
            method: Method::POST,
            uri: Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: Bytes::from(body),
            region: "us-east-1".to_owned(),
            account_id: "000000000000".to_owned(),
            request_id: "test".to_owned(),
        }
    }

    async fn call_ec2(ec2: &Ec2Handler, body: String) -> String {
        let response = ec2.handle(request(body)).await;
        assert_eq!(response.status(), 200);
        String::from_utf8(
            to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    }

    fn xml_value<'a>(xml: &'a str, name: &str) -> &'a str {
        xml.split_once(&format!("<{name}>"))
            .unwrap()
            .1
            .split_once(&format!("</{name}>"))
            .unwrap()
            .0
    }

    #[tokio::test]
    async fn deep_state_path_uses_private_short_socket_and_stable_resource_id() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("x".repeat(90)).join("y".repeat(90));
        let handler = RdsHandler::new(root.clone()).unwrap();
        let instance = Instance {
            engine_version: None,
            id: "orders-db".to_owned(),
            account: "000000000000".to_owned(),
            region: "us-east-1".to_owned(),
            username: "orders".to_owned(),
            separate_admin: false,
            db_name: "orders".to_owned(),
            class: "db.t3.micro".to_owned(),
            storage: 20,
            storage_settings: StorageSettings::default(),
            port: 5432,
            status: "creating".to_owned(),
            error: None,
            replica_source: None,
            cluster_id: None,
            vpc: None,
            socket_token: new_socket_token(),
            dbi_resource_id: new_dbi_resource_id(),
            auto_minor_version_upgrade: true,
            preferred_maintenance_window: None,
            pending_modification: None,
            master_user_secret: None,
        };
        let socket = prepare_socket_dir(&instance).await.unwrap();
        assert!(socket.as_os_str().len() < 80);
        let listener =
            std::os::unix::net::UnixListener::bind(socket.join(".s.PGSQL.65535")).unwrap();
        drop(listener);
        let key = (
            instance.account.clone(),
            instance.region.clone(),
            instance.id.clone(),
        );
        handler.instances.lock().await.insert(key, instance.clone());
        let arn = "arn%3Aaws%3Ards%3Aus-east-1%3A000000000000%3Adb%3Aorders-db";
        let response = handler
            .handle(request(format!(
                "Action=DescribeDBInstances&DBInstanceIdentifier={arn}"
            )))
            .await;
        assert_eq!(response.status(), 200);
        let body = String::from_utf8(
            to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains(&format!(
            "<DbiResourceId>{}</DbiResourceId>",
            instance.dbi_resource_id
        )));
        let response = handler.handle(request(format!("Action=DescribeDBInstances&Filters.Filter.1.Name=dbi-resource-id&Filters.Filter.1.Values.Value.1={}", instance.dbi_resource_id))).await;
        assert_eq!(response.status(), 200);
        let body = String::from_utf8(
            to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("<DBInstanceIdentifier>orders-db</DBInstanceIdentifier>"));
        let response = handler.handle(request("Action=DescribeDBInstances&Filters.Filter.1.Name=dbi-resource-id&Filters.Filter.1.Values.Value.1=db-NOTFOUND".to_owned())).await;
        let body = String::from_utf8(
            to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!body.contains("<DBInstanceIdentifier>"));
        cleanup_socket_dir(&instance).await.unwrap();
    }

    #[tokio::test]
    async fn subnet_group_roundtrip_and_az_validation() {
        let root = std::env::temp_dir().join(format!("lcr-vpc-{}", uuid::Uuid::new_v4()));
        let ec2 = Arc::new(Ec2Handler::default());
        let vpc_xml = call_ec2(&ec2, "Action=CreateVpc&CidrBlock=10.42.0.0%2F16".to_owned()).await;
        let vpc = xml_value(&vpc_xml, "vpcId");
        let subnet_a = call_ec2(&ec2, format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.42.1.0%2F24&AvailabilityZone=us-east-1a")).await;
        let subnet_b = call_ec2(&ec2, format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.42.2.0%2F24&AvailabilityZone=us-east-1b")).await;
        let a = xml_value(&subnet_a, "subnetId");
        let b = xml_value(&subnet_b, "subnetId");
        let handler = RdsHandler::new(root.clone()).unwrap();
        handler.attach_ec2(ec2.clone()).await;
        let invalid = handler.handle(request(format!("Action=CreateDBSubnetGroup&DBSubnetGroupName=orders&DBSubnetGroupDescription=orders&SubnetIds.member.1={a}"))).await;
        assert_eq!(invalid.status(), 400);
        let created = handler.handle(request(format!("Action=CreateDBSubnetGroup&DBSubnetGroupName=orders&DBSubnetGroupDescription=orders&SubnetIds.SubnetIdentifier.1={a}&SubnetIds.SubnetIdentifier.2={b}"))).await;
        assert_eq!(created.status(), 200);
        let body = String::from_utf8(
            to_bytes(created.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains(&format!("<VpcId>{vpc}</VpcId>")));
        assert!(body.contains("<SubnetGroupStatus>Complete</SubnetGroupStatus>"));
        let arn = "arn:aws:rds:us-east-1:000000000000:subgrp:orders";
        let tags = handler
            .handle(request(format!(
                "Action=ListTagsForResource&ResourceName={arn}"
            )))
            .await;
        assert_eq!(tags.status(), 200);
        let body = String::from_utf8(
            to_bytes(tags.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("<TagList/>") && body.contains("<ListTagsForResourceResult>"));
        let foreign = handler.handle(request("Action=ListTagsForResource&ResourceName=arn:aws:rds:us-west-2:000000000000:subgrp:orders".to_owned())).await;
        assert_eq!(foreign.status(), 400);
        drop(handler);
        let reopen_root = root.clone();
        let restarted = tokio::task::spawn_blocking(move || {
            super::ownership_tests::reopen_after_drop(reopen_root)
        })
        .await
        .unwrap();
        let described = restarted
            .handle(request(
                "Action=DescribeDBSubnetGroups&DBSubnetGroupName=orders".to_owned(),
            ))
            .await;
        assert_eq!(described.status(), 200);
        let deleted = restarted
            .handle(request(
                "Action=DeleteDBSubnetGroup&DBSubnetGroupName=orders".to_owned(),
            ))
            .await;
        assert_eq!(deleted.status(), 200);
        restarted.attach_ec2(ec2).await;
        let legacy = restarted.handle(request(format!(
            "Action=CreateDBSubnetGroup&DBSubnetGroupName=orders&DBSubnetGroupDescription=orders&SubnetIds.member.1={a}&SubnetIds.member.2={b}"
        ))).await;
        assert_eq!(legacy.status(), 200);
        let _ = tokio::fs::remove_dir_all(root).await;
    }
}

#[cfg(test)]
mod inventory_tests {
    use super::*;
    use std::future::{poll_fn, Future};
    use std::task::Poll;

    #[tokio::test]
    async fn failed_snapshot_delete_preserves_data_when_tool_cleanup_is_unknown() {
        let root = std::env::temp_dir().join(format!("rds-journal-{}", uuid::Uuid::new_v4()));
        let handler = RdsHandler::new(root.clone()).unwrap();
        let request = ServiceRequest {
            method: axum::http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: Default::default(),
            body: "Action=DeleteDBSnapshot&DBSnapshotIdentifier=protected".into(),
            account_id: "000000000000".into(),
            region: "us-east-1".into(),
            request_id: "tool-cleanup-regression".into(),
        };
        let snapshot = Snapshot {
            id: "protected".into(),
            source: Instance {
                engine_version: None,
                id: "source".into(),
                account: request.account_id.clone(),
                region: request.region.clone(),
                username: "app".into(),
                separate_admin: false,
                db_name: "app".into(),
                class: "db.t3.medium".into(),
                storage: 20,
                storage_settings: StorageSettings::default(),
                port: 12345,
                status: "available".into(),
                error: None,
                replica_source: None,
                cluster_id: None,
                vpc: None,
                socket_token: new_socket_token(),
                dbi_resource_id: new_dbi_resource_id(),
                auto_minor_version_upgrade: true,
                preferred_maintenance_window: None,
                pending_modification: None,
                master_user_secret: None,
            },
            status: "failed".into(),
            error: Some("backup interrupted".into()),
        };
        let key = (
            request.account_id.clone(),
            request.region.clone(),
            snapshot.id.clone(),
        );
        let directory = handler.snapshot_directory(&snapshot);
        tokio::fs::create_dir_all(&directory).await.unwrap();
        let marker = directory.join("important");
        tokio::fs::write(&marker, b"unfinished backup bytes")
            .await
            .unwrap();
        handler.snapshots.lock().await.insert(key.clone(), snapshot);
        tokio::fs::create_dir_all(root.join(".oci-tasks"))
            .await
            .unwrap();
        tokio::fs::write(
            root.join(".oci-tasks/interrupted.json"),
            b"incomplete journal",
        )
        .await
        .unwrap();
        assert!(handler
            .delete_snapshot(&request, &Input::parse(&request))
            .await
            .is_err());
        assert_eq!(
            tokio::fs::read(&marker).await.unwrap(),
            b"unfinished backup bytes"
        );
        assert_eq!(
            handler.snapshots.lock().await.get(&key).unwrap().status,
            "failed"
        );
        drop(handler);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn inventory_waiting_on_snapshots_does_not_block_cluster_deletion() {
        let root = std::env::temp_dir().join(format!(
            "locallycloud-rds-inventory-{}",
            uuid::Uuid::new_v4()
        ));
        let handler = RdsHandler::new(root.clone()).unwrap();
        let request = ServiceRequest {
            method: axum::http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: Default::default(),
            body: "Action=CreateDBCluster&DBClusterIdentifier=inventory-cluster&Engine=aurora-postgresql&MasterUsername=admin&MasterUserPassword=test-password".into(),
            account_id: "000000000000".into(),
            region: "us-east-1".into(),
            request_id: "inventory-regression".into(),
        };
        let input = Input::parse(&request);
        handler.create_cluster(&request, &input).await.unwrap();
        let snapshots = handler.snapshots.lock().await;
        let inventory = handler.resource_regions(&request.account_id);
        tokio::pin!(inventory);
        poll_fn(|cx| {
            assert!(inventory.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let deleted = tokio::time::timeout(
            Duration::from_secs(2),
            handler.delete_cluster(&request, &input),
        )
        .await;
        drop(snapshots);
        assert!(deleted.expect("inventory held an unrelated lock").is_ok());
        assert!(inventory.await.unwrap().is_empty());
        tokio::fs::remove_dir_all(root).await.unwrap();
    }
}

#[cfg(test)]
mod instance_configuration_tests {
    use super::*;
    use axum::body::to_bytes;

    fn instance() -> Instance {
        Instance {
            engine_version: None,
            id: "ledger".into(),
            account: "000000000000".into(),
            region: "us-east-1".into(),
            username: "app".into(),
            separate_admin: false,
            db_name: "app".into(),
            class: "db.t3.micro".into(),
            storage: 20,
            storage_settings: StorageSettings::default(),
            port: 12345,
            status: "available".into(),
            error: None,
            replica_source: None,
            cluster_id: None,
            vpc: None,
            socket_token: new_socket_token(),
            dbi_resource_id: new_dbi_resource_id(),
            auto_minor_version_upgrade: true,
            preferred_maintenance_window: None,
            pending_modification: None,
            master_user_secret: None,
        }
    }

    #[tokio::test]
    async fn restored_instances_start_once_and_isolate_a_blocked_start() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("rds");
        let tools = fixture.path().join("bin");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(&tools).unwrap();
        for (name, script) in [
            (
                "pg_ctl",
                r#"#!/bin/sh
data=$2
shift 2
action=$1
if [ "$action" = -l ]; then action=$3; fi
case "$action" in
  status) [ -f "$data/running" ] && exit 0; exit 3 ;;
  start)
    printf 'start\n' >> "$data/starts"
    case "$data" in
      */blocked/data)
        while [ ! -f "$data/release" ]; do sleep 0.02; done
        exit 1
        ;;
    esac
    touch "$data/running"
    ;;
  stop) rm -f -- "$data/running" ;;
  *) exit 2 ;;
esac
"#,
            ),
            ("psql", "#!/bin/sh\nexit 0\n"),
        ] {
            let tool = tools.join(name);
            std::fs::write(&tool, script).unwrap();
            std::fs::set_permissions(tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut records = Vec::new();
        for (id, status) in [
            ("blocked", "available"),
            ("healthy", "available"),
            ("stopped", "stopped"),
        ] {
            let mut record = instance();
            record.id = id.into();
            record.status = status.into();
            record.engine_version = Some("18.7".parse().unwrap());
            let key = (
                record.account.clone(),
                record.region.clone(),
                record.id.clone(),
            );
            let directory = instance_directory(&root, &record);
            tokio::fs::create_dir_all(directory.join("data"))
                .await
                .unwrap();
            persist(&directory, &record).await.unwrap();
            records.push((key, directory, record));
        }
        let [(blocked, blocked_dir, blocked_record), (healthy, healthy_dir, healthy_record), (stopped, stopped_dir, _)] =
            records.as_slice()
        else {
            unreachable!()
        };
        let handler = Arc::new(
            RdsHandler::with_postgres(
                root,
                PostgresRuntime {
                    bin_dir: tools,
                    version: "18.7".into(),
                },
            )
            .unwrap(),
        );
        tokio::join!(handler.resume_instances(), handler.resume_instances());
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let blocked_started = tokio::fs::try_exists(blocked_dir.join("data/starts"))
                    .await
                    .unwrap();
                {
                    let state = handler.instances.lock().await;
                    assert_ne!(
                        state[healthy].status, "failed",
                        "{:?}",
                        state[healthy].error
                    );
                    assert_ne!(
                        state[blocked].status, "failed",
                        "{:?}",
                        state[blocked].error
                    );
                    if blocked_started && state[healthy].status == "available" {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("healthy instance must recover while the other start is blocked");
        assert_eq!(
            handler
                .probe_available_instance(blocked)
                .await
                .unwrap()
                .status,
            RESTARTING
        );
        let request = ServiceRequest {
            method: axum::http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: Default::default(),
            body: "Action=DeleteDBInstance&DBInstanceIdentifier=blocked&SkipFinalSnapshot=true"
                .into(),
            account_id: blocked.0.clone(),
            region: blocked.1.clone(),
            request_id: "restore-in-flight".into(),
        };
        let denied = handler
            .delete(&request, &Input::parse(&request))
            .await
            .unwrap_err();
        assert_eq!(denied.code, "InvalidDBInstanceState");
        tokio::fs::write(blocked_dir.join("data/release"), [])
            .await
            .unwrap();
        handler.shutdown().await;
        let state = handler.instances.lock().await;
        assert_eq!(state[blocked].status, "failed");
        assert_eq!(state[healthy].status, "available");
        assert_eq!(state[stopped].status, "stopped");
        assert!(!stopped_dir.join("data/starts").exists());
        for dir in [blocked_dir, healthy_dir] {
            assert_eq!(
                std::fs::read_to_string(dir.join("data/starts")).unwrap(),
                "start\n"
            );
            assert!(!dir.join("data/running").exists());
        }
        assert!(!socket_dir(blocked_record).exists());
        assert!(!socket_dir(healthy_record).exists());
    }

    #[test]
    fn records_without_the_flag_restore_with_the_aws_default() {
        let mut record = serde_json::to_value(instance()).unwrap();
        record
            .as_object_mut()
            .unwrap()
            .remove("auto_minor_version_upgrade");
        let restored: Instance = serde_json::from_value(record).unwrap();
        assert!(restored.auto_minor_version_upgrade);
        assert!(instance_xml(&restored)
            .contains("<AutoMinorVersionUpgrade>true</AutoMinorVersionUpgrade>"));
    }

    #[derive(Default)]
    struct ManagedSecretDeletes(Mutex<Vec<(String, String, String, String)>>);

    #[async_trait]
    impl RdsManagedSecrets for ManagedSecretDeletes {
        async fn create(
            &self,
            _: &ServiceRequest,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<
            locallycloud_core::integration::secretsmanager::RdsCreatedSecret,
            RdsManagedSecretError,
        > {
            panic!("recovery must never create a credential");
        }

        async fn delete(
            &self,
            account: &str,
            region: &str,
            dbi_resource_id: &str,
            ownership_token: &str,
        ) -> Result<(), RdsManagedSecretError> {
            self.0.lock().await.push((
                account.to_owned(),
                region.to_owned(),
                dbi_resource_id.to_owned(),
                ownership_token.to_owned(),
            ));
            Ok(())
        }
    }

    #[tokio::test]
    async fn restart_cleans_only_interrupted_managed_secret_intents() {
        let root = std::env::temp_dir().join(format!("rds-managed-{}", uuid::Uuid::new_v4()));
        let handler = RdsHandler::new(root.clone()).unwrap();
        let mut interrupted = instance();
        interrupted.status = "creating".into();
        interrupted.master_user_secret = Some(ManagedPassword {
            ownership_token: "interrupted".into(),
            state: ManagedPasswordState::Provisioning(None),
        });
        let mut active = instance();
        active.id = "active".into();
        active.master_user_secret = Some(ManagedPassword {
            ownership_token: "active".into(),
            state: ManagedPasswordState::Active(MasterUserSecret {
                arn: "active-secret".into(),
                kms_key_id: None,
            }),
        });
        for record in [&interrupted, &active] {
            let directory = handler.directory(record);
            tokio::fs::create_dir_all(&directory).await.unwrap();
            persist(&directory, record).await.unwrap();
        }
        drop(handler);

        let secrets = Arc::new(ManagedSecretDeletes::default());
        let mut handler = RdsHandler::new(root.clone()).unwrap();
        handler.managed_secrets = Some(secrets.clone());
        handler.recover_managed_passwords().await.unwrap();
        handler.recover_managed_passwords().await.unwrap();
        assert_eq!(
            *secrets.0.lock().await,
            [(
                interrupted.account,
                interrupted.region,
                interrupted.dbi_resource_id,
                "interrupted".into()
            )]
        );
        drop(handler);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[test]
    fn maintenance_window_validates_utc_syntax_and_week_rollover() {
        for (value, valid) in [
            ("wed:11:03-wed:11:33", true),
            ("sun:23:45-mon:00:15", true),
            ("sun:23:45-mon:00:14", false),
            ("thu:14:20-thu:14:20", false),
            ("wed:11:03-wed:11:32", false),
            ("wed:24:00-thu:00:45", false),
            ("wed:10:60-wed:12:00", false),
            ("wed:+1:05-wed:12:00", false),
            ("wed:9:05-wed:12:00", false),
            ("foo:09:05-wed:12:00", false),
            ("wed:09:05-wed:12:00+00:00", false),
        ] {
            let input = Input(BTreeMap::from([(
                "PreferredMaintenanceWindow".into(),
                vec![value.into()],
            )]));
            assert_eq!(
                preferred_maintenance_window(&input).is_ok(),
                valid,
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn deferred_class_and_storage_cancel_apply_and_recover_together() {
        let root = std::env::temp_dir().join(format!("rds-maintenance-{}", uuid::Uuid::new_v4()));
        let handler = RdsHandler::new(root.clone()).unwrap();
        let mut database = instance();
        let now = storage_maintenance::unix_now();
        let window = ["mon:00:00-mon:00:30", "fri:00:00-fri:00:30"]
            .into_iter()
            .max_by_key(|value| Window::parse(value).unwrap().next(now, false))
            .unwrap();
        database.preferred_maintenance_window = Some(window.to_owned());
        let key = (
            database.account.clone(),
            database.region.clone(),
            database.id.clone(),
        );
        let directory = handler.directory(&database);
        tokio::fs::create_dir_all(&directory).await.unwrap();
        handler.instances.lock().await.insert(key.clone(), database);
        let request = |options: &str| ServiceRequest {
            method: axum::http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: Default::default(),
            body: format!("Action=ModifyDBInstance&DBInstanceIdentifier=ledger&{options}").into(),
            account_id: key.0.clone(),
            region: key.1.clone(),
            request_id: "scheduled-storage".into(),
        };
        let modify_response = |options: &str| {
            let req = request(options);
            let handler = &handler;
            async move { handler.modify(&req, &Input::parse(&req)).await.unwrap() }
        };
        // https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html
        let response = modify_response("AllocatedStorage=21").await;
        assert!(response.contains("<AllocatedStorage>20</AllocatedStorage>"));
        assert!(response.contains("<PendingModifiedValues><AllocatedStorage>22</AllocatedStorage>"));
        let deadline = handler.instances.lock().await[&key]
            .pending_modification
            .clone()
            .unwrap();
        let mut legacy: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(directory.join("meta.json")).await.unwrap())
                .unwrap();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("pending_modification");
        legacy["pending_storage"] =
            serde_json::json!({"amount": 22, "apply_at": deadline.apply_at});
        let decoded: Instance = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.pending_modification, Some(deadline.clone()));

        let class_pending = "<DBInstanceClass>db.t4g.micro</DBInstanceClass>";
        let response = modify_response("DBInstanceClass=db.t4g.micro").await;
        assert!(response.contains("<DBInstanceClass>db.t3.micro</DBInstanceClass>"));
        assert!(response.contains(&format!(
            "<AllocatedStorage>22</AllocatedStorage>{class_pending}</PendingModifiedValues>"
        )));
        let response = modify_response("AllocatedStorage=26").await;
        assert!(response.contains(&format!(
            "<AllocatedStorage>26</AllocatedStorage>{class_pending}</PendingModifiedValues>"
        )));
        assert_eq!(response, modify_response("AllocatedStorage=26").await);
        let pending_before_failure = handler.instances.lock().await[&key]
            .pending_modification
            .clone();
        let before_failed_write = tokio::fs::read(directory.join("meta.json")).await.unwrap();
        let obstruction = directory.join("meta.json.tmp");
        tokio::fs::create_dir(&obstruction).await.unwrap();
        let failed = request("AllocatedStorage=27&DBInstanceClass=db.t3.micro");
        assert!(handler
            .modify(&failed, &Input::parse(&failed))
            .await
            .is_err());
        assert_eq!(
            tokio::fs::read(directory.join("meta.json")).await.unwrap(),
            before_failed_write
        );
        assert_eq!(
            handler.instances.lock().await[&key].pending_modification,
            pending_before_failure
        );
        tokio::fs::remove_dir(obstruction).await.unwrap();
        let response = modify_response("AllocatedStorage=20").await;
        assert!(response.contains(&format!(
            "<PendingModifiedValues>{class_pending}</PendingModifiedValues>"
        )));
        let response = modify_response("DBInstanceClass=db.t3.micro").await;
        assert!(!response.contains("<PendingModifiedValues>"));
        modify_response("AllocatedStorage=26&DBInstanceClass=db.t4g.micro").await;
        let response = modify_response("ApplyImmediately=true").await;
        assert!(response.contains("<AllocatedStorage>26</AllocatedStorage>"));
        assert!(response.contains(class_pending));
        assert!(!response.contains("<PendingModifiedValues>"));
        let response = modify_response("AllocatedStorage=27&DBInstanceClass=db.t3.micro").await;
        assert!(response.contains("<PendingModifiedValues><AllocatedStorage>29</AllocatedStorage>"));
        handler.maintenance.shutdown().await;
        let mut durable: Instance =
            serde_json::from_slice(&tokio::fs::read(directory.join("meta.json")).await.unwrap())
                .unwrap();
        assert_eq!(durable.storage, 26);
        assert_eq!(durable.class, "db.t4g.micro");
        assert_eq!(
            durable.pending_modification.as_ref().unwrap().storage,
            Some(29)
        );
        durable.pending_modification.as_mut().unwrap().apply_at = 0;
        persist(&directory, &durable).await.unwrap();
        drop(handler);

        let restarted = RdsHandler::new(root.clone()).unwrap();
        restarted.maintenance.start(&restarted);
        {
            let mut state = restarted.instances.lock().await;
            let current = state.get_mut(&key).unwrap();
            assert_eq!(current.status, "restarting");
            assert_eq!(
                current.pending_modification.as_ref().unwrap().storage,
                Some(29)
            );
            current.status = "available".into();
        }
        restarted.maintenance.changed.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let current = restarted.instances.lock().await[&key].clone();
                if current.pending_modification.is_none() {
                    assert_eq!(current.storage, 29);
                    assert_eq!(current.class, "db.t3.micro");
                    assert_eq!(current.status, "available");
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let durable: Instance =
            serde_json::from_slice(&tokio::fs::read(directory.join("meta.json")).await.unwrap())
                .unwrap();
        assert_eq!(durable.storage, 29);
        assert_eq!(durable.class, "db.t3.micro");
        assert!(durable.pending_modification.is_none());
        assert_eq!(
            restarted
                .handle(request("AllocatedStorage=92&ApplyImmediately=true"))
                .await
                .status(),
            200
        );
        let previous = tokio::fs::read(directory.join("meta.json")).await.unwrap();
        let response = restarted
            .handle(request(
                "AllocatedStorage=93&DBInstanceClass=db.t4g.micro&AutoMinorVersionUpgrade=false&ApplyImmediately=true",
            ))
            .await;
        assert_eq!(response.status(), 400);
        assert_eq!(
            tokio::fs::read(directory.join("meta.json")).await.unwrap(),
            previous
        );
        let state = restarted.instances.lock().await;
        assert_eq!(state[&key].storage, 92);
        assert_eq!(state[&key].class, "db.t3.micro");
        assert!(state[&key].auto_minor_version_upgrade);
        drop(state);
        restarted.maintenance.shutdown().await;
        drop(restarted);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn modify_commit_survives_request_cancellation() {
        let root = std::env::temp_dir().join(format!("rds-cancel-modify-{}", uuid::Uuid::new_v4()));
        let handler = RdsHandler::new(root.clone()).unwrap();
        let database = instance();
        let key = (
            database.account.clone(),
            database.region.clone(),
            database.id.clone(),
        );
        let directory = handler.directory(&database);
        tokio::fs::create_dir_all(&directory).await.unwrap();
        handler.instances.lock().await.insert(key.clone(), database);
        let request = ServiceRequest {
            method: axum::http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: Default::default(),
            body:
                "Action=ModifyDBInstance&DBInstanceIdentifier=ledger&AutoMinorVersionUpgrade=false"
                    .into(),
            account_id: key.0.clone(),
            region: key.1.clone(),
            request_id: "cancel-modify".into(),
        };
        let input = Input::parse(&request);
        // Poll the request until its first suspension on the response, then drop
        // that response future before the runtime can run the submitted commit.
        tokio::select! {
            biased;
            _ = handler.modify(&request, &input) => panic!("modify replied before its commit"),
            _ = std::future::ready(()) => {}
        }
        handler.maintenance.shutdown().await;
        let memory = handler.instances.lock().await[&key].clone();
        assert_eq!(memory.status, "available");
        assert!(!memory.auto_minor_version_upgrade);
        let saved: Instance =
            serde_json::from_slice(&tokio::fs::read(directory.join("meta.json")).await.unwrap())
                .unwrap();
        assert_eq!(saved.status, "available");
        assert!(!saved.auto_minor_version_upgrade);
        drop(handler);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn postgres_storage_settings_are_validated_and_persisted_across_updates() {
        let root =
            std::env::temp_dir().join(format!("rds-storage-settings-{}", uuid::Uuid::new_v4()));
        let opening = root.clone();
        let handler = tokio::task::spawn_blocking(move || RdsHandler::new(opening))
            .await
            .unwrap()
            .unwrap();
        let mut instance = instance();
        let request = |action: &str, parameters: &str| ServiceRequest {
            method: axum::http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: Default::default(),
            body: format!("Action={action}&DBInstanceIdentifier=ledger&{parameters}").into(),
            account_id: "000000000000".into(),
            region: "us-east-1".into(),
            request_id: "storage-settings".into(),
        };
        let mut legacy = serde_json::to_value(&instance).unwrap();
        legacy.as_object_mut().unwrap().remove("storage_settings");
        let legacy: Instance = serde_json::from_value(legacy).unwrap();
        assert!(instance_xml(&legacy).contains("<BackupRetentionPeriod>0</BackupRetentionPeriod>"));
        let defaults = request("CreateDBInstance", "");
        instance.storage_settings = StorageSettings::create(&Input::parse(&defaults)).unwrap();
        assert!(instance_xml(&instance).contains(
            "<StorageType>gp3</StorageType><BackupRetentionPeriod>1</BackupRetentionPeriod>"
        ));
        let key = (
            instance.account.clone(),
            instance.region.clone(),
            instance.id.clone(),
        );
        let directory = handler.directory(&instance);
        tokio::fs::create_dir_all(&directory).await.unwrap();
        persist(&directory, &instance).await.unwrap();
        handler.instances.lock().await.insert(key, instance);

        let invalid = request(
            "ModifyDBInstance",
            "ApplyImmediately=true&StorageType=gp2&BackupRetentionPeriod=36",
        );
        let before = tokio::fs::read(directory.join("meta.json")).await.unwrap();
        assert_eq!(handler.handle(invalid).await.status(), 400);
        assert_eq!(
            tokio::fs::read(directory.join("meta.json")).await.unwrap(),
            before
        );
        let change = request("ModifyDBInstance", "StorageType=gp2&BackupRetentionPeriod=7&PreferredMaintenanceWindow=sun:00:00-sun:00:30");
        let response = handler
            .modify(&change, &Input::parse(&change))
            .await
            .unwrap();
        assert!(response.contains(
            "<StorageType>gp3</StorageType><BackupRetentionPeriod>1</BackupRetentionPeriod>"
        ));
        assert!(response.contains("<PendingModifiedValues><StorageType>gp2</StorageType><BackupRetentionPeriod>7</BackupRetentionPeriod></PendingModifiedValues>"));
        let apply = request("ModifyDBInstance", "ApplyImmediately=true");
        let response = handler.modify(&apply, &Input::parse(&apply)).await.unwrap();
        assert!(!response.contains("PendingModifiedValues"));
        let read = request("DescribeDBInstances", "");
        let response = handler.handle(read).await;
        assert_eq!(response.status(), 200);
        let xml = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        assert!(String::from_utf8_lossy(&xml).contains(
            "<StorageType>gp2</StorageType><BackupRetentionPeriod>7</BackupRetentionPeriod>"
        ));
        let restored: Instance =
            serde_json::from_slice(&tokio::fs::read(directory.join("meta.json")).await.unwrap())
                .unwrap();
        assert!(instance_xml(&restored).contains(
            "<StorageType>gp2</StorageType><BackupRetentionPeriod>7</BackupRetentionPeriod>"
        ));
        handler.maintenance.shutdown().await;
        drop(handler);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn modify_persists_class_and_flag_and_rejects_invalid_values() {
        let root = std::env::temp_dir().join(format!("rds-auto-minor-{}", uuid::Uuid::new_v4()));
        let opening = root.join("rds");
        let handler = tokio::task::spawn_blocking(move || RdsHandler::new(opening))
            .await
            .unwrap()
            .unwrap();
        let instance = instance();
        let key = (
            instance.account.clone(),
            instance.region.clone(),
            instance.id.clone(),
        );
        let directory = handler.directory(&instance);
        tokio::fs::create_dir_all(&directory).await.unwrap();
        handler.instances.lock().await.insert(key.clone(), instance);
        let modify = |parameters: &str| ServiceRequest {
            method: axum::http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: Default::default(),
            body: format!("Action=ModifyDBInstance&DBInstanceIdentifier=ledger&{parameters}")
                .into(),
            account_id: key.0.clone(),
            region: key.1.clone(),
            request_id: "auto-minor".into(),
        };
        let response = handler
            .handle(modify(
                "ApplyImmediately=true&AutoMinorVersionUpgrade=maybe&DBInstanceClass=db.t4g.micro",
            ))
            .await;
        assert_eq!(response.status(), 400);
        for (request, unsupported) in [
            (
                "ApplyImmediately=false&AutoMinorVersionUpgrade=false&DBInstanceClass=db.t4g.micro",
                "DBInstanceClass",
            ),
            (
                "AutoMinorVersionUpgrade=false&AllocatedStorage=25",
                "AllocatedStorage",
            ),
        ] {
            let response = handler.handle(modify(request)).await;
            assert_eq!(response.status(), 400);
            let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(body.contains("<Code>UnsupportedOperation</Code>"), "{body}");
            assert!(body.contains(unsupported), "{body}");
            assert!(handler.instances.lock().await[&key].auto_minor_version_upgrade);
            assert!(!tokio::fs::try_exists(directory.join("meta.json"))
                .await
                .unwrap());
        }
        let response = handler
            .handle(modify(
                "ApplyImmediately=maybe&AutoMinorVersionUpgrade=false",
            ))
            .await;
        assert_eq!(response.status(), 400);
        for (request, enabled) in [
            (
                "ApplyImmediately=false&AutoMinorVersionUpgrade=false",
                false,
            ),
            ("AutoMinorVersionUpgrade=true", true),
        ] {
            let response = handler.handle(modify(request)).await;
            assert_eq!(response.status(), 200);
            let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(
                body.contains(&format!(
                    "<AutoMinorVersionUpgrade>{enabled}</AutoMinorVersionUpgrade>"
                )),
                "{body}"
            );
            let saved = tokio::fs::read(directory.join("meta.json")).await.unwrap();
            let saved: Instance = serde_json::from_slice(&saved).unwrap();
            assert_eq!(saved.auto_minor_version_upgrade, enabled);
            assert_eq!(saved.class, "db.t3.micro");
            assert_eq!(saved.storage, 20);
        }
        let response = handler
            .handle(modify(
                "ApplyImmediately=true&AutoMinorVersionUpgrade=false&DBInstanceClass=db.t4g.micro",
            ))
            .await;
        let status = response.status();
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let body = String::from_utf8_lossy(&body);
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<AutoMinorVersionUpgrade>false</AutoMinorVersionUpgrade>"));
        assert!(body.contains("<DBInstanceClass>db.t4g.micro</DBInstanceClass>"));
        assert!(!handler.instances.lock().await[&key].auto_minor_version_upgrade);
        let response = handler
            .handle(modify(
                "ApplyImmediately=true&AutoMinorVersionUpgrade=true&DBInstanceClass=db.t4g.2xlarge",
            ))
            .await;
        assert_eq!(response.status(), 400);
        let saved = tokio::fs::read(directory.join("meta.json")).await.unwrap();
        let saved: Instance = serde_json::from_slice(&saved).unwrap();
        assert_eq!(saved.class, "db.t4g.micro");
        assert!(!saved.auto_minor_version_upgrade);
        let window = "sun:23:45-mon:00:15";
        let previous = tokio::fs::read(directory.join("meta.json")).await.unwrap();
        let invalid_window =
            "PreferredMaintenanceWindow=mon:00:00-mon:00:29&DBInstanceClass=db.t3.micro&AutoMinorVersionUpgrade=true";
        assert_eq!(handler.handle(modify(invalid_window)).await.status(), 400);
        assert_eq!(
            tokio::fs::read(directory.join("meta.json")).await.unwrap(),
            previous
        );
        let parameters = format!("ApplyImmediately=false&PreferredMaintenanceWindow={window}");
        for _ in 0..2 {
            let response = handler.handle(modify(&parameters)).await;
            assert_eq!(response.status(), 200);
            let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            assert!(String::from_utf8_lossy(&body).contains(&format!(
                "<PreferredMaintenanceWindow>{window}</PreferredMaintenanceWindow>"
            )));
        }
        let saved: Instance =
            serde_json::from_slice(&tokio::fs::read(directory.join("meta.json")).await.unwrap())
                .unwrap();
        assert_eq!(saved.preferred_maintenance_window.as_deref(), Some(window));
        assert!(!saved.auto_minor_version_upgrade);
        assert_eq!(saved.storage, 20);
        drop(handler);
        tokio::fs::remove_dir_all(&root).await.unwrap();
    }
}

#[cfg(test)]
mod runtime_unavailable_tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn create_without_a_matching_runtime_is_a_terminal_client_error() {
        let root =
            std::env::temp_dir().join(format!("rds-runtime-missing-{}", uuid::Uuid::new_v4()));
        let opening = root.join("rds");
        let host = PostgresRuntime {
            bin_dir: root.join("bin"),
            version: "16.4".into(),
        };
        let handler = tokio::task::spawn_blocking(move || RdsHandler::with_postgres(opening, host))
            .await
            .unwrap()
            .unwrap();
        let response = handler
            .handle(ServiceRequest {
                method: axum::http::Method::POST,
                uri: "/".parse().unwrap(),
                headers: Default::default(),
                body: "Action=CreateDBInstance&DBInstanceIdentifier=ledger&Engine=postgres\
                    &EngineVersion=17&MasterUsername=app&MasterUserPassword=secret123"
                    .into(),
                account_id: "000000000000".into(),
                region: "us-east-1".into(),
                request_id: "runtime-missing".into(),
            })
            .await;
        let status = response.status();
        let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let body = String::from_utf8_lossy(&body);
        assert_eq!(status, 400, "{body}");
        assert!(
            body.contains("<Code>InvalidParameterCombination</Code>"),
            "{body}"
        );
        assert!(
            body.contains("install a matching postgres17 pack"),
            "{body}"
        );
        assert!(handler.instances.lock().await.is_empty());
        let instances = root.join("rds/000000000000/us-east-1/instances/ledger");
        assert!(!tokio::fs::try_exists(&instances).await.unwrap());
        drop(handler);
        tokio::fs::remove_dir_all(&root).await.unwrap();
    }
}
