//! locallycloud binary entry point.
//!
//! Wires observability, configuration, endpoint resolution, compute-runtime selection, the
//! service registry, and the Axum server together, then runs until a shutdown signal.

mod accounts;
mod cli;
mod component_catalog;
mod component_manager;
mod domain_tls;
mod duckdb_runtime;
mod dynamodb_engine;
mod dynamodb_migration;
mod dynamodb_replication;
mod ec2_runtime;
mod ecs_guest;
mod ecs_network;
mod ecs_runtime;
mod finops_cli;
mod migration;
mod runtime_manager;
mod server_control;
mod startup_config;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};

use locallycloud_core::endpoint::EndpointResolver;
use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::authorization::{
    AuthorizationRequest, ServiceRoleAuthorizationRequest,
};
use locallycloud_core::integration::RequestIdentity;
use locallycloud_sqs::SqsEndpointStrategy;

use locallycloud::server::{shutdown_signal, LocallyCloudServer};
use locallycloud_core::observability;
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};

struct ArcRoutingControls(Arc<locallycloud_arc::ArcService>);

impl locallycloud_region_switch::RoutingControls for ArcRoutingControls {
    fn get(&self, arn: &str) -> Result<bool, String> {
        self.0
            .is_on(arn)
            .ok_or_else(|| "Routing control not found".into())
    }

    fn set(&self, arn: &str, on: bool) -> Result<(), String> {
        self.0.set_state(arn, on)
    }
}

struct IamExecutionRoleAuthorizer(Weak<ServiceRegistry>);

#[async_trait::async_trait]
impl locallycloud_region_switch::ExecutionRoleAuthorizer for IamExecutionRoleAuthorizer {
    async fn authorize_caller(
        &self,
        request: &ServiceRequest,
        operation: &str,
        resource: &str,
    ) -> Result<(), String> {
        let registry = self.0.upgrade().ok_or("IAM registry is unavailable")?;
        let evaluator = registry
            .authorization_evaluator(&ServiceName::new("iam"))
            .ok_or("IAM authorization is unavailable")?;
        let caller = RequestIdentity {
            account_id: request.account_id.clone(),
            access_key_id: request
                .headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .and_then(RequestIdentity::access_key_from_authorization),
            arn: None,
        };
        evaluator
            .authorize(AuthorizationRequest {
                request_identity: caller,
                delegated_identity: None,
                source_service: "arc-region-switch".into(),
                action: format!("arc-region-switch:{operation}"),
                resource: resource.into(),
                context: Default::default(),
            })
            .map_err(|error| error.to_string())
    }

    async fn authorize(
        &self,
        request: &ServiceRequest,
        role_arn: &str,
        routing_control_arn: &str,
        phase: locallycloud_region_switch::RoleAuthorizationPhase,
    ) -> Result<(), String> {
        let registry = self.0.upgrade().ok_or("IAM registry is unavailable")?;
        let evaluator = registry
            .authorization_evaluator(&ServiceName::new("iam"))
            .ok_or("IAM authorization is unavailable")?;
        let caller = RequestIdentity {
            account_id: request.account_id.clone(),
            access_key_id: request
                .headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .and_then(RequestIdentity::access_key_from_authorization),
            arn: None,
        };
        for action in [
            "route53-recovery-cluster:GetRoutingControlState",
            "route53-recovery-cluster:UpdateRoutingControlStates",
        ] {
            let auth = ServiceRoleAuthorizationRequest {
                execution_region: Some(request.region.clone()),
                delegated_caller: match phase {
                    locallycloud_region_switch::RoleAuthorizationPhase::PlanCreation => {
                        locallycloud_core::integration::identity::trusted_role(request)
                    }
                    locallycloud_region_switch::RoleAuthorizationPhase::Execution => None,
                },
                caller_context: match phase {
                    locallycloud_region_switch::RoleAuthorizationPhase::PlanCreation => {
                        locallycloud_core::integration::request_context::verified_request_context(
                            request,
                        )
                    }
                    locallycloud_region_switch::RoleAuthorizationPhase::Execution => {
                        Default::default()
                    }
                },
                source_arn: None,
                caller: caller.clone(),
                role_arn: role_arn.into(),
                service_principal: "arc-region-switch.amazonaws.com".into(),
                action: action.into(),
                resource: routing_control_arn.into(),
            };
            let result = match phase {
                locallycloud_region_switch::RoleAuthorizationPhase::PlanCreation => {
                    evaluator.authorize_service_role(auth)
                }
                locallycloud_region_switch::RoleAuthorizationPhase::Execution => {
                    evaluator.authorize_service_role_execution(auth)
                }
            };
            result.map_err(|error| error.to_string())?;
        }
        Ok(())
    }
}

struct Ec2VpcPreflight(Arc<locallycloud_ec2::Ec2Handler>);

impl locallycloud_elbv2::VpcPreflight for Ec2VpcPreflight {
    fn vpc_lease(&self, account: &str, region: &str, vpc_id: &str) -> Option<Arc<dyn Send + Sync>> {
        self.0
            .vpc_lease(account, region, vpc_id)
            .map(|lease| Arc::new(lease) as Arc<dyn Send + Sync>)
    }
    fn restore_vpc_lease(
        &self,
        account: &str,
        region: &str,
        vpc_id: &str,
    ) -> Option<Arc<dyn Send + Sync>> {
        self.0
            .existing_vpc_lease(account, region, vpc_id)
            .map(|lease| Arc::new(lease) as Arc<dyn Send + Sync>)
    }
}

struct OwnedAlbLease {
    account: String,
    region: String,
    lease: Weak<locallycloud_ec2::AlbNetworkLease>,
}

struct Ec2AlbNetworkPreflight {
    ec2: Arc<locallycloud_ec2::Ec2Handler>,
    ecs_runtime: Arc<ecs_runtime::EcsOciRuntime>,
    ec2_runtime: Arc<ec2_runtime::Ec2OciRuntime>,
    leases: Mutex<std::collections::HashMap<String, OwnedAlbLease>>,
}

impl Ec2AlbNetworkPreflight {
    fn retain_network(
        &self,
        account: &str,
        region: &str,
        lease: locallycloud_ec2::AlbNetworkLease,
    ) -> Option<locallycloud_elbv2::AlbNetworkLease> {
        let lease = Arc::new(lease);
        let network_id = uuid::Uuid::new_v4().to_string();
        let mut leases = self.leases.lock().ok()?;
        leases.retain(|_, owned| owned.lease.strong_count() > 0);
        leases.insert(
            network_id.clone(),
            OwnedAlbLease {
                account: account.to_owned(),
                region: region.to_owned(),
                lease: Arc::downgrade(&lease),
            },
        );
        Some(locallycloud_elbv2::AlbNetworkLease {
            network_id,
            vpc_id: lease.vpc_id.clone(),
            subnets: lease.subnets.clone(),
            security_groups: lease.security_group_ids.clone(),
            guard: lease,
        })
    }

    fn owned_lease(
        &self,
        connection: &locallycloud_elbv2::AlbTargetConnection<'_>,
    ) -> Option<Arc<locallycloud_ec2::AlbNetworkLease>> {
        let leases = self.leases.lock().ok()?;
        let owned = leases.get(connection.network_id)?;
        if owned.account != connection.account || owned.region != connection.region {
            return None;
        }
        let lease = owned.lease.upgrade()?;
        if lease.vpc_id != connection.vpc_id
            || lease.security_group_ids != connection.source_security_groups
            || !lease
                .subnets
                .iter()
                .map(|(id, _)| id)
                .eq(connection.source_subnets.iter())
        {
            return None;
        }
        Some(lease)
    }
}

#[async_trait::async_trait]
impl locallycloud_elbv2::AlbNetworkPreflight for Ec2AlbNetworkPreflight {
    fn reserve(
        &self,
        account: &str,
        region: &str,
        subnet_ids: &[String],
        group_ids: &[String],
    ) -> Option<locallycloud_elbv2::AlbNetworkLease> {
        self.retain_network(
            account,
            region,
            self.ec2
                .alb_network_lease(account, region, subnet_ids, group_ids)?,
        )
    }

    fn reserve_public(
        &self,
        account: &str,
        region: &str,
        subnet_ids: &[String],
        group_ids: &[String],
    ) -> Result<locallycloud_elbv2::AlbNetworkLease, locallycloud_elbv2::AlbNetworkError> {
        let lease = self
            .ec2
            .public_alb_network_lease(account, region, subnet_ids, group_ids)
            .map_err(|error| match error {
                locallycloud_ec2::AlbNetworkError::Unavailable => {
                    locallycloud_elbv2::AlbNetworkError::Unavailable
                }
                locallycloud_ec2::AlbNetworkError::InternetGatewayMissing(vpc_id) => {
                    locallycloud_elbv2::AlbNetworkError::InternetGatewayMissing(vpc_id)
                }
            })?;
        self.retain_network(account, region, lease)
            .ok_or(locallycloud_elbv2::AlbNetworkError::Unavailable)
    }

    fn restore(
        &self,
        account: &str,
        region: &str,
        subnet_ids: &[String],
        group_ids: &[String],
    ) -> Option<locallycloud_elbv2::AlbNetworkLease> {
        self.retain_network(
            account,
            region,
            self.ec2
                .existing_alb_network_lease(account, region, subnet_ids, group_ids)?,
        )
    }

    fn allows_ingress(
        &self,
        account: &str,
        region: &str,
        groups: &[String],
        source: Ipv4Addr,
        port: u16,
    ) -> bool {
        self.ec2
            .security_groups_allow_ingress(account, region, groups, source, port)
    }

    fn allows_cloudfront_vpc_ingress(
        &self,
        account: &str,
        region: &str,
        groups: &[String],
        port: u16,
    ) -> bool {
        self.ec2
            .security_groups_allow_cloudfront_origin(account, region, groups, port)
    }

    fn cloudfront_origin_network_available(
        &self,
        account: &str,
        region: &str,
        vpc: &str,
        subnets: &[(String, String)],
    ) -> bool {
        self.ec2
            .cloudfront_origin_network_available(account, region, vpc, subnets)
    }

    fn allows_target_route(
        &self,
        account: &str,
        region: &str,
        vpc_id: &str,
        subnets: &[String],
        ip: Ipv4Addr,
    ) -> bool {
        self.ec2
            .alb_can_reach_target(account, region, vpc_id, subnets, ip)
    }

    fn allows_target_connection(
        &self,
        connection: &locallycloud_elbv2::AlbTargetConnection<'_>,
    ) -> bool {
        self.owned_lease(connection).is_some_and(|lease| {
            self.ec2
                .alb_connection_target(
                    connection.account,
                    connection.region,
                    &lease,
                    connection.target_ip,
                    connection.target_port,
                    connection.target_instance_id,
                )
                .is_some()
        })
    }

    async fn connect_target(
        &self,
        connection: &locallycloud_elbv2::AlbTargetConnection<'_>,
        endpoint: SocketAddr,
    ) -> std::io::Result<tokio::net::TcpStream> {
        let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let lease = self.owned_lease(connection).ok_or_else(denied)?;
        let target = self
            .ec2
            .alb_connection_target(
                connection.account,
                connection.region,
                &lease,
                connection.target_ip,
                connection.target_port,
                connection.target_instance_id,
            )
            .filter(|target| target.endpoint == endpoint)
            .ok_or_else(denied)?;
        match target.owner {
            locallycloud_ec2::PrivateTargetOwner::Task(id) => {
                self.ecs_runtime
                    .connect_registered_task(&id, connection.target_ip, connection.target_port)
                    .await
            }
            locallycloud_ec2::PrivateTargetOwner::HostSocket => {
                tokio::net::TcpStream::connect(endpoint).await
            }
            locallycloud_ec2::PrivateTargetOwner::Instance(id) => {
                locallycloud_ec2::InstanceRuntime::connect_instance(
                    self.ec2_runtime.as_ref(),
                    &id,
                    connection.target_port,
                )
                .await
                .map_err(std::io::Error::other)
            }
        }
    }
}

struct Ec2TargetResolver(Arc<locallycloud_ec2::Ec2Handler>);

impl locallycloud_elbv2::TargetEndpointResolver for Ec2TargetResolver {
    fn resolve(
        &self,
        account: &str,
        region: &str,
        vpc_id: &str,
        ip: Ipv4Addr,
        port: u16,
    ) -> Option<SocketAddr> {
        let network = self.0.existing_vpc_lease(account, region, vpc_id)?;
        self.0
            .resolve_target(network.network_owner_account_id(), region, vpc_id, ip, port)
    }

    fn instance_private_ip(
        &self,
        account: &str,
        region: &str,
        vpc_id: &str,
        instance_id: &str,
    ) -> Option<Ipv4Addr> {
        self.0
            .instance_target_ip(account, region, vpc_id, instance_id)
    }
}

async fn initialize_persistent_service<T: Send + 'static, E: Send + 'static>(
    service: &'static str,
    initialize: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> T {
    initialize_persistent_service_with_diagnostic(service, initialize, |_| {
        ("state_initialization_failed", None)
    })
    .await
}

async fn initialize_persistent_service_with_diagnostic<T: Send + 'static, E: Send + 'static>(
    service: &'static str,
    initialize: impl FnOnce() -> Result<T, E> + Send + 'static,
    diagnostic: impl FnOnce(E) -> (&'static str, Option<String>),
) -> T {
    try_initialize_persistent_service(service, initialize, diagnostic)
        .await
        .unwrap_or_else(|| std::process::exit(4))
}

async fn try_initialize_persistent_service<T: Send + 'static, E: Send + 'static>(
    service: &'static str,
    initialize: impl FnOnce() -> Result<T, E> + Send + 'static,
    diagnostic: impl FnOnce(E) -> (&'static str, Option<String>),
) -> Option<T> {
    let (cause_code, hint) = match tokio::task::spawn_blocking(initialize).await {
        Ok(Ok(value)) => return Some(value),
        Ok(Err(error)) => diagnostic(error),
        Err(_) => ("initializer_task_failed", None),
    };
    if let Some(hint) = hint {
        tracing::error!(
            service,
            operation = "startup",
            request_id = "startup",
            cause_code,
            status = 500,
            %hint,
            "persistent service initialization failed"
        );
    } else {
        observability::log_service_error(service, Some("startup"), "startup", cause_code, 500);
    }
    None
}

async fn initialize_sqs(
    registry: &ServiceRegistry,
    initialize: impl FnOnce() -> Result<(), locallycloud_sqs::error::SqsError> + Send + 'static,
) {
    if try_initialize_persistent_service("sqs", initialize, |error| {
        ("state_initialization_failed", Some(error.to_string()))
    })
    .await
    .is_none()
    {
        locallycloud_sqs::service::register_unavailable(registry);
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let command = match cli::parse(&arguments) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("locallycloud: {error}\n\n{}", cli::USAGE);
            std::process::exit(2);
        }
    };
    let command = match command {
        cli::Command::Help => {
            println!("{}", cli::USAGE);
            return;
        }
        cli::Command::Version => {
            println!("locallycloud {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        cli::Command::EcsRootfs(operation, root) => {
            if let Err(error) = ecs_runtime::delegated::run(operation, root.as_deref()) {
                eprintln!("ECS rootfs worker failed: {error}");
                std::process::exit(7);
            }
            return;
        }
        command => command,
    };
    let mut builder = if matches!(command, cli::Command::Stop | cli::Command::OciSetupGate(_)) {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    let runtime = match builder.enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("locallycloud: cannot start async runtime: {error}");
            std::process::exit(1);
        }
    };
    let shutdown = runtime.block_on(run(command));
    drop(runtime);
    if let Some(Shutdown { lease, peer }) = shutdown {
        drop(lease);
        if let Some(peer) = peer {
            if let Err(error) = server_control::acknowledge(peer) {
                tracing::debug!(cause_code = "shutdown_ack_failed", %error, "Shutdown confirmation could not reach the CLI");
            }
        }
    }
}

struct Shutdown {
    lease: locallycloud_state::StateLease,
    peer: Option<std::os::unix::net::UnixStream>,
}

async fn run(command: cli::Command) -> Option<Shutdown> {
    match command {
        cli::Command::Stop => {
            let state = match startup_config::StateConfig::load().await {
                Ok(state) => state,
                Err(error) => {
                    eprintln!("locallycloud down: {error}");
                    std::process::exit(2);
                }
            };
            match server_control::stop(&state.path).await {
                Ok(true) => println!("LocallyCloud stopped."),
                Ok(false) => {
                    println!("No running LocallyCloud instance found for this state database.")
                }
                Err(error) => {
                    eprintln!("locallycloud down: {error}");
                    std::process::exit(1);
                }
            }
            return None;
        }
        cli::Command::Component(ref options) => {
            if let Err(error) = component_manager::execute(options).await {
                eprintln!("locallycloud component: {error}");
                std::process::exit(1);
            }
            return None;
        }
        cli::Command::Runtime(ref options) => {
            if let Err(error) = runtime_manager::execute(options).await {
                eprintln!("locallycloud runtime: {error}");
                std::process::exit(1);
            }
            return None;
        }
        cli::Command::OciSetupGate(ref address) => {
            if let Err(error) = locallycloud_compute::youki::run_oci_setup_hook(address).await {
                eprintln!("OCI guest setup failed: {error}");
                std::process::exit(6);
            }
            return None;
        }
        cli::Command::Help | cli::Command::Version | cli::Command::EcsRootfs(..) => return None,
        cli::Command::FinOps(_)
        | cli::Command::AccountBootstrap
        | cli::Command::Serve
        | cli::Command::MigrateS3Encryption
        | cli::Command::RecoverEc2Orphan(..)
        | cli::Command::ApplyDynamoDbMigration(_)
        | cli::Command::InspectDynamoDbMigration => {}
    }

    let startup = match startup_config::StartupConfig::load().await {
        Ok(config) => config,
        Err(error) => {
            eprintln!(
                "ERROR [Startup] {}",
                error
                    .to_string()
                    .chars()
                    .take(512)
                    .flat_map(char::escape_debug)
                    .collect::<String>()
            );
            std::process::exit(2);
        }
    };
    if let Err(error) = observability::init_tracing(&startup.logging) {
        eprintln!("ERROR [Startup] {error}");
        std::process::exit(2);
    }
    match command {
        cli::Command::FinOps(options) => {
            if let Err(error) = finops_cli::execute(options, &startup).await {
                eprintln!("locallycloud: {error}");
                std::process::exit(1);
            }
            return None;
        }
        cli::Command::AccountBootstrap => {
            if let Err(error) = accounts::bootstrap(startup).await {
                tracing::error!(%error, "Account bootstrap failed");
                std::process::exit(5);
            }
            return None;
        }
        cli::Command::ApplyDynamoDbMigration(policy) => {
            if let Err(error) = dynamodb_migration::apply(policy, startup.state.path).await {
                tracing::error!(%error, "DynamoDB migration failed");
                std::process::exit(5);
            }
            return None;
        }
        cli::Command::InspectDynamoDbMigration => {
            if let Err(error) = dynamodb_migration::inspect(startup.state.path).await {
                tracing::error!(%error, "DynamoDB inspection failed");
                std::process::exit(5);
            }
            return None;
        }
        cli::Command::RecoverEc2Orphan(id, bundle) => {
            if let Err(error) = migration::ec2_orphan(&startup.state, id, &bundle).await {
                eprintln!("locallycloud recover-ec2-orphan: {error}");
                std::process::exit(5);
            }
            println!("Legacy OCI cleanup verified. Start LocallyCloud to restore the instance.");
            return None;
        }
        cli::Command::MigrateS3Encryption => {
            if let Err(error) = migration::s3(
                &startup.common,
                &startup.state,
                startup.iam,
                startup.iam_credentials,
            )
            .await
            {
                tracing::error!(%error, "S3 encryption migration failed");
                std::process::exit(5);
            }
            return None;
        }
        _ => {}
    }
    let mut config = startup.common;

    // Resolve port zero before advertising callback URLs to native services and guests.
    let listener = match tokio::net::TcpListener::bind(config.listen_addr).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(%error, addr = %config.listen_addr, "failed to bind front door");
            std::process::exit(1);
        }
    };
    config.listen_addr = match listener.local_addr() {
        Ok(addr) => addr,
        Err(error) => {
            tracing::error!(%error, "failed to resolve front door address");
            std::process::exit(1);
        }
    };
    let external_https = config.external_endpoint.as_deref().is_some_and(|endpoint| {
        endpoint.parse::<http::Uri>().is_ok_and(|uri| {
            uri.scheme_str()
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
                && uri.authority().is_some()
        })
    });
    if config.external_endpoint.is_none() || (!config.allow_http && !external_https) {
        let hostname = config
            .tls
            .as_ref()
            .map_or("aws.localhost", |tls| tls.hostname.as_str());
        // The services binary always configures explicit or automatic TLS.
        config.external_endpoint =
            Some(format!("https://{hostname}:{}", config.listen_addr.port()));
    }
    let endpoint =
        EndpointResolver::resolve(config.external_endpoint.as_deref(), config.listen_addr);
    tracing::info!(
        endpoint = endpoint.guest_endpoint(),
        "resolved guest endpoint"
    );

    for setting in &config.ignored_settings {
        tracing::warn!(
            setting,
            "ignored: compute always uses the rootless OCI runtime (crun or youki)"
        );
    }

    let state = match startup.state.open().await {
        Ok(state) => Arc::new(state),
        Err(error) => {
            tracing::error!(%error, "failed to open durable state");
            std::process::exit(4);
        }
    };
    let state_lock = match state.lock_runtime() {
        Ok(guard) => guard,
        Err(error) => {
            tracing::error!(%error, "state is already in use or cannot be locked");
            std::process::exit(5);
        }
    };
    let control = match server_control::listen(state.path()).await {
        Ok(control) => Some(control),
        Err(error) => {
            tracing::warn!(
                cause_code = "shutdown_socket_bind_failed",
                %error,
                "Could not enable locallycloud down"
            );
            None
        }
    };
    let registry = ServiceRegistry::with_known_services();
    let ledger = {
        let registry = registry.clone();
        let db = state.clone();
        initialize_persistent_service("finops", move || {
            locallycloud_finops::register(&registry, db)
        })
        .await
    };
    let iam_initialization = {
        let registry = registry.clone();
        let account = config.account_id.clone();
        let state = state.clone();
        tokio::task::spawn_blocking(move || {
            locallycloud_iam_sts::service::register_with_state_and_inputs(
                &registry,
                &account,
                state,
                startup.iam,
                startup.iam_credentials,
            )
        })
        .await
    };
    if !matches!(iam_initialization, Ok(Ok(()))) {
        tracing::error!(
            service = "iam",
            cause_code = "state_initialization_failed",
            "failed to initialize durable IAM state"
        );
        std::process::exit(2);
    }
    let state_events_delivery_timeout =
        std::time::Duration::from_millis(startup.lambda.state_events_delivery_timeout_ms);
    let state_events_retry_interval =
        std::time::Duration::from_millis(startup.lambda.state_events_retry_interval_ms);
    let runtime_packs = startup.lambda.runtime_packs_dir.clone();
    let amplify_packs = runtime_packs.clone();
    let lambda_handler = locallycloud_lambda::service::register_with_execution_settings(
        &registry,
        endpoint.guest_endpoint(),
        config.lambda_concurrency,
        config.sqs_esm_max_pollers,
        startup.lambda,
    )
    .await;
    if lambda_handler.is_none() {
        std::process::exit(2);
    }
    if let Some(lambda) = &lambda_handler {
        lambda.set_state_events_retry_interval(state_events_retry_interval);
        lambda.set_state_events_delivery_timeout(state_events_delivery_timeout);
        let lambda = lambda.clone();
        let state = state.clone();
        let initialization = tokio::task::spawn_blocking(move || lambda.attach_state(state)).await;
        if !matches!(initialization, Ok(Ok(()))) {
            tracing::error!(
                service = "lambda",
                cause_code = "state_initialization_failed",
                "failed to load durable Lambda state"
            );
            std::process::exit(4);
        }
    }
    let dynamodb_config = startup.dynamodb;
    let dynamodb_engine = dynamodb_config.engine;
    let dynamodb_state = state.clone();
    let selected_engine = dynamodb_engine.as_str();
    match tokio::task::spawn_blocking(move || {
        dynamodb_engine::bind_store(&dynamodb_state, selected_engine)
    })
    .await
    {
        Ok(Ok(())) => {}
        _ => {
            tracing::error!(service = "dynamodb", cause_code = "engine_binding_failed", "DynamoDB cannot open this state with the selected engine; inspect with migrate-dynamodb --dry-run");
            std::process::exit(4);
        }
    }
    let mut managed_dynamodb = None;
    match dynamodb_engine {
        locallycloud_dynamodb::DynamoDbEngineChoice::ExtendDb => {
            match dynamodb_engine::ExtendDb::with_config(
                state.clone(),
                Arc::downgrade(&registry),
                dynamodb_config,
            )
            .await
            {
                Ok(engine) => {
                    let engine = Arc::new(engine);
                    locallycloud_dynamodb::register_with_engine(&registry, engine.clone());
                    managed_dynamodb = Some(engine);
                }
                Err(_) => {
                    observability::log_service_error(
                        "dynamodb",
                        Some("startup"),
                        "startup",
                        "engine_initialization_failed",
                        500,
                    );
                    std::process::exit(4);
                }
            }
        }
        locallycloud_dynamodb::DynamoDbEngineChoice::Native => {
            let registry = registry.clone();
            let state = state.clone();
            initialize_persistent_service("dynamodb", move || {
                locallycloud_dynamodb::register_with_state_and_config(
                    &registry,
                    state,
                    dynamodb_config,
                )
            })
            .await;
        }
    }
    {
        let registry = registry.clone();
        let state = state.clone();
        let endpoint = endpoint.guest_endpoint().to_owned();
        let sources = startup.s3_credential_sources.clone();
        initialize_persistent_service_with_diagnostic(
            "s3",
            move || {
                locallycloud_s3::service::register_from_startup(
                    &registry, state, &endpoint, startup.s3, sources,
                )
            },
            |error| (error.cause_code(), Some(error.to_string())),
        )
        .await;
    }
    // Queue URLs share the endpoint advertised to guests, because SDKs follow them.
    let queue_urls = match startup.sqs.endpoint_strategy {
        SqsEndpointStrategy::Path => {
            locallycloud_sqs::QueueUrlStyle::Endpoint(endpoint.guest_endpoint().to_owned())
        }
        SqsEndpointStrategy::Aws => locallycloud_sqs::QueueUrlStyle::Aws,
    };
    {
        let sqs_registry = registry.clone();
        let state = state.clone();
        initialize_sqs(&registry, move || {
            locallycloud_sqs::register_with_state_and_runtime_config(
                &sqs_registry,
                state,
                queue_urls,
                startup.sqs.runtime,
            )
        })
        .await;
    }
    {
        let registry = registry.clone();
        let state = state.clone();
        let endpoint = endpoint.guest_endpoint().to_owned();
        initialize_persistent_service("sns", move || {
            locallycloud_sns::register_with_state_config_and_endpoint(
                &registry,
                state,
                startup.sns,
                &endpoint,
                &[config.listen_addr],
            )
        })
        .await;
    }
    {
        let registry = registry.clone();
        let state = state.clone();
        let listeners = [config.listen_addr];
        if let Err(error) =
            locallycloud_eventbridge::validate_network(&startup.eventbridge, &listeners)
        {
            eprintln!("ERROR [Startup] invalid startup configuration: {error}");
            std::process::exit(2);
        }
        initialize_persistent_service("events", move || {
            locallycloud_eventbridge::service::register_with_state_config_and_network(
                &registry,
                state.clone(),
                startup.eventbridge,
                &listeners,
            )?;
            locallycloud_eventbridge::schemas::register(&registry, state)
        })
        .await;
    }
    {
        let registry = registry.clone();
        let state = state.clone();
        initialize_persistent_service("states", move || {
            locallycloud_stepfunctions::register_with_state_and_config(
                &registry,
                state,
                startup.stepfunctions,
            )
        })
        .await;
    }
    let acm = match locallycloud_acm::register_with_state(&registry, state.clone()) {
        Ok(acm) => acm,
        Err(error) => {
            tracing::error!(error = %error.message, "failed to load durable ACM state");
            std::process::exit(4);
        }
    };
    let gateway_waf = match locallycloud_apigateway::register_with_state_and_endpoint(
        &registry,
        state.clone(),
        acm.clone(),
        startup.apigateway,
        &[config.listen_addr],
        endpoint.guest_endpoint(),
    )
    .await
    {
        Ok(gateway) => gateway,
        Err(error) => {
            tracing::error!(%error, "failed to load durable API Gateway state");
            std::process::exit(4);
        }
    };
    let cloudformation_initialization = {
        let registry = registry.clone();
        let state = state.clone();
        let response_endpoint = endpoint.guest_endpoint().to_owned();
        tokio::task::spawn_blocking(move || {
            locallycloud_cloudformation::register_with_state_endpoint_config_and_s3_sources(
                &registry,
                state,
                &response_endpoint,
                startup.cloudformation,
                startup.s3_credential_sources,
            )
        })
        .await
    };
    if !matches!(cloudformation_initialization, Ok(Ok(()))) {
        tracing::error!(
            service = "cloudformation",
            cause_code = "state_initialization_failed",
            "failed to load durable CloudFormation state"
        );
        std::process::exit(4);
    }
    let ecr = match locallycloud_ecr::register_with_state_and_config(
        &registry,
        state.clone(),
        Some(endpoint.guest_endpoint().to_owned()),
        startup.ecr,
    )
    .await
    {
        Ok(handler) => handler,
        Err(error) => {
            tracing::error!(%error, "failed to restore durable ECR state");
            std::process::exit(4);
        }
    };
    let ec2_state_path = match tokio::fs::canonicalize(state.path()).await {
        Ok(path) => Some(path),
        Err(_) => {
            tracing::warn!(
                service = "ec2",
                cause_code = "runtime_owner_path_unavailable",
                "EC2 guest runtime state ownership could not be resolved"
            );
            None
        }
    };
    let ec2_runtime = Arc::new(ec2_runtime::Ec2OciRuntime::new(
        startup.ec2,
        Arc::downgrade(&registry),
        ec2_state_path.as_deref(),
    ));
    let ec2 = match locallycloud_ec2::register_with_state_and_instance_runtime(
        &registry,
        state.clone(),
        ec2_runtime.clone(),
    )
    .await
    {
        Ok(handler) => handler,
        Err(error) => {
            tracing::error!(%error, "failed to restore durable EC2 topology");
            std::process::exit(4);
        }
    };
    ec2_runtime.attach_topology(&ec2);
    {
        let registry = registry.clone();
        let state = state.clone();
        initialize_persistent_service("organizations", move || {
            locallycloud_organizations::register_with_state(&registry, state).map(|_| ())
        })
        .await;
    }
    {
        let registry = registry.clone();
        let state = state.clone();
        initialize_persistent_service("ram", move || {
            locallycloud_ram::register_with_state(&registry, state)
        })
        .await;
    }
    if let Some(handler) = &lambda_handler {
        handler.attach_ec2(ec2.clone());
    }
    let ecs_runtime = Arc::new(
        ecs_runtime::EcsOciRuntime::new(
            Arc::downgrade(&registry),
            ecr,
            ec2.clone(),
            ec2_runtime.clone(),
        )
        .with_endpoint(endpoint.guest_endpoint().to_owned()),
    );
    if let Some(handler) = &lambda_handler {
        handler.attach_private_connections(ecs_runtime.clone());
    }
    let ecs_recovery = match locallycloud_ecs::register_with_state_and_container_instances(
        &registry,
        Some(ecs_runtime.clone()),
        state.clone(),
        ec2_runtime.clone(),
    )
    .await
    {
        Ok(handle) => handle,
        Err(error) => {
            tracing::error!(%error, "failed to restore durable ECS state");
            std::process::exit(4);
        }
    };
    if let Err(error) = locallycloud_elbv2::register_with_state_and_alb_integrations(
        &registry,
        Arc::new(Ec2VpcPreflight(ec2.clone())),
        Arc::new(Ec2TargetResolver(ec2.clone())),
        Arc::new(Ec2AlbNetworkPreflight {
            ec2: ec2.clone(),
            ecs_runtime: ecs_runtime.clone(),
            ec2_runtime,
            leases: Mutex::new(std::collections::HashMap::new()),
        }),
        Arc::new(locallycloud_elbv2::LoopbackAlbEndpointAllocator::default()),
        state.clone(),
        acm.clone(),
    )
    .await
    {
        tracing::error!(%error, "failed to restore durable ALB state");
        std::process::exit(4);
    }
    if let Err(error) =
        locallycloud_kms::register_with_state_and_config(&registry, state.clone(), startup.kms)
    {
        tracing::error!(%error, "failed to register KMS");
        std::process::exit(4);
    }
    {
        let registry = registry.clone();
        let state = state.clone();
        let ses_config = startup.ses;
        let ses_credentials = startup.ses_credentials;
        let listeners = vec![config.listen_addr];
        initialize_persistent_service("ses", move || {
            locallycloud_ses::register_with_state_and_config(
                &registry,
                state,
                ses_config,
                ses_credentials,
                &listeners,
            )
        })
        .await;
    }
    if let Err(error) = locallycloud_ssm::register_with_public_parameters(
        &registry,
        state.clone(),
        startup.ssm,
        locallycloud_ec2::public_image_parameter,
    ) {
        tracing::error!(%error, "failed to register SSM");
        std::process::exit(4);
    }
    let managed_secrets = locallycloud_secretsmanager::register_with_state_and_config(
        &registry,
        state.clone(),
        startup.secretsmanager,
    )
    .unwrap_or_else(|error| {
        tracing::error!(%error, "failed to register Secrets Manager");
        std::process::exit(4);
    });
    {
        let registry = registry.clone();
        let state = state.clone();
        initialize_persistent_service("appconfig", move || {
            locallycloud_appconfig::register_with_state(&registry, state)
        })
        .await;
    }
    {
        let registry = registry.clone();
        let state = state.clone();
        initialize_persistent_service("config", move || {
            locallycloud_aws_config::register_with_state(&registry, state)
        })
        .await;
    }
    {
        let registry = registry.clone();
        let state = state.clone();
        initialize_persistent_service("oam", move || {
            locallycloud_oam::register_with_state(&registry, state)
        })
        .await;
    }
    let duckdb = startup.duckdb;
    let iceberg_query_engine = match duckdb.executable {
        Some(executable) => locallycloud_analytics::DuckDbSource::Explicit(Arc::new(
            locallycloud_analytics::DuckDbEngine::new(
                executable,
                duckdb.extensions_dir,
                duckdb.work_dir,
            ),
        )),
        None => {
            let packs = runtime_packs.clone();
            locallycloud_analytics::DuckDbSource::managed(duckdb.work_dir, move || {
                runtime_manager::duckdb_installation(&packs)
            })
        }
    };
    if let Err(error) = locallycloud_analytics::register_with_state_and_duckdb(
        &registry,
        state.clone(),
        Some(iceberg_query_engine),
    )
    .await
    {
        tracing::error!(%error, "failed to restore Glue catalog; check LOCALLYCLOUD_KMS_MASTER_KEY and state database compatibility");
        std::process::exit(4);
    }
    {
        let registry = registry.clone();
        let state = state.clone();
        initialize_persistent_service("kinesis", move || {
            locallycloud_kinesis::register_with_state_and_config(&registry, state, startup.kinesis)
        })
        .await;
    }
    let firehose_handle = {
        let registry = registry.clone();
        let state = state.clone();
        initialize_persistent_service("firehose", move || {
            locallycloud_firehose::register_with_state_and_config(
                &registry,
                state,
                startup.firehose,
            )
        })
        .await
    };
    if let Err(error) = locallycloud_cloudwatch_monitoring::register_with_state_and_config(
        &registry,
        state.clone(),
        startup.monitoring,
    ) {
        tracing::error!(%error, "failed to initialize durable CloudWatch Monitoring");
        std::process::exit(4);
    }
    locallycloud_xray::register(&registry);
    let arc_registry = registry.clone();
    let arc_state = state.clone();
    let arc = initialize_persistent_service("route53-recovery-control", move || {
        locallycloud_arc::register_with_state(&arc_registry, arc_state)
    })
    .await;
    {
        let registry = registry.clone();
        let state = state.clone();
        let controls = Arc::new(ArcRoutingControls(arc.clone()));
        initialize_persistent_service("arc-region-switch", move || {
            let handler = locallycloud_region_switch::RegionSwitchHandler::with_state(
                controls,
                Arc::new(IamExecutionRoleAuthorizer(Arc::downgrade(&registry))),
                state,
            )?;
            registry.register_native(
                ServiceName::new("arc-region-switch"),
                ServiceMetadata::new(AwsProtocol::Json10, Some("ArcRegionSwitch")),
                Arc::new(handler),
            );
            Ok::<(), String>(())
        })
        .await;
    }
    let route53_registry = registry.clone();
    let route53_state = state.clone();
    let route53 = try_initialize_persistent_service(
        "route53",
        move || locallycloud_route53::register_with_state(&route53_registry, route53_state),
        |_| ("state_initialization_failed", None),
    )
    .await;
    let alias_gateway = gateway_waf.clone();
    let alias_address = if config.listen_addr.ip().is_unspecified() {
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        config.listen_addr.ip()
    };
    if let Some(route53) = &route53 {
        route53.set_routing_control_resolver(Arc::new(move |arn| arc.is_on(arn)));
        route53.set_alias_target_resolver(Arc::new(move |account, target, zone| {
            alias_gateway
                .regional_alias_registered(account, target, zone)
                .then(|| vec![alias_address])
        }));
    }
    let dns = if let (Some(bind), Some(route53)) = (startup.route53.dns_bind, route53.clone()) {
        match locallycloud_route53::DnsServer::start(
            route53,
            config.account_id.clone(),
            bind,
            &startup.route53,
        )
        .await
        {
            Ok(dns) => {
                tracing::info!(addr = %dns.local_addr(), "Route 53 DNS listening");
                Some(dns)
            }
            Err(error) => {
                tracing::error!(%error, "Route 53 DNS failed to bind");
                std::process::exit(6);
            }
        }
    } else {
        None
    };
    let cognito = {
        let registry = registry.clone();
        initialize_persistent_service("cognito-idp", move || {
            locallycloud_cognito::register_with_config(&registry, startup.cognito)
        })
        .await
    };
    gateway_waf.set_cognito_jwks(cognito);
    let amplify_port = if config.tls.is_none() {
        std::num::NonZeroU16::new(config.listen_addr.port())
    } else {
        None
    };
    let amplify = {
        let registry = registry.clone();
        let state = state.clone();
        initialize_persistent_service("amplify", move || {
            locallycloud_amplify::register_with_state(&registry, state, amplify_port)
        })
        .await
    };
    {
        let registry = registry.clone();
        let state = state.clone();
        let hosting: Arc<dyn locallycloud_core::integration::amplify::HostingOrigin> =
            amplify.clone();
        let origin_dns = route53.map(|route53| {
            let resolve =
                move |account: &str, hostname: &str| route53.origin_ipv4(account, hostname);
            Arc::new(resolve) as Arc<locallycloud_cloudfront::OriginDnsResolver>
        });
        let _ = try_initialize_persistent_service(
            "cloudfront",
            move || {
                let cipher = locallycloud_state::StateCipher::from_env()?;
                locallycloud_cloudfront::register_with_config(
                    &registry,
                    state,
                    cipher,
                    origin_dns,
                    Some(hosting),
                    startup.cloudfront,
                )
            },
            |_| ("state_initialization_failed", None),
        )
        .await;
    }
    let mut amplify_work = state.path().as_os_str().to_owned();
    amplify_work.push(".amplify-gen3-ssr");
    let amplify_ssr = Arc::new(locallycloud_amplify::gen3::SsrRuntime::new(
        amplify_packs.clone(),
        amplify_work.into(),
    ));
    let (amplify_gen3, amplify_backend) = {
        let registry = registry.clone();
        let state = state.clone();
        let ssr = amplify_ssr.clone();
        initialize_persistent_service("amplifygen3", move || {
            let mut work = state.path().as_os_str().to_owned();
            work.push(".amplify-gen3-backend");
            let cipher = locallycloud_state::StateCipher::from_env()
                .map_err(|_| "Amplify Gen 3 backend state key is unavailable")?;
            let packs = locallycloud_compute::runtime_pack::RuntimePacks::new(amplify_packs);
            let backend = Arc::new(locallycloud_amplify::gen3::BackendRuntime::new(
                Arc::new(packs),
                work.into(),
                Arc::new(cipher),
            ));
            let handler = locallycloud_amplify::gen3::register_with_state(
                &registry,
                state,
                amplify_port,
                ssr,
                backend.clone(),
            )?;
            Ok::<_, &'static str>((handler, backend))
        })
        .await
    };
    {
        let registry = registry.clone();
        let state = state.clone();
        initialize_persistent_service("guardduty", move || {
            locallycloud_guardduty::register_with_state(&registry, state)
        })
        .await;
    }
    let waf = {
        let state = state.clone();
        let resolver = Arc::new(gateway_waf.clone());
        let registry = Arc::downgrade(&registry);
        initialize_persistent_service("wafv2", move || {
            locallycloud_wafv2::WafHandler::with_state(state, resolver, registry)
        })
        .await
    };
    gateway_waf.set_waf_evaluator(waf.clone());
    registry.register_native(
        ServiceName::new("wafv2"),
        ServiceMetadata::new(AwsProtocol::Json11, Some("AWSWAF_20190729")),
        waf,
    );
    let cloudtrail = {
        let registry = Arc::downgrade(&registry);
        let state = state.clone();
        match tokio::task::spawn_blocking(move || {
            locallycloud_cloudtrail::CloudTrailService::with_state_and_config(
                registry,
                state,
                startup.cloudtrail,
            )
        })
        .await
        {
            Ok(Ok(service)) => service,
            _ => {
                observability::log_service_error(
                    "cloudtrail",
                    Some("startup"),
                    "startup",
                    "state_initialization_failed",
                    500,
                );
                std::process::exit(4);
            }
        }
    };
    registry.register_native(
        ServiceName::new("cloudtrail"),
        ServiceMetadata::new(AwsProtocol::Json11, Some("CloudTrail_20131101")),
        cloudtrail.clone(),
    );
    registry.set_completion_observer(cloudtrail);
    {
        let registry = registry.clone();
        let state = state.clone();
        initialize_persistent_service("logs", move || {
            locallycloud_cloudwatch_logs::register_with_state_and_config(
                &registry,
                state,
                startup.logs,
            )
        })
        .await;
    }
    let rds_registry = registry.clone();
    let rds_config = startup.rds;
    let rds_data_dir = rds_config.data_dir.clone();
    let rds = match tokio::task::spawn_blocking(move || {
        locallycloud_rds::register(&rds_registry, rds_config, runtime_packs, managed_secrets)
    })
    .await
    {
        Ok(Ok(handler)) => Ok(handler),
        Ok(Err(error)) => Err(("state_initialization_failed", error.to_string())),
        Err(error) => Err(("initializer_task_failed", error.to_string())),
    }
    .unwrap_or_else(|(cause_code, error)| {
        tracing::error!(
            service = "rds",
            operation = "startup",
            cause_code,
            directory = %rds_data_dir.display(),
            %error,
            "RDS startup failed. Check LOCALLYCLOUD_RDS_DATA_DIR"
        );
        std::process::exit(4);
    });
    if let Err(error) = rds.recover_runtime().await {
        tracing::error!(%error,"RDS runtime recovery failed; data retained");
        std::process::exit(4);
    }
    if let Err(error) = rds.recover_managed_passwords().await {
        tracing::warn!(service = "rds", operation = "startup", %error, "RDS managed secret recovery incomplete");
    }
    rds.attach_ec2(ec2.clone()).await;
    let cluster_resolver = {
        let rds = rds.clone();
        move |account: String, region: String, arn: String| {
            let rds = rds.clone();
            async move {
                rds.resolve_cluster(&account, &region, &arn)
                    .await
                    .map(|cluster| locallycloud_rds_data::PgClusterEndpoint {
                        port: cluster.port,
                        database: cluster.database,
                        username: cluster.username,
                        http_endpoint_enabled: cluster.http_endpoint_enabled,
                        status: cluster.status,
                    })
            }
        }
    };
    let rds_data_config = locallycloud_rds_data::RdsDataConfig {
        runtime: startup.rds_data,
        ..Default::default()
    };
    let rds_data_handle = match locallycloud_rds_data::register_with_cluster_resolver(
        &registry,
        rds_data_config,
        Some(Arc::new(cluster_resolver)),
    ) {
        Ok(handle) => handle,
        Err(error) => {
            tracing::error!(error = %error, "failed to register RDS Data");
            std::process::exit(5);
        }
    };
    let domain_tls = domain_tls::DomainTls {
        account: config.account_id.clone(),
        gateway: gateway_waf,
        certificates: acm,
    };
    let server = LocallyCloudServer::new(config, registry)
        .with_finops(ledger.clone())
        .with_tls_state(state.clone())
        .with_amplify(amplify)
        .with_amplify_gen3(amplify_gen3)
        .with_tls_resolver(Arc::new(domain_tls))
        .with_architecture_source(Arc::new(
            locallycloud_architecture::CloudFormationTopology::default(),
        ));

    let restored_lambda = lambda_handler.clone();
    let restored_dynamodb = managed_dynamodb.clone();
    let (respond_to_stop, stop_response) = tokio::sync::oneshot::channel();
    let stop_requested = async move {
        let Some(control) = control else {
            shutdown_signal().await;
            return;
        };
        tokio::select! {
            () = shutdown_signal() => {}
            peer = server_control::wait_for_stop(control) => match peer {
                Ok(peer) => {
                    let _ = respond_to_stop.send(peer);
                }
                Err(error) => {
                    tracing::warn!(cause_code = "shutdown_socket_accept_failed", %error, "Shutdown channel stopped");
                    shutdown_signal().await;
                }
            }
        }
    };
    let ec2_recovery = ec2.start_orphan_recovery();
    rds.resume_instances().await;
    let server_result = server
        .run_on_listener(listener, stop_requested, move || {
            if let Some(engine) = restored_dynamodb {
                engine.resume();
            }
            if let Err(error) = ecs_recovery.resume() {
                tracing::error!(%error, "failed to resume durable ECS services");
                std::process::exit(4);
            }
            if let Some(handler) = restored_lambda {
                handler.resume_event_sources();
            }
        })
        .await;
    ec2.stop_recovery();
    if let Some(recovery) = ec2_recovery {
        if recovery.await.is_err() {
            tracing::warn!(
                service = "ec2",
                cause_code = "orphan_recovery_worker_failed",
                "EC2 guest recovery worker did not finish"
            );
        }
    }
    ecs_runtime.shutdown().await;
    amplify_ssr.shutdown().await;
    amplify_backend.shutdown().await;
    ec2.shutdown().await;
    if let Some(handler) = lambda_handler {
        handler.shutdown().await;
    }
    if let Some(engine) = managed_dynamodb {
        engine.shutdown().await;
    }
    firehose_handle.shutdown().await;
    rds_data_handle.shutdown().await;
    rds.shutdown().await;
    if let Some(dns) = dns {
        dns.shutdown().await;
    }
    if ledger.flush().await.is_err() {
        tracing::error!(
            service = "finops",
            cause_code = "shutdown_flush_failed",
            "Failed to flush usage"
        );
    }
    if let Err(err) = server_result {
        tracing::error!(error = %err, "server terminated with error");
        std::process::exit(1);
    }
    let peer = stop_response.await.ok().and_then(|peer| match peer.into_std() {
        Ok(peer) => Some(peer),
        Err(error) => {
            tracing::warn!(cause_code = "shutdown_socket_release_failed", %error, "Cannot confirm shutdown to the CLI");
            None
        }
    });
    Some(Shutdown {
        lease: state_lock,
        peer,
    })
}

#[cfg(test)]
mod startup_isolation_tests {
    use super::*;
    use locallycloud_core::integration::InternalDispatcher;
    use locallycloud_core::registry::Disposition;

    #[tokio::test]
    async fn failed_sqs_restore_keeps_other_services_available() {
        let directory =
            std::env::temp_dir().join(format!("lc-sqs-startup-{}", uuid::Uuid::new_v4()));
        let path = directory.join("state.sqlite3");
        let state = tokio::task::spawn_blocking(move || {
            let state = Arc::new(locallycloud_state::StateDb::open(path).unwrap());
            state.connection().unwrap().execute_batch(
                "CREATE TABLE sqs_queues (arn TEXT PRIMARY KEY, state TEXT NOT NULL);
                 INSERT INTO sqs_queues VALUES ('arn:aws:sqs:us-east-1:000000000000:orders', 'invalid');",
            ).unwrap();
            state
        })
        .await
        .unwrap();
        let registry = ServiceRegistry::with_known_services();
        let sqs_registry = registry.clone();
        let sqs_state = state.clone();
        initialize_sqs(&registry, move || {
            locallycloud_sqs::register_with_state(&sqs_registry, sqs_state)
        })
        .await;
        let name = ServiceName::new("sqs");
        assert_eq!(registry.disposition(&name), Disposition::Unavailable);
        assert!(registry.native_handler(&name).is_none());

        locallycloud_ssm::register_with_state(&registry, state).unwrap();
        InternalDispatcher::ensure_standalone(&registry);
        let dispatcher = registry.internal_dispatcher().unwrap();
        let method = http::Method::POST;
        let uri = http::Uri::from_static("/");
        for (headers, body, mime, error) in [
            (
                http::HeaderMap::from_iter([
                    (
                        http::HeaderName::from_static("x-amz-target"),
                        http::HeaderValue::from_static("AmazonSQS.ListQueues"),
                    ),
                    (
                        http::HeaderName::from_static("x-amzn-query-mode"),
                        http::HeaderValue::from_static("true"),
                    ),
                ]),
                "{}",
                "application/x-amz-json-1.0",
                "com.amazonaws.sqs#InternalError",
            ),
            (
                http::HeaderMap::from_iter([(
                    http::header::AUTHORIZATION,
                    http::HeaderValue::from_static(
                        "AWS4-HMAC-SHA256 Credential=test/20261224/us-east-1/sqs/aws4_request",
                    ),
                )]),
                "Action=ListQueues",
                "application/xml",
                "<Code>InternalError</Code>",
            ),
        ] {
            let response = dispatcher
                .dispatch(&method, &uri, &headers, body.into(), "sqs-restore")
                .await;
            assert_eq!(response.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(response.headers()[http::header::CONTENT_TYPE], mime);
            if headers.contains_key("x-amzn-query-mode") {
                assert_eq!(
                    response.headers()["x-amzn-query-error"],
                    "InternalError;Receiver"
                );
            }
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            assert!(std::str::from_utf8(&bytes).unwrap().contains(error));
        }

        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/x-amz-json-1.1"),
        );
        headers.insert(
            "x-amz-target",
            http::HeaderValue::from_static("AmazonSSM.DescribeParameters"),
        );
        let response = dispatcher
            .dispatch(&method, &uri, &headers, "{}".into(), "ssm-ok")
            .await;
        assert_eq!(response.status(), http::StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["Parameters"],
            serde_json::json!([])
        );

        drop(registry);
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }
}
