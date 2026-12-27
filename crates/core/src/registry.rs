//! Concurrent service registry.
//!
//! Maps each canonical AWS service name to its disposition and the
//! protocol metadata the router and error mapper need. Every known service defaults to
//! `Proxied`; a service is flipped to `Native` when its handler crate registers, without
//! changing router resolution logic. See Requirements 7 and 8.

use crate::audit::{CompletionObserver, DispatchOutcome};
use crate::handler::NativeHandler;
use crate::integration::alb::{AlbOriginApi, ALB_ORIGIN_API_VERSION};
use crate::integration::authorization::{AuthorizationEvaluator, AUTHORIZATION_EVALUATOR_VERSION};
use crate::integration::dynamodb::{DynamoDbStreamsApi, DYNAMODB_STREAMS_API_VERSION};
use crate::integration::ecr::{EcrImageApi, ECR_IMAGE_API_VERSION};
use crate::integration::kms::{KmsInternalApi, KMS_INTERNAL_API_VERSION};
use crate::integration::lambda::{LambdaInternalApi, LAMBDA_INTERNAL_API_VERSION};
use crate::integration::logs::{InternalLogSink, INTERNAL_LOG_SINK_VERSION};
use crate::integration::metrics::{MetricSink, METRIC_SINK_VERSION};
use crate::integration::s3::{S3DeliveryAuthorizationApi, S3_DELIVERY_AUTHORIZATION_VERSION};
use crate::integration::sharing::{
    OrganizationsApi, ParameterInventory, ResourceSharingApi, SubnetInventory,
    SHARING_INTERNAL_API_VERSION,
};
use crate::integration::InternalDispatcher;
use dashmap::DashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;

/// The canonical AWS service identifier as it appears in the SigV4 credential scope, e.g.
/// `s3`, `dynamodb`, `states`. Always stored lowercase for case-insensitive matching.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ServiceName(String);

impl ServiceName {
    pub fn new(name: impl AsRef<str>) -> Self {
        ServiceName(name.as_ref().to_ascii_lowercase())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// AWS wire protocol of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AwsProtocol {
    RestXml,
    Query,
    Json10,
    Json11,
    RestJson,
}

/// How requests to a service are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Native,
    Proxied,
    Unavailable,
}

/// Protocol metadata the router and error mapper rely on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceMetadata {
    pub protocol: AwsProtocol,
    /// X-Amz-Target prefix for JSON-RPC services (e.g. `DynamoDB_20120810`).
    pub target_prefix: Option<String>,
    /// Known Query-protocol `Action` values used as a fallback resolution source.
    pub known_actions: Vec<String>,
}

impl ServiceMetadata {
    pub fn new(protocol: AwsProtocol, target_prefix: Option<&str>) -> Self {
        ServiceMetadata {
            protocol,
            target_prefix: target_prefix.map(str::to_string),
            known_actions: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct ServiceEntry {
    pub disposition: Disposition,
    pub metadata: ServiceMetadata,
    /// Handler for a native service or its local unavailable response.
    pub handler: Option<Arc<dyn NativeHandler>>,
    /// Optional typed capability published atomically with a concrete Monitoring handler.
    metric_sink: Option<Arc<dyn MetricSink>>,
    /// Optional typed capability published atomically with a concrete CloudWatch Logs handler.
    log_sink: Option<Arc<dyn InternalLogSink>>,
    /// Optional typed capability published atomically with the concrete KMS handler.
    kms_api: Option<Arc<dyn KmsInternalApi>>,
    /// Optional typed capability published atomically with the concrete Lambda handler.
    lambda_api: Option<Arc<dyn LambdaInternalApi>>,
    /// Optional typed capability published atomically with the IAM handler.
    authorization_evaluator: Option<Arc<dyn AuthorizationEvaluator>>,
    dynamodb_streams_api: Option<Arc<dyn DynamoDbStreamsApi>>,
    s3_delivery_api: Option<Arc<dyn S3DeliveryAuthorizationApi>>,
    ecr_image_api: Option<Arc<dyn EcrImageApi>>,
    alb_origin_api: Option<Arc<dyn AlbOriginApi>>,
    organizations_api: Option<Arc<dyn OrganizationsApi>>,
    resource_sharing_api: Option<Arc<dyn ResourceSharingApi>>,
    subnet_inventory: Option<Arc<dyn SubnetInventory>>,
    parameter_inventory: Option<Arc<dyn ParameterInventory>>,
}

#[derive(Default)]
struct NativeCapabilities {
    metric_sink: Option<Arc<dyn MetricSink>>,
    log_sink: Option<Arc<dyn InternalLogSink>>,
    kms_api: Option<Arc<dyn KmsInternalApi>>,
    lambda_api: Option<Arc<dyn LambdaInternalApi>>,
    authorization_evaluator: Option<Arc<dyn AuthorizationEvaluator>>,
    dynamodb_streams_api: Option<Arc<dyn DynamoDbStreamsApi>>,
    s3_delivery_api: Option<Arc<dyn S3DeliveryAuthorizationApi>>,
    ecr_image_api: Option<Arc<dyn EcrImageApi>>,
    alb_origin_api: Option<Arc<dyn AlbOriginApi>>,
    organizations_api: Option<Arc<dyn OrganizationsApi>>,
    resource_sharing_api: Option<Arc<dyn ResourceSharingApi>>,
    subnet_inventory: Option<Arc<dyn SubnetInventory>>,
    parameter_inventory: Option<Arc<dyn ParameterInventory>>,
}

#[derive(Debug, serde::Serialize)]
pub struct ResourcePresence {
    pub regions: Vec<String>,
    pub global: bool,
}

#[derive(Debug, serde::Serialize)]
pub struct ResourceInventory {
    pub regions: Vec<String>,
    pub services: std::collections::BTreeMap<String, ResourcePresence>,
}

/// Concurrent registry. Thread-safe for reads during request processing.
pub struct ServiceRegistry {
    pub usage: std::sync::OnceLock<Arc<dyn crate::metering::UsageObserver>>,
    pub activity: crate::activity::ActivityLog,
    services: DashMap<ServiceName, ServiceEntry>,
    internal_dispatcher: RwLock<Option<Arc<InternalDispatcher>>>,
    completion_sender: RwLock<Option<mpsc::Sender<DispatchOutcome>>>,
    email_sender: RwLock<Option<Arc<dyn crate::integration::email::InternalEmailSender>>>,
}

impl Default for ServiceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        ServiceRegistry {
            usage: std::sync::OnceLock::new(),
            activity: crate::activity::ActivityLog::default(),
            services: DashMap::new(),
            internal_dispatcher: RwLock::new(None),
            completion_sender: RwLock::new(None),
            email_sender: RwLock::new(None),
        }
    }

    /// Snapshot handlers before awaiting; inventory reads never hold registry locks.
    pub async fn resource_inventory(
        &self,
        account: &str,
    ) -> Result<ResourceInventory, &'static str> {
        let handlers: Vec<_> = self
            .services
            .iter()
            .filter_map(|e| {
                e.handler
                    .clone()
                    .map(|handler| (e.key().as_str().to_owned(), handler))
            })
            .collect();
        let mut regions = std::collections::BTreeSet::new();
        let mut services = std::collections::BTreeMap::new();
        for (name, handler) in handlers {
            let scoped = handler
                .resource_regions(account)
                .await?
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>();
            regions.extend(scoped.iter().cloned());
            services.insert(
                name,
                ResourcePresence {
                    regions: scoped.into_iter().collect(),
                    global: handler.has_global_resources(account).await?,
                },
            );
        }
        Ok(ResourceInventory {
            regions: regions.into_iter().collect(),
            services,
        })
    }

    pub async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        Ok(self.resource_inventory(account).await?.regions)
    }

    /// Install a bounded, nonblocking completed-dispatch queue. The observer must not hold
    /// this registry. A failed observer cannot affect the originating response.
    pub fn set_completion_observer(&self, observer: Arc<dyn CompletionObserver>) {
        let (sender, mut receiver) = mpsc::channel(1024);
        tokio::spawn(async move {
            while let Some(outcome) = receiver.recv().await {
                if catch_unwind(AssertUnwindSafe(|| observer.observe(outcome))).is_err() {
                    tracing::warn!("completion observer failed");
                }
            }
        });
        *self
            .completion_sender
            .write()
            .expect("observer lock poisoned") = Some(sender);
    }

    pub fn emit_completion(&self, outcome: DispatchOutcome) {
        if let Some(sender) = self
            .completion_sender
            .read()
            .expect("observer lock poisoned")
            .as_ref()
        {
            if sender.try_send(outcome).is_err() {
                tracing::warn!("completion observer queue dropped an outcome");
            }
        }
    }

    /// A registry seeded with the known AWS services, all `Proxied`. Service crates flip
    /// their own entry to `Native` at startup.
    pub fn with_known_services() -> Arc<Self> {
        let registry = Self::new();
        use AwsProtocol::*;
        let seed: &[(&str, AwsProtocol, Option<&str>)] = &[
            ("ce", Json11, Some("AWSInsightsIndexService")),
            (
                "bcm-pricing-calculator",
                Json10,
                Some("AWSBCMPricingCalculator"),
            ),
            ("s3", RestXml, None),
            ("dynamodb", Json10, Some("DynamoDB_20120810")),
            ("streams.dynamodb", Json10, Some("DynamoDBStreams_20120810")),
            ("lambda", RestJson, None),
            ("sqs", Json10, Some("AmazonSQS")),
            ("sns", Query, None),
            ("ses", RestJson, None),
            ("iam", Query, None),
            ("sts", Query, None),
            ("cloudformation", Query, None),
            ("ec2", Query, None),
            ("organizations", Json11, Some("AWSOrganizationsV20161128")),
            ("ram", RestJson, None),
            ("elasticloadbalancing", Query, None),
            ("rds", Query, None),
            ("ecs", Json11, Some("AmazonEC2ContainerServiceV20141113")),
            ("ecr", Json11, Some("AmazonEC2ContainerRegistry_V20150921")),
            ("kms", Json11, Some("TrentService")),
            ("secretsmanager", Json11, Some("secretsmanager")),
            ("rds-data", RestJson, None),
            ("logs", Json11, Some("Logs_20140328")),
            ("monitoring", Json10, Some("GraniteServiceVersion20100801")),
            ("states", Json10, Some("AWSStepFunctions")),
            ("events", Json11, Some("AWSEvents")),
            ("schemas", RestJson, None),
            ("scheduler", RestJson, None),
            ("pipes", RestJson, None),
            ("apigateway", RestJson, None),
            ("execute-api", RestJson, None),
            ("kinesis", Json11, Some("Kinesis_20131202")),
            ("ssm", Json11, Some("AmazonSSM")),
            ("glue", Json11, Some("AWSGlue")),
            ("athena", Json11, Some("AmazonAthena")),
            ("cloudtrail", Json11, Some("CloudTrail_20131101")),
            ("appconfig", RestJson, None),
            ("config", Json11, Some("StarlingDoveService")),
            ("oam", RestJson, None),
            ("xray", RestJson, None),
            ("route53", RestXml, None),
            ("guardduty", RestJson, None),
            ("wafv2", Json11, Some("AWSWAF_20190729")),
            (
                "cognito-idp",
                Json11,
                Some("AWSCognitoIdentityProviderService"),
            ),
            ("acm", Json11, Some("CertificateManager")),
            ("cloudfront", RestXml, None),
            ("amplify", RestJson, None),
            (crate::integration::amplifygen3::SERVICE, RestJson, None),
        ];
        for (name, protocol, prefix) in seed {
            registry.register_proxied(
                ServiceName::new(name),
                ServiceMetadata::new(*protocol, *prefix),
            );
        }
        Arc::new(registry)
    }

    /// Register (or replace) a service as `Proxied`.
    pub fn register_proxied(&self, name: ServiceName, metadata: ServiceMetadata) {
        self.services.insert(
            name,
            ServiceEntry {
                disposition: Disposition::Proxied,
                metadata,
                handler: None,
                metric_sink: None,
                log_sink: None,
                kms_api: None,
                lambda_api: None,
                authorization_evaluator: None,
                dynamodb_streams_api: None,
                s3_delivery_api: None,
                ecr_image_api: None,
                alb_origin_api: None,
                organizations_api: None,
                resource_sharing_api: None,
                subnet_inventory: None,
                parameter_inventory: None,
            },
        );
    }

    /// Register (or replace) a service as `Native` with its handler. Adding a service this
    /// way requires no change to the router (Req 8.6).
    pub fn register_native(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
    ) {
        self.register_native_entry(name, metadata, handler, NativeCapabilities::default());
    }

    /// Keep a failed service routed locally with its protocol-specific error handler.
    pub fn register_unavailable(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
    ) {
        self.register_local_entry(
            name,
            metadata,
            handler,
            Disposition::Unavailable,
            NativeCapabilities::default(),
        );
    }

    /// Register Monitoring and its typed receiver in one observable transition.
    pub fn register_native_with_metric_sink(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        metric_sink: Arc<dyn MetricSink>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                metric_sink: Some(metric_sink),
                ..Default::default()
            },
        );
    }

    /// Register CloudWatch Logs and its typed producer sink in one observable transition.
    pub fn register_native_with_log_sink(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        log_sink: Arc<dyn InternalLogSink>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                log_sink: Some(log_sink),
                ..Default::default()
            },
        );
    }

    /// Register KMS and its typed cryptographic capability in one observable transition.
    pub fn register_native_with_kms_api(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        kms_api: Arc<dyn KmsInternalApi>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                kms_api: Some(kms_api),
                ..Default::default()
            },
        );
    }

    /// Register Lambda and its typed invocation capability in one observable transition.
    pub fn register_native_with_lambda_api(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        lambda_api: Arc<dyn LambdaInternalApi>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                lambda_api: Some(lambda_api),
                ..Default::default()
            },
        );
    }

    /// Register IAM and its typed authorization evaluator in one observable transition.
    pub fn register_native_with_authorization_evaluator(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        authorization_evaluator: Arc<dyn AuthorizationEvaluator>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                authorization_evaluator: Some(authorization_evaluator),
                ..Default::default()
            },
        );
    }

    fn register_native_entry(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        capabilities: NativeCapabilities,
    ) {
        self.register_local_entry(name, metadata, handler, Disposition::Native, capabilities);
    }

    fn register_local_entry(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        disposition: Disposition,
        capabilities: NativeCapabilities,
    ) {
        let NativeCapabilities {
            metric_sink,
            log_sink,
            kms_api,
            lambda_api,
            authorization_evaluator,
            dynamodb_streams_api,
            s3_delivery_api,
            ecr_image_api,
            alb_origin_api,
            organizations_api,
            resource_sharing_api,
            subnet_inventory,
            parameter_inventory,
        } = capabilities;
        self.services.insert(
            name,
            ServiceEntry {
                disposition,
                metadata,
                handler: Some(handler),
                metric_sink,
                log_sink,
                kms_api,
                lambda_api,
                authorization_evaluator,
                dynamodb_streams_api,
                s3_delivery_api,
                ecr_image_api,
                alb_origin_api,
                organizations_api,
                resource_sharing_api,
                subnet_inventory,
                parameter_inventory,
            },
        );
    }

    /// The native handler for a service, if one is registered.
    pub fn native_handler(&self, name: &ServiceName) -> Option<Arc<dyn NativeHandler>> {
        self.services.get(name).and_then(|entry| {
            (entry.disposition == Disposition::Native)
                .then(|| entry.handler.clone())
                .flatten()
        })
    }

    pub(crate) fn local_handler(&self, name: &ServiceName) -> Option<Arc<dyn NativeHandler>> {
        self.services
            .get(name)
            .and_then(|entry| entry.handler.clone())
    }

    /// Resolve the version-compatible metric sink of a concrete native service.
    pub fn metric_sink(&self, name: &ServiceName) -> Option<Arc<dyn MetricSink>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .metric_sink
                .as_ref()
                .filter(|sink| sink.version() == METRIC_SINK_VERSION)
                .cloned()
        })
    }

    /// Resolve the version-compatible producer log sink of a concrete native service.
    pub fn log_sink(&self, name: &ServiceName) -> Option<Arc<dyn InternalLogSink>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .log_sink
                .as_ref()
                .filter(|sink| sink.version() == INTERNAL_LOG_SINK_VERSION)
                .cloned()
        })
    }

    /// Resolve the version-compatible internal KMS capability.
    pub fn kms_api(&self, name: &ServiceName) -> Option<Arc<dyn KmsInternalApi>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .kms_api
                .as_ref()
                .filter(|api| api.version() == KMS_INTERNAL_API_VERSION)
                .cloned()
        })
    }

    /// Publish the stream handler and its cursor metadata capability atomically.
    pub fn register_native_with_dynamodb_streams_api(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        api: Arc<dyn DynamoDbStreamsApi>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                dynamodb_streams_api: Some(api),
                ..Default::default()
            },
        );
    }

    pub fn register_native_with_s3_delivery_api(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        api: Arc<dyn S3DeliveryAuthorizationApi>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                s3_delivery_api: Some(api),
                ..Default::default()
            },
        );
    }

    pub fn s3_delivery_api(
        &self,
        name: &ServiceName,
    ) -> Option<Arc<dyn S3DeliveryAuthorizationApi>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .s3_delivery_api
                .as_ref()
                .filter(|api| api.version() == S3_DELIVERY_AUTHORIZATION_VERSION)
                .cloned()
        })
    }

    pub fn register_native_with_ecr_image_api(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        api: Arc<dyn EcrImageApi>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                ecr_image_api: Some(api),
                ..Default::default()
            },
        );
    }

    /// Resolve the version-compatible ECR image capability.
    pub fn ecr_image_api(&self, name: &ServiceName) -> Option<Arc<dyn EcrImageApi>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .ecr_image_api
                .as_ref()
                .filter(|api| api.version() == ECR_IMAGE_API_VERSION)
                .cloned()
        })
    }

    pub fn register_native_with_alb_origin_api(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        api: Arc<dyn AlbOriginApi>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                alb_origin_api: Some(api),
                ..Default::default()
            },
        );
    }

    pub fn alb_origin_api(&self, name: &ServiceName) -> Option<Arc<dyn AlbOriginApi>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .alb_origin_api
                .as_ref()
                .filter(|api| api.version() == ALB_ORIGIN_API_VERSION)
                .cloned()
        })
    }

    pub fn register_native_with_organizations_api(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        api: Arc<dyn OrganizationsApi>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                organizations_api: Some(api),
                ..Default::default()
            },
        );
    }

    pub fn organizations_api(&self, name: &ServiceName) -> Option<Arc<dyn OrganizationsApi>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .organizations_api
                .as_ref()
                .filter(|api| api.version() == SHARING_INTERNAL_API_VERSION)
                .cloned()
        })
    }

    pub fn register_native_with_resource_sharing_api(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        api: Arc<dyn ResourceSharingApi>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                resource_sharing_api: Some(api),
                ..Default::default()
            },
        );
    }

    pub fn resource_sharing_api(&self, name: &ServiceName) -> Option<Arc<dyn ResourceSharingApi>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .resource_sharing_api
                .as_ref()
                .filter(|api| api.version() == SHARING_INTERNAL_API_VERSION)
                .cloned()
        })
    }

    pub fn register_native_with_subnet_inventory(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        api: Arc<dyn SubnetInventory>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                subnet_inventory: Some(api),
                ..Default::default()
            },
        );
    }

    pub fn subnet_inventory(&self, name: &ServiceName) -> Option<Arc<dyn SubnetInventory>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .subnet_inventory
                .as_ref()
                .filter(|api| api.version() == SHARING_INTERNAL_API_VERSION)
                .cloned()
        })
    }

    pub fn register_native_with_parameter_inventory(
        &self,
        name: ServiceName,
        metadata: ServiceMetadata,
        handler: Arc<dyn NativeHandler>,
        api: Arc<dyn ParameterInventory>,
    ) {
        self.register_native_entry(
            name,
            metadata,
            handler,
            NativeCapabilities {
                parameter_inventory: Some(api),
                ..Default::default()
            },
        );
    }

    pub fn parameter_inventory(&self, name: &ServiceName) -> Option<Arc<dyn ParameterInventory>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .parameter_inventory
                .as_ref()
                .filter(|api| api.version() == SHARING_INTERNAL_API_VERSION)
                .cloned()
        })
    }

    pub fn dynamodb_streams_api(&self, name: &ServiceName) -> Option<Arc<dyn DynamoDbStreamsApi>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .dynamodb_streams_api
                .as_ref()
                .filter(|api| api.version() == DYNAMODB_STREAMS_API_VERSION)
                .cloned()
        })
    }

    /// Resolve the version-compatible internal Lambda capability.
    pub fn lambda_api(&self, name: &ServiceName) -> Option<Arc<dyn LambdaInternalApi>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .lambda_api
                .as_ref()
                .filter(|api| api.version() == LAMBDA_INTERNAL_API_VERSION)
                .cloned()
        })
    }

    /// Resolve the version-compatible IAM authorization evaluator.
    pub fn authorization_evaluator(
        &self,
        name: &ServiceName,
    ) -> Option<Arc<dyn AuthorizationEvaluator>> {
        self.services.get(name).and_then(|entry| {
            if entry.disposition != Disposition::Native || entry.handler.is_none() {
                return None;
            }
            entry
                .authorization_evaluator
                .as_ref()
                .filter(|evaluator| evaluator.version() == AUTHORIZATION_EVALUATOR_VERSION)
                .cloned()
        })
    }

    /// Install the dispatcher shared by external requests and in-process service calls.
    pub fn set_internal_dispatcher(&self, dispatcher: Arc<InternalDispatcher>) {
        *self
            .internal_dispatcher
            .write()
            .expect("dispatcher lock poisoned") = Some(dispatcher);
    }

    /// Return the shared dispatcher when server wiring has installed it.
    pub fn internal_dispatcher(&self) -> Option<Arc<InternalDispatcher>> {
        self.internal_dispatcher
            .read()
            .expect("dispatcher lock poisoned")
            .clone()
    }

    /// Install the email capability; SES owns it and producers reach it through here.
    pub fn set_email_sender(
        &self,
        sender: Arc<dyn crate::integration::email::InternalEmailSender>,
    ) {
        *self
            .email_sender
            .write()
            .expect("email sender lock poisoned") = Some(sender);
    }

    pub fn email_sender(&self) -> Option<Arc<dyn crate::integration::email::InternalEmailSender>> {
        self.email_sender
            .read()
            .expect("email sender lock poisoned")
            .clone()
    }

    /// Look up a service entry by canonical name.
    pub fn lookup(&self, name: &ServiceName) -> Option<ServiceEntry> {
        self.services.get(name).map(|e| e.clone())
    }

    /// Disposition of a service. Unregistered services default to `Proxied`.
    pub fn disposition(&self, name: &ServiceName) -> Disposition {
        self.services
            .get(name)
            .map(|e| e.disposition)
            .unwrap_or(Disposition::Proxied)
    }

    /// Resolve a service by the longest registered `X-Amz-Target` prefix that the target
    /// value begins with.
    pub fn lookup_by_target_prefix(&self, target: &str) -> Option<ServiceName> {
        let target = target
            .strip_prefix("com.amazonaws.cloudtrail.v20131101.")
            .filter(|target| target.starts_with("CloudTrail_20131101."))
            .unwrap_or(target);
        let mut best: Option<(ServiceName, usize)> = None;
        for entry in self.services.iter() {
            if let Some(prefix) = &entry.value().metadata.target_prefix {
                if target.starts_with(prefix.as_str()) {
                    let len = prefix.len();
                    if best.as_ref().map(|(_, b)| len > *b).unwrap_or(true) {
                        best = Some((entry.key().clone(), len));
                    }
                }
            }
        }
        best.map(|(name, _)| name)
    }

    /// Resolve a service by a Query-protocol `Action` value.
    pub fn lookup_by_action(&self, action: &str) -> Option<ServiceName> {
        for entry in self.services.iter() {
            if entry
                .value()
                .metadata
                .known_actions
                .iter()
                .any(|a| a == action)
            {
                return Some(entry.key().clone());
            }
        }
        None
    }

    /// A name-sorted snapshot of every registered service for status/UI reporting.
    pub fn statuses(&self) -> Vec<ServiceStatus> {
        let mut out: Vec<ServiceStatus> = self
            .services
            .iter()
            .map(|e| ServiceStatus {
                name: e.key().as_str().to_string(),
                protocol: e.value().metadata.protocol,
                disposition: e.value().disposition,
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }
}

/// A read-only snapshot of one service's registration, for status/UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    pub name: String,
    pub protocol: AwsProtocol,
    pub disposition: Disposition,
}

impl AwsProtocol {
    /// Stable label for status/UI reporting.
    pub fn as_str(&self) -> &'static str {
        match self {
            AwsProtocol::RestXml => "REST-XML",
            AwsProtocol::Query => "Query",
            AwsProtocol::Json10 => "JSON 1.0",
            AwsProtocol::Json11 => "JSON 1.1",
            AwsProtocol::RestJson => "REST-JSON",
        }
    }
}

impl Disposition {
    /// Stable label for status/UI reporting.
    pub fn as_str(&self) -> &'static str {
        match self {
            Disposition::Native => "Native",
            Disposition::Proxied => "Proxied",
            Disposition::Unavailable => "Unavailable",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::ServiceRequest;
    use axum::body::Body;
    use axum::response::Response;

    struct TestHandler;

    #[async_trait::async_trait]
    impl NativeHandler for TestHandler {
        async fn handle(&self, _request: ServiceRequest) -> Response {
            Response::new(Body::empty())
        }
    }

    #[tokio::test]
    async fn resource_inventory_is_scoped_sorted_live_and_fails_closed() {
        struct Inventory(std::sync::RwLock<Result<Vec<String>, &'static str>>);
        #[async_trait::async_trait]
        impl NativeHandler for Inventory {
            async fn handle(&self, _: ServiceRequest) -> Response {
                Response::new(Body::empty())
            }
            async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
                if account != "000000000000" {
                    return Ok(Vec::new());
                }
                self.0.read().unwrap().clone()
            }
        }
        let registry = ServiceRegistry::new();
        let inventory = Arc::new(Inventory(std::sync::RwLock::new(Ok(vec![
            "us-west-2".into(),
            "us-east-1".into(),
            "us-west-2".into(),
        ]))));
        registry.register_native(
            ServiceName::new("dynamodb"),
            ServiceMetadata::new(AwsProtocol::Json10, None),
            inventory.clone(),
        );
        registry.register_native(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(TestHandler),
        );
        assert_eq!(
            registry.resource_regions("000000000000").await.unwrap(),
            ["us-east-1", "us-west-2"]
        );
        assert!(registry
            .resource_regions("111111111111")
            .await
            .unwrap()
            .is_empty());
        let presence = registry.resource_inventory("000000000000").await.unwrap();
        assert_eq!(
            presence.services["dynamodb"].regions,
            ["us-east-1", "us-west-2"]
        );
        assert!(!presence.services["dynamodb"].global);
        assert!(presence.services["iam"].regions.is_empty());
        struct Global;
        #[async_trait::async_trait]
        impl NativeHandler for Global {
            async fn handle(&self, _: ServiceRequest) -> Response {
                Response::new(Body::empty())
            }
            async fn has_global_resources(&self, account: &str) -> Result<bool, &'static str> {
                Ok(account == "000000000000")
            }
        }
        registry.register_native(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(Global),
        );
        assert!(
            registry
                .resource_inventory("000000000000")
                .await
                .unwrap()
                .services["iam"]
                .global
        );
        assert!(
            !registry
                .resource_inventory("111111111111")
                .await
                .unwrap()
                .services["iam"]
                .global
        );
        *inventory.0.write().unwrap() = Ok(Vec::new());
        assert!(registry
            .resource_regions("000000000000")
            .await
            .unwrap()
            .is_empty());
        *inventory.0.write().unwrap() = Err("unavailable");
        assert_eq!(
            registry.resource_regions("000000000000").await,
            Err("unavailable")
        );
    }

    #[test]
    fn known_services_default_to_proxied() {
        let reg = ServiceRegistry::with_known_services();
        assert_eq!(
            reg.disposition(&ServiceName::new("s3")),
            Disposition::Proxied
        );
        assert_eq!(
            reg.disposition(&ServiceName::new("states")),
            Disposition::Proxied
        );
    }

    #[test]
    fn unregistered_service_is_proxied() {
        let reg = ServiceRegistry::with_known_services();
        assert_eq!(
            reg.disposition(&ServiceName::new("opensearch")),
            Disposition::Proxied
        );
    }

    #[test]
    fn register_native_installs_handler_with_native_disposition() {
        let reg = ServiceRegistry::with_known_services();
        let handler: Arc<dyn NativeHandler> = Arc::new(TestHandler);
        reg.register_native(
            ServiceName::new("lambda"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            Arc::clone(&handler),
        );
        let entry = reg.lookup(&ServiceName::new("lambda")).unwrap();
        assert_eq!(entry.disposition, Disposition::Native);
        assert!(entry.handler.is_some());
    }

    #[test]
    fn service_name_is_case_insensitive() {
        let reg = ServiceRegistry::with_known_services();
        assert_eq!(
            reg.disposition(&ServiceName::new("DynamoDB")),
            Disposition::Proxied
        );
        assert!(reg.lookup(&ServiceName::new("DYNAMODB")).is_some());
    }

    #[test]
    fn target_prefix_resolves_service() {
        let reg = ServiceRegistry::with_known_services();
        let svc = reg.lookup_by_target_prefix("DynamoDB_20120810.GetItem");
        assert_eq!(svc, Some(ServiceName::new("dynamodb")));
        let sfn = reg.lookup_by_target_prefix("AWSStepFunctions.StartExecution");
        assert_eq!(sfn, Some(ServiceName::new("states")));
        let config =
            reg.lookup_by_target_prefix("StarlingDoveService.DescribeAggregationAuthorizations");
        assert_eq!(config, Some(ServiceName::new("config")));
    }

    #[test]
    fn cloudtrail_current_and_legacy_targets_share_the_registered_service() {
        let registry = ServiceRegistry::with_known_services();
        for target in [
            "CloudTrail_20131101.LookupEvents",
            "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents",
        ] {
            assert_eq!(
                registry.lookup_by_target_prefix(target),
                Some(ServiceName::new("cloudtrail"))
            );
        }
    }

    #[test]
    fn longest_target_prefix_wins() {
        let reg = ServiceRegistry::new();
        reg.register_proxied(
            ServiceName::new("dynamodb"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("DynamoDB_20120810")),
        );
        reg.register_proxied(
            ServiceName::new("streams.dynamodb"),
            ServiceMetadata::new(AwsProtocol::Json10, Some("DynamoDBStreams_20120810")),
        );
        // "DynamoDBStreams_..." starts with neither "DynamoDB_" — distinct prefixes; check the
        // streams target resolves to the streams service and the plain target to dynamodb.
        assert_eq!(
            reg.lookup_by_target_prefix("DynamoDBStreams_20120810.GetRecords"),
            Some(ServiceName::new("streams.dynamodb"))
        );
        assert_eq!(
            reg.lookup_by_target_prefix("DynamoDB_20120810.PutItem"),
            Some(ServiceName::new("dynamodb"))
        );
    }

    #[test]
    fn lookup_by_action_uses_known_actions() {
        let reg = ServiceRegistry::new();
        let mut meta = ServiceMetadata::new(AwsProtocol::Query, None);
        meta.known_actions = vec!["Publish".to_string(), "CreateTopic".to_string()];
        reg.register_proxied(ServiceName::new("sns"), meta);
        assert_eq!(
            reg.lookup_by_action("Publish"),
            Some(ServiceName::new("sns"))
        );
        assert_eq!(reg.lookup_by_action("Unknown"), None);
    }

    #[test]
    fn s3_delivery_capability_is_versioned_and_replaced_with_its_handler() {
        use crate::integration::s3::{
            S3DeliveryAuthorizationError, S3DeliveryAuthorizationRequest,
        };
        struct Api(u16);
        #[async_trait::async_trait]
        impl S3DeliveryAuthorizationApi for Api {
            fn version(&self) -> u16 {
                self.0
            }
            async fn authorize_delivery(
                &self,
                _: S3DeliveryAuthorizationRequest,
            ) -> Result<(), S3DeliveryAuthorizationError> {
                Ok(())
            }
        }
        let registry = ServiceRegistry::new();
        let name = ServiceName::new("s3");
        let metadata = ServiceMetadata::new(AwsProtocol::RestXml, None);
        registry.register_native_with_s3_delivery_api(
            name.clone(),
            metadata.clone(),
            Arc::new(TestHandler),
            Arc::new(Api(1)),
        );
        assert!(registry.s3_delivery_api(&name).is_some());
        registry.register_native_with_s3_delivery_api(
            name.clone(),
            metadata.clone(),
            Arc::new(TestHandler),
            Arc::new(Api(2)),
        );
        assert!(registry.s3_delivery_api(&name).is_none());
        registry.register_native(name.clone(), metadata.clone(), Arc::new(TestHandler));
        assert!(registry.s3_delivery_api(&name).is_none());
        registry.register_proxied(name.clone(), metadata);
        assert!(registry.s3_delivery_api(&name).is_none());
    }

    #[test]
    fn sharing_capabilities_require_current_native_handler_and_version() {
        use crate::integration::sharing::{
            OrganizationMembership, ShareableParameter, ShareableSubnet, SharedResource,
            SharingError,
        };
        struct Api(u16);
        impl OrganizationsApi for Api {
            fn version(&self) -> u16 {
                self.0
            }
            fn organization_for_account(
                &self,
                _: &str,
            ) -> Result<Option<OrganizationMembership>, SharingError> {
                Ok(None)
            }
            fn service_access_enabled(&self, _: &str, _: &str) -> Result<bool, SharingError> {
                Ok(false)
            }
            fn enable_service_access(
                &self,
                _: crate::integration::authorization::AuthorizationRequest,
                _: &str,
            ) -> Result<(), SharingError> {
                Err(SharingError::Denied)
            }
        }
        impl ResourceSharingApi for Api {
            fn version(&self) -> u16 {
                self.0
            }
            fn is_shared(&self, _: &str, _: &str, _: &str) -> Result<bool, SharingError> {
                Ok(false)
            }
            fn shared_resources(
                &self,
                _: &str,
                _: &str,
                _: &str,
            ) -> Result<Vec<SharedResource>, SharingError> {
                Ok(Vec::new())
            }
        }
        impl SubnetInventory for Api {
            fn version(&self) -> u16 {
                self.0
            }
            fn subnet(
                &self,
                _: &str,
                _: &str,
                _: &str,
            ) -> Result<Option<ShareableSubnet>, SharingError> {
                Ok(None)
            }
        }
        impl ParameterInventory for Api {
            fn version(&self) -> u16 {
                self.0
            }
            fn parameter(
                &self,
                _: &str,
                _: &str,
                _: &str,
            ) -> Result<Option<ShareableParameter>, SharingError> {
                Ok(None)
            }
        }
        let registry = ServiceRegistry::new();
        let org = ServiceName::new("organizations");
        let ram = ServiceName::new("ram");
        let ec2 = ServiceName::new("ec2");
        let ssm = ServiceName::new("ssm");
        let metadata = ServiceMetadata::new(AwsProtocol::Json11, None);
        for version in [
            SHARING_INTERNAL_API_VERSION,
            SHARING_INTERNAL_API_VERSION + 1,
        ] {
            registry.register_native_with_organizations_api(
                org.clone(),
                metadata.clone(),
                Arc::new(TestHandler),
                Arc::new(Api(version)),
            );
            registry.register_native_with_resource_sharing_api(
                ram.clone(),
                metadata.clone(),
                Arc::new(TestHandler),
                Arc::new(Api(version)),
            );
            registry.register_native_with_subnet_inventory(
                ec2.clone(),
                metadata.clone(),
                Arc::new(TestHandler),
                Arc::new(Api(version)),
            );
            registry.register_native_with_parameter_inventory(
                ssm.clone(),
                metadata.clone(),
                Arc::new(TestHandler),
                Arc::new(Api(version)),
            );
            let compatible = version == SHARING_INTERNAL_API_VERSION;
            assert_eq!(registry.organizations_api(&org).is_some(), compatible);
            assert_eq!(registry.resource_sharing_api(&ram).is_some(), compatible);
            assert_eq!(registry.subnet_inventory(&ec2).is_some(), compatible);
            assert_eq!(registry.parameter_inventory(&ssm).is_some(), compatible);
        }
        for name in [&org, &ram, &ec2, &ssm] {
            registry.register_native(name.clone(), metadata.clone(), Arc::new(TestHandler));
        }
        assert!(registry.organizations_api(&org).is_none());
        assert!(registry.resource_sharing_api(&ram).is_none());
        assert!(registry.subnet_inventory(&ec2).is_none());
        assert!(registry.parameter_inventory(&ssm).is_none());
        registry.register_native_with_organizations_api(
            org.clone(),
            metadata.clone(),
            Arc::new(TestHandler),
            Arc::new(Api(SHARING_INTERNAL_API_VERSION)),
        );
        registry.register_native_with_resource_sharing_api(
            ram.clone(),
            metadata.clone(),
            Arc::new(TestHandler),
            Arc::new(Api(SHARING_INTERNAL_API_VERSION)),
        );
        registry.register_native_with_subnet_inventory(
            ec2.clone(),
            metadata.clone(),
            Arc::new(TestHandler),
            Arc::new(Api(SHARING_INTERNAL_API_VERSION)),
        );
        registry.register_native_with_parameter_inventory(
            ssm.clone(),
            metadata.clone(),
            Arc::new(TestHandler),
            Arc::new(Api(SHARING_INTERNAL_API_VERSION)),
        );
        for name in [&org, &ram, &ec2, &ssm] {
            registry.register_proxied(name.clone(), metadata.clone());
        }
        assert!(registry.organizations_api(&org).is_none());
        assert!(registry.resource_sharing_api(&ram).is_none());
        assert!(registry.subnet_inventory(&ec2).is_none());
        assert!(registry.parameter_inventory(&ssm).is_none());
    }

    #[test]
    fn stream_cursor_capability_is_versioned_and_replaced_with_its_handler() {
        struct CursorApi(u16);
        #[async_trait::async_trait]
        impl DynamoDbStreamsApi for CursorApi {
            fn version(&self) -> u16 {
                self.0
            }
            async fn sequence_after_iterator(
                &self,
                _: &str,
                _: &str,
                _: &str,
            ) -> Result<String, String> {
                Err("unused test cursor".into())
            }
        }
        let registry = ServiceRegistry::new();
        let name = ServiceName::new("streams.dynamodb");
        let metadata = ServiceMetadata::new(AwsProtocol::Json10, Some("DynamoDBStreams_20120810"));
        registry.register_native_with_dynamodb_streams_api(
            name.clone(),
            metadata.clone(),
            Arc::new(TestHandler),
            Arc::new(CursorApi(1)),
        );
        assert!(registry.dynamodb_streams_api(&name).is_some());
        registry.register_native_with_dynamodb_streams_api(
            name.clone(),
            metadata.clone(),
            Arc::new(TestHandler),
            Arc::new(CursorApi(2)),
        );
        assert!(registry.dynamodb_streams_api(&name).is_none());
        registry.register_native(name.clone(), metadata, Arc::new(TestHandler));
        assert!(registry.dynamodb_streams_api(&name).is_none());
    }
}
