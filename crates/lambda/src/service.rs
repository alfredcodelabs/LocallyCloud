//! Lambda service handler: REST-JSON routing, registered `Native` in the Core registry.

mod authorization;
mod durability;
#[cfg(test)]
mod event_invoke_tests;
mod event_sources;
pub(crate) mod function_state_events;
mod layer_download;
#[cfg(test)]
mod layer_tests;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method};
use serde_json::{json, Value};
use tokio::task::JoinHandle;

use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::correlation::CorrelationContext;
use locallycloud_core::integration::lambda::{
    LambdaCallContext, LambdaFunctionError, LambdaInternalApi, LambdaInternalError,
    LambdaInvokeOutput, LambdaInvokeRequest, SensitivePayload, MAX_TRACE_HEADER_LEN,
};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use locallycloud_ec2::Ec2Handler;

use crate::concurrency::ConcurrencyLimiter;
const EXECUTION_UNAVAILABLE: &str = "Lambda invocation is disabled: no compute executor is available. Install crun or youki, ensure a rootless systemd user session and a writable Lambda work directory, and check startup diagnostics.";
use crate::control_plane::{
    create_alias, create_function_url_config, create_function_with_image, delete_alias,
    delete_function, delete_function_concurrency, delete_function_event_invoke_config,
    delete_function_url_config, delete_layer_version, delete_provisioned_concurrency, get_alias,
    get_function, get_function_code_signing_config, get_function_concurrency,
    get_function_configuration, get_function_event_invoke_config, get_function_url_config,
    get_layer_version, get_provisioned_concurrency, list_aliases, list_functions,
    list_layer_versions, list_layers, list_provisioned_concurrency, list_tags,
    list_versions_by_function, parse_layers, publish_layer_version, publish_version,
    put_function_concurrency, put_function_event_invoke_config, put_provisioned_concurrency,
    tag_resource, untag_resource, update_alias, update_function_code_with_image,
    update_function_configuration, update_function_event_invoke_config, update_function_url_config,
};
use crate::error::LambdaError;
use crate::esm::{
    create_mapping, parse_batching_window, parse_provisioned_poller_config, parse_scaling_config,
    run_workers, update_response_types, validate_batch_configuration, validate_batch_size,
    validate_polling_configuration, BatchSource, DynamoDbBatchSource, EsmStore, KinesisBatchSource,
    SourceType, SqsBatchSource,
};
use crate::executor::{DestinationRouter, Executor};
use crate::model::{function_arn, resolve_function_name, FunctionStore, LayerStore, VpcConfig};
use crate::runtime_api::Outcome;
use locallycloud_core::config::LambdaConcurrencyConfig;

/// The natively-implemented Lambda service.
pub struct LambdaHandler {
    store: Arc<FunctionStore>,
    layers: Arc<LayerStore>,
    esm: Arc<EsmStore>,
    /// Weak access to sibling native services, used to resolve local S3 deployment artifacts
    /// without creating a registry → handler → registry ownership cycle.
    registry: Weak<ServiceRegistry>,
    ec2: Mutex<Option<Arc<Ec2Handler>>>,
    /// Present when the data plane is wired; absent handlers reject invoke with 501.
    executor: Option<Arc<Executor>>,
    concurrency: Arc<ConcurrencyLimiter>,
    concurrency_config: LambdaConcurrencyConfig,
    sqs_esm_max_pollers: u32,
    esm_workers: Arc<Mutex<Option<HashMap<String, EsmWorker>>>>,
    esm_gate: Arc<tokio::sync::Mutex<()>>,
    persistence: Mutex<Option<Arc<crate::persistence::LambdaPersistence>>>,
    metadata_gate: Arc<tokio::sync::Mutex<()>>,
    state_events: Arc<function_state_events::StateEventWorker>,
    layer_download: layer_download::LayerDownloads,
}

struct EsmWorker {
    handle: JoinHandle<()>,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Default for LambdaHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl LambdaHandler {
    pub fn new() -> Self {
        Self::with_parts(Weak::new(), None)
    }

    fn with_parts(registry: Weak<ServiceRegistry>, executor: Option<Arc<Executor>>) -> Self {
        Self::with_config_parts(registry, executor, LambdaConcurrencyConfig::default())
    }

    #[cfg(test)]
    fn with_concurrency_config(config: LambdaConcurrencyConfig) -> Self {
        Self::with_config_parts(Weak::new(), None, config)
    }

    fn with_config_parts(
        registry: Weak<ServiceRegistry>,
        executor: Option<Arc<Executor>>,
        config: LambdaConcurrencyConfig,
    ) -> Self {
        let layers = executor
            .as_ref()
            .map(|executor| executor.layer_store())
            .unwrap_or_else(|| Arc::new(LayerStore::new()));
        let store = Arc::new(FunctionStore::new());
        if let Some(executor) = &executor {
            executor.attach_function_store(&store);
        }
        let concurrency = ConcurrencyLimiter::with_metrics(
            config,
            executor
                .as_ref()
                .map(|executor| executor.metrics_recorder()),
        );
        if let Some(executor) = &executor {
            executor.attach_concurrency(concurrency.clone());
        }
        LambdaHandler {
            store,
            layers,
            esm: Arc::new(EsmStore::new()),
            registry,
            ec2: Mutex::new(None),
            executor,
            concurrency,
            concurrency_config: config,
            sqs_esm_max_pollers: 10,
            esm_workers: Arc::new(Mutex::new(Some(HashMap::new()))),
            esm_gate: Arc::new(tokio::sync::Mutex::new(())),
            persistence: Mutex::new(None),
            metadata_gate: Arc::new(tokio::sync::Mutex::new(())),
            state_events: Arc::new(function_state_events::StateEventWorker::default()),
            layer_download: layer_download::LayerDownloads::default(),
        }
    }

    pub fn attach_state(&self, state: Arc<locallycloud_state::StateDb>) -> Result<(), LambdaError> {
        let persistence = Arc::new(crate::persistence::LambdaPersistence::new(state.clone())?);
        self.initialize_state(state, persistence)
    }

    fn initialize_state(
        &self,
        state: Arc<locallycloud_state::StateDb>,
        persistence: Arc<crate::persistence::LambdaPersistence>,
    ) -> Result<(), LambdaError> {
        persistence.restore(&self.store, &self.layers)?;
        self.esm.attach_state(state)?;
        for (account, region, name, value) in self.store.reserved_concurrency_scopes() {
            let arn = function_arn(&region, &account, &name);
            self.concurrency.validate_reserved(&arn, value).map_err(|error| {
                LambdaError::InvalidParameterValue(format!("Restored Lambda reservations for account {account} in {region} exceed the configured quota: {error} Increase LOCALLYCLOUD_LAMBDA_ACCOUNT_CONCURRENCY or reduce LOCALLYCLOUD_LAMBDA_MIN_UNRESERVED_CONCURRENCY before restarting; persisted resources are unchanged."))
            })?;
            self.concurrency.set_reserved(&arn, value);
        }
        *self.persistence.lock().unwrap() = Some(persistence);
        Ok(())
    }

    /// Resume configured workers only after sibling handlers have been registered.
    pub fn resume_event_sources(&self) {
        self.state_events.kick(
            self.persistence.lock().unwrap().clone(),
            self.registry.clone(),
        );
        let controller = self.esm_controller();
        tokio::spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                controller.write(|controller| {
                    for mapping in controller.esm.list(None, None) {
                        let parts = mapping.function_arn.split(':').collect::<Vec<_>>();
                        if parts.len() >= 7 {
                            controller.reconcile(parts[4], parts[3], &mapping)?;
                        }
                    }
                    Ok::<_, LambdaError>(())
                })
            })
            .await;
            if !matches!(result, Ok(Ok(()))) {
                tracing::warn!(
                    service = "lambda",
                    cause_code = "event_source_restore_failed",
                    "could not resume event source mappings"
                );
            }
        });
    }

    pub fn set_state_events_delivery_timeout(&self, timeout: Duration) {
        self.state_events.set_delivery_timeout(timeout);
    }

    pub fn set_state_events_retry_interval(&self, interval: Duration) {
        self.state_events.set_retry_interval(interval);
    }

    /// Inject the EC2 control plane used to validate Lambda VPC selections.
    pub fn attach_ec2(&self, ec2: Arc<Ec2Handler>) {
        if let Some(executor) = &self.executor {
            executor.attach_ec2(ec2.clone());
        }
        self.store.restore_network_leases(&ec2);
        *self.ec2.lock().unwrap() = Some(ec2);
    }

    pub fn attach_private_connections(
        &self,
        runtime: Arc<dyn crate::executor::PrivateConnectionRuntime>,
    ) {
        if let Some(executor) = &self.executor {
            executor.attach_private_connections(runtime);
        }
    }

    fn validate_vpc_config(
        &self,
        account: &str,
        region: &str,
        input: &Value,
    ) -> Result<Option<Option<VpcConfig>>, LambdaError> {
        let Some(raw) = input.get("VpcConfig") else {
            return Ok(None);
        };
        let object = raw.as_object().ok_or_else(|| {
            LambdaError::InvalidParameterValue("VpcConfig must be an object".into())
        })?;
        let ids = |field: &str, max: usize| -> Result<Vec<String>, LambdaError> {
            let Some(value) = object.get(field) else {
                return Ok(Vec::new());
            };
            let entries = value.as_array().ok_or_else(|| {
                LambdaError::InvalidParameterValue(format!("VpcConfig.{field} must be an array"))
            })?;
            if entries.len() > max {
                return Err(LambdaError::InvalidParameterValue(format!(
                    "VpcConfig.{field} exceeds the limit of {max}"
                )));
            }
            let mut unique = HashSet::new();
            let mut output = Vec::with_capacity(entries.len());
            for entry in entries {
                let id = entry.as_str().filter(|id| !id.is_empty()).ok_or_else(|| {
                    LambdaError::InvalidParameterValue(format!(
                        "VpcConfig.{field} must contain nonempty resource IDs"
                    ))
                })?;
                if !unique.insert(id) {
                    return Err(LambdaError::InvalidParameterValue(format!(
                        "VpcConfig.{field} contains duplicate ID {id}"
                    )));
                }
                output.push(id.to_string());
            }
            Ok(output)
        };
        let subnet_ids = ids("SubnetIds", 16)?;
        let security_group_ids = ids("SecurityGroupIds", 5)?;
        let ipv6 = match object.get("Ipv6AllowedForDualStack") {
            None => false,
            Some(value) => value.as_bool().ok_or_else(|| {
                LambdaError::InvalidParameterValue(
                    "VpcConfig.Ipv6AllowedForDualStack must be a boolean".into(),
                )
            })?,
        };
        if ipv6 {
            return Err(LambdaError::InvalidParameterValue(
                "IPv6 VPC networking is not supported by the IPv4-only EC2 network".into(),
            ));
        }
        if subnet_ids.is_empty() && security_group_ids.is_empty() {
            return Ok(Some(None));
        }
        if subnet_ids.is_empty() || security_group_ids.is_empty() {
            return Err(LambdaError::InvalidParameterValue(
                "VpcConfig requires both SubnetIds and SecurityGroupIds".into(),
            ));
        }
        let ec2 = self.ec2.lock().unwrap().clone().ok_or_else(|| {
            LambdaError::InvalidParameterValue("EC2 VPC service is unavailable".into())
        })?;
        let lease = ec2
            .network_selection_lease(account, region, &subnet_ids, &security_group_ids)
            .ok_or_else(|| {
                LambdaError::InvalidParameterValue(
                    "VPC subnets must be accessible and security groups must belong to this account in one VPC and region"
                        .into(),
                )
            })?;
        Ok(Some(Some(VpcConfig {
            subnet_ids,
            security_group_ids,
            vpc_id: lease.vpc_id.clone(),
            ipv6_allowed_for_dual_stack: false,
            lease: Some(lease),
        })))
    }

    /// Build a handler with the data plane wired to `executor`.
    #[cfg(test)]
    pub(crate) fn with_executor(executor: Arc<Executor>) -> Self {
        Self::with_parts(Weak::new(), Some(executor))
    }

    fn validate_layer_references(
        &self,
        req: &ServiceRequest,
        input: &Value,
    ) -> Result<(), LambdaError> {
        for arn in parse_layers(input)? {
            let reference = crate::layer_policy::LayerReference::parse(&arn, &req.region)?;
            authorization::check_layer_access(self, req, &reference)?;
        }
        Ok(())
    }

    async fn materialize_s3_zip(
        &self,
        req: &ServiceRequest,
        input: &Value,
        container_field: Option<&str>,
    ) -> Result<Value, LambdaError> {
        let source = match container_field {
            Some(field) => input.get(field).ok_or_else(|| {
                LambdaError::InvalidParameterValue(format!("{field} is required"))
            })?,
            None => input,
        };
        if source.get("S3Bucket").is_none() {
            return Ok(input.clone());
        }
        if source.get("ZipFile").is_some() || source.get("ImageUri").is_some() {
            return Err(LambdaError::InvalidParameterValue(
                "exactly one deployment package source is allowed".into(),
            ));
        }
        let bucket = require_nonempty_string(source, "S3Bucket")?;
        let key = require_nonempty_string(source, "S3Key")?;
        let version = optional_nonempty_string(source, "S3ObjectVersion")?;
        let zip = self.fetch_s3_object(req, bucket, key, version).await?;
        crate::code_store::validate_zip(&zip)?;

        let mut resolved = input.clone();
        let destination = match container_field {
            Some(field) => resolved.get_mut(field).and_then(Value::as_object_mut),
            None => resolved.as_object_mut(),
        }
        .ok_or_else(|| {
            LambdaError::InvalidParameterValue("deployment package must be an object".into())
        })?;
        destination.remove("S3Bucket");
        destination.remove("S3Key");
        destination.remove("S3ObjectVersion");
        destination.insert(
            "ZipFile".into(),
            Value::String(base64::engine::general_purpose::STANDARD.encode(zip)),
        );
        Ok(resolved)
    }

    /// Resolve `ImageUri` in the local ECR for an Image package request, authorized as the
    /// caller. `container_field` is `Code` for CreateFunction and absent for UpdateFunctionCode.
    async fn resolve_function_image(
        &self,
        req: &ServiceRequest,
        input: &Value,
        container_field: Option<&str>,
    ) -> Result<Option<crate::image::FunctionImage>, LambdaError> {
        use crate::image::{ecr_error, FunctionImage, ImageConfig, ImageUri};
        use locallycloud_core::integration::ecr::EcrImagePullRequest;
        let creating = container_field.is_some();
        if creating && input.get("PackageType").and_then(Value::as_str) != Some("Image") {
            return Ok(None);
        }
        let source = match container_field {
            Some(field) => input.get(field).unwrap_or(&Value::Null),
            None => input,
        };
        let Some(uri) = source.get("ImageUri") else {
            return Ok(None);
        };
        if source.get("ZipFile").is_some() || source.get("S3Bucket").is_some() {
            return Err(LambdaError::InvalidParameterValue(
                "exactly one deployment package source is allowed".into(),
            ));
        }
        let uri = uri.as_str().filter(|uri| !uri.is_empty()).ok_or_else(|| {
            LambdaError::InvalidParameterValue("ImageUri must be a non-empty string".into())
        })?;
        let config = match creating {
            true => ImageConfig::from_input(input)?.unwrap_or_default(),
            false => ImageConfig::default(),
        };
        let parsed = ImageUri::parse(uri)?;
        parsed.check_scope(uri, &req.account_id, &req.region)?;
        let api = self
            .registry
            .upgrade()
            .and_then(|registry| registry.ecr_image_api(&ServiceName::new("ecr")))
            .ok_or_else(|| {
                LambdaError::InvalidParameterValue("local ECR service is unavailable".into())
            })?;
        let caller = ServiceRequest {
            body: Bytes::new(),
            ..req.clone()
        };
        let image = api
            .resolve_image(EcrImagePullRequest {
                caller,
                repository: parsed.repository().to_owned(),
                reference: parsed.reference().clone(),
            })
            .await
            .map_err(|error| ecr_error(uri, error))?;
        FunctionImage::from_ecr(uri, &parsed, image, config).map(Some)
    }

    async fn fetch_s3_object(
        &self,
        req: &ServiceRequest,
        bucket: &str,
        key: &str,
        version: Option<&str>,
    ) -> Result<Vec<u8>, LambdaError> {
        let registry = self.registry.upgrade().ok_or_else(|| {
            LambdaError::InvalidParameterValue("local S3 service is unavailable".into())
        })?;
        if registry.native_handler(&ServiceName::new("s3")).is_none() {
            return Err(LambdaError::InvalidParameterValue(
                "local S3 service is unavailable".into(),
            ));
        }
        let dispatcher = registry.internal_dispatcher().ok_or_else(|| {
            LambdaError::InternalError("S3 deployment package dispatcher is unavailable".into())
        })?;
        let mut path = format!("/{}/{}", encode_path(bucket, false), encode_path(key, true));
        if let Some(version) = version {
            path.push_str("?versionId=");
            path.push_str(&encode_path(version, false));
        }
        let mut headers = http::HeaderMap::new();
        headers.insert("host", http::HeaderValue::from_static("s3.localhost"));
        let attested = [
            "x-locallycloud-verified-internal-scope",
            "x-locallycloud-verified-external-sigv4",
        ]
        .iter()
        .any(|header| req.headers.get(*header).is_some_and(|value| value == "1"));
        let access_key = if attested {
            req.headers
                .get(http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(
                    locallycloud_core::integration::RequestIdentity::access_key_from_authorization,
                )
        } else {
            None
        };
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "AWS4-HMAC-SHA256 Credential={}/19700101/{}/s3/aws4_request",
                access_key.as_deref().unwrap_or("locallycloud"),
                req.region
            ))
            .map_err(|_| {
                LambdaError::InvalidParameterValue("invalid deployment package identity".into())
            })?,
        );
        if let Some(identity) = locallycloud_core::integration::identity::trusted_role(req) {
            locallycloud_core::integration::identity::IdentityPropagator::attach(
                &mut headers,
                &identity,
            );
        }
        let uri = path.parse().map_err(|_| {
            LambdaError::InvalidParameterValue("invalid S3 deployment package path".into())
        })?;
        let response = dispatcher
            .dispatch_scoped(
                &Method::GET,
                &uri,
                &headers,
                Bytes::new(),
                &req.request_id,
                &req.account_id,
                &req.region,
            )
            .await;
        let status = response.status();
        let body = axum::body::to_bytes(
            response.into_body(),
            crate::code_store::MAX_UNZIPPED_SIZE as usize,
        )
        .await
        .map_err(|_| LambdaError::InternalError("could not read S3 object response".into()))?;
        if !status.is_success() {
            return Err(LambdaError::InvalidParameterValue(format!(
                "could not fetch s3://{bucket}/{key} ({status})"
            )));
        }
        Ok(body.to_vec())
    }

    async fn validate_sqs_event_source(
        &self,
        req: &ServiceRequest,
        source_arn: &str,
        function_arn: &str,
    ) -> Result<(), LambdaError> {
        SqsBatchSource::new(
            self.registry.clone(),
            self.store.clone(),
            function_arn,
            source_arn,
            &req.account_id,
            &req.region,
        )
        .map_err(LambdaError::InvalidParameterValue)?
        .validate()
        .await
        .map_err(LambdaError::InvalidParameterValue)
    }

    async fn route(&self, req: &ServiceRequest) -> Result<(u16, Option<Value>), LambdaError> {
        let path = req.uri.path().trim_matches('/').to_string();
        let segments: Vec<&str> = if path.is_empty() {
            Vec::new()
        } else {
            path.split('/').collect()
        };
        let (region, account) = (req.region.as_str(), req.account_id.as_str());
        let policy_qualifier = match (segments.as_slice(), &req.method) {
            (["2015-03-31", "functions", _, "policy"], &Method::POST | &Method::GET)
            | (["2015-03-31", "functions", _, "policy", _], &Method::DELETE) => {
                let mut qualifier: Option<String> = None;
                for pair in req
                    .uri
                    .query()
                    .into_iter()
                    .flat_map(|query| query.split('&'))
                {
                    let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                    match percent_decode_query(key).as_str() {
                        "Qualifier" => {
                            let value = percent_decode_query(value);
                            if qualifier.as_ref().is_some_and(|prior| prior != &value) {
                                return Err(LambdaError::InvalidParameterValue(
                                    "Conflicting policy qualifiers".into(),
                                ));
                            }
                            qualifier = Some(value);
                        }
                        "RevisionId" if req.method == Method::DELETE => {
                            return Err(LambdaError::NotImplemented(
                                "Lambda policy revision preconditions are not supported".into(),
                            ));
                        }
                        _ => {}
                    }
                }
                qualifier
            }
            (["2015-03-31", "functions", name], &Method::DELETE) => {
                let qualified_query = req
                    .uri
                    .query()
                    .into_iter()
                    .flat_map(|query| query.split('&'))
                    .any(|pair| {
                        percent_decode_query(pair.split_once('=').map_or(pair, |(key, _)| key))
                            == "Qualifier"
                    });
                if qualified_query
                    || crate::model::function_qualifier(&percent_decode_path(name)).is_some()
                {
                    return Err(LambdaError::NotImplemented(
                        "Deleting a qualified Lambda function is not supported".into(),
                    ));
                }
                None
            }
            _ => None,
        };

        match segments.as_slice() {
            ["2016-08-19", "account-settings"] if req.method == Method::GET => {
                let (count, code_size) = self.store.account_usage(account, region);
                Ok((
                    200,
                    Some(json!({
                        "AccountLimit": {
                            "ConcurrentExecutions": self.concurrency_config.account_limit(),
                            "UnreservedConcurrentExecutions": self.concurrency.unreserved_concurrency(account, region)?,
                        },
                        "AccountUsage": { "FunctionCount": count, "TotalCodeSize": code_size.saturating_add(self.layers.code_size(account, region)) },
                    })),
                ))
            }
            ["2015-03-31", "functions"] => match req.method {
                Method::POST => {
                    let input = parse_json(&req.body)?;
                    let input = self.materialize_s3_zip(req, &input, Some("Code")).await?;
                    self.validate_layer_references(req, &input)?;
                    let vpc = self.validate_vpc_config(account, region, &input)?;
                    let image = self
                        .resolve_function_image(req, &input, Some("Code"))
                        .await?;
                    let result = create_function_with_image(
                        &self.store,
                        region,
                        account,
                        &input,
                        vpc,
                        image,
                    )?;
                    if let Some(arn) = result
                        .1
                        .as_ref()
                        .and_then(|value| value.get("FunctionArn"))
                        .and_then(Value::as_str)
                    {
                        for mapping in self.esm.list(Some(arn), None) {
                            self.reconcile_esm(account, region, &mapping).await?;
                        }
                    }
                    Ok(result)
                }
                Method::GET => list_functions(
                    &self.store,
                    region,
                    account,
                    query_value(req.uri.query().unwrap_or(""), "Marker").as_deref(),
                    query_value(req.uri.query().unwrap_or(""), "MaxItems").as_deref(),
                ),
                _ => Err(unsupported()),
            },
            ["2015-03-31", "functions", name] => match req.method {
                Method::GET => get_function(&self.store, region, account, name),
                Method::DELETE => {
                    if let Some(exec) = &self.executor {
                        exec.delete_function_resources(&self.store, region, account, name)
                            .await
                    } else {
                        delete_function(&self.store, region, account, name)
                    }
                }
                _ => Err(unsupported()),
            },
            ["2015-03-31", "functions", name, "policy"] => match req.method {
                Method::POST => {
                    let input = parse_json(&req.body)?;
                    crate::control_plane::add_permission_qualified(
                        &self.store,
                        region,
                        account,
                        &percent_decode_path(name),
                        policy_qualifier.as_deref(),
                        &input,
                    )
                }
                Method::GET => crate::control_plane::get_policy_qualified(
                    &self.store,
                    region,
                    account,
                    &percent_decode_path(name),
                    policy_qualifier.as_deref(),
                ),
                _ => Err(unsupported()),
            },
            ["2015-03-31", "functions", name, "policy", statement_id] => match req.method {
                Method::DELETE => crate::control_plane::remove_permission_qualified(
                    &self.store,
                    region,
                    account,
                    &percent_decode_path(name),
                    &percent_decode_path(statement_id),
                    policy_qualifier.as_deref(),
                ),
                _ => Err(unsupported()),
            },
            ["2015-03-31", "functions", name, "configuration"] => match req.method {
                Method::GET => get_function_configuration(&self.store, region, account, name),
                Method::PUT => {
                    let input = parse_json(&req.body)?;
                    self.validate_layer_references(req, &input)?;
                    let vpc = self.validate_vpc_config(account, region, &input)?;
                    let result = update_function_configuration(
                        &self.store,
                        region,
                        account,
                        name,
                        &input,
                        vpc,
                    )?;
                    self.invalidate_warm(region, account, name).await;
                    Ok(result)
                }
                _ => Err(unsupported()),
            },
            ["2015-03-31", "functions", name, "code"] => match req.method {
                Method::PUT => {
                    let input = parse_json(&req.body)?;
                    let input = self.materialize_s3_zip(req, &input, None).await?;
                    let image = self.resolve_function_image(req, &input, None).await?;
                    let result = update_function_code_with_image(
                        &self.store,
                        region,
                        account,
                        name,
                        &input,
                        image,
                    )?;
                    if !crate::control_plane::dry_run(&input)? {
                        self.invalidate_warm(region, account, name).await;
                    }
                    Ok(result)
                }
                _ => Err(unsupported()),
            },
            ["2015-03-31", "functions", name, "versions"] => match req.method {
                Method::POST => publish_version(&self.store, region, account, name),
                Method::GET => list_versions_by_function(&self.store, region, account, name),
                _ => Err(unsupported()),
            },
            ["2015-03-31", "functions", name, "aliases"] => match req.method {
                Method::POST => {
                    let input = parse_json(&req.body)?;
                    create_alias(&self.store, region, account, name, &input)
                }
                Method::GET => list_aliases(&self.store, region, account, name),
                _ => Err(unsupported()),
            },
            ["2015-03-31", "functions", name, "aliases", alias] => match req.method {
                Method::GET => get_alias(&self.store, region, account, name, alias),
                Method::PUT => {
                    let input = parse_json(&req.body)?;
                    update_alias(&self.store, region, account, name, alias, &input)
                }
                Method::DELETE => delete_alias(&self.store, region, account, name, alias),
                _ => Err(unsupported()),
            },
            ["2020-06-30", "functions", name, "code-signing-config"] => match req.method {
                Method::GET => get_function_code_signing_config(&self.store, region, account, name),
                _ => Err(unsupported()),
            },
            ["2019-09-30", "functions", name, "concurrency"] if req.method == Method::GET => {
                get_function_concurrency(&self.store, region, account, &percent_decode_path(name))
            }
            ["2017-10-31", "functions", name, "concurrency"] => match req.method {
                Method::PUT => {
                    let input = parse_json(&req.body)?;
                    put_function_concurrency(
                        &self.store,
                        &self.concurrency,
                        region,
                        account,
                        name,
                        &input,
                    )
                }
                Method::DELETE => delete_function_concurrency(&self.store, region, account, name),
                _ => Err(unsupported()),
            },
            ["2021-10-31", "functions", name, "url"] => match req.method {
                Method::POST => {
                    let input = parse_json(&req.body)?;
                    create_function_url_config(&self.store, region, account, name, &input)
                }
                Method::GET => get_function_url_config(&self.store, region, account, name),
                Method::PUT => {
                    let input = parse_json(&req.body)?;
                    update_function_url_config(&self.store, region, account, name, &input)
                }
                Method::DELETE => delete_function_url_config(&self.store, region, account, name),
                _ => Err(unsupported()),
            },
            ["2019-09-25", "functions", name, "event-invoke-config"] => {
                let target = crate::event_invoke::reference(
                    &percent_decode_path(name),
                    query_value(req.uri.query().unwrap_or(""), "Qualifier").as_deref(),
                )?;
                match req.method {
                    Method::PUT => put_function_event_invoke_config(
                        &self.store,
                        region,
                        account,
                        &target,
                        &parse_json(&req.body)?,
                    ),
                    Method::POST => update_function_event_invoke_config(
                        &self.store,
                        region,
                        account,
                        &target,
                        &parse_json(&req.body)?,
                    ),
                    Method::GET => {
                        get_function_event_invoke_config(&self.store, region, account, &target)
                    }
                    Method::DELETE => {
                        delete_function_event_invoke_config(&self.store, region, account, &target)
                    }
                    _ => Err(unsupported()),
                }
            }
            ["2019-09-25", "functions", name, "event-invoke-config", "list"] => match req.method {
                Method::GET => crate::event_invoke::list(
                    &self.store,
                    region,
                    account,
                    &percent_decode_path(name),
                    query_value(req.uri.query().unwrap_or(""), "Marker").as_deref(),
                    query_value(req.uri.query().unwrap_or(""), "MaxItems").as_deref(),
                ),
                _ => Err(unsupported()),
            },
            ["2018-10-31", "layers"] => match req.method {
                Method::GET
                    if query_value(req.uri.query().unwrap_or(""), "find").as_deref()
                        == Some("LayerVersion") =>
                {
                    let reference = layer_version_by_arn(req)?;
                    authorization::check_layer_access(self, req, &reference)?;
                    get_layer_version(
                        &self.layers,
                        region,
                        &reference.owner,
                        &reference.name,
                        &reference.version.to_string(),
                    )
                }
                Method::GET => list_layers(&self.layers, region, account),
                _ => Err(unsupported()),
            },
            ["2018-10-31", "layers", name, "versions"] => match req.method {
                Method::POST => {
                    let reference =
                        crate::layer_policy::LayerReference::from_path(name, "1", region, account)?;
                    reference.require_owner(account)?;
                    let input = parse_json(&req.body)?;
                    let input = self
                        .materialize_s3_zip(req, &input, Some("Content"))
                        .await?;
                    publish_layer_version(&self.layers, region, account, &reference.name, &input)
                }
                Method::GET => {
                    let reference =
                        crate::layer_policy::LayerReference::from_path(name, "1", region, account)?;
                    reference.require_owner(account)?;
                    list_layer_versions(&self.layers, region, account, &reference.name)
                }
                _ => Err(unsupported()),
            },
            ["2018-10-31", "layers", name, "versions", version] => {
                let reference =
                    crate::layer_policy::LayerReference::from_path(name, version, region, account)?;
                match req.method {
                    Method::GET => {
                        authorization::check_layer_access(self, req, &reference)?;
                        get_layer_version(
                            &self.layers,
                            region,
                            &reference.owner,
                            &reference.name,
                            version,
                        )
                    }
                    Method::DELETE => {
                        reference.require_owner(account)?;
                        delete_layer_version(
                            &self.layers,
                            region,
                            account,
                            &reference.name,
                            version,
                        )
                    }
                    _ => Err(unsupported()),
                }
            }
            ["2018-10-31", "layers", name, "versions", version, "policy"] => {
                let reference =
                    crate::layer_policy::LayerReference::from_path(name, version, region, account)?;
                reference.require_owner(account)?;
                match req.method {
                    Method::POST => Ok((
                        201,
                        Some(self.layers.add_layer_permission(
                            &reference,
                            region,
                            &parse_json(&req.body)?,
                            query_value(req.uri.query().unwrap_or(""), "RevisionId").as_deref(),
                        )?),
                    )),
                    Method::GET => {
                        Ok((200, Some(self.layers.get_layer_policy(&reference, region)?)))
                    }
                    _ => Err(unsupported()),
                }
            }
            ["2018-10-31", "layers", name, "versions", version, "policy", id] => {
                let reference =
                    crate::layer_policy::LayerReference::from_path(name, version, region, account)?;
                reference.require_owner(account)?;
                match req.method {
                    Method::DELETE => {
                        self.layers.remove_layer_permission(
                            &reference,
                            region,
                            &percent_decode_path(id),
                            query_value(req.uri.query().unwrap_or(""), "RevisionId").as_deref(),
                        )?;
                        Ok((204, None))
                    }
                    _ => Err(unsupported()),
                }
            }
            ["2019-09-30", "functions", name, "provisioned-concurrency"] => {
                let query = req.uri.query().unwrap_or("");
                match req.method {
                    Method::PUT => {
                        let qualifier = query_value(query, "Qualifier").unwrap_or_default();
                        let input = parse_json(&req.body)?;
                        put_provisioned_concurrency(
                            &self.store,
                            region,
                            account,
                            name,
                            &qualifier,
                            &input,
                        )
                    }
                    Method::GET => {
                        if query_value(query, "List").is_some() {
                            list_provisioned_concurrency(&self.store, region, account, name)
                        } else {
                            let qualifier = query_value(query, "Qualifier").unwrap_or_default();
                            get_provisioned_concurrency(
                                &self.store,
                                region,
                                account,
                                name,
                                &qualifier,
                            )
                        }
                    }
                    Method::DELETE => {
                        let qualifier = query_value(query, "Qualifier").unwrap_or_default();
                        delete_provisioned_concurrency(
                            &self.store,
                            region,
                            account,
                            name,
                            &qualifier,
                        )
                    }
                    _ => Err(unsupported()),
                }
            }
            ["2015-03-31", "event-source-mappings"] => match req.method {
                Method::POST => {
                    let input = parse_json(&req.body)?;
                    let fn_ref = input
                        .get("FunctionName")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            LambdaError::InvalidParameterValue("FunctionName is required".into())
                        })?;
                    crate::model::validate_function_scope(fn_ref, region, account)?;
                    let name = resolve_function_name(fn_ref, region)?;
                    let function = self.store.get(account, region, &name).ok_or_else(|| {
                        LambdaError::ResourceNotFound(format!("Function not found: {name}"))
                    })?;
                    let arn = function.function_arn;
                    let esm = create_mapping(region, &arn, &input)?;
                    if SourceType::from_arn(&esm.event_source_arn) == Some(SourceType::Sqs) {
                        self.validate_sqs_event_source(
                            req,
                            &esm.event_source_arn,
                            &esm.function_arn,
                        )
                        .await?;
                    }
                    if SourceType::from_arn(&esm.event_source_arn) == Some(SourceType::Kinesis) {
                        KinesisBatchSource::new(
                            self.registry.clone(),
                            self.esm.clone(),
                            self.store.clone(),
                            esm.clone(),
                            account,
                            region,
                        )
                        .map_err(LambdaError::InvalidParameterValue)?
                        .validate()
                        .await
                        .map_err(LambdaError::InvalidParameterValue)?;
                    }
                    let frontiers = if SourceType::from_arn(&esm.event_source_arn)
                        == Some(SourceType::DynamoDbStreams)
                    {
                        DynamoDbBatchSource::new(
                            self.registry.clone(),
                            self.esm.clone(),
                            self.store.clone(),
                            esm.clone(),
                            account,
                            region,
                        )
                        .map_err(LambdaError::InvalidParameterValue)?
                        .validate()
                        .await
                        .map_err(LambdaError::InvalidParameterValue)?
                    } else {
                        Vec::new()
                    };
                    let account = account.to_owned();
                    let region = region.to_owned();
                    let mapping = self
                        .write_esm(move |controller| {
                            controller
                                .esm
                                .insert_with_stream_frontiers(esm.clone(), frontiers)?;
                            controller.reconcile(&account, &region, &esm)?;
                            Ok(controller.esm.get(&esm.uuid).unwrap_or(esm))
                        })
                        .await?;
                    Ok((202, Some(mapping.to_json())))
                }
                Method::GET => {
                    let query = req.uri.query().unwrap_or("");
                    let function_filter = query_value(query, "FunctionName")
                        .and_then(|n| resolve_function_name(&n, region).ok())
                        .map(|n| function_arn(region, account, &n));
                    let source_filter = query_value(query, "EventSourceArn");
                    let list: Vec<Value> = self
                        .esm
                        .list(function_filter.as_deref(), source_filter.as_deref())
                        .iter()
                        .filter(|mapping| {
                            mapping.function_arn.starts_with(&format!(
                                "arn:aws:lambda:{region}:{account}:function:"
                            ))
                        })
                        .map(|e| e.to_json())
                        .collect();
                    Ok((
                        200,
                        Some(serde_json::json!({ "EventSourceMappings": list })),
                    ))
                }
                _ => Err(unsupported()),
            },
            ["2015-03-31", "event-source-mappings", uuid] => {
                let expected = format!("arn:aws:lambda:{region}:{account}:function:");
                if !self
                    .esm
                    .get(uuid)
                    .is_some_and(|mapping| mapping.function_arn.starts_with(&expected))
                {
                    return Err(LambdaError::ResourceNotFound(format!(
                        "event source mapping not found: {uuid}"
                    )));
                }
                match req.method {
                    Method::GET => self
                        .esm
                        .get(uuid)
                        .map(|e| (200, Some(e.to_json())))
                        .ok_or_else(|| {
                            LambdaError::ResourceNotFound(format!(
                                "event source mapping not found: {uuid}"
                            ))
                        }),
                    Method::PUT => {
                        let input = parse_json(&req.body)?;
                        let uuid = uuid.to_string();
                        let account = account.to_owned();
                        let region = region.to_owned();
                        let updated = self
                            .write_esm(move |controller| {
                                let existing = controller.esm.get(&uuid).ok_or_else(|| {
                                    LambdaError::ResourceNotFound(format!(
                                        "event source mapping not found: {uuid}"
                                    ))
                                })?;
                                let batch_size = input
                                    .get("BatchSize")
                                    .map(|value| {
                                        let size = value.as_u64().ok_or_else(|| {
                                            LambdaError::InvalidParameterValue(
                                                "BatchSize must be an integer".into(),
                                            )
                                        })?;
                                        validate_batch_size(
                                            SourceType::from_arn(&existing.event_source_arn)
                                                .expect("stored event source type"),
                                            size,
                                        )
                                    })
                                    .transpose()?;
                                let source_type = SourceType::from_arn(&existing.event_source_arn)
                                    .expect("stored event source type");
                                let window = parse_batching_window(
                                    &input,
                                    existing.maximum_batching_window_in_seconds,
                                )?;
                                let provisioned_update =
                                    parse_provisioned_poller_config(&input, source_type)?;
                                let provisioned = provisioned_update
                                    .unwrap_or(existing.provisioned_poller_config);
                                let maximum_concurrency =
                                    parse_scaling_config(&input, source_type)?;
                                let effective_maximum =
                                    maximum_concurrency.unwrap_or(existing.maximum_concurrency);
                                validate_polling_configuration(effective_maximum, provisioned)?;
                                validate_batch_configuration(
                                    source_type,
                                    &existing.event_source_arn,
                                    batch_size.unwrap_or(existing.batch_size),
                                    window,
                                    provisioned.is_some(),
                                )?;
                                let function_response_types = update_response_types(&input)?;
                                let enabled = input
                                    .get("Enabled")
                                    .map(|value| {
                                        value.as_bool().ok_or_else(|| {
                                            LambdaError::InvalidParameterValue(
                                                "Enabled must be a boolean".into(),
                                            )
                                        })
                                    })
                                    .transpose()?;
                                let updated = controller
                                    .esm
                                    .update(&uuid, |e| {
                                        if let Some(batch_size) = batch_size {
                                            e.batch_size = batch_size;
                                        }
                                        e.maximum_batching_window_in_seconds = window;
                                        if let Some(maximum) = maximum_concurrency {
                                            e.maximum_concurrency = maximum;
                                        }
                                        if let Some(provisioned) = provisioned_update {
                                            e.provisioned_poller_config = provisioned;
                                        }
                                        if let Some(types) = function_response_types {
                                            e.function_response_types = types;
                                        }
                                        if let Some(enabled) = enabled {
                                            e.enabled = enabled;
                                            e.state = if enabled {
                                                "Enabled".into()
                                            } else {
                                                "Disabled".into()
                                            };
                                        }
                                    })?
                                    .ok_or_else(|| {
                                        LambdaError::ResourceNotFound(format!(
                                            "event source mapping not found: {uuid}"
                                        ))
                                    })?;
                                controller.reconcile(&account, &region, &updated)?;
                                Ok(controller.esm.get(&updated.uuid).unwrap_or(updated))
                            })
                            .await?;
                        Ok((202, Some(updated.to_json())))
                    }
                    Method::DELETE => {
                        let uuid = uuid.to_string();
                        let removed = self
                            .write_esm(move |controller| {
                                let removed = controller.esm.remove(&uuid)?.ok_or_else(|| {
                                    LambdaError::ResourceNotFound(format!(
                                        "event source mapping not found: {uuid}"
                                    ))
                                })?;
                                controller.abort(&uuid);
                                Ok(removed)
                            })
                            .await?;
                        Ok((202, Some(removed.to_json())))
                    }
                    _ => Err(unsupported()),
                }
            }
            ["2017-03-31", "tags", arn] => {
                let arn = percent_decode_path(arn);
                if arn.contains(":event-source-mapping:") {
                    let prefix = format!("arn:aws:lambda:{region}:{account}:event-source-mapping:");
                    let uuid = arn
                        .strip_prefix(&prefix)
                        .filter(|uuid| !uuid.is_empty() && !uuid.contains(':'))
                        .ok_or_else(|| {
                            LambdaError::ResourceNotFound(
                                "Event source mapping not found in this scope".into(),
                            )
                        })?;
                    let mapping = self
                        .esm
                        .get(uuid)
                        .filter(|mapping| {
                            mapping.function_arn.starts_with(&format!(
                                "arn:aws:lambda:{region}:{account}:function:"
                            ))
                        })
                        .ok_or_else(|| {
                            LambdaError::ResourceNotFound(format!(
                                "Event source mapping not found: {uuid}"
                            ))
                        })?;
                    match req.method {
                        Method::GET => Ok((200, Some(json!({"Tags": mapping.tags})))),
                        Method::POST => {
                            let input = parse_json(&req.body)?;
                            let tags = crate::esm::parse_tags(Some(
                                input.get("Tags").ok_or_else(|| {
                                    LambdaError::InvalidParameterValue("Tags is required".into())
                                })?,
                            ))?;
                            let uuid = uuid.to_string();
                            self.write_esm(move |controller| controller.esm.tag(&uuid, tags))
                                .await?;
                            Ok((204, None))
                        }
                        Method::DELETE => {
                            let keys = query_values(req.uri.query().unwrap_or(""), "tagKeys");
                            let uuid = uuid.to_string();
                            self.write_esm(move |controller| {
                                controller.esm.update(&uuid, |mapping| {
                                    for key in keys {
                                        mapping.tags.remove(&key);
                                    }
                                })
                            })
                            .await?;
                            Ok((204, None))
                        }
                        _ => Err(unsupported()),
                    }
                } else {
                    match req.method {
                        Method::GET => list_tags(&self.store, region, account, &arn),
                        Method::POST => tag_resource(
                            &self.store,
                            region,
                            account,
                            &arn,
                            &parse_json(&req.body)?,
                        ),
                        Method::DELETE => untag_resource(
                            &self.store,
                            region,
                            account,
                            &arn,
                            &query_values(req.uri.query().unwrap_or(""), "tagKeys"),
                        ),
                        _ => Err(unsupported()),
                    }
                }
            }
            _ => Err(unsupported()),
        }
    }
}

impl LambdaHandler {
    /// Stop background polling before draining all execution environments.
    pub async fn shutdown(&self) {
        self.state_events.shutdown().await;
        let workers = self
            .esm_workers
            .lock()
            .ok()
            .and_then(|mut workers| workers.take())
            .map(|workers| workers.into_values().collect::<Vec<_>>())
            .unwrap_or_default();
        let mut handles = Vec::with_capacity(workers.len());
        for mut worker in workers {
            if let Some(cancel) = worker.cancel.take() {
                let _ = cancel.send(());
            }
            handles.push(worker.handle);
        }
        for handle in handles {
            let _ = handle.await;
        }
        if let Some(executor) = &self.executor {
            executor.shutdown().await;
        }
    }
}

impl Drop for LambdaHandler {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.esm_workers.lock() {
            let Some(workers) = slot.take() else {
                return;
            };
            for mut worker in workers.into_values() {
                if let Some(cancel) = worker.cancel.take() {
                    let _ = cancel.send(());
                }
            }
        }
    }
}

/// API operation name of `POST /2015-03-31/functions/{name}/invocations`.
const INVOKE_OPERATION: &str = "Invoke";

#[async_trait]
impl NativeHandler for LambdaHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let mut regions = self.store.resource_regions(account)?;
        regions.extend(self.layers.resource_regions(account)?);
        Ok(regions)
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        if locallycloud_core::integration::lambda::is_layer_download_path(request.uri.path()) {
            return self.download_layer(&request);
        }
        let segments: Vec<&str> = request.uri.path().trim_matches('/').split('/').collect();
        let route = authorization::route_action(
            &segments,
            request.method.as_str(),
            request.uri.query().unwrap_or(""),
        );
        let operation = route.as_ref().map(authorization::RouteAction::operation);
        if let Err(error) = validate_function_path(&request, operation == Some(INVOKE_OPERATION)) {
            return error.into_response(&request.request_id, operation);
        }
        if let Err(error) = authorization::check(self, &request) {
            return error.into_response(&request.request_id, operation);
        }
        // The data plane (invoke) is async and returns a raw payload, not a JSON envelope.
        if operation == Some(INVOKE_OPERATION) {
            return self.invoke(&request).await;
        }
        match self.route_durable(&request).await {
            Ok((status, mut body)) => match self.layer_download_location(&request, &mut body) {
                Ok(()) => json_response(status, body),
                Err(error) => error.into_response(&request.request_id, operation),
            },
            Err(err) => err.into_response(&request.request_id, operation),
        }
    }
}

fn validate_function_path(request: &ServiceRequest, invocation: bool) -> Result<(), LambdaError> {
    let mut segments = request.uri.path().trim_matches('/').split('/');
    segments.next();
    if segments.next() != Some("functions") {
        return Ok(());
    }
    let Some(reference) = segments.next() else {
        return Ok(());
    };
    if invocation {
        return crate::model::invocation_account(
            &percent_decode_path(reference),
            &request.region,
            &request.account_id,
        )
        .map(|_| ());
    }
    crate::model::validate_function_scope(
        &percent_decode_path(reference),
        &request.region,
        &request.account_id,
    )
}

/// Lambda delivers `{}` to the handler when `Invoke` carries no payload.
fn invoke_payload(body: &[u8]) -> Vec<u8> {
    if body.is_empty() {
        b"{}".to_vec()
    } else {
        body.to_vec()
    }
}

fn is_self_log_subscription(req: &ServiceRequest, log_group: &str) -> bool {
    req.headers
        .get("x-locallycloud-verified-internal-scope")
        .is_some_and(|value| value == "1")
        && req
            .headers
            .get(locallycloud_core::integration::identity::PRINCIPAL_HEADER)
            .is_some_and(|value| value == "logs.amazonaws.com")
        && req
            .headers
            .get("x-locallycloud-source-arn")
            .is_some_and(|value| {
                value
                    == format!(
                        "arn:aws:logs:{}:{}:log-group:{log_group}",
                        req.region, req.account_id
                    )
                    .as_str()
            })
}

impl LambdaHandler {
    /// Handle `POST /2015-03-31/functions/{name}/invocations`.
    async fn invoke(&self, req: &ServiceRequest) -> Response {
        let path = req.uri.path().trim_matches('/').to_string();
        let segments: Vec<&str> = path.split('/').collect();
        let name_ref = percent_decode_path(segments[2]);

        let executor = match &self.executor {
            Some(e) => e.clone(),
            None => {
                return LambdaError::NotImplemented(EXECUTION_UNAVAILABLE.into())
                    .into_response(&req.request_id, Some(INVOKE_OPERATION))
            }
        };

        let owner = match crate::model::invocation_account(&name_ref, &req.region, &req.account_id)
        {
            Ok(owner) => owner,
            Err(error) => return error.into_response(&req.request_id, Some(INVOKE_OPERATION)),
        };
        let (region, account) = (req.region.as_str(), owner.as_str());
        let name = match resolve_function_name(&name_ref, region) {
            Ok(n) => n,
            Err(e) => return e.into_response(&req.request_id, Some(INVOKE_OPERATION)),
        };
        let reference = match crate::event_invoke::reference(
            &name_ref,
            query_value(req.uri.query().unwrap_or(""), "Qualifier").as_deref(),
        ) {
            Ok(reference) => reference,
            Err(error) => return error.into_response(&req.request_id, Some(INVOKE_OPERATION)),
        };
        let qualifier = reference.rsplit(':').next().map(str::to_owned);
        let func = match self.resolve_invoke_target(account, region, &name, qualifier.as_deref()) {
            Ok(f) => f,
            Err(e) => return e.into_response(&req.request_id, Some(INVOKE_OPERATION)),
        };
        if is_self_log_subscription(
            req,
            &func.logging_config.log_group_name(&func.function_name),
        ) {
            return LambdaError::InvalidParameterValue(
                "A Lambda function cannot receive a subscription from its own log group".into(),
            )
            .into_response(&req.request_id, Some(INVOKE_OPERATION));
        }
        // A function must be Active to be invoked (task 14 state gate).
        if func.state != "Active" {
            return LambdaError::ResourceConflict(format!(
                "The function {name} is currently in the {} state and cannot be invoked",
                func.state
            ))
            .into_response(&req.request_id, Some(INVOKE_OPERATION));
        }

        let invocation_type = req
            .headers
            .get("x-amz-invocation-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("RequestResponse");
        let tail_logs = req
            .headers
            .get("x-amz-log-type")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case("Tail"))
            .unwrap_or(false);

        match invocation_type {
            "DryRun" => empty_status(204),
            "Event" => {
                if let Err(error) = validate_async_payload(&req.body) {
                    return error.into_response(&req.request_id, Some(INVOKE_OPERATION));
                }
                if let Err(error) = executor.validate_async_capacity(account, region, &func) {
                    return error.into_response(&req.request_id, Some(INVOKE_OPERATION));
                }
                let payload = invoke_payload(&req.body);
                let mut cfg = self.async_config(
                    account,
                    region,
                    &format!("{name}:{}", qualifier.as_deref().unwrap_or("$LATEST")),
                );
                // The DeadLetterConfig ARN is the OnFailure fallback when no destination is set.
                if cfg.on_failure_arn.is_none() {
                    cfg.on_failure_arn = func.dead_letter_arn.clone();
                }
                let trace = req
                    .headers
                    .get("x-amzn-trace-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let (acct, reg) = (account.to_string(), region.to_string());
                tokio::spawn(async move {
                    executor
                        .invoke_async(&acct, &reg, &func, payload, &cfg, trace.as_deref())
                        .await;
                });
                empty_status(202)
            }
            "RequestResponse" => {
                if req.body.len() > MAX_SYNC_PAYLOAD {
                    return LambdaError::RequestTooLarge(
                        "invocation payload exceeds the 6 MB limit".into(),
                    )
                    .into_response(&req.request_id, Some(INVOKE_OPERATION));
                }
                let payload = invoke_payload(&req.body);
                let trace = req
                    .headers
                    .get("x-amzn-trace-id")
                    .and_then(|v| v.to_str().ok());
                match executor
                    .invoke_sync_traced(account, region, &func, payload, trace)
                    .await
                {
                    Ok(result) => invoke_response(&func, &req.request_id, result, tail_logs),
                    Err(e) => e.into_response(&req.request_id, Some(INVOKE_OPERATION)),
                }
            }
            other => LambdaError::InvalidParameterValue(format!(
                "invalid X-Amz-Invocation-Type: {other}"
            ))
            .into_response(&req.request_id, Some(INVOKE_OPERATION)),
        }
    }

    /// Drain the warm pool for a function's `$LATEST` before completing a code/config update.
    async fn invalidate_warm(&self, region: &str, account: &str, name: &str) {
        if let (Some(exec), Ok(resolved_name)) =
            (&self.executor, resolve_function_name(name, region))
        {
            let key = format!("{}:$LATEST", function_arn(region, account, &resolved_name));
            exec.invalidate_warm(&key).await;
        }
    }

    /// Resolve the invocation target for an optional `Qualifier` (version number, alias, or
    /// `$LATEST`/absent). Unknown function or qualifier → `ResourceNotFoundException`.
    fn resolve_invoke_target(
        &self,
        account: &str,
        region: &str,
        name: &str,
        qualifier: Option<&str>,
    ) -> Result<crate::model::LambdaFunction, LambdaError> {
        let not_found = || LambdaError::ResourceNotFound(format!("Function not found: {name}"));
        match qualifier {
            None | Some("") | Some("$LATEST") => {
                self.store.get(account, region, name).ok_or_else(not_found)
            }
            Some(q) => {
                if let Ok(version) = q.parse::<u64>() {
                    self.store
                        .get_version(account, region, name, version)
                        .ok_or_else(not_found)
                } else {
                    let alias = self
                        .store
                        .get_alias(account, region, name, q)
                        .ok_or_else(not_found)?;
                    if alias.function_version == "$LATEST" {
                        self.store.get(account, region, name).ok_or_else(not_found)
                    } else {
                        let version = alias
                            .function_version
                            .parse::<u64>()
                            .map_err(|_| not_found())?;
                        self.store
                            .get_version(account, region, name, version)
                            .ok_or_else(not_found)
                    }
                }
            }
        }
    }

    /// Resolve the effective asynchronous-invocation config for a function (retries default 2;
    /// `OnSuccess`/`OnFailure` destination ARNs from the event-invoke config).
    fn async_config(
        &self,
        account: &str,
        region: &str,
        name: &str,
    ) -> crate::executor::AsyncConfig {
        let cfg = self.store.get_event_invoke_config(account, region, name);
        let max_retry_attempts = cfg
            .as_ref()
            .and_then(|c| c.maximum_retry_attempts)
            .unwrap_or(2);
        let destination = cfg.as_ref().and_then(|c| c.destination_config.clone());
        let arn_at = |key: &str| {
            destination
                .as_ref()
                .and_then(|d| d.get(key))
                .and_then(|o| o.get("Destination"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };
        crate::executor::AsyncConfig {
            max_retry_attempts,
            maximum_event_age: Duration::from_secs(u64::from(
                cfg.as_ref()
                    .and_then(|c| c.maximum_event_age_in_seconds)
                    .unwrap_or(21600),
            )),
            accepted_at: tokio::time::Instant::now(),
            invoked_arn: Some(
                function_arn(region, account, name.split(':').next().unwrap_or(name))
                    + ":"
                    + name.rsplit(':').next().unwrap_or("$LATEST"),
            ),
            on_success_arn: arn_at("OnSuccess"),
            on_failure_arn: arn_at("OnFailure"),
        }
    }
}

#[async_trait]
impl LambdaInternalApi for LambdaHandler {
    fn unavailable_reason(&self) -> Option<&'static str> {
        self.executor.is_none().then_some(EXECUTION_UNAVAILABLE)
    }

    async fn invoke(
        &self,
        request: LambdaInvokeRequest,
    ) -> Result<LambdaInvokeOutput, LambdaInternalError> {
        let LambdaInvokeRequest {
            call,
            function_name,
            qualifier,
            payload,
            trace_header,
        } = request;
        let trace_header = trace_header.filter(|header| header.len() <= MAX_TRACE_HEADER_LEN);
        crate::model::validate_function_scope(&function_name, &call.region, &call.account_id)
            .map_err(map_internal_lambda_error)?;
        if call.source_service.is_empty()
            || call.account_id.is_empty()
            || call.region.is_empty()
            || call.request_id.is_empty()
            || function_name.is_empty()
            || payload.as_slice().len() > MAX_SYNC_PAYLOAD
        {
            return Err(LambdaInternalError::InvalidRequest);
        }
        let executor = self
            .executor
            .clone()
            .ok_or(LambdaInternalError::Unavailable)?;
        let name = resolve_function_name(&function_name, &call.region)
            .map_err(map_internal_lambda_error)?;
        let function = self
            .resolve_invoke_target(&call.account_id, &call.region, &name, qualifier.as_deref())
            .map_err(map_internal_lambda_error)?;
        if function.state != "Active" {
            return Err(LambdaInternalError::InvalidState);
        }
        let executed_version = function.version.clone();
        let result = executor
            .invoke_sync_traced(
                &call.account_id,
                &call.region,
                &function,
                payload.into_vec(),
                trace_header.as_deref(),
            )
            .await
            .map_err(map_internal_lambda_error)?;
        let (payload, function_error) = match result.outcome {
            Outcome::Success(payload) => (payload, None),
            // Lambda reports every function error as `Unhandled`.
            Outcome::Error { payload, .. } => (payload, Some(LambdaFunctionError::Unhandled)),
        };
        Ok(LambdaInvokeOutput {
            payload: SensitivePayload::new(payload),
            function_error,
            executed_version,
        })
    }
}

/// The `AWSTraceHeader` system attribute of a batch's first SQS record, which Lambda continues
/// as the invocation trace. Kinesis and DynamoDB stream records carry none.
///
/// AWS documents that Lambda consumers propagate SQS trace context automatically and that
/// producer traces are *linked* to the consumer's trace (X-Ray "tracing event-driven
/// applications"). Without trace links, continuing the first record's Root is the closest local
/// approximation: logs from producer and consumer share a Root, but batches mixing several
/// producers only keep the first one.
fn esm_trace_header(event: &Value) -> Option<String> {
    event
        .get("Records")?
        .get(0)?
        .get("attributes")?
        .get("AWSTraceHeader")?
        .as_str()
        .map(str::to_owned)
}

fn map_internal_lambda_error(error: LambdaError) -> LambdaInternalError {
    match error {
        LambdaError::ResourceNotFound(_) => LambdaInternalError::NotFound,
        LambdaError::ResourceConflict(_) | LambdaError::PreconditionFailed(_) => {
            LambdaInternalError::InvalidState
        }
        LambdaError::TooManyRequests(_) => LambdaInternalError::Throttled,
        LambdaError::LocalCapacityExceeded(_) => LambdaInternalError::LocalCapacityExceeded,
        LambdaError::InvalidParameterValue(_)
        | LambdaError::InvalidRequestContent(_)
        | LambdaError::RequestTooLarge(_) => LambdaInternalError::InvalidRequest,
        LambdaError::AccessDenied(_)
        | LambdaError::CodeStorageExceeded(_)
        | LambdaError::PolicyLengthExceeded(_)
        | LambdaError::InternalError(_)
        | LambdaError::NotImplemented(_)
        | LambdaError::UnsupportedOperation(_) => LambdaInternalError::Internal,
    }
}

use locallycloud_core::integration::lambda::{
    MAX_ASYNC_PAYLOAD_BYTES as MAX_ASYNC_PAYLOAD, MAX_SYNC_PAYLOAD_BYTES as MAX_SYNC_PAYLOAD,
};

fn validate_async_payload(payload: &[u8]) -> Result<(), LambdaError> {
    if payload.len() > MAX_ASYNC_PAYLOAD {
        return Err(LambdaError::RequestTooLarge(
            "async invocation payload exceeds the 1 MB limit".into(),
        ));
    }
    Ok(())
}

/// The SDK's GetLayerVersionByArn route carries its version ARN in the query.
fn layer_version_by_arn(
    req: &ServiceRequest,
) -> Result<crate::layer_policy::LayerReference, LambdaError> {
    let arn = query_value(req.uri.query().unwrap_or(""), "Arn")
        .ok_or_else(|| LambdaError::InvalidParameterValue("Arn is required".into()))?;
    crate::layer_policy::LayerReference::from_api_arn(&arn, &req.region)
}

/// Extract a single query parameter value.
pub(crate) fn percent_decode_path(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                output.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn query_value(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (raw_key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (raw_key == key || (raw_key.contains(['%', '+']) && percent_decode_query(raw_key) == key))
            .then(|| percent_decode_query(value))
    })
}

fn percent_decode_query(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                output.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        output.push(if bytes[index] == b'+' {
            b' '
        } else {
            bytes[index]
        });
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Build the synchronous-invoke HTTP response (HTTP 200 with payload; `X-Amz-Function-Error`
/// header on a function error; `X-Amz-Log-Result` tail when requested).
fn invoke_response(
    func: &crate::model::LambdaFunction,
    request_id: &str,
    result: crate::executor::InvokeResult,
    tail_logs: bool,
) -> Response {
    let mut builder = http::Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .header("x-amz-executed-version", &func.version)
        .header("x-amzn-requestid", request_id);
    if tail_logs {
        // The last 4 KB of the log as written to CloudWatch, base64-encoded.
        let encoded = match &result.formatted_log_tail {
            Some(tail) => base64::engine::general_purpose::STANDARD.encode(tail),
            None => {
                let lines = crate::logging::invocation_lines(&result, func);
                let tail = if lines.is_empty() {
                    Vec::new()
                } else {
                    crate::executor::log_tail_from_lines(&lines)
                };
                base64::engine::general_purpose::STANDARD.encode(tail)
            }
        };
        if let Ok(value) = http::HeaderValue::from_str(&encoded) {
            builder = builder.header("x-amz-log-result", value);
        }
    }
    let body = match result.outcome {
        Outcome::Success(payload) => payload,
        Outcome::Error {
            error_type,
            payload,
        } => {
            builder = builder.header("x-amz-function-error", error_type.as_str());
            payload
        }
    };
    builder
        .body(Body::from(body))
        .expect("invoke response is valid")
}

fn empty_status(status: u16) -> Response {
    http::Response::builder()
        .status(status)
        .body(Body::empty())
        .expect("empty response is valid")
}

struct RegistryDestinationRouter {
    registry: Weak<ServiceRegistry>,
    credentials: Arc<
        Mutex<
            std::collections::BTreeMap<
                String,
                locallycloud_core::integration::authorization::ServiceRoleCredentials,
            >,
        >,
    >,
    credential_slots: Arc<tokio::sync::Semaphore>,
}
impl RegistryDestinationRouter {
    fn new(registry: Weak<ServiceRegistry>) -> Self {
        Self {
            registry,
            credentials: Arc::new(Mutex::new(Default::default())),
            credential_slots: Arc::new(tokio::sync::Semaphore::new(8)),
        }
    }
    fn role_credentials(
        cache: &Mutex<
            std::collections::BTreeMap<
                String,
                locallycloud_core::integration::authorization::ServiceRoleCredentials,
            >,
        >,
        evaluator: &dyn locallycloud_core::integration::authorization::AuthorizationEvaluator,
        account: &str,
        role: &str,
    ) -> Result<
        locallycloud_core::integration::authorization::ServiceRoleCredentials,
        locallycloud_core::integration::authorization::AuthorizationError,
    > {
        use locallycloud_core::integration::authorization::AuthorizationError;
        let now = time::OffsetDateTime::now_utc() + time::Duration::seconds(30);
        let mut cache = cache.lock().map_err(|_| AuthorizationError::Internal)?;
        cache.retain(|_, value| {
            time::OffsetDateTime::parse(
                &value.expiration,
                &time::format_description::well_known::Rfc3339,
            )
            .is_ok_and(|expires| expires > now)
        });
        if let Some(cached) = cache.get(role) {
            return Ok(cached.clone());
        }
        let issued =
            evaluator.issue_service_role_credentials(account, role, "lambda.amazonaws.com")?;
        if cache.len() >= 256 {
            if let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, value)| &value.expiration)
                .map(|(role, _)| role.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(role.into(), issued.clone());
        Ok(issued)
    }
}

#[async_trait]
impl DestinationRouter for RegistryDestinationRouter {
    async fn route(&self, target_arn: &str, execution_role: &str, record: Value) {
        use locallycloud_core::integration::authorization::ServiceRoleAuthorizationRequest;
        use locallycloud_core::integration::RequestIdentity;
        let parts: Vec<_> = target_arn.split(':').collect();
        let ["arn", "aws", "sqs", region, account, queue] = parts.as_slice() else {
            tracing::warn!("unsupported Lambda async destination");
            return;
        };
        if queue.is_empty() || execution_role.split(':').nth(4) != Some(*account) {
            tracing::warn!("invalid Lambda async destination scope");
            return;
        }
        let Some(registry) = self.registry.upgrade() else {
            tracing::warn!("Lambda destination registry unavailable");
            return;
        };
        let Some(dispatcher) = registry.internal_dispatcher() else {
            tracing::warn!("Lambda destination dispatcher unavailable");
            return;
        };
        let evaluator = registry.authorization_evaluator(&ServiceName::new("iam"));
        let strict = evaluator
            .as_ref()
            .is_some_and(|evaluator| evaluator.strict_sigv4_required());
        let role_request = ServiceRoleAuthorizationRequest {
            execution_region: Some((*region).into()),
            delegated_caller: None,
            caller_context: Default::default(),
            source_arn: None,
            caller: RequestIdentity {
                account_id: (*account).into(),
                access_key_id: None,
                arn: None,
            },
            role_arn: execution_role.into(),
            service_principal: "lambda.amazonaws.com".into(),
            action: "sqs:SendMessage".into(),
            resource: target_arn.into(),
        };
        let credentials = if strict {
            let Some(evaluator) = evaluator else {
                return;
            };
            if evaluator
                .authorize_service_role_execution(role_request)
                .is_err()
            {
                tracing::warn!("Lambda destination execution role is not authorized");
                return;
            }
            let Ok(permit) = self.credential_slots.clone().acquire_owned().await else {
                tracing::warn!("Lambda destination credential worker capacity exhausted");
                return;
            };
            let cache = self.credentials.clone();
            let role = execution_role.to_string();
            let owner = account.to_string();
            let result = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                Self::role_credentials(&cache, evaluator.as_ref(), &owner, &role)
            })
            .await;
            match result {
                Ok(Ok(credentials)) => Some(credentials),
                _ => {
                    tracing::warn!("Lambda destination execution credentials unavailable");
                    return;
                }
            }
        } else {
            None
        };
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost"));
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonSQS.SendMessage"),
        );
        headers.insert(
            "content-type",
            HeaderValue::from_static("application/x-amz-json-1.0"),
        );
        let key = credentials
            .as_ref()
            .map(|credentials| credentials.access_key_id.as_str())
            .unwrap_or("locallycloud");
        let authorization=format!("AWS4-HMAC-SHA256 Credential={key}/19700101/{region}/sqs/aws4_request, SignedHeaders=host, Signature=locallycloud");
        let Ok(value) = HeaderValue::from_str(&authorization) else {
            tracing::warn!("invalid Lambda destination credentials");
            return;
        };
        headers.insert("authorization", value);
        let Ok(principal) = HeaderValue::from_str(execution_role) else {
            tracing::warn!("invalid Lambda destination execution role");
            return;
        };
        headers.insert(
            locallycloud_core::integration::identity::PRINCIPAL_HEADER,
            principal,
        );
        let body = json!({"QueueUrl":format!("https://sqs.{region}.amazonaws.com/{account}/{queue}"),"MessageBody":record.to_string()});
        CorrelationContext::root().log_hop("lambda", "sqs", "lambda->sqs", "sync");
        let response = dispatcher
            .dispatch_scoped(
                &Method::POST,
                &"/".parse().expect("static URI"),
                &headers,
                Bytes::from(body.to_string()),
                &uuid::Uuid::new_v4().to_string(),
                account,
                region,
            )
            .await;
        if !response.status().is_success() {
            tracing::warn!(
                status = response.status().as_u16(),
                "Lambda async destination delivery failed"
            );
        }
    }
}

/// Register Lambda as a `Native` REST-JSON service in the Core registry.
pub fn register(registry: &Arc<ServiceRegistry>) -> Arc<LambdaHandler> {
    register_with_config(registry, LambdaConcurrencyConfig::default())
}

pub fn register_with_config(
    registry: &Arc<ServiceRegistry>,
    config: LambdaConcurrencyConfig,
) -> Arc<LambdaHandler> {
    let handler = Arc::new(LambdaHandler::with_config_parts(
        Arc::downgrade(registry),
        None,
        config,
    ));
    let native_handler: Arc<dyn NativeHandler> = handler.clone();
    let lambda_api: Arc<dyn LambdaInternalApi> = handler.clone();
    registry.register_native_with_lambda_api(
        ServiceName::new("lambda"),
        ServiceMetadata::new(AwsProtocol::RestJson, None),
        native_handler,
        lambda_api,
    );
    handler
}

/// Register Lambda with the data plane wired: spin up the Runtime API server on an ephemeral
/// loopback port, build the executor over the daemonless OCI runtime (`crun`/`youki`), and
/// register a handler that can invoke. Falls back to control-plane-only when no OCI runtime is
/// present. `aws_endpoint_url` is injected into guests for in-Guest SDK calls.
pub async fn register_with_execution(
    registry: &Arc<ServiceRegistry>,
    aws_endpoint_url: &str,
) -> Option<Arc<LambdaHandler>> {
    register_with_execution_config(
        registry,
        aws_endpoint_url,
        LambdaConcurrencyConfig::default(),
        10,
    )
    .await
}

pub async fn register_with_execution_config(
    registry: &Arc<ServiceRegistry>,
    aws_endpoint_url: &str,
    config: LambdaConcurrencyConfig,
    sqs_esm_max_pollers: u32,
) -> Option<Arc<LambdaHandler>> {
    let download_endpoint = layer_download_registration_endpoint(aws_endpoint_url)?;
    let settings = match std::env::current_dir()
        .map_err(|_| "could not resolve current directory".to_owned())
        .and_then(|current| {
            crate::config::LambdaExecutionConfig::default()
                .resolve_with(&|name| std::env::var_os(name), &current)
        }) {
        Ok(settings) => settings,
        Err(_) => {
            tracing::error!(
                service = "lambda",
                cause_code = "invalid_execution_configuration",
                "Lambda invocation disabled"
            );
            let handler = register_with_config(registry, config);
            handler.layer_download.set_endpoint(download_endpoint);
            return Some(handler);
        }
    };
    register_with_execution_settings(
        registry,
        aws_endpoint_url,
        config,
        sqs_esm_max_pollers,
        settings,
    )
    .await
}

/// Register with startup-resolved operational settings and no execution environment reads.
pub async fn register_with_execution_settings(
    registry: &Arc<ServiceRegistry>,
    aws_endpoint_url: &str,
    config: LambdaConcurrencyConfig,
    sqs_esm_max_pollers: u32,
    settings: crate::config::ResolvedLambdaExecutionConfig,
) -> Option<Arc<LambdaHandler>> {
    let download_endpoint = layer_download_registration_endpoint(aws_endpoint_url)?;
    let handler = register_with_execution_settings_inner(
        registry,
        aws_endpoint_url,
        config,
        sqs_esm_max_pollers,
        settings,
    )
    .await?;
    handler.layer_download.set_endpoint(download_endpoint);
    Some(handler)
}

fn layer_download_registration_endpoint(endpoint: &str) -> Option<String> {
    match layer_download::validate_endpoint(endpoint) {
        Ok(endpoint) => Some(endpoint),
        Err(_) => {
            tracing::error!(
                service = "lambda",
                cause_code = "invalid_download_endpoint",
                "Lambda layer downloads require an HTTP origin endpoint"
            );
            None
        }
    }
}

async fn register_with_execution_settings_inner(
    registry: &Arc<ServiceRegistry>,
    aws_endpoint_url: &str,
    config: LambdaConcurrencyConfig,
    sqs_esm_max_pollers: u32,
    settings: crate::config::ResolvedLambdaExecutionConfig,
) -> Option<Arc<LambdaHandler>> {
    use crate::code_store::CodeStore;
    use crate::executor::Executor;
    use crate::runtime_api::InvocationBroker;
    use crate::runtime_api_server::router;
    use locallycloud_compute::runtime::ComputeRuntime;
    use locallycloud_compute::youki::YoukiRuntime;

    if settings.validate().is_err() {
        tracing::error!(
            service = "lambda",
            cause_code = "invalid_execution_configuration",
            "Lambda invocation disabled"
        );
        return Some(register_with_config(registry, config));
    }
    let runtime = match YoukiRuntime::discover() {
        Some(rt) => Arc::new(rt) as Arc<dyn ComputeRuntime>,
        None => {
            tracing::warn!(
                service = "lambda",
                cause_code = "compute_runtime_unavailable",
                "no daemonless OCI runtime (crun/youki) found; Lambda invoke disabled"
            );
            return Some(register_with_config(registry, config));
        }
    };

    let max_warm_total = settings.max_warm_total;
    let memory_budget = settings.memory_budget_mb;
    let work = settings.work_dir;
    let directory = work.clone();
    if !matches!(
        tokio::task::spawn_blocking(move || locallycloud_compute::private_dir::ensure(&directory))
            .await,
        Ok(Ok(()))
    ) {
        tracing::error!(
            service = "lambda",
            cause_code = "work_directory_unavailable",
            "Lambda work directory is unavailable or insecure"
        );
        return Some(register_with_config(registry, config));
    }

    let broker = Arc::new(InvocationBroker::new());
    broker.require_registered_environments();
    // Bind the Runtime API server on an ephemeral loopback port; guests reach it via the host
    // network namespace (see YoukiRuntime egress).
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(_) => {
            tracing::error!(
                service = "lambda",
                cause_code = "runtime_api_listener_failed",
                "could not bind the Lambda Runtime API; invoke disabled"
            );
            return Some(register_with_config(registry, config));
        }
    };
    let runtime_api_base = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let broker_for_server = broker.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(broker_for_server)).await;
    });

    let layers = Arc::new(LayerStore::new());
    let packs = settings.runtime_packs_dir;
    let executor = Executor::new(
        broker,
        Arc::new(CodeStore::new(work.join("code"))),
        work.join("rootfs"),
        runtime,
        runtime_api_base,
        aws_endpoint_url,
        "test",
        "test",
    )
    .with_layer_store(layers)
    .with_max_warm_total(max_warm_total)
    .with_warm_pool_limits(settings.max_warm_per_key, settings.warm_idle_timeout_secs)
    .with_memory_budget(memory_budget)
    .with_service_registry(Arc::downgrade(registry))
    .with_destination_router(Arc::new(RegistryDestinationRouter::new(Arc::downgrade(
        registry,
    ))))
    .with_official_runtime_packs(packs);
    let executor = Arc::new(executor);
    executor.bind_arc();
    let reaper = Arc::downgrade(&executor);
    tokio::spawn(async move {
        if let Some(executor) = reaper.upgrade() {
            executor.reap_expired_warm().await;
        }
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            let Some(executor) = reaper.upgrade() else {
                break;
            };
            executor.reap_expired_warm().await;
        }
    });
    let mut handler =
        LambdaHandler::with_config_parts(Arc::downgrade(registry), Some(executor.clone()), config);
    handler.sqs_esm_max_pollers = sqs_esm_max_pollers.clamp(2, 1000);
    let handler = Arc::new(handler);
    let native_handler: Arc<dyn NativeHandler> = handler.clone();
    let lambda_api: Arc<dyn LambdaInternalApi> = handler.clone();
    registry.register_native_with_lambda_api(
        ServiceName::new("lambda"),
        ServiceMetadata::new(AwsProtocol::RestJson, None),
        native_handler,
        lambda_api,
    );
    tracing::info!("Lambda data plane enabled (Runtime API on loopback, OCI runtime)");
    Some(handler)
}

fn unsupported() -> LambdaError {
    LambdaError::NotImplemented("operation not yet implemented".into())
}

fn require_nonempty_string<'a>(input: &'a Value, field: &str) -> Result<&'a str, LambdaError> {
    input
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| LambdaError::InvalidParameterValue(format!("{field} is required")))
}

fn optional_nonempty_string<'a>(
    input: &'a Value,
    field: &str,
) -> Result<Option<&'a str>, LambdaError> {
    match input.get(field) {
        None => Ok(None),
        Some(Value::String(value)) if !value.is_empty() => Ok(Some(value)),
        Some(_) => Err(LambdaError::InvalidParameterValue(format!(
            "{field} must be a non-empty string"
        ))),
    }
}

fn encode_path(value: &str, preserve_slashes: bool) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (preserve_slashes && byte == b'/')
        {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Collect all values of a repeated query parameter (e.g. `?tagKeys=a&tagKeys=b`).
fn query_values(query: &str, key: &str) -> Vec<String> {
    let prefix = format!("{key}=");
    query
        .split('&')
        .filter_map(|pair| pair.strip_prefix(prefix.as_str()))
        .map(|v| v.replace('+', " "))
        .collect()
}

fn parse_json(body: &bytes::Bytes) -> Result<Value, LambdaError> {
    if body.is_empty() {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    serde_json::from_slice(body)
        .map_err(|e| LambdaError::InvalidRequestContent(format!("invalid JSON request body: {e}")))
}

fn json_response(status: u16, body: Option<Value>) -> Response {
    let builder = http::Response::builder().status(status);
    match body {
        Some(value) => builder
            .header("content-type", "application/json")
            .body(Body::from(value.to_string()))
            .expect("json response is always valid"),
        None => builder
            .body(Body::empty())
            .expect("empty response is always valid"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[tokio::test]
    async fn async_payload_accepts_current_aws_limit_and_rejects_larger_requests() {
        let payload = |size: usize| {
            let mut body = vec![b'a'; size];
            body[0] = b'"';
            body[size - 1] = b'"';
            body
        };
        for size in [256 * 1024 + 1, 512 * 1024, 1024 * 1024] {
            assert!(validate_async_payload(&payload(size)).is_ok(), "{size}");
        }
        let error = validate_async_payload(&payload(1024 * 1024 + 1)).unwrap_err();
        let response = error.into_response("payload-limit-request", None);
        assert_eq!(response.status(), 413);
        assert_eq!(
            response.headers()["x-amzn-errortype"],
            "RequestTooLargeException"
        );
        assert_eq!(
            response.headers()["x-amzn-requestid"],
            "payload-limit-request"
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let document: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            document["Message"],
            "async invocation payload exceeds the 1 MB limit"
        );
    }

    #[test]
    fn empty_invoke_payload_is_delivered_as_empty_object() {
        assert_eq!(invoke_payload(b""), b"{}");
        assert_eq!(invoke_payload(b"\"x\""), b"\"x\"");
    }

    #[test]
    fn self_subscription_guard_requires_attested_matching_source_group() {
        let mut req = request(Method::POST, "/2015-03-31/functions/fn/invocations", "{}");
        req.headers.insert(
            "x-locallycloud-source-arn",
            "arn:aws:logs:us-east-1:000000000000:log-group:/custom/logs"
                .parse()
                .unwrap(),
        );
        req.headers.insert(
            locallycloud_core::integration::identity::PRINCIPAL_HEADER,
            "logs.amazonaws.com".parse().unwrap(),
        );
        assert!(!is_self_log_subscription(&req, "/custom/logs"));
        req.headers.insert(
            "x-locallycloud-verified-internal-scope",
            "1".parse().unwrap(),
        );
        assert!(is_self_log_subscription(&req, "/custom/logs"));
        assert!(!is_self_log_subscription(&req, "/aws/lambda/fn"));
        req.region = "us-east-2".into();
        assert!(!is_self_log_subscription(&req, "/custom/logs"));
    }
    use std::io::{Cursor, Write};

    #[test]
    fn vpc_selection_rejects_partial_invalid_and_unavailable_networks() {
        let handler = LambdaHandler::new();
        let scope = ("000000000000", "us-east-1");
        let invalid = serde_json::json!({"VpcConfig": {"SubnetIds": ["subnet-a"]}});
        assert!(matches!(
            handler.validate_vpc_config(scope.0, scope.1, &invalid),
            Err(LambdaError::InvalidParameterValue(_))
        ));
        let malformed = serde_json::json!({"VpcConfig": {"SubnetIds": "subnet-a"}});
        assert!(matches!(
            handler.validate_vpc_config(scope.0, scope.1, &malformed),
            Err(LambdaError::InvalidParameterValue(_))
        ));
        let unsupported = serde_json::json!({"VpcConfig": {
            "SubnetIds": ["subnet-a"], "SecurityGroupIds": ["sg-a"],
            "Ipv6AllowedForDualStack": true
        }});
        assert!(matches!(
            handler.validate_vpc_config(scope.0, scope.1, &unsupported),
            Err(LambdaError::InvalidParameterValue(_))
        ));
        let selected = serde_json::json!({"VpcConfig": {
            "SubnetIds": ["subnet-a"], "SecurityGroupIds": ["sg-a"]
        }});
        assert!(matches!(
            handler.validate_vpc_config(scope.0, scope.1, &selected),
            Err(LambdaError::InvalidParameterValue(_))
        ));
        let detached = serde_json::json!({"VpcConfig": {"SubnetIds": [], "SecurityGroupIds": []}});
        assert!(matches!(
            handler.validate_vpc_config(scope.0, scope.1, &detached),
            Ok(Some(None))
        ));
    }

    #[tokio::test]
    async fn vpc_selection_checks_real_ec2_scope() {
        use axum::body::to_bytes;
        let ec2 = Arc::new(Ec2Handler::default());
        let call = |form: String| {
            let ec2 = ec2.clone();
            async move {
                let response = ec2
                    .handle(ServiceRequest {
                        method: Method::POST,
                        uri: "/".parse().unwrap(),
                        headers: http::HeaderMap::new(),
                        body: Bytes::from(form),
                        account_id: "000000000000".into(),
                        region: "us-east-1".into(),
                        request_id: "vpc-test".into(),
                    })
                    .await;
                assert_eq!(response.status(), http::StatusCode::OK);
                String::from_utf8(
                    to_bytes(response.into_body(), usize::MAX)
                        .await
                        .unwrap()
                        .to_vec(),
                )
                .unwrap()
            }
        };
        let id = |xml: &str, tag: &str| {
            xml.split(&format!("<{tag}>"))
                .nth(1)
                .unwrap()
                .split(&format!("</{tag}>"))
                .next()
                .unwrap()
                .to_string()
        };
        let vpc = id(
            &call("Action=CreateVpc&CidrBlock=10.7.0.0%2F16".into()).await,
            "vpcId",
        );
        let subnet = id(
            &call(format!(
                "Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.7.1.0%2F24"
            ))
            .await,
            "subnetId",
        );
        let group = id(
            &call(format!(
                "Action=CreateSecurityGroup&VpcId={vpc}&GroupName=lambda&GroupDescription=lambda"
            ))
            .await,
            "groupId",
        );
        let handler = LambdaHandler::new();
        handler.attach_ec2(ec2);
        let request = serde_json::json!({"VpcConfig": {
            "SubnetIds": [subnet], "SecurityGroupIds": [group]
        }});
        let selected = handler
            .validate_vpc_config("000000000000", "us-east-1", &request)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(selected.vpc_id, vpc);
        let mut missing_group = request.clone();
        missing_group["VpcConfig"]["SecurityGroupIds"] = serde_json::json!(["sg-missing"]);
        assert!(handler
            .validate_vpc_config("000000000000", "us-east-1", &missing_group)
            .is_err());
        assert!(handler
            .validate_vpc_config("000000000000", "eu-west-1", &request)
            .is_err());
        assert!(handler
            .validate_vpc_config("other", "us-east-1", &request)
            .is_err());
    }

    fn zip_bytes() -> Vec<u8> {
        let mut bytes = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(Cursor::new(&mut bytes));
            writer
                .start_file("index.js", zip::write::SimpleFileOptions::default())
                .unwrap();
            writer
                .write_all(b"exports.handler=async()=>({statusCode:200,body:'ok'})")
                .unwrap();
            writer.finish().unwrap();
        }
        bytes
    }

    fn zip_base64() -> String {
        base64::engine::general_purpose::STANDARD.encode(zip_bytes())
    }

    fn create_body(name: &str, code: Value) -> String {
        serde_json::json!({
            "FunctionName": name,
            "Role": "arn:aws:iam::000000000000:role/r",
            "Runtime": "nodejs22.x",
            "Handler": "index.handler",
            "Code": code
        })
        .to_string()
    }

    pub(super) fn request(method: Method, path: &str, body: &str) -> ServiceRequest {
        ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers: http::HeaderMap::new(),
            body: Bytes::copy_from_slice(body.as_bytes()),
            region: "us-east-1".to_string(),
            account_id: "000000000000".to_string(),
            request_id: "rid".to_string(),
        }
    }

    #[tokio::test]
    async fn create_and_get_via_handler() {
        let handler = LambdaHandler::new();
        let create_body = create_body("fn", serde_json::json!({ "ZipFile": zip_base64() }));
        let resp = handler
            .handle(request(Method::POST, "/2015-03-31/functions", &create_body))
            .await;
        assert_eq!(resp.status(), 201);

        let resp = handler
            .handle(request(Method::GET, "/2015-03-31/functions/fn", ""))
            .await;
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn python314_create_and_update_preserve_configuration_and_reject_unknown_runtime() {
        let handler = LambdaHandler::new();
        let mut body: Value = serde_json::from_str(&create_body(
            "python-runtime",
            serde_json::json!({"ZipFile": zip_base64()}),
        ))
        .unwrap();
        body["Runtime"] = serde_json::json!("python3.14");
        let response = handler
            .handle(request(
                Method::POST,
                "/2015-03-31/functions",
                &body.to_string(),
            ))
            .await;
        assert_eq!(response.status(), 201);
        let created: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(created["Runtime"], "python3.14");
        let configuration = "/2015-03-31/functions/python-runtime/configuration";
        for update in [
            serde_json::json!({"Runtime": "python3.13", "MemorySize": 256}),
            serde_json::json!({"Runtime": "python3.14"}),
        ] {
            let response = handler
                .handle(request(Method::PUT, configuration, &update.to_string()))
                .await;
            assert_eq!(response.status(), 200);
            let updated: Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 1024 * 1024)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(updated["Runtime"], update["Runtime"]);
            assert_eq!(updated["MemorySize"], 256);
            for field in ["CodeSha256", "CodeSize", "Role", "Handler", "FunctionArn"] {
                assert_eq!(updated[field], created[field], "{field}");
            }
        }
        let rejected = handler
            .handle(request(
                Method::PUT,
                configuration,
                r#"{"Runtime":"python9.99"}"#,
            ))
            .await;
        assert_eq!(rejected.status(), 400);
        assert_eq!(
            rejected.headers()["x-amzn-errortype"],
            "InvalidParameterValueException"
        );
        let response = handler
            .handle(request(Method::GET, configuration, ""))
            .await;
        assert_eq!(response.status(), 200);
        let unchanged: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(unchanged["Runtime"], "python3.14");
        assert_eq!(unchanged["MemorySize"], 256);
        assert_eq!(unchanged["CodeSha256"], created["CodeSha256"]);
        body["FunctionName"] = serde_json::json!("unknown-runtime");
        body["Runtime"] = serde_json::json!("python9.99");
        let rejected = handler
            .handle(request(
                Method::POST,
                "/2015-03-31/functions",
                &body.to_string(),
            ))
            .await;
        assert_eq!(rejected.status(), 400);
        assert_eq!(
            rejected.headers()["x-amzn-errortype"],
            "InvalidParameterValueException"
        );
        assert_eq!(
            handler
                .handle(request(
                    Method::GET,
                    "/2015-03-31/functions/unknown-runtime",
                    ""
                ))
                .await
                .status(),
            404
        );
    }

    #[tokio::test]
    async fn get_missing_function_returns_404() {
        let handler = LambdaHandler::new();
        let resp = handler
            .handle(request(Method::GET, "/2015-03-31/functions/nope", ""))
            .await;
        assert_eq!(resp.status(), 404);
        assert_eq!(
            resp.headers().get("x-amzn-errortype").unwrap(),
            "ResourceNotFoundException"
        );
    }

    #[tokio::test]
    async fn unknown_operation_returns_501() {
        let registry = ServiceRegistry::with_known_services();
        let handler = register(&registry);
        let capabilities = locallycloud_core::status::runtime_capabilities(&registry);
        assert_eq!(capabilities["lambdaInvoke"]["available"], false);
        assert_eq!(
            capabilities["lambdaInvoke"]["reason"],
            EXECUTION_UNAVAILABLE
        );
        let mut req = request(Method::POST, "/2015-03-31/functions/fn/invocations", "");
        req.headers
            .insert("x-amz-invocation-type", HeaderValue::from_static("Event"));
        let resp = handler.handle(req).await;
        assert_eq!(resp.status(), 501);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["Message"], EXECUTION_UNAVAILABLE);
    }

    #[tokio::test]
    async fn malformed_create_body_returns_400() {
        let handler = LambdaHandler::new();
        let resp = handler
            .handle(request(Method::POST, "/2015-03-31/functions", "{not json"))
            .await;
        assert_eq!(resp.status(), 400);
    }

    struct ZipS3;

    #[async_trait]
    impl NativeHandler for ZipS3 {
        async fn handle(&self, request: ServiceRequest) -> Response {
            if request.method == Method::GET && request.uri.path().ends_with(".zip") {
                Response::builder()
                    .status(200)
                    .body(Body::from(zip_bytes()))
                    .unwrap()
            } else {
                Response::builder()
                    .status(404)
                    .body(Body::from("<Error><Code>NoSuchKey</Code></Error>"))
                    .unwrap()
            }
        }
    }

    #[tokio::test]
    async fn s3_zip_sources_cover_create_update_and_layers() {
        let registry = ServiceRegistry::with_known_services();
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            Arc::new(ZipS3),
        );
        registry.set_internal_dispatcher(Arc::new(
            locallycloud_core::integration::InternalDispatcher::new_shared(
                &registry,
                locallycloud_core::proxy::ProxyConfig {
                    backend_url: "http://127.0.0.1:1".into(),
                    upstream_timeout: Duration::from_secs(1),
                },
                locallycloud_core::proxy::LegacyHealth::new(false),
                "us-east-1".into(),
                "000000000000".into(),
            ),
        ));
        let handler = LambdaHandler::with_parts(Arc::downgrade(&registry), None);

        let create = create_body(
            "s3-fn",
            serde_json::json!({
                "S3Bucket": "artifacts",
                "S3Key": "functions/code.zip",
                "S3ObjectVersion": "v1"
            }),
        );
        let response = handler
            .handle(request(Method::POST, "/2015-03-31/functions", &create))
            .await;
        assert_eq!(response.status(), 201);

        let update = serde_json::json!({
            "S3Bucket": "artifacts",
            "S3Key": "updates/code.zip"
        })
        .to_string();
        let response = handler
            .handle(request(
                Method::PUT,
                "/2015-03-31/functions/s3-fn/code",
                &update,
            ))
            .await;
        assert_eq!(response.status(), 200);

        let layer = serde_json::json!({
            "Content": { "S3Bucket": "artifacts", "S3Key": "layers/code.zip" }
        })
        .to_string();
        let response = handler
            .handle(request(
                Method::POST,
                "/2018-10-31/layers/libs/versions",
                &layer,
            ))
            .await;
        assert_eq!(response.status(), 201);
    }

    pub(super) async fn create_fn(handler: &LambdaHandler) {
        let create_body = create_body("fn", serde_json::json!({ "ZipFile": zip_base64() }));
        let resp = handler
            .handle(request(Method::POST, "/2015-03-31/functions", &create_body))
            .await;
        assert_eq!(resp.status(), 201);
    }

    #[tokio::test]
    async fn account_settings_reservation_updates_and_competing_writes_share_one_quota() {
        async fn call(h: &LambdaHandler, req: ServiceRequest) -> (u16, Value) {
            let response = h.handle(req).await;
            let status = response.status().as_u16();
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
        }
        let h = Arc::new(LambdaHandler::with_concurrency_config(
            LambdaConcurrencyConfig::new(10, 2).unwrap(),
        ));
        for name in ["fn", "other", "third"] {
            let input = create_body(name, json!({"ZipFile":zip_base64()}));
            assert_eq!(
                h.handle(request(Method::POST, "/2015-03-31/functions", &input))
                    .await
                    .status(),
                201
            );
        }
        let settings = "/2016-08-19/account-settings";
        let body = call(&h, request(Method::GET, settings, "")).await.1;
        assert_eq!(
            body["AccountLimit"],
            json!({"ConcurrentExecutions":10,"UnreservedConcurrentExecutions":10})
        );
        assert_eq!(body["AccountUsage"]["FunctionCount"], 3);
        assert!(body["AccountUsage"]["TotalCodeSize"].as_u64().unwrap() > 0);
        let path = "/2017-10-31/functions/fn/concurrency";
        for _ in 0..2 {
            assert_eq!(
                call(
                    &h,
                    request(Method::PUT, path, r#"{"ReservedConcurrentExecutions":8}"#)
                )
                .await
                .0,
                200
            );
        }
        let rejected = h
            .handle(request(
                Method::PUT,
                "/2017-10-31/functions/other/concurrency",
                r#"{"ReservedConcurrentExecutions":1}"#,
            ))
            .await;
        assert_eq!(rejected.status(), 400);
        assert_eq!(
            rejected.headers()["x-amzn-errortype"],
            "InvalidParameterValueException"
        );
        assert_eq!(
            call(
                &h,
                request(Method::GET, "/2019-09-30/functions/other/concurrency", "")
            )
            .await
            .1,
            json!({})
        );
        assert_eq!(
            call(&h, request(Method::GET, settings, "")).await.1["AccountLimit"]
                ["UnreservedConcurrentExecutions"],
            2
        );
        for (account, region) in [("111111111111", "us-east-1"), ("000000000000", "eu-west-1")] {
            let mut req = request(Method::GET, settings, "");
            req.account_id = account.into();
            req.region = region.into();
            let body = call(&h, req).await.1;
            assert_eq!(body["AccountLimit"]["UnreservedConcurrentExecutions"], 10);
            assert_eq!(body["AccountUsage"]["FunctionCount"], 0);
        }
        assert_eq!(
            call(
                &h,
                request(Method::PUT, path, r#"{"ReservedConcurrentExecutions":6}"#)
            )
            .await
            .0,
            200
        );
        let mut writes = Vec::new();
        for name in ["other", "third"] {
            let h = h.clone();
            writes.push(tokio::spawn(async move {
                let path = format!("/2017-10-31/functions/{name}/concurrency");
                (
                    name,
                    call(
                        &h,
                        request(Method::PUT, &path, r#"{"ReservedConcurrentExecutions":2}"#),
                    )
                    .await
                    .0,
                )
            }));
        }
        let a = writes.remove(0).await.unwrap();
        let b = writes.remove(0).await.unwrap();
        assert!(
            matches!((a.1, b.1), (200, 400) | (400, 200)),
            "{a:?}, {b:?}"
        );
        let winner = if a.1 == 200 { a.0 } else { b.0 };
        assert_eq!(
            call(
                &h,
                request(
                    Method::DELETE,
                    &format!("/2015-03-31/functions/{winner}"),
                    ""
                )
            )
            .await
            .0,
            204
        );
        assert_eq!(
            call(&h, request(Method::GET, settings, "")).await.1["AccountLimit"]
                ["UnreservedConcurrentExecutions"],
            4
        );
        assert_eq!(call(&h, request(Method::DELETE, path, "")).await.0, 204);
        assert_eq!(
            call(&h, request(Method::GET, settings, "")).await.1["AccountLimit"]
                ["UnreservedConcurrentExecutions"],
            10
        );
        for value in ["-1", "1.5", "4294967296"] {
            let body = format!("{{\"ReservedConcurrentExecutions\":{value}}}");
            assert_eq!(call(&h, request(Method::PUT, path, &body)).await.0, 400);
        }
    }

    #[tokio::test]
    async fn concurrency_routes_via_handler() {
        async fn read(handler: &LambdaHandler, request: ServiceRequest) -> Value {
            let response = handler.handle(request).await;
            assert_eq!(response.status(), 200);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            serde_json::from_slice(&body).unwrap()
        }
        let handler = LambdaHandler::new();
        create_fn(&handler).await;
        let get_path = "/2019-09-30/functions/fn/concurrency";
        let write_path = "/2017-10-31/functions/fn/concurrency";
        assert_eq!(
            read(&handler, request(Method::GET, get_path, "")).await,
            serde_json::json!({})
        );
        for value in [0, 3] {
            let body = serde_json::json!({"ReservedConcurrentExecutions": value}).to_string();
            assert_eq!(
                handler
                    .handle(request(Method::PUT, write_path, &body))
                    .await
                    .status(),
                200
            );
            assert_eq!(
                read(&handler, request(Method::GET, get_path, "")).await,
                serde_json::json!({"ReservedConcurrentExecutions": value})
            );
        }
        assert_eq!(read(&handler, request(Method::GET,
            "/2019-09-30/functions/arn%3Aaws%3Alambda%3Aus-east-1%3A000000000000%3Afunction%3Afn/concurrency", "")).await,
            serde_json::json!({"ReservedConcurrentExecutions":3}));
        assert_eq!(
            read(
                &handler,
                request(
                    Method::GET,
                    "/2019-09-30/functions/000000000000%3Afunction%3Afn/concurrency",
                    ""
                )
            )
            .await,
            serde_json::json!({"ReservedConcurrentExecutions":3})
        );
        for path in [
            "/2019-09-30/functions/arn%3Aaws%3Alambda%3Aus-east-1%3A111111111111%3Afunction%3Afn/concurrency",
            "/2019-09-30/functions/111111111111%3Afunction%3Afn/concurrency",
        ] {
            assert_eq!(handler.handle(request(Method::GET,path, "")).await.status(),501);
        }
        for scope in [("111111111111", "us-east-1"), ("000000000000", "us-west-2")] {
            let mut foreign = request(Method::GET, get_path, "");
            foreign.account_id = scope.0.into();
            foreign.region = scope.1.into();
            assert_eq!(handler.handle(foreign).await.status(), 404);
        }
        assert_eq!(
            handler
                .handle(request(
                    Method::GET,
                    "/2019-09-30/functions/missing/concurrency",
                    ""
                ))
                .await
                .status(),
            404
        );
        assert_eq!(
            handler
                .handle(request(Method::DELETE, write_path, ""))
                .await
                .status(),
            204
        );
        assert_eq!(
            read(&handler, request(Method::GET, get_path, "")).await,
            serde_json::json!({})
        );
    }

    #[tokio::test]
    async fn url_config_routes_via_handler() {
        let handler = LambdaHandler::new();
        create_fn(&handler).await;
        let resp = handler
            .handle(request(
                Method::POST,
                "/2021-10-31/functions/fn/url",
                r#"{"AuthType":"NONE"}"#,
            ))
            .await;
        assert_eq!(resp.status(), 201);
        let resp = handler
            .handle(request(Method::GET, "/2021-10-31/functions/fn/url", ""))
            .await;
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn event_invoke_routes_via_handler() {
        let handler = LambdaHandler::new();
        create_fn(&handler).await;
        let resp = handler
            .handle(request(
                Method::PUT,
                "/2019-09-25/functions/fn/event-invoke-config",
                r#"{"MaximumRetryAttempts":1}"#,
            ))
            .await;
        assert_eq!(resp.status(), 200);
        let resp = handler
            .handle(request(
                Method::GET,
                "/2019-09-25/functions/fn/event-invoke-config/list",
                "",
            ))
            .await;
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn provisioned_concurrency_routes_via_handler() {
        let handler = LambdaHandler::new();
        create_fn(&handler).await;
        // Publish a version to qualify.
        let pv = handler
            .handle(request(
                Method::POST,
                "/2015-03-31/functions/fn/versions",
                "",
            ))
            .await;
        assert_eq!(pv.status(), 201);

        // $LATEST is rejected.
        let bad = handler
            .handle(request(
                Method::PUT,
                "/2019-09-30/functions/fn/provisioned-concurrency?Qualifier=$LATEST",
                r#"{"ProvisionedConcurrentExecutions":2}"#,
            ))
            .await;
        assert_eq!(bad.status(), 400);

        // A published version qualifier succeeds (202).
        let put = handler
            .handle(request(
                Method::PUT,
                "/2019-09-30/functions/fn/provisioned-concurrency?Qualifier=1",
                r#"{"ProvisionedConcurrentExecutions":2}"#,
            ))
            .await;
        assert_eq!(put.status(), 202);

        let get = handler
            .handle(request(
                Method::GET,
                "/2019-09-30/functions/fn/provisioned-concurrency?Qualifier=1",
                "",
            ))
            .await;
        assert_eq!(get.status(), 200);

        let list = handler
            .handle(request(
                Method::GET,
                "/2019-09-30/functions/fn/provisioned-concurrency?List=ALL",
                "",
            ))
            .await;
        assert_eq!(list.status(), 200);

        let del = handler
            .handle(request(
                Method::DELETE,
                "/2019-09-30/functions/fn/provisioned-concurrency?Qualifier=1",
                "",
            ))
            .await;
        assert_eq!(del.status(), 204);
    }

    #[tokio::test]
    async fn event_source_mapping_crud_via_handler() {
        let registry = ServiceRegistry::with_known_services();
        locallycloud_sqs::register(&registry);
        // Exercise real scoped SQS dispatch with a service-only SNS resource policy.
        // This evaluator checks role/action boundaries; queue-policy evaluation is native.
        use locallycloud_core::integration::authorization::{
            AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
            ServiceRoleAuthorizationRequest,
        };
        use locallycloud_core::integration::InternalDispatcher;
        use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
        use std::sync::atomic::{AtomicBool, Ordering};
        struct ExecutionAuthorization(AtomicBool);
        impl AuthorizationEvaluator for ExecutionAuthorization {
            fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
                Ok(())
            }
            fn authorize_service_role_execution(
                &self,
                req: ServiceRoleAuthorizationRequest,
            ) -> Result<(), AuthorizationError> {
                assert_eq!(req.service_principal, "lambda.amazonaws.com");
                assert!(req.source_arn.is_none());
                assert_eq!(req.resource, "arn:aws:sqs:us-east-1:000000000000:q");
                assert!(matches!(
                    req.action.as_str(),
                    "sqs:GetQueueAttributes" | "sqs:ReceiveMessage" | "sqs:DeleteMessage"
                ));
                if self.0.load(Ordering::Relaxed)
                    && req.role_arn == "arn:aws:iam::000000000000:role/r"
                {
                    Ok(())
                } else {
                    Err(AuthorizationError::Denied)
                }
            }
        }
        #[async_trait]
        impl NativeHandler for ExecutionAuthorization {
            async fn handle(&self, _: ServiceRequest) -> Response {
                http::Response::new(Body::empty())
            }
        }
        let authorization = Arc::new(ExecutionAuthorization(AtomicBool::new(true)));
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            authorization.clone(),
            authorization.clone(),
        );
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        )));
        let handler = LambdaHandler::with_parts(Arc::downgrade(&registry), None);
        create_fn(&handler).await;
        let source_arn = "arn:aws:sqs:us-east-1:000000000000:q";
        let create_request = request(
            Method::POST,
            "/2015-03-31/event-source-mappings",
            &json!({
                "FunctionName": "fn",
                "EventSourceArn": source_arn,
                "BatchSize": 5
            })
            .to_string(),
        );
        let missing = handler.handle(create_request.clone()).await;
        assert_eq!(missing.status(), 400);
        assert!(handler.esm.list(None, None).is_empty());

        let sqs = registry.native_handler(&ServiceName::new("sqs")).unwrap();
        let resource_policy = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"sns.amazonaws.com"},"Action":"sqs:SendMessage","Resource":source_arn}]}).to_string();
        let mut queue_request = request(
            Method::POST,
            "/",
            &json!({"QueueName":"q","Attributes":{"Policy":resource_policy}}).to_string(),
        );
        queue_request.headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonSQS.CreateQueue"),
        );
        assert_eq!(sqs.handle(queue_request).await.status(), 200);

        authorization.0.store(false, Ordering::Relaxed);
        assert_eq!(handler.handle(create_request.clone()).await.status(), 400);
        assert!(handler.esm.list(None, None).is_empty());
        authorization.0.store(true, Ordering::Relaxed);
        // Create an SQS ESM with the function role, not an anonymous/service caller.
        let create = handler.handle(create_request).await;
        assert_eq!(create.status(), 202);
        let bytes = axum::body::to_bytes(create.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let uuid = v["UUID"].as_str().unwrap().to_string();
        assert_eq!(v["BatchSize"], 5);
        assert_eq!(v["State"], "Disabled");
        assert_eq!(v["LastProcessingResult"], "ComputeUnavailable");

        let source = SqsBatchSource::new(
            Arc::downgrade(&registry),
            handler.store.clone(),
            "arn:aws:lambda:us-east-1:000000000000:function:fn",
            source_arn,
            "000000000000",
            "us-east-1",
        )
        .unwrap();
        let mut send = request(Method::POST, "/", &json!({"QueueUrl":"https://sqs.us-east-1.amazonaws.com/000000000000/q","MessageBody":"notification"}).to_string());
        send.headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonSQS.SendMessage"),
        );
        send.headers.insert(http::header::AUTHORIZATION, HeaderValue::from_static("AWS4-HMAC-SHA256 Credential=test/20261006/us-east-1/sqs/aws4_request, SignedHeaders=host, Signature=test"));
        assert_eq!(sqs.handle(send).await.status(), 200);
        let records = source.poll(1, Duration::ZERO).await.unwrap();
        assert_eq!(records.len(), 1);
        authorization.0.store(false, Ordering::Relaxed);
        assert!(source.ack(&[records[0].ack_token.clone()]).await.is_err());
        authorization.0.store(true, Ordering::Relaxed);
        source.ack(&[records[0].ack_token.clone()]).await.unwrap();
        crate::control_plane::update_function_configuration(
            &handler.store,
            "us-east-1",
            "000000000000",
            "fn",
            &json!({"Role":"arn:aws:iam::000000000000:role/revoked"}),
            None,
        )
        .unwrap();
        assert!(source.validate().await.is_err());

        // Get, list, update (disable), delete.
        let get = handler
            .handle(request(
                Method::GET,
                &format!("/2015-03-31/event-source-mappings/{uuid}"),
                "",
            ))
            .await;
        assert_eq!(get.status(), 200);
        let list = handler
            .handle(request(
                Method::GET,
                "/2015-03-31/event-source-mappings",
                "",
            ))
            .await;
        assert_eq!(list.status(), 200);
        let invalid = handler
            .handle(request(
                Method::PUT,
                &format!("/2015-03-31/event-source-mappings/{uuid}"),
                r#"{"BatchSize":15}"#,
            ))
            .await;
        assert_eq!(invalid.status(), 400);
        let large = handler
            .handle(request(
                Method::PUT,
                &format!("/2015-03-31/event-source-mappings/{uuid}"),
                r#"{"BatchSize":15,"MaximumBatchingWindowInSeconds":1}"#,
            ))
            .await;
        assert_eq!(large.status(), 202);
        let large_body = axum::body::to_bytes(large.into_body(), usize::MAX)
            .await
            .unwrap();
        let large_json: serde_json::Value = serde_json::from_slice(&large_body).unwrap();
        assert_eq!(large_json["BatchSize"], 15);
        assert_eq!(large_json["MaximumBatchingWindowInSeconds"], 1);
        let malformed = handler
            .handle(request(
                Method::PUT,
                &format!("/2015-03-31/event-source-mappings/{uuid}"),
                r#"{"BatchSize":20,"Enabled":"false"}"#,
            ))
            .await;
        assert_eq!(malformed.status(), 400);
        assert_eq!(handler.esm.get(&uuid).unwrap().batch_size, 15);
        let upd = handler
            .handle(request(
                Method::PUT,
                &format!("/2015-03-31/event-source-mappings/{uuid}"),
                r#"{"Enabled":false}"#,
            ))
            .await;
        assert_eq!(upd.status(), 202);
        let del = handler
            .handle(request(
                Method::DELETE,
                &format!("/2015-03-31/event-source-mappings/{uuid}"),
                "",
            ))
            .await;
        assert_eq!(del.status(), 202);
        // Gone.
        let get2 = handler
            .handle(request(
                Method::GET,
                &format!("/2015-03-31/event-source-mappings/{uuid}"),
                "",
            ))
            .await;
        assert_eq!(get2.status(), 404);
    }

    #[tokio::test]
    async fn event_source_mapping_tags_encoded_scope_and_restart() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::current_dir()
            .unwrap()
            .join(".kiro/localcloud-tmp")
            .join(format!("lambda-esm-tags-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state =
            Arc::new(locallycloud_state::StateDb::open(directory.join("state.sqlite")).unwrap());
        let handler = LambdaHandler::new();
        handler.esm.attach_state(state.clone()).unwrap();
        let mapping=create_mapping("us-east-1","arn:aws:lambda:us-east-1:000000000000:function:fn",
            &json!({"EventSourceArn":"arn:aws:sqs:us-east-1:000000000000:q","Tags":{"created":"yes"}})).unwrap();
        let arn = mapping.to_json()["EventSourceMappingArn"]
            .as_str()
            .unwrap()
            .to_string();
        handler.esm.insert(mapping.clone()).unwrap();
        let path = format!("/2017-03-31/tags/{}", arn.replace(':', "%3A"));
        let list = handler.handle(request(Method::GET, &path, "")).await;
        assert_eq!(list.status(), 200);
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(list.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["Tags"]["created"], "yes");
        assert_eq!(
            handler
                .handle(request(
                    Method::POST,
                    &path,
                    r#"{"Tags":{"team":"ledger","created":"updated"}}"#
                ))
                .await
                .status(),
            204
        );
        assert_eq!(
            handler
                .handle(request(Method::POST, &path, r#"{"Tags":{"bad":7}}"#))
                .await
                .status(),
            400
        );
        let mut cross = request(Method::GET, &path, "");
        cross.region = "eu-west-1".into();
        assert_eq!(handler.handle(cross).await.status(), 404);
        let mut cross = request(Method::POST, &path, r#"{"Tags":{"intruder":"yes"}}"#);
        cross.account_id = "111111111111".into();
        assert_eq!(handler.handle(cross).await.status(), 404);
        assert_eq!(
            handler
                .handle(request(
                    Method::DELETE,
                    &format!("{path}?tagKeys=created"),
                    ""
                ))
                .await
                .status(),
            204
        );
        drop(handler);
        let restored = LambdaHandler::new();
        restored.esm.attach_state(state.clone()).unwrap();
        let list = restored.handle(request(Method::GET, &path, "")).await;
        assert_eq!(list.status(), 200);
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(list.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body, json!({"Tags":{"team":"ledger"}}));
        restored.esm.remove(&mapping.uuid).unwrap();
        assert_eq!(
            restored
                .handle(request(Method::GET, &path, ""))
                .await
                .status(),
            404
        );
        drop(restored);
        drop(state);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn layer_routes_via_handler() {
        let handler = LambdaHandler::new();
        let layer_body = serde_json::json!({
            "Content": { "ZipFile": zip_base64() }
        })
        .to_string();
        let resp = handler
            .handle(request(
                Method::POST,
                "/2018-10-31/layers/libs/versions",
                &layer_body,
            ))
            .await;
        assert_eq!(resp.status(), 201);
        let resp = handler
            .handle(request(Method::GET, "/2018-10-31/layers", ""))
            .await;
        assert_eq!(resp.status(), 200);
        let resp = handler
            .handle(request(
                Method::GET,
                "/2018-10-31/layers/libs/versions/1",
                "",
            ))
            .await;
        assert_eq!(resp.status(), 200);
        let resp = handler
            .handle(request(
                Method::GET,
                "/2018-10-31/layers/libs/versions/9",
                "",
            ))
            .await;
        assert_eq!(resp.status(), 404);
    }

    #[test]
    fn esm_trace_header_reads_first_sqs_record_system_attribute() {
        let trace = "Root=1-5759e988-bd862e3fe1be46a994272793;Sampled=1";
        let sqs = serde_json::json!({"Records": [
            {"attributes": {"AWSTraceHeader": trace}},
            {"attributes": {"AWSTraceHeader": "Root=1-00000000-000000000000000000000000"}}
        ]});
        assert_eq!(esm_trace_header(&sqs).as_deref(), Some(trace));
        let kinesis = serde_json::json!({"Records": [{"kinesis": {"data": ""}}]});
        assert_eq!(esm_trace_header(&kinesis), None);
        assert_eq!(esm_trace_header(&serde_json::json!({"Records": []})), None);
    }

    use locallycloud_compute::runtime::{
        ComputeRuntime, RuntimeError, TaskHandle, TaskSpec, TaskState,
    };

    /// A guest that records each invocation's `Lambda-Runtime-Trace-Id` header.
    struct TraceRecordingGuest(Arc<Mutex<Vec<String>>>);

    #[async_trait]
    impl ComputeRuntime for TraceRecordingGuest {
        async fn start_task(&self, id: &str, spec: &TaskSpec) -> Result<TaskHandle, RuntimeError> {
            let api = spec.env.get("AWS_LAMBDA_RUNTIME_API").cloned().unwrap();
            let traces = self.0.clone();
            tokio::spawn(async move {
                let client = reqwest::Client::new();
                loop {
                    let Ok(next) = client
                        .get(format!("http://{api}/2018-06-01/runtime/invocation/next"))
                        .send()
                        .await
                    else {
                        break;
                    };
                    if next.status() == 204 {
                        break;
                    }
                    let header = |name: &str| {
                        next.headers()
                            .get(name)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_string()
                    };
                    let rid = header("Lambda-Runtime-Aws-Request-Id");
                    traces
                        .lock()
                        .unwrap()
                        .push(header("Lambda-Runtime-Trace-Id"));
                    let _ = client
                        .post(format!(
                            "http://{api}/2018-06-01/runtime/invocation/{rid}/response"
                        ))
                        .body("null")
                        .send()
                        .await;
                }
            });
            Ok(TaskHandle {
                task_id: id.to_string(),
                state: TaskState::Running,
            })
        }
        async fn stop_task(&self, id: &str) -> Result<TaskHandle, RuntimeError> {
            Ok(TaskHandle {
                task_id: id.to_string(),
                state: TaskState::Stopped,
            })
        }
        async fn release_task(&self, _: &str) -> Result<(), RuntimeError> {
            Ok(())
        }
        async fn get_output(&self, _: &str) -> Result<String, RuntimeError> {
            Ok(String::new())
        }
    }

    #[tokio::test]
    async fn internal_invoke_continues_caller_trace_root() {
        use crate::code_store::CodeStore;
        use crate::runtime_api::InvocationBroker;
        let broker = Arc::new(InvocationBroker::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = listener.local_addr().unwrap().to_string();
        let server_broker = broker.clone();
        tokio::spawn(async move {
            axum::serve(listener, crate::runtime_api_server::router(server_broker))
                .await
                .unwrap()
        });
        let tmp = std::env::temp_dir().join(format!("lc-internal-trace-{}", uuid::Uuid::new_v4()));
        let traces = Arc::new(Mutex::new(Vec::new()));
        let executor = Arc::new(Executor::new(
            broker,
            Arc::new(CodeStore::new(tmp.join("code"))),
            tmp.join("rootfs"),
            Arc::new(TraceRecordingGuest(traces.clone())),
            base,
            "http://127.0.0.1:4566",
            "test",
            "test",
        ));
        let handler = LambdaHandler::with_executor(executor);
        let created = handler
            .handle(request(
                Method::POST,
                "/2015-03-31/functions",
                &create_body("fn", serde_json::json!({"ZipFile": zip_base64()})),
            ))
            .await;
        assert_eq!(created.status(), 201);
        let root = "Root=1-5759e988-bd862e3fe1be46a994272793";
        let api: &dyn LambdaInternalApi = &handler;
        for trace_header in [
            Some(format!("{root};Parent=53995c3f42cd8ad8;Sampled=1")),
            Some(format!("{root};{}", "x".repeat(MAX_TRACE_HEADER_LEN))),
            None,
        ] {
            api.invoke(LambdaInvokeRequest {
                call: LambdaCallContext {
                    source_service: "test".into(),
                    account_id: "000000000000".into(),
                    region: "us-east-1".into(),
                    request_id: "rid".into(),
                    caller_arn: None,
                },
                function_name: "fn".into(),
                qualifier: None,
                payload: SensitivePayload::new(b"{}".to_vec()),
                trace_header,
            })
            .await
            .unwrap();
        }
        let traces = traces.lock().unwrap().clone();
        assert_eq!(traces.len(), 3);
        assert!(
            traces[0].starts_with(&format!("{root};Parent=")),
            "{}",
            traces[0]
        );
        assert!(!traces[0].contains("Parent=53995c3f42cd8ad8"));
        // PassThrough keeps the caller's sampling decision.
        assert!(traces[0].ends_with(";Sampled=1"));
        for trace in &traces[1..] {
            assert!(
                trace.starts_with("Root=1-") && !trace.starts_with(root),
                "{trace}"
            );
        }
        handler.shutdown().await;
        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }
}

#[cfg(test)]
mod durability_tests;
