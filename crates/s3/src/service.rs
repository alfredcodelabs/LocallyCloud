//! S3 service handler: REST-XML operation selection by method + request shape + query
//! sub-resource markers, registered `Native` in the Core registry.

use locallycloud_core::observability::log_service_error;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tracing::{error, warn};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use http::{HeaderValue, Method};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::{
    verified_caller, AuthorizationEvaluator, AuthorizationRequest,
};
use locallycloud_core::integration::correlation::CorrelationContext;
use locallycloud_core::integration::delivery::{
    AsyncDeliveryPolicy, CrossServiceCall, DeliveryEngine,
};
use locallycloud_core::integration::identity::CallerIdentity;
use locallycloud_core::integration::{
    extract_x_amz_credential, InternalDispatcher, RequestIdentity,
};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use locallycloud_state::StateDb;
use serde::{Deserialize, Serialize};

use crate::addr::{resolve_with_endpoint, Shape};
use crate::error::{S3Error, S3StartupError};
use crate::notifications::{self, DeliveryTarget, EventType};
use crate::ops::{self, Ctx};
use crate::persistence::S3Persistence;
use crate::presign;
use crate::query::QueryParams;
use crate::select;
use crate::store::AccountStore;
use crate::{S3Config, S3CredentialSources};

#[path = "control_tags.rs"]
mod control_tags;

mod replication;

mod lifecycle;

const OBJECT_TAGGING_QUERY: &str = "tagging";
const GET_OBJECT_TAGGING: &str = "s3:GetObjectTagging";
const GET_OBJECT_VERSION_TAGGING: &str = "s3:GetObjectVersionTagging";

const OBJECT_LOCK_QUERY: &str = "object-lock";
const GET_BUCKET_OBJECT_LOCK: &str = "s3:GetBucketObjectLockConfiguration";
const PUT_BUCKET_OBJECT_LOCK: &str = "s3:PutBucketObjectLockConfiguration";
const PUT_BUCKET_VERSIONING: &str = "s3:PutBucketVersioning";
const CLOUDFRONT_SERVICE_PRINCIPAL: &str = "cloudfront.amazonaws.com";

#[derive(Clone, Copy)]
enum BucketRead {
    Location,
    Policy,
    Versioning,
    Versions,
    Uploads,
    Acl,
    Cors,
    Tagging,
    Lifecycle,
    Encryption,
    Website,
    RequestPayment,
    Accelerate,
    Logging,
    Notification,
    ObjectLock,
    OwnershipControls,
    PublicAccessBlock,
}

/// The natively-implemented S3 service.
pub struct S3Handler {
    endpoint_hostname: String,
    config: S3Config,
    credential_sources: Arc<S3CredentialSources>,
    store: Arc<AccountStore>,
    mrap: Arc<crate::mrap::Store>,
    registry: Weak<ServiceRegistry>,
    notification_tx: mpsc::Sender<NotificationJob>,
    notification_rx: Mutex<Option<mpsc::Receiver<NotificationJob>>>,
    persistence: Option<S3Persistence>,
    mutation_lock: Arc<tokio::sync::Mutex<()>>,
    namespace_gate: Arc<tokio::sync::RwLock<()>>,
    persisted_in_route: AtomicBool,
    poisoned: AtomicBool,
    lifecycle_worker: lifecycle::Worker,
}

// A bounded queue wakes the worker. Persistent handlers replay committed outbox rows.
pub(super) const MAX_PENDING_NOTIFICATIONS: i64 = 100_000;

struct NotificationJob {
    dispatcher: Arc<InternalDispatcher>,
    request_id: String,
    account_id: String,
    region: String,
    deliveries: Vec<notifications::DeliveryRequest>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct StoredDelivery {
    request_id: String,
    account_id: String,
    region: String,
    target: DeliveryTarget,
    arn: Option<String>,
    method: String,
    uri: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl StoredDelivery {
    fn from_request(
        req: &ServiceRequest,
        account: &str,
        delivery: &notifications::DeliveryRequest,
    ) -> Self {
        Self {
            request_id: req.request_id.clone(),
            account_id: account.into(),
            region: req.region.clone(),
            target: delivery.target,
            arn: delivery.arn.clone(),
            method: delivery.method.to_string(),
            uri: delivery.uri.to_string(),
            headers: delivery
                .headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
                .collect(),
            body: delivery.body.to_vec(),
        }
    }

    fn into_request(
        self,
    ) -> Result<(String, String, String, notifications::DeliveryRequest), String> {
        let mut headers = http::HeaderMap::new();
        for (name, value) in self.headers {
            let name = http::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|error| error.to_string())?;
            let value = HeaderValue::from_bytes(&value).map_err(|error| error.to_string())?;
            headers.append(name, value);
        }
        Ok((
            self.request_id,
            self.account_id,
            self.region,
            notifications::DeliveryRequest {
                target: self.target,
                arn: self.arn,
                method: self
                    .method
                    .parse()
                    .map_err(|error: http::method::InvalidMethod| error.to_string())?,
                uri: self
                    .uri
                    .parse()
                    .map_err(|error: http::uri::InvalidUri| error.to_string())?,
                headers,
                body: self.body.into(),
            },
        ))
    }
}

async fn deliver_notification(
    dispatcher: Arc<InternalDispatcher>,
    request_id: &str,
    account_id: &str,
    region: &str,
    delivery: notifications::DeliveryRequest,
) -> bool {
    let target = delivery.target;
    let call = || CrossServiceCall {
        source_service: ServiceName::new("s3"),
        account_id: account_id.to_string(),
        region: region.to_string(),
        method: delivery.method.clone(),
        uri: delivery.uri.clone(),
        headers: delivery.headers.clone(),
        body: delivery.body.clone(),
        identity: CallerIdentity::ServicePrincipal {
            service: "s3".to_string(),
        },
        correlation: CorrelationContext {
            flow_id: request_id.to_string(),
            span_id: CorrelationContext::root().span_id,
        },
        pattern: None,
    };
    let source = delivery
        .headers
        .get("x-locallycloud-source-arn")
        .and_then(|arn| arn.to_str().ok());
    let engine = DeliveryEngine::new(dispatcher).with_source_arn(source);
    if target == DeliveryTarget::EventBridge {
        for attempt in 0..3 {
            let response = engine.deliver_sync(call()).await;
            let status = response.status().as_u16();
            if (200..300).contains(&status) {
                if let Ok(body) = axum::body::to_bytes(response.into_body(), 1024 * 1024).await {
                    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&body) {
                        if value
                            .get("FailedEntryCount")
                            .and_then(serde_json::Value::as_u64)
                            == Some(0)
                        {
                            return true;
                        }
                    }
                }
            } else if matches!(
                DeliveryEngine::classify(status),
                locallycloud_core::integration::delivery::FailureClass::Terminal
            ) {
                break;
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_millis(25_u64 << attempt)).await;
            }
        }
        log_service_error(
            "s3",
            Some("DeliverNotification"),
            request_id,
            "eventbridge_notification_failed",
            500,
        );
        return false;
    }
    let policy = AsyncDeliveryPolicy {
        max_attempts: 3,
        on_failure: None,
    };
    if target == DeliveryTarget::Replication {
        let result = engine.deliver_async(call(), &policy).await;
        return match result {
            Ok(()) => true,
            Err(ref error) => {
                error.class == locallycloud_core::integration::delivery::FailureClass::Terminal
            }
        };
    }
    match engine.deliver_async(call(), &policy).await {
        Ok(_) => true,
        Err(_) => {
            log_service_error(
                "s3",
                Some("DeliverNotification"),
                request_id,
                "notification_delivery_failed",
                500,
            );
            false
        }
    }
}

fn is_account_id(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_s3_control(req: &ServiceRequest, host: Option<&str>) -> bool {
    if req.headers.contains_key("x-amz-account-id") {
        return true;
    }
    if host.is_some_and(|host| host.to_ascii_lowercase().contains("s3-control")) {
        return true;
    }
    let segments = req
        .uri
        .path()
        .trim_matches('/')
        .split('/')
        .collect::<Vec<_>>();
    segments.as_slice() == ["v20180820", "configuration", "publicAccessBlock"]
        || matches!(
            segments.as_slice(),
            [account, "v20180820", "configuration", "publicAccessBlock"]
                if is_account_id(account)
        )
}

fn control_account(req: &ServiceRequest, host: Option<&str>) -> String {
    if let Some(account) = req
        .headers
        .get("x-amz-account-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
    {
        return account.to_string();
    }
    if let Some(account) = QueryParams::parse(req.uri.query()).get("accountId") {
        return account.to_string();
    }
    if let Some(account) = req
        .uri
        .path()
        .trim_matches('/')
        .split('/')
        .next()
        .filter(|segment| is_account_id(segment))
    {
        return account.to_string();
    }
    if let Some(account) = host
        .and_then(|host| host.split('.').next())
        .filter(|segment| is_account_id(segment))
    {
        return account.to_string();
    }
    req.account_id.clone()
}

impl Default for S3Handler {
    fn default() -> Self {
        Self::new()
    }
}

impl S3Handler {
    pub fn new() -> Self {
        Self::with_registry(Weak::new())
    }

    fn with_registry(registry: Weak<ServiceRegistry>) -> Self {
        Self::with_registry_and_config(registry, S3Config::default()).expect("valid S3 defaults")
    }

    fn with_registry_and_config(
        registry: Weak<ServiceRegistry>,
        config: S3Config,
    ) -> Result<Self, String> {
        Self::with_registry_config_and_sources(
            registry,
            config,
            Arc::new(S3CredentialSources::default()),
        )
    }

    fn with_registry_config_and_sources(
        registry: Weak<ServiceRegistry>,
        config: S3Config,
        credential_sources: Arc<S3CredentialSources>,
    ) -> Result<Self, String> {
        config.validate()?;
        let (notification_tx, notification_rx) = mpsc::channel(config.notification_queue_capacity);
        Ok(S3Handler {
            endpoint_hostname: "aws.localhost".into(),
            config,
            credential_sources,
            store: Arc::new(AccountStore::new()),
            mrap: Arc::new(crate::mrap::Store::default()),
            registry,
            notification_tx,
            notification_rx: Mutex::new(Some(notification_rx)),
            persistence: None,
            mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            namespace_gate: Arc::new(tokio::sync::RwLock::new(())),
            persisted_in_route: AtomicBool::new(false),
            poisoned: AtomicBool::new(false),
            lifecycle_worker: lifecycle::Worker::default(),
        })
    }

    fn with_state_and_config(
        registry: Weak<ServiceRegistry>,
        state: Arc<StateDb>,
        config: S3Config,
        credential_sources: Arc<S3CredentialSources>,
    ) -> Result<Self, S3StartupError> {
        let storage_keys = crate::encryption::StorageKeys::persistent(&state)
            .map_err(|_| S3StartupError::StorageKey)?;
        Self::load_state(
            registry,
            state,
            storage_keys,
            true,
            config,
            credential_sources,
        )
    }

    /// Load offline migration state without replaying notification work.
    pub fn for_migration(
        registry: &Arc<ServiceRegistry>,
        state: Arc<StateDb>,
    ) -> Result<Self, String> {
        let storage_keys = crate::encryption::StorageKeys::persistent(&state).map_err(|_| {
            "S3 storage key unavailable; check LOCALLYCLOUD_KMS_MASTER_KEY and state database"
                .to_string()
        })?;
        Self::load_state(
            Arc::downgrade(registry),
            state,
            storage_keys,
            false,
            S3Config::default(),
            Arc::new(S3CredentialSources::default()),
        )
        .map_err(|error| error.to_string())
    }

    #[cfg(test)]
    fn with_storage_keys(
        registry: Weak<ServiceRegistry>,
        state: Arc<StateDb>,
        storage_keys: crate::encryption::StorageKeys,
    ) -> Result<Self, String> {
        Self::load_state(
            registry,
            state,
            storage_keys,
            true,
            S3Config::default(),
            Arc::new(S3CredentialSources::default()),
        )
        .map_err(|error| error.to_string())
    }

    fn load_state(
        registry: Weak<ServiceRegistry>,
        state: Arc<StateDb>,
        storage_keys: crate::encryption::StorageKeys,
        replay_notifications: bool,
        config: S3Config,
        credential_sources: Arc<S3CredentialSources>,
    ) -> Result<Self, S3StartupError> {
        let mrap = Arc::new(
            crate::mrap::Store::with_state(state.clone())
                .map_err(|_| S3StartupError::AccessPointState)?,
        );
        let persistence = S3Persistence::new(state)?;
        let mut handler =
            Self::with_registry_config_and_sources(registry, config, credential_sources)
                .map_err(|_| S3StartupError::Configuration)?;
        handler.mrap = mrap;
        Arc::get_mut(&mut handler.store)
            .expect("new S3 store")
            .storage_keys = Arc::new(storage_keys);
        persistence
            .restore(&handler.store)
            .map_err(|_| S3StartupError::MetadataRestore)?;
        if persistence.remove_orphan_blobs().is_err() {
            warn!(
                service = "s3",
                operation = "RestoreState",
                cause_code = "orphan_blob_cleanup_failed",
                "S3 orphan blob cleanup at startup failed"
            );
        }
        let has_pending = persistence
            .has_pending()
            .map_err(|_| S3StartupError::NotificationOutbox)?;
        handler.persistence = Some(persistence);
        if has_pending && replay_notifications {
            handler.start_notification_worker();
        }
        Ok(handler)
    }

    /// Explicit administrative migration: each bucket is committed atomically.
    /// Legacy bodies stay readable until this is requested; no migration runs at startup.
    pub async fn migrate_legacy_encryption(
        &self,
        request: &ServiceRequest,
    ) -> Result<usize, S3Error> {
        let _mutation = self.mutation_lock.lock().await;
        let _namespace = self.namespace_gate.write().await;
        if self.poisoned.load(Ordering::Acquire) {
            return Err(S3Error::InternalError);
        }
        let mut migrated = 0;
        for name in self.store.list_names(&request.account_id) {
            let bucket = self
                .store
                .get(&request.account_id, &name)
                .ok_or(S3Error::NoSuchBucket)?;
            let original = bucket.read().await.clone();
            let mut updated = original.clone();
            let dispatcher = self
                .registry
                .upgrade()
                .and_then(|registry| registry.internal_dispatcher());
            let ctx = Ctx {
                store: &self.store,
                account: &request.account_id,
                storage_account: &request.account_id,
                copy_source_account: None,
                region: &updated.region,
                request_id: &request.request_id,
                dispatcher,
                delegated_identity: None,
                strict_external: false,
                kms_call_timeout: self.config.kms_call_timeout(),
                identity: Some(RequestIdentity {
                    account_id: request.account_id.clone(),
                    access_key_id: request
                        .headers
                        .get(http::header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .and_then(RequestIdentity::access_key_from_authorization),
                    arn: None,
                }),
            };
            let mut count = 0;
            for (key, object) in &mut updated.objects {
                if !matches!(object.body, crate::store::StoredBody::Encrypted(_)) {
                    object.body =
                        ops::encrypt_body(&ctx, &name, key, &object.body, &object.encryption)
                            .await?;
                    count += 1;
                }
            }
            for (key, versions) in &mut updated.versions {
                for version in versions {
                    if let crate::store::VersionValue::Object(object) = &mut version.value {
                        if !matches!(object.body, crate::store::StoredBody::Encrypted(_)) {
                            object.body = ops::encrypt_body(
                                &ctx,
                                &name,
                                key,
                                &object.body,
                                &object.encryption,
                            )
                            .await?;
                            count += 1;
                        }
                    }
                }
            }
            for upload in updated.uploads.values_mut() {
                if upload.key_envelope.is_none() {
                    upload.key_envelope = Some(
                        ops::encrypt_body(
                            &ctx,
                            &name,
                            &upload.key,
                            &crate::store::StoredBody::Inline(bytes::Bytes::new()),
                            &upload.encryption,
                        )
                        .await?,
                    );
                    count += 1;
                }
                for part in upload.parts.values_mut() {
                    if !matches!(part.body, crate::store::StoredBody::Encrypted(_)) {
                        part.body = ops::encrypt_body(
                            &ctx,
                            &name,
                            &upload.key,
                            &part.body,
                            &upload.encryption,
                        )
                        .await?;
                        count += 1;
                    }
                }
            }
            if count > 0 {
                *bucket.write().await = updated;
                if let Err(error) =
                    self.persist_bucket(&request.account_id, Some(&name), Vec::new())
                {
                    *bucket.write().await = original;
                    return Err(error);
                }
                migrated += count;
            }
        }
        Ok(migrated)
    }

    fn request_shape(&self, request: &ServiceRequest) -> Result<Shape, S3Error> {
        let host = request
            .headers
            .get("host")
            .and_then(|value| value.to_str().ok());
        Ok(
            match crate::mrap::data::resolve(&self.mrap, host, request.uri.path())? {
                Some((_, shape, _)) => shape,
                None => resolve_with_endpoint(host, request.uri.path(), &self.endpoint_hostname),
            },
        )
    }

    fn persist_request(
        &self,
        req: &ServiceRequest,
        storage_account: &str,
        notifications: Vec<StoredDelivery>,
    ) -> Result<(), S3Error> {
        let host = req.headers.get("host").and_then(|v| v.to_str().ok());
        if is_s3_control(req, host) {
            return self.persist_bucket(&control_account(req, host), None, notifications);
        }
        match self.request_shape(req)? {
            Shape::Bucket(name) | Shape::Object(name, _) => {
                self.persist_bucket(storage_account, Some(&name), notifications)
            }
            Shape::Service => Ok(()),
        }
    }
    #[cfg(test)]
    fn persist(&self, notifications: Vec<StoredDelivery>) -> Result<(), S3Error> {
        let Some(persistence) = &self.persistence else {
            return Ok(());
        };
        let payload = self.store.durable_snapshot(&persistence.blobs)?;
        persistence
            .save(&payload, &notifications)
            .map_err(|_| S3Error::InternalError)
    }
    fn persist_bucket(
        &self,
        account: &str,
        bucket: Option<&str>,
        notifications: Vec<StoredDelivery>,
    ) -> Result<(), S3Error> {
        self.persist_buckets(account, &[bucket], notifications)
    }

    fn persist_buckets(
        &self,
        account: &str,
        buckets: &[Option<&str>],
        notifications: Vec<StoredDelivery>,
    ) -> Result<(), S3Error> {
        let Some(persistence) = &self.persistence else {
            return Ok(());
        };
        // No yield after mutation: cancellation cannot release mutation_lock while a
        // transaction is still running and let a later request overwrite it.
        let commit = || {
            let mut rows = Vec::new();
            for bucket in buckets {
                rows.extend(
                    self.store
                        .durable_delta(account, *bucket, &persistence.blobs)?,
                );
            }
            persistence
                .save_delta(&rows, &notifications, self.store.durable_next_id())
                .map_err(|_| S3Error::InternalError)
        };
        let result = if tokio::runtime::Handle::current().runtime_flavor()
            == tokio::runtime::RuntimeFlavor::MultiThread
        {
            tokio::task::block_in_place(commit)
        } else {
            commit()
        };
        if result.is_err() {
            self.poisoned.store(true, Ordering::Release);
        } else {
            self.persisted_in_route.store(true, Ordering::Release);
        }
        result
    }

    /// Caller holds mutation admission and the namespace write gate. Failed writes
    /// stay failed; reload committed metadata before allowing any dirty RAM reads.
    fn recover_committed_state(&self) -> Result<(), S3Error> {
        if !self.poisoned.load(Ordering::Acquire) {
            return Ok(());
        }
        let persistence = self.persistence.as_ref().ok_or(S3Error::InternalError)?;
        let restore = || persistence.restore(&self.store);
        let result = if tokio::runtime::Handle::current().runtime_flavor()
            == tokio::runtime::RuntimeFlavor::MultiThread
        {
            tokio::task::block_in_place(restore)
        } else {
            restore()
        };
        result.map_err(|_| S3Error::InternalError)?;
        self.poisoned.store(false, Ordering::Release);
        Ok(())
    }

    fn start_notification_worker(&self) {
        let receiver = self
            .notification_rx
            .lock()
            .expect("notification worker lock")
            .take();
        let Some(mut receiver) = receiver else {
            return;
        };
        if let Some(persistence) = self.persistence.clone() {
            let registry = self.registry.clone();
            let retry_interval = Duration::from_millis(self.config.notification_retry_interval_ms);
            tokio::spawn(async move {
                let mut retry = tokio::time::interval(retry_interval);
                let mut cursor = 0_i64;
                let mut cycle_end = 0_i64;
                loop {
                    tokio::select! {
                        _ = retry.tick() => {}
                        job = receiver.recv() => { if job.is_none() { return; } }
                    }
                    let Some(dispatcher) = registry
                        .upgrade()
                        .and_then(|registry| registry.internal_dispatcher())
                    else {
                        continue;
                    };
                    if cursor == 0 {
                        let db = persistence.clone();
                        cycle_end = match tokio::task::spawn_blocking(move || db.max_outbox_id())
                            .await
                        {
                            Ok(Ok(id)) => id,
                            Ok(Err(_)) => {
                                error!(service = "s3", cause_code = "outbox_watermark_read_failed");
                                continue;
                            }
                            Err(_) => {
                                error!(service = "s3", cause_code = "outbox_watermark_task_failed");
                                continue;
                            }
                        };
                    }
                    let db = persistence.clone();
                    let pending = match tokio::task::spawn_blocking(move || {
                        db.load_outbox(cursor, cycle_end)
                    })
                    .await
                    {
                        Ok(Ok(pending)) => pending,
                        Ok(Err(_)) => {
                            error!(service = "s3", cause_code = "outbox_read_failed");
                            continue;
                        }
                        Err(_) => {
                            error!(service = "s3", cause_code = "outbox_read_task_failed");
                            continue;
                        }
                    };
                    if let Some((last, _)) = pending.last() {
                        cursor = *last;
                        if cursor >= cycle_end {
                            cursor = 0;
                        }
                    } else {
                        cursor = 0;
                    }
                    for (id, stored) in pending {
                        let (request_id, account_id, region, delivery) = match stored.into_request()
                        {
                            Ok(delivery) => delivery,
                            Err(_) => {
                                error!(
                                    service = "s3",
                                    cause_code = "outbox_entry_invalid",
                                    outbox_id = id
                                );
                                continue;
                            }
                        };
                        if deliver_notification(
                            dispatcher.clone(),
                            &request_id,
                            &account_id,
                            &region,
                            delivery,
                        )
                        .await
                        {
                            let db = persistence.clone();
                            match tokio::task::spawn_blocking(move || db.delete_outbox(id)).await {
                                Ok(Ok(())) => {}
                                Ok(Err(_)) => {
                                    error!(
                                        service = "s3",
                                        cause_code = "outbox_acknowledgement_failed",
                                        outbox_id = id,
                                        request_id
                                    )
                                }
                                Err(_) => {
                                    error!(
                                        service = "s3",
                                        cause_code = "outbox_acknowledgement_task_failed",
                                        outbox_id = id,
                                        request_id
                                    )
                                }
                            }
                        }
                    }
                }
            });
        } else {
            tokio::spawn(async move {
                while let Some(job) = receiver.recv().await {
                    for delivery in job.deliveries {
                        deliver_notification(
                            job.dispatcher.clone(),
                            &job.request_id,
                            &job.account_id,
                            &job.region,
                            delivery,
                        )
                        .await;
                    }
                }
            });
        }
    }

    async fn max_notification_rows(
        &self,
        req: &ServiceRequest,
        storage_account: &str,
    ) -> Result<i64, S3Error> {
        let (bucket_name, event_count) = match self.request_shape(req)? {
            Shape::Object(bucket, _) => (bucket, 1_usize),
            Shape::Bucket(bucket)
                if req.method == Method::POST
                    && QueryParams::parse(req.uri.query()).has("delete") =>
            {
                let (objects, _) = ops::parse_delete_request(&req.body)?;
                (bucket, objects.len().min(1000))
            }
            _ => return Ok(0),
        };
        let Some(bucket) = self.store.get(storage_account, &bucket_name) else {
            return Ok(0);
        };
        let guard = bucket.read().await;
        let configuration = &guard.notification_configuration;
        let destinations =
            configuration.queues.len() + configuration.topics.len() + configuration.lambdas.len();
        let replication_count = guard
            .replication
            .as_ref()
            .map_or(0, |replication| replication.rules.len());
        let direct = destinations.saturating_mul(event_count);
        let event_bridge = if configuration.event_bridge {
            event_count.div_ceil(10)
        } else {
            0
        };
        Ok(i64::try_from(
            direct
                .saturating_add(event_bridge)
                .saturating_add(replication_count.saturating_mul(event_count)),
        )
        .unwrap_or(i64::MAX))
    }

    async fn run_mutation<F>(
        &self,
        req: &ServiceRequest,
        storage_account: &str,
        mutation: F,
    ) -> Result<Response, S3Error>
    where
        F: Future<Output = Result<ops::MutationResult, S3Error>>,
    {
        // Reserve capacity before polling the mutation future. A committed object must
        // never get a successful response if its notification cannot be enqueued.
        let permit = match self.notification_tx.try_reserve() {
            Ok(permit) => permit,
            Err(TrySendError::Full(_)) => return Ok(Self::slow_down_response(req)),
            Err(TrySendError::Closed(_)) => return Err(S3Error::InternalError),
        };
        if let Some(persistence) = &self.persistence {
            let required = self.max_notification_rows(req, storage_account).await?;
            let check = || persistence.has_capacity(required);
            let capacity = if tokio::runtime::Handle::current().runtime_flavor()
                == tokio::runtime::RuntimeFlavor::MultiThread
            {
                tokio::task::block_in_place(check)
            } else {
                check()
            };
            if !capacity.map_err(|_| S3Error::InternalError)? {
                return Ok(Self::slow_down_response(req));
            }
        }
        let result = mutation.await?;
        let mut deliveries = Self::prepare_deliveries(req, storage_account, &result.events);
        let replication = self
            .queue_replication(storage_account, &result.events)
            .inspect_err(|_| {
                if self.persistence.is_some() {
                    self.poisoned.store(true, Ordering::Release);
                }
            })?;
        deliveries.extend(replication);
        let stored = deliveries
            .iter()
            .map(|delivery| StoredDelivery::from_request(req, storage_account, delivery))
            .collect();
        self.persist_request(req, storage_account, stored)?;
        if !deliveries.is_empty() && self.persistence.is_some() {
            self.start_notification_worker();
        }
        self.publish_deliveries(req, storage_account, deliveries, permit);
        Ok(result.response)
    }

    fn slow_down_response(req: &ServiceRequest) -> Response {
        let host_id = format!("lc2/{}", req.request_id);
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>SlowDown</Code><Message>Please reduce your request rate.</Message><Resource>{}</Resource><RequestId>{}</RequestId><HostId>{}</HostId></Error>",
            crate::xml::escape(req.uri.path()),
            crate::xml::escape(&req.request_id),
            crate::xml::escape(&host_id),
        );
        Response::builder()
            .status(503)
            .header("content-type", "application/xml")
            .header("x-amz-request-id", &req.request_id)
            .header("x-amz-id-2", host_id)
            .body(Body::from(body))
            .expect("S3 SlowDown response is valid")
    }

    /// Attested service delivery can grant ownership only to the bucket owner.
    fn owner_only_service_delivery(req: &ServiceRequest) -> bool {
        use ops::bucket_configuration::{self, ACL_HEADER, OWNER_FULL_CONTROL_ACL};

        req.headers
            .get("x-locallycloud-verified-internal-scope")
            .is_some_and(|v| v == "1")
            && req
                .headers
                .get(ACL_HEADER)
                .is_some_and(|v| v == OWNER_FULL_CONTROL_ACL)
            && !bucket_configuration::has_grant_headers(&req.headers)
            && req
                .headers
                .get(locallycloud_core::integration::identity::PRINCIPAL_HEADER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_suffix(".amazonaws.com"))
                .is_some_and(|v| {
                    !v.is_empty()
                        && v.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
    }

    async fn authorize_object_write(
        &self,
        req: &ServiceRequest,
        bucket: &str,
        key: &str,
    ) -> Result<(), S3Error> {
        self.authorize_action(req, "s3:PutObject", &format!("arn:aws:s3:::{bucket}/{key}"))
            .await
    }

    async fn authorize_action(
        &self,
        req: &ServiceRequest,
        action: &str,
        resource: &str,
    ) -> Result<(), S3Error> {
        self.authorize_action_with_context(req, action, resource, BTreeMap::new())
            .await
    }

    fn attested_internal(req: &ServiceRequest) -> bool {
        req.headers
            .get("x-locallycloud-verified-internal-scope")
            .is_some_and(|value| value == "1")
    }

    fn cloudfront_origin(req: &ServiceRequest) -> bool {
        Self::attested_internal(req)
            && req
                .headers
                .get(locallycloud_core::integration::identity::PRINCIPAL_HEADER)
                .is_some_and(|value| value == CLOUDFRONT_SERVICE_PRINCIPAL)
    }

    fn authenticate_policy_read(
        req: &ServiceRequest,
        evaluator: &dyn AuthorizationEvaluator,
        mut identity: RequestIdentity,
    ) -> Result<RequestIdentity, S3Error> {
        if Self::attested_internal(req) {
            if identity.access_key_id.is_none() {
                return Ok(identity);
            }
            return verified_caller(evaluator, req)
                .map(|(identity, _)| identity)
                .map_err(|_| S3Error::AccessDenied);
        }
        let query_credential = req.uri.query().and_then(extract_x_amz_credential);
        if identity.access_key_id.is_none() {
            identity.access_key_id = query_credential
                .as_deref()
                .and_then(|value| value.split_once('/'))
                .map(|(key, _)| key.to_owned());
        }
        let Some(key) = identity.access_key_id.as_deref() else {
            if req.headers.contains_key(http::header::AUTHORIZATION) || query_credential.is_some() {
                return Err(S3Error::AccessDenied);
            }
            return Ok(identity);
        };
        let account = evaluator
            .credential_account(key)
            .map_err(|_| S3Error::AccessDenied)?
            .ok_or(S3Error::AccessDenied)?;
        if account != identity.account_id
            || !evaluator.verify_sigv4(
                &account,
                &req.method,
                &req.uri,
                &req.headers,
                &req.body,
                &req.region,
                "s3",
            )
        {
            return Err(S3Error::AccessDenied);
        }
        Ok(identity)
    }

    async fn authorize_action_with_context(
        &self,
        req: &ServiceRequest,
        action: &str,
        resource: &str,
        mut context: BTreeMap<String, Vec<String>>,
    ) -> Result<(), S3Error> {
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")));
        let strict = Self::strict_external(req)
            || evaluator
                .as_ref()
                .is_some_and(|evaluator| evaluator.strict_sigv4_required());
        let object_read = matches!(action, "s3:GetObject" | "s3:GetObjectVersion");
        let cloudfront_origin = Self::cloudfront_origin(req);
        if !strict && !object_read && !cloudfront_origin {
            return Ok(());
        }
        let internal = Self::attested_internal(req);
        if strict && !Self::strict_external(req) && !internal {
            return Err(S3Error::AccessDenied);
        }
        let mut identity = RequestIdentity {
            account_id: req.account_id.clone(),
            access_key_id: req
                .headers
                .get(http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(RequestIdentity::access_key_from_authorization),
            arn: None,
        };
        let delegated = locallycloud_core::integration::identity::trusted_role(req).or_else(|| {
            if !internal {
                return None;
            }
            let service = req
                .headers
                .get(locallycloud_core::integration::identity::PRINCIPAL_HEADER)?
                .to_str()
                .ok()?
                .strip_suffix(".amazonaws.com")?;
            (!service.is_empty() && !service.contains('/')).then(|| {
                CallerIdentity::ServicePrincipal {
                    service: service.to_string(),
                }
            })
        });
        let (bucket, key) = match resource.strip_prefix("arn:aws:s3:::") {
            Some(value) => match value.split_once('/') {
                Some((bucket, key)) => (Some(bucket), Some(key)),
                None => (Some(value), None),
            },
            None => (None, None),
        };
        context.insert("aws:requestedregion".into(), vec![req.region.clone()]);
        let tagging_query = (req.method == Method::GET
            && matches!(action, GET_OBJECT_TAGGING | GET_OBJECT_VERSION_TAGGING))
        .then(|| QueryParams::parse(req.uri.query()));
        let tagging_version = tagging_query
            .as_ref()
            .and_then(|query| query.get("versionId"));
        if let Some(version) = tagging_version {
            context.insert("s3:versionid".into(), vec![version.into()]);
        }
        let tagging_key = key.filter(|_| tagging_query.is_some());
        let (owner, policy, ignore_bucket_acls) = if action == "s3:CreateBucket" {
            (req.account_id.clone(), None, false)
        } else if let Some(bucket) = bucket {
            if let Some((owner, state)) = self.store.resource_bucket(bucket) {
                let state = state.read().await;
                if matches!(
                    action,
                    "s3:ListTagsForResource" | "s3:TagResource" | "s3:UntagResource"
                ) {
                    for (key, value) in state.bucket_tags.iter().flat_map(|tags| tags.iter()) {
                        let key = key.to_ascii_lowercase();
                        for condition in ["aws:resourcetag", "s3:buckettag"] {
                            context
                                .entry(format!("{condition}/{key}"))
                                .or_default()
                                .push(value.clone());
                        }
                    }
                }
                // Evaluate IAM before returning a missing object or version error.
                if let Some((object, _)) = tagging_key
                    .and_then(|key| ops::selected_object(&state, key, tagging_version).ok())
                {
                    context.extend(object.tags.iter().map(|(key, value)| {
                        (format!("s3:existingobjecttag/{key}"), vec![value.clone()])
                    }));
                }
                let ignore_acls = state
                    .public_access_block
                    .as_ref()
                    .is_some_and(|block| block.ignore_public_acls);
                (owner, state.policy.clone(), ignore_acls)
            } else {
                (req.account_id.clone(), None, false)
            }
        } else {
            (req.account_id.clone(), None, false)
        };
        if !strict {
            let ignore_public_acls = ignore_bucket_acls
                || self
                    .store
                    .account_public_access_block(&owner)
                    .is_some_and(|block| block.ignore_public_acls);
            if !cloudfront_origin && policy.is_none() && !ignore_public_acls {
                return Ok(());
            }
            if delegated.is_none() {
                identity = Self::authenticate_policy_read(
                    req,
                    evaluator.as_deref().ok_or(S3Error::AccessDenied)?,
                    identity,
                )?;
            }
        }
        let evaluator = evaluator.ok_or(S3Error::AccessDenied)?;
        // AWS preserves owner-root recovery even when the bucket policy denies it.
        if matches!(
            action,
            "s3:GetBucketPolicy" | "s3:PutBucketPolicy" | "s3:DeleteBucketPolicy"
        ) && delegated.is_none()
            && identity.account_id == owner
            && evaluator
                .is_account_root(&identity)
                .map_err(|_| S3Error::AccessDenied)?
        {
            return Ok(());
        }
        if let Some(value) = req
            .headers
            .get("x-amz-content-sha256")
            .and_then(|value| value.to_str().ok())
        {
            context.insert("s3:x-amz-content-sha256".into(), vec![value.into()]);
        }
        if matches!(
            action,
            "s3:PutObject" | "s3:DeleteObject" | "s3:DeleteObjectVersion"
        ) {
            if let Some(value) = req
                .headers
                .get(http::header::IF_MATCH)
                .and_then(|value| value.to_str().ok())
            {
                context.insert("s3:if-match".into(), vec![value.into()]);
            }
        }
        if action == "s3:PutObject" {
            let query = QueryParams::parse(req.uri.query());
            let creates_object = match req.method {
                Method::PUT => !query.has("uploadId"),
                Method::POST => !query.has("uploads"),
                _ => false,
            };
            context.insert(
                "s3:objectcreationoperation".into(),
                vec![creates_object.to_string()],
            );
            for (header, key) in [
                ("if-none-match", "s3:if-none-match"),
                ("x-amz-acl", "s3:x-amz-acl"),
            ] {
                if let Some(value) = req
                    .headers
                    .get(header)
                    .and_then(|value| value.to_str().ok())
                {
                    context.insert(key.into(), vec![value.into()]);
                }
            }
        }
        if req.method == Method::GET && matches!(action, "s3:ListBucket" | "s3:ListBucketVersions")
        {
            let query = QueryParams::parse(req.uri.query());
            context.insert(
                "s3:prefix".into(),
                vec![query.get("prefix").unwrap_or("").into()],
            );
            let max_keys = ops::parse_max_keys(&query)?;
            context.insert("s3:max-keys".into(), vec![max_keys.to_string()]);
            if query.has("delimiter") {
                context.insert(
                    "s3:delimiter".into(),
                    vec![query.get("delimiter").unwrap_or("").into()],
                );
            }
        }
        if let Some(transport) = req
            .headers
            .get("x-locallycloud-verified-secure-transport")
            .and_then(|value| value.to_str().ok())
            .filter(|value| matches!(*value, "true" | "false"))
        {
            context.insert("aws:securetransport".into(), vec![transport.into()]);
        }
        if let Some(ip) = req
            .headers
            .get("x-locallycloud-trusted-peer-ip")
            .and_then(|value| value.to_str().ok())
            .filter(|value| value.parse::<std::net::IpAddr>().is_ok())
        {
            context.insert("aws:sourceip".into(), vec![ip.into()]);
        }
        if internal && matches!(&delegated, Some(CallerIdentity::ServicePrincipal { .. })) {
            for (header, key) in [
                ("x-locallycloud-source-arn", "aws:sourcearn"),
                ("x-locallycloud-source-account", "aws:sourceaccount"),
            ] {
                if let Some(value) = req
                    .headers
                    .get(header)
                    .and_then(|value| value.to_str().ok())
                {
                    context.insert(key.into(), vec![value.into()]);
                }
            }
        }
        let host = req
            .headers
            .get("host")
            .and_then(|value| value.to_str().ok());
        if let Some((point, shape, _)) =
            crate::mrap::data::resolve(&self.mrap, host, req.uri.path())?
        {
            let point_resource = match shape {
                Shape::Object(_, key) => format!("{}/object/{key}", point.arn()),
                Shape::Bucket(_) => point.arn(),
                Shape::Service => return Err(S3Error::AccessDenied),
            };
            context.insert("s3:dataaccesspointarn".into(), vec![point.arn()]);
            context.insert(
                "s3:dataaccesspointaccount".into(),
                vec![point.account.clone()],
            );
            if (point.public_access_block.restrict_public_buckets
                || self
                    .store
                    .account_public_access_block(&point.account)
                    .is_some_and(|block| block.restrict_public_buckets))
                && crate::mrap::control::policy_public(point.policy.as_deref())?
                && req.account_id != point.account
            {
                return Err(S3Error::AccessDenied);
            }
            evaluator
                .authorize_resource_policy_explained(
                    AuthorizationRequest {
                        request_identity: identity.clone(),
                        delegated_identity: delegated.clone(),
                        source_service: "s3".into(),
                        action: action.into(),
                        resource: point_resource,
                        context: context.clone(),
                    },
                    point.policy.as_deref(),
                    &point.account,
                )
                .map_err(S3Error::from)?;
        }
        evaluator
            .authorize_resource_policy_explained(
                AuthorizationRequest {
                    request_identity: identity,
                    delegated_identity: delegated,
                    source_service: "s3".into(),
                    action: action.into(),
                    resource: resource.into(),
                    context,
                },
                policy.as_deref(),
                &owner,
            )
            .map_err(S3Error::from)?;
        if owner != req.account_id
            && matches!(
                action,
                "s3:GetBucketPolicy" | "s3:PutBucketPolicy" | "s3:DeleteBucketPolicy"
            )
        {
            return Err(S3Error::MethodNotAllowed);
        }
        Ok(())
    }

    fn validate_bucket_policy(&self, bucket: &str, body: &[u8]) -> Result<(), S3Error> {
        if body.len() > 20 * 1024 {
            return Err(S3Error::MalformedPolicy(
                "Policy exceeded the maximum allowed size".into(),
            ));
        }
        let document = std::str::from_utf8(body)
            .map_err(|_| S3Error::MalformedPolicy("The policy is not valid UTF-8".into()))?;
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .ok_or_else(|| {
                S3Error::NotImplemented(
                    "bucket policy validation requires the IAM evaluator".into(),
                )
            })?;
        evaluator
            .validate_resource_policy(document)
            .map_err(|error| match error {
                locallycloud_core::integration::authorization::ResourcePolicyError::Malformed(
                    message,
                ) => S3Error::MalformedPolicy(message),
                locallycloud_core::integration::authorization::ResourcePolicyError::Unsupported(
                    message,
                ) => S3Error::NotImplemented(message),
            })?;
        let value: serde_json::Value = serde_json::from_str(document)
            .map_err(|_| S3Error::MalformedPolicy("Invalid policy JSON".into()))?;
        let statements: Vec<&serde_json::Value> = match &value["Statement"] {
            serde_json::Value::Array(values) => values.iter().collect(),
            statement => vec![statement],
        };
        let bucket_arn = format!("arn:aws:s3:::{bucket}");
        let object_prefix = format!("{bucket_arn}/");
        for statement in statements {
            for field in ["Resource", "NotResource"] {
                if let Some(resources) = statement.get(field) {
                    let values: Vec<&serde_json::Value> = match resources {
                        serde_json::Value::Array(values) => values.iter().collect(),
                        resource => vec![resource],
                    };
                    for resource in values {
                        let resource = resource.as_str().ok_or_else(|| {
                            S3Error::MalformedPolicy("Policy resource must be a string".into())
                        })?;
                        if resource != bucket_arn && !resource.starts_with(&object_prefix) {
                            return Err(S3Error::MalformedPolicy(
                                "Policy has invalid resource for this bucket".into(),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn strict_request(&self, req: &ServiceRequest) -> bool {
        Self::strict_external(req)
            || self
                .registry
                .upgrade()
                .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
                .is_some_and(|evaluator| evaluator.strict_sigv4_required())
    }

    fn strict_external(req: &ServiceRequest) -> bool {
        req.headers
            .get("x-locallycloud-verified-external-sigv4")
            .is_some_and(|value| value == "1")
    }

    fn bucket_root_request(shape: &Shape, q: &QueryParams) -> bool {
        matches!(shape, Shape::Bucket(_)) && q.only_keys(&[])
    }

    fn known_strict_operation(req: &ServiceRequest, shape: &Shape, q: &QueryParams) -> bool {
        if matches!(shape, Shape::Bucket(_))
            && [
                "lifecycle",
                "logging",
                "ownershipControls",
                "tagging",
                "publicAccessBlock",
            ]
            .iter()
            .any(|key| q.has(key) && q.only_keys(&[key]))
        {
            return matches!(req.method, Method::GET | Method::PUT)
                || (req.method == Method::DELETE && !q.has("logging"));
        }
        match (&req.method, shape) {
            (&Method::GET, Shape::Service) => q.only_keys(&[]),
            (&Method::OPTIONS, Shape::Bucket(_) | Shape::Object(_, _)) => true,
            (&Method::GET | &Method::PUT, Shape::Bucket(_)) if q.has(OBJECT_LOCK_QUERY) => {
                q.only_keys(&[OBJECT_LOCK_QUERY])
            }
            (&Method::PUT, Shape::Bucket(_)) => {
                q.only_keys(&[])
                    || (q.only_keys(&["notification"]) && q.has("notification"))
                    || (q.only_keys(&["versioning"]) && q.has("versioning"))
                    || (q.only_keys(&["policy"]) && q.has("policy"))
                    || (q.only_keys(&["encryption"]) && q.has("encryption"))
            }
            (&Method::DELETE, Shape::Bucket(_)) => {
                q.only_keys(&[])
                    || (q.only_keys(&["policy"]) && q.has("policy"))
                    || (q.only_keys(&["encryption"]) && q.has("encryption"))
            }
            (&Method::HEAD, Shape::Bucket(_)) => q.only_keys(&[]),
            (&Method::GET, Shape::Bucket(_)) => {
                (q.only_keys(&["acl"]) && q.has("acl"))
                    || (q.only_keys(&["notification"]) && q.has("notification"))
                    || (q.only_keys(&["versioning"]) && q.has("versioning"))
                    || (q.only_keys(&["policy"]) && q.has("policy"))
                    || (q.only_keys(&["encryption"]) && q.has("encryption"))
                    || (q.has("versions")
                        && q.only_keys(&[
                            "versions",
                            "prefix",
                            "delimiter",
                            "key-marker",
                            "version-id-marker",
                            "max-keys",
                            "encoding-type",
                        ]))
                    || (q.has("uploads")
                        && q.only_keys(&[
                            "uploads",
                            "prefix",
                            "delimiter",
                            "key-marker",
                            "upload-id-marker",
                            "max-uploads",
                            "encoding-type",
                        ]))
                    || q.only_keys(&[
                        "list-type",
                        "prefix",
                        "delimiter",
                        "marker",
                        "max-keys",
                        "encoding-type",
                        "continuation-token",
                        "start-after",
                        "fetch-owner",
                    ])
            }
            (&Method::POST, Shape::Bucket(_)) => q.only_keys(&["delete"]) && q.has("delete"),
            (&Method::POST, Shape::Object(_, _)) => {
                q.only_keys(&["uploads", "uploadId"]) && (q.has("uploads") || q.has("uploadId"))
            }
            (&Method::PUT, Shape::Object(_, _)) => q.only_keys(&["uploadId", "partNumber"]),
            (&Method::GET, Shape::Object(_, _)) => {
                q.only_keys(&["versionId", OBJECT_TAGGING_QUERY])
                    || (q.has("uploadId")
                        && q.only_keys(&["uploadId", "part-number-marker", "max-parts"]))
            }
            (&Method::DELETE, Shape::Object(_, _)) => {
                q.only_keys(&["versionId"]) || (q.has("uploadId") && q.only_keys(&["uploadId"]))
            }
            (&Method::HEAD, Shape::Object(_, _)) => q.only_keys(&["versionId"]),
            _ => false,
        }
    }

    async fn authorize_object_read(
        &self,
        req: &ServiceRequest,
        bucket: &str,
        key: &str,
        version: Option<&str>,
    ) -> Result<(), S3Error> {
        let action = if version.is_some() {
            "s3:GetObjectVersion"
        } else {
            "s3:GetObject"
        };
        self.authorize_action(req, action, &format!("arn:aws:s3:::{bucket}/{key}"))
            .await
    }

    async fn authorize_copy_source(&self, req: &ServiceRequest) -> Result<(), S3Error> {
        let source = req
            .headers
            .get("x-amz-copy-source")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| S3Error::InvalidArgument("x-amz-copy-source is required".into()))?;
        let (bucket, key, version) = ops::parse_copy_source(source)?;
        self.check_expected_owner(req, &bucket, "x-amz-source-expected-bucket-owner")?;
        self.authorize_object_read(req, &bucket, &key, version.as_deref())
            .await
    }

    fn check_expected_owner(
        &self,
        req: &ServiceRequest,
        bucket: &str,
        header: &str,
    ) -> Result<(), S3Error> {
        let Some(expected) = req.headers.get(header) else {
            return Ok(());
        };
        if self
            .store
            .resource_bucket(bucket)
            .is_some_and(|(owner, _)| expected.to_str().ok() != Some(owner.as_str()))
        {
            return Err(S3Error::AccessDenied);
        }
        Ok(())
    }

    fn storage_account(&self, req: &ServiceRequest, shape: &Shape) -> String {
        if !Self::cloudfront_origin(req) && !self.strict_request(req) {
            return req.account_id.clone();
        }
        match shape {
            Shape::Bucket(name) | Shape::Object(name, _) => self
                .store
                .resource_bucket(name)
                .map(|(owner, _)| owner)
                .unwrap_or_else(|| req.account_id.clone()),
            Shape::Service => req.account_id.clone(),
        }
    }

    fn prepare_deliveries(
        req: &ServiceRequest,
        storage_account: &str,
        events: &[notifications::ObjectEvent],
    ) -> Vec<notifications::DeliveryRequest> {
        let source_ip = req
            .headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .map(str::trim)
            .unwrap_or("127.0.0.1");
        let deliveries = events
            .iter()
            .flat_map(|event| {
                notifications::delivery_requests(
                    event,
                    storage_account,
                    &req.account_id,
                    &req.region,
                    &req.request_id,
                    source_ip,
                )
            })
            .collect();
        let mut deliveries = notifications::coalesce_event_bridge(deliveries);
        for delivery in &mut deliveries {
            let service = match delivery.target {
                DeliveryTarget::Lambda => "lambda",
                DeliveryTarget::Queue => "sqs",
                DeliveryTarget::Topic => "sns",
                DeliveryTarget::EventBridge => "events",
                DeliveryTarget::Replication => "s3",
            };
            if let Ok(value) = HeaderValue::from_str(&format!(
                "AWS4-HMAC-SHA256 Credential={}/19700101/{}/{}/aws4_request",
                storage_account, req.region, service
            )) {
                delivery.headers.insert("authorization", value);
            }
        }
        deliveries
    }

    fn publish_deliveries(
        &self,
        req: &ServiceRequest,
        storage_account: &str,
        deliveries: Vec<notifications::DeliveryRequest>,
        permit: mpsc::Permit<'_, NotificationJob>,
    ) {
        if deliveries.is_empty() {
            return;
        }
        let Some(dispatcher) = self
            .registry
            .upgrade()
            .and_then(|registry| registry.internal_dispatcher())
        else {
            warn!(
                request_id = req.request_id,
                service = "s3",
                cause_code = "notification_worker_unavailable",
                "S3 notification worker unavailable; committed outbox will retry"
            );
            return;
        };
        let job = NotificationJob {
            dispatcher,
            request_id: req.request_id.clone(),
            account_id: storage_account.into(),
            region: req.region.clone(),
            deliveries,
        };
        self.start_notification_worker();
        permit.send(job);
    }

    async fn route(
        &self,
        req: &ServiceRequest,
        storage_account: &str,
    ) -> Result<Response, S3Error> {
        if req.headers.keys().any(|name| {
            name.as_str().contains("server-side-encryption-customer")
                || name == "x-amz-server-side-encryption-context"
        }) {
            if req.method == Method::GET && QueryParams::parse(req.uri.query()).has("part") {
                return Err(S3Error::InvalidRequest(
                    "Encryption request headers are not supported for GetPart".into(),
                ));
            }
            return Err(S3Error::NotImplemented(
                "SSE-C and additional KMS encryption context are not implemented".into(),
            ));
        }
        let host = req.headers.get("host").and_then(|v| v.to_str().ok());
        let q = QueryParams::parse(req.uri.query());
        let dispatcher = self
            .registry
            .upgrade()
            .and_then(|registry| registry.internal_dispatcher());
        let copy_source_account = if self.strict_request(req) {
            req.headers
                .get("x-amz-copy-source")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| ops::parse_copy_source(value).ok())
                .and_then(|(bucket, _, _)| self.store.resource_bucket(&bucket))
                .map(|(owner, _)| owner)
        } else {
            None
        };
        let ctx = Ctx {
            store: &self.store,
            account: &req.account_id,
            storage_account,
            copy_source_account: copy_source_account.as_deref(),
            region: &req.region,
            request_id: &req.request_id,
            dispatcher,
            delegated_identity: locallycloud_core::integration::identity::trusted_role(req),
            strict_external: Self::strict_external(req),
            kms_call_timeout: self.config.kms_call_timeout(),
            identity: Some(RequestIdentity {
                account_id: req.account_id.clone(),
                access_key_id: req
                    .headers
                    .get(http::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .and_then(RequestIdentity::access_key_from_authorization),
                arn: None,
            }),
        };
        if is_s3_control(req, host) {
            if let Some(arn) = control_tags::resource_arn(req.uri.path()) {
                return self.control_tags(req, arn, &q, host).await;
            }
            if self.strict_request(req) {
                return Err(S3Error::NotImplemented(
                    "strict IAM authorization is not mapped for S3 Control".into(),
                ));
            }
            let account = control_account(req, host);
            if !req
                .uri
                .path()
                .ends_with("/v20180820/configuration/publicAccessBlock")
            {
                return Err(S3Error::NotImplemented(format!(
                    "S3 Control operation not supported: {} {}",
                    req.method,
                    req.uri.path()
                )));
            }
            return match req.method {
                Method::PUT => ops::put_account_public_access_block(&ctx, &account, &req.body),
                Method::GET => ops::get_account_public_access_block(&ctx, &account),
                Method::DELETE => ops::delete_account_public_access_block(&ctx, &account),
                _ => Err(S3Error::NotImplemented(format!(
                    "S3 Control operation not supported: {} {}",
                    req.method,
                    req.uri.path()
                ))),
            };
        }

        if presign::is_presigned_url(req) {
            if !matches!(req.method, Method::GET | Method::PUT) {
                return Err(S3Error::AccessDenied);
            }
            if !Self::strict_external(req) {
                presign::validate_url(req, &self.credential_sources).await?;
            }
        }

        let shape = self.request_shape(req)?;
        if let Shape::Bucket(bucket) | Shape::Object(bucket, _) = &shape {
            use ops::bucket_configuration::{self, ACL_HEADER};

            self.check_expected_owner(req, bucket, "x-amz-expected-bucket-owner")?;
            if req.method == Method::PUT && q.has("acl") {
                let state = bucket_configuration::ownership_enforced(&ctx, bucket).await?;
                return Err(if state {
                    S3Error::AccessControlListNotSupported
                } else {
                    S3Error::NotImplemented("ACL updates are not supported".into())
                });
            }
            let creating = req.method == Method::PUT && Self::bucket_root_request(&shape, &q);
            if !creating
                && self.strict_request(req)
                && (req.headers.contains_key(ACL_HEADER)
                    || bucket_configuration::has_grant_headers(&req.headers))
            {
                bucket_configuration::validate_acl(&ctx, bucket, &req.headers).await?;
                if !bucket_configuration::ownership_enforced(&ctx, bucket).await?
                    && !Self::owner_only_service_delivery(req)
                {
                    return Err(S3Error::NotImplemented(
                        "strict object ACL grants and ownership modes are not implemented".into(),
                    ));
                }
            }
        }
        if let Shape::Bucket(name) = &shape {
            if q.has("default-storage-class") {
                if !q.only_keys(&["default-storage-class"]) {
                    return Err(S3Error::InvalidArgument(
                        "Conflicting bucket subresources".into(),
                    ));
                }
                let action = match req.method {
                    Method::GET => "s3:GetBucketDefaultStorageClass",
                    Method::PUT => "s3:PutBucketDefaultStorageClass",
                    _ => return Err(S3Error::MethodNotAllowed),
                };
                self.authorize_action(req, action, &format!("arn:aws:s3:::{name}"))
                    .await?;
                return match req.method {
                    Method::GET => ops::default_storage_class::get(&ctx, name).await,
                    Method::PUT => {
                        ops::default_storage_class::put(&ctx, name, &req.headers, req.body.clone())
                            .await
                    }
                    _ => Err(S3Error::MethodNotAllowed),
                };
            }
        }
        if let Shape::Object(bucket, key) = &shape {
            if q.has("part") {
                if req.method != Method::GET || !q.only_keys(&["part", "partNumber", "uploadId"]) {
                    return Err(S3Error::InvalidArgument("Invalid GetPart request".into()));
                }
                let upload_id = q
                    .get("uploadId")
                    .ok_or_else(|| S3Error::InvalidArgument("uploadId is required".into()))?;
                let (action, incomplete) =
                    ops::multipart_read::authorize_scope(&ctx, bucket, key, upload_id).await;
                let resource = format!("arn:aws:s3:::{bucket}/{key}");
                self.authorize_action(req, action, &resource).await?;
                if incomplete {
                    self.authorize_action(req, "s3:GetIncompleteUpload", &resource)
                        .await?;
                }
                let part = ops::multipart_read::prepare(
                    &ctx,
                    bucket,
                    key,
                    upload_id,
                    q.get("partNumber"),
                    &req.headers,
                )
                .await?;
                return ops::multipart_read::read(&ctx, bucket, key, part, &req.headers).await;
            }
        }
        if let Shape::Bucket(name) = &shape {
            use crate::replication::{ACTION_GET, ACTION_PUT, JOB_QUERY, QUERY};
            if q.has(JOB_QUERY) {
                if !q.only_keys(&[JOB_QUERY]) {
                    return Err(S3Error::AccessDenied);
                }
                return self.receive_replication(req, &ctx, name).await;
            }
            if q.has(QUERY) {
                if !q.only_keys(&[QUERY]) {
                    return Err(S3Error::InvalidArgument(
                        "Conflicting bucket subresources".into(),
                    ));
                }
                let action = match req.method {
                    Method::GET => ACTION_GET,
                    Method::PUT | Method::DELETE => ACTION_PUT,
                    _ => return Err(S3Error::MethodNotAllowed),
                };
                self.authorize_action(req, action, &format!("arn:aws:s3:::{name}"))
                    .await?;
                return match req.method {
                    Method::GET => ops::get_bucket_replication(&ctx, name).await,
                    Method::PUT => self.put_replication(req, storage_account, name).await,
                    Method::DELETE => ops::delete_bucket_replication(&ctx, name).await,
                    _ => Err(S3Error::MethodNotAllowed),
                };
            }
        }
        if self.strict_request(req) && !Self::known_strict_operation(req, &shape, &q) {
            return Err(S3Error::NotImplemented(
                "strict IAM authorization is not mapped for this S3 operation".into(),
            ));
        }
        if let Shape::Bucket(name) = &shape {
            use ops::bucket_configuration::{self, Kind};
            let configuration = [
                (
                    "lifecycle",
                    Kind::Lifecycle,
                    "s3:GetLifecycleConfiguration",
                    "s3:PutLifecycleConfiguration",
                ),
                (
                    "logging",
                    Kind::Logging,
                    "s3:GetBucketLogging",
                    "s3:PutBucketLogging",
                ),
                (
                    "ownershipControls",
                    Kind::Ownership,
                    "s3:GetBucketOwnershipControls",
                    "s3:PutBucketOwnershipControls",
                ),
            ]
            .into_iter()
            .find(|(key, ..)| q.has(key));
            if let Some((key, kind, read, write)) = configuration {
                if !q.only_keys(&[key]) {
                    return Err(S3Error::InvalidArgument(
                        "Conflicting bucket subresources".into(),
                    ));
                }
                self.authorize_action(
                    req,
                    if req.method == Method::GET {
                        read
                    } else {
                        write
                    },
                    &format!("arn:aws:s3:::{name}"),
                )
                .await?;
                return match req.method {
                    Method::GET => bucket_configuration::get(&ctx, name, kind).await,
                    Method::PUT => bucket_configuration::put(&ctx, name, kind, &req.body).await,
                    Method::DELETE if key != "logging" => {
                        bucket_configuration::delete(&ctx, name, kind).await
                    }
                    _ => Err(S3Error::MethodNotAllowed),
                };
            }
        }
        match (&req.method, &shape) {
            (&Method::GET, Shape::Service) => {
                self.authorize_action(req, "s3:ListAllMyBuckets", "*")
                    .await?;
                ops::list_buckets(&ctx).await
            }
            (&Method::OPTIONS, Shape::Bucket(b) | Shape::Object(b, _)) => {
                ops::options_bucket(&ctx, b, &req.headers).await
            }
            (&Method::PUT, Shape::Bucket(b)) if q.has("encryption") => {
                self.authorize_action(
                    req,
                    "s3:PutEncryptionConfiguration",
                    &format!("arn:aws:s3:::{b}"),
                )
                .await?;
                ops::put_bucket_encryption(&ctx, b, &req.body).await
            }
            (&Method::PUT, Shape::Bucket(b)) if q.has("notification") => {
                self.authorize_action(
                    req,
                    "s3:PutBucketNotification",
                    &format!("arn:aws:s3:::{b}"),
                )
                .await?;
                ops::put_bucket_notification(&ctx, b, &req.body).await
            }
            (&Method::PUT, Shape::Bucket(b)) if q.has("versioning") => {
                self.authorize_action(req, PUT_BUCKET_VERSIONING, &format!("arn:aws:s3:::{b}"))
                    .await?;
                ops::put_bucket_versioning(&ctx, b, &req.body).await
            }
            (&Method::PUT, Shape::Bucket(b)) if q.has("tagging") => {
                self.authorize_action(req, "s3:PutBucketTagging", &format!("arn:aws:s3:::{b}"))
                    .await?;
                ops::put_bucket_tagging(&ctx, b, &req.body).await
            }
            (&Method::PUT, Shape::Bucket(b)) if q.has("cors") => {
                ops::put_bucket_cors(&ctx, b, &req.body).await
            }
            (&Method::PUT, Shape::Bucket(b)) if q.has("policy") => {
                self.authorize_action(req, "s3:PutBucketPolicy", &format!("arn:aws:s3:::{b}"))
                    .await?;
                self.validate_bucket_policy(b, &req.body)?;
                ops::put_bucket_policy(&ctx, b, &req.body).await
            }
            (&Method::PUT, Shape::Bucket(b)) if q.has("website") => {
                ops::put_bucket_website(&ctx, b, &req.body).await
            }
            (&Method::PUT, Shape::Bucket(b)) if q.has(OBJECT_LOCK_QUERY) => {
                self.authorize_action(req, PUT_BUCKET_OBJECT_LOCK, &format!("arn:aws:s3:::{b}"))
                    .await?;
                ops::put_bucket_object_lock(&ctx, b, &req.body).await
            }
            (&Method::PUT, Shape::Bucket(b)) if q.has("publicAccessBlock") => {
                self.authorize_action(
                    req,
                    "s3:PutBucketPublicAccessBlock",
                    &format!("arn:aws:s3:::{b}"),
                )
                .await?;
                ops::put_bucket_public_access_block(&ctx, b, &req.body).await
            }
            (&Method::PUT, Shape::Bucket(b)) => {
                let resource = format!("arn:aws:s3:::{b}");
                let configuration = crate::endpoint::create_configuration(&req.body)?;
                let context = configuration
                    .tags
                    .as_ref()
                    .map(control_tags::request_tag_context)
                    .unwrap_or_default();
                self.authorize_action_with_context(
                    req,
                    "s3:CreateBucket",
                    &resource,
                    context.clone(),
                )
                .await?;
                if self.strict_request(req) {
                    ops::bucket_configuration::validate_create_bucket_acl(&req.headers)?;
                }
                if configuration
                    .tags
                    .as_ref()
                    .is_some_and(|tags| !tags.is_empty())
                {
                    self.authorize_action_with_context(req, "s3:TagResource", &resource, context)
                        .await?;
                }
                if req
                    .headers
                    .get("x-amz-bucket-object-lock-enabled")
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.eq_ignore_ascii_case("true"))
                {
                    self.authorize_action(req, PUT_BUCKET_OBJECT_LOCK, &resource)
                        .await?;
                    self.authorize_action(req, PUT_BUCKET_VERSIONING, &resource)
                        .await?;
                }
                ops::create_bucket(&ctx, b, &req.headers, configuration).await
            }
            (&Method::DELETE, Shape::Bucket(b)) if q.has("encryption") => {
                self.authorize_action(
                    req,
                    "s3:PutEncryptionConfiguration",
                    &format!("arn:aws:s3:::{b}"),
                )
                .await?;
                ops::delete_bucket_encryption(&ctx, b).await
            }
            (&Method::DELETE, Shape::Bucket(b)) if q.has("tagging") => {
                self.authorize_action(req, "s3:PutBucketTagging", &format!("arn:aws:s3:::{b}"))
                    .await?;
                ops::delete_bucket_tagging(&ctx, b).await
            }
            (&Method::DELETE, Shape::Bucket(b)) if q.has("cors") => {
                ops::delete_bucket_cors(&ctx, b).await
            }
            (&Method::DELETE, Shape::Bucket(b)) if q.has("policy") => {
                self.authorize_action(req, "s3:DeleteBucketPolicy", &format!("arn:aws:s3:::{b}"))
                    .await?;
                ops::delete_bucket_policy(&ctx, b).await
            }
            (&Method::DELETE, Shape::Bucket(b)) if q.has("publicAccessBlock") => {
                self.authorize_action(
                    req,
                    "s3:PutBucketPublicAccessBlock",
                    &format!("arn:aws:s3:::{b}"),
                )
                .await?;
                ops::delete_bucket_public_access_block(&ctx, b).await
            }
            (&Method::DELETE, Shape::Bucket(_)) if q.has("website") => {
                Err(S3Error::NotImplemented(format!(
                    "operation not supported: {} {}",
                    req.method,
                    req.uri.path()
                )))
            }
            (&Method::DELETE, Shape::Bucket(b)) => {
                self.authorize_action(req, "s3:DeleteBucket", &format!("arn:aws:s3:::{b}"))
                    .await?;
                if self.mrap.attached(storage_account, b)? {
                    return Err(S3Error::BucketHasAccessPointsAttached);
                }
                ops::delete_bucket(&ctx, b).await
            }
            (&Method::HEAD, Shape::Bucket(b)) => {
                self.authorize_action(req, "s3:ListBucket", &format!("arn:aws:s3:::{b}"))
                    .await?;
                ops::head_bucket(&ctx, b).await
            }
            (&Method::GET, Shape::Bucket(b)) => {
                const SUBRESOURCES: &[(&str, BucketRead)] = &[
                    ("location", BucketRead::Location),
                    ("policy", BucketRead::Policy),
                    ("versioning", BucketRead::Versioning),
                    ("versions", BucketRead::Versions),
                    ("uploads", BucketRead::Uploads),
                    ("acl", BucketRead::Acl),
                    ("cors", BucketRead::Cors),
                    ("tagging", BucketRead::Tagging),
                    ("lifecycle", BucketRead::Lifecycle),
                    ("encryption", BucketRead::Encryption),
                    ("website", BucketRead::Website),
                    ("requestPayment", BucketRead::RequestPayment),
                    ("accelerate", BucketRead::Accelerate),
                    ("logging", BucketRead::Logging),
                    ("notification", BucketRead::Notification),
                    (OBJECT_LOCK_QUERY, BucketRead::ObjectLock),
                    ("ownershipControls", BucketRead::OwnershipControls),
                    ("publicAccessBlock", BucketRead::PublicAccessBlock),
                ];
                let subresource = SUBRESOURCES
                    .iter()
                    .find(|(key, _)| q.has(key))
                    .map(|(_, operation)| *operation);
                match subresource {
                    Some(BucketRead::Location) => ops::get_bucket_location(&ctx, b).await,
                    Some(BucketRead::Policy) => {
                        self.authorize_action(
                            req,
                            "s3:GetBucketPolicy",
                            &format!("arn:aws:s3:::{b}"),
                        )
                        .await?;
                        ops::get_bucket_policy(&ctx, b).await
                    }
                    Some(BucketRead::Versioning) => {
                        self.authorize_action(
                            req,
                            "s3:GetBucketVersioning",
                            &format!("arn:aws:s3:::{b}"),
                        )
                        .await?;
                        ops::get_bucket_versioning(&ctx, b).await
                    }
                    Some(BucketRead::Versions) => {
                        self.authorize_action(
                            req,
                            "s3:ListBucketVersions",
                            &format!("arn:aws:s3:::{b}"),
                        )
                        .await?;
                        ops::list_object_versions(&ctx, b, &q).await
                    }
                    Some(BucketRead::Uploads) => {
                        self.authorize_action(
                            req,
                            "s3:ListBucketMultipartUploads",
                            &format!("arn:aws:s3:::{b}"),
                        )
                        .await?;
                        ops::list_multipart_uploads(&ctx, b, &q).await
                    }
                    Some(BucketRead::Acl) => {
                        self.authorize_action(req, "s3:GetBucketAcl", &format!("arn:aws:s3:::{b}"))
                            .await?;
                        ops::get_bucket_acl(&ctx, b).await
                    }
                    Some(BucketRead::Cors) => ops::get_bucket_cors(&ctx, b).await,
                    Some(BucketRead::Tagging) => {
                        self.authorize_action(
                            req,
                            "s3:GetBucketTagging",
                            &format!("arn:aws:s3:::{b}"),
                        )
                        .await?;
                        ops::get_bucket_tagging(&ctx, b).await
                    }
                    Some(BucketRead::Lifecycle) => ops::get_bucket_lifecycle(&ctx, b).await,
                    Some(BucketRead::Encryption) => {
                        self.authorize_action(
                            req,
                            "s3:GetEncryptionConfiguration",
                            &format!("arn:aws:s3:::{b}"),
                        )
                        .await?;
                        ops::get_bucket_encryption(&ctx, b).await
                    }
                    Some(BucketRead::Website) => ops::get_bucket_website(&ctx, b).await,
                    Some(BucketRead::RequestPayment) => {
                        ops::get_bucket_request_payment(&ctx, b).await
                    }
                    Some(BucketRead::Accelerate) => ops::get_bucket_accelerate(&ctx, b).await,
                    Some(BucketRead::Logging) => ops::get_bucket_logging(&ctx, b).await,
                    Some(BucketRead::Notification) => {
                        self.authorize_action(
                            req,
                            "s3:GetBucketNotification",
                            &format!("arn:aws:s3:::{b}"),
                        )
                        .await?;
                        ops::get_bucket_notification(&ctx, b).await
                    }
                    Some(BucketRead::ObjectLock) => {
                        self.authorize_action(
                            req,
                            GET_BUCKET_OBJECT_LOCK,
                            &format!("arn:aws:s3:::{b}"),
                        )
                        .await?;
                        ops::get_bucket_object_lock(&ctx, b).await
                    }
                    Some(BucketRead::OwnershipControls) => {
                        ops::get_bucket_ownership_controls(&ctx, b).await
                    }
                    Some(BucketRead::PublicAccessBlock) => {
                        self.authorize_action(
                            req,
                            "s3:GetBucketPublicAccessBlock",
                            &format!("arn:aws:s3:::{b}"),
                        )
                        .await?;
                        ops::get_bucket_public_access_block(&ctx, b).await
                    }
                    None => {
                        self.authorize_action(req, "s3:ListBucket", &format!("arn:aws:s3:::{b}"))
                            .await?;
                        match q.get("list-type") {
                            Some("2") => ops::list_objects_v2(&ctx, b, &q).await,
                            _ => ops::list_objects_v1(&ctx, b, &q).await,
                        }
                    }
                }
            }
            (&Method::POST, Shape::Bucket(b)) if q.has("delete") => {
                let (objects, _) = ops::parse_delete_request(&req.body)?;
                for (key, version) in objects {
                    let action = if version.is_some() {
                        "s3:DeleteObjectVersion"
                    } else {
                        "s3:DeleteObject"
                    };
                    self.authorize_action(req, action, &format!("arn:aws:s3:::{b}/{key}"))
                        .await?;
                }
                self.run_mutation(
                    req,
                    storage_account,
                    ops::delete_objects(&ctx, b, &req.headers, &req.body),
                )
                .await
            }
            (&Method::POST, Shape::Bucket(b))
                if req
                    .headers
                    .get("content-type")
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| {
                        value.split(';').next().is_some_and(|kind| {
                            kind.trim().eq_ignore_ascii_case("multipart/form-data")
                        })
                    }) =>
            {
                let upload = presign::parse_post(req, b, &self.credential_sources).await?;
                self.authorize_object_write(req, b, &upload.key).await?;
                self.run_mutation(req, storage_account, async {
                    let mut result = ops::put_object_with_event(
                        &ctx,
                        b,
                        &upload.key,
                        &upload.headers,
                        upload.body,
                        EventType::ObjectCreatedPost,
                        "PostObject",
                    )
                    .await?;
                    *result.response.status_mut() = http::StatusCode::from_u16(upload.status)
                        .map_err(|_| S3Error::InternalError)?;
                    Ok(result)
                })
                .await
            }
            (&Method::POST, Shape::Object(b, k)) if q.has("uploads") => {
                self.authorize_object_write(req, b, k).await?;
                ops::create_multipart_upload(&ctx, b, k, &req.headers).await
            }
            (&Method::POST, Shape::Object(b, k))
                if q.has("select") && q.get("select-type") == Some("2") =>
            {
                self.authorize_object_read(req, b, k, q.get("versionId"))
                    .await?;
                let object = ops::read_object_body(&ctx, b, k, q.get("versionId")).await?;
                let body = select::execute(&req.body, &object)?;
                Ok(Response::builder()
                    .status(200)
                    .header("content-type", "application/vnd.amazon.eventstream")
                    .header("x-amz-request-id", ctx.request_id)
                    .body(Body::from(body))
                    .expect("select object response is valid"))
            }
            (&Method::POST, Shape::Object(b, k)) if q.get("uploadId").is_some() => {
                self.authorize_object_write(req, b, k).await?;
                self.run_mutation(
                    req,
                    storage_account,
                    ops::complete_multipart_upload(
                        &ctx,
                        b,
                        k,
                        q.get("uploadId").expect("guarded upload id"),
                        &req.headers,
                        &req.body,
                    ),
                )
                .await
            }
            (&Method::PUT, Shape::Object(b, k)) if q.get("uploadId").is_some() => {
                self.authorize_object_write(req, b, k).await?;
                let upload_id = q.get("uploadId").expect("guarded upload id");
                if req.headers.contains_key("x-amz-copy-source") {
                    self.authorize_copy_source(req).await?;
                    self.run_mutation(
                        req,
                        storage_account,
                        ops::upload_part_copy(
                            &ctx,
                            b,
                            k,
                            upload_id,
                            q.get("partNumber"),
                            &req.headers,
                        ),
                    )
                    .await
                } else {
                    self.run_mutation(
                        req,
                        storage_account,
                        ops::upload_part(
                            &ctx,
                            b,
                            k,
                            upload_id,
                            q.get("partNumber"),
                            &req.headers,
                            req.body.clone(),
                        ),
                    )
                    .await
                }
            }
            (&Method::PUT, Shape::Object(b, k)) if q.has("tagging") => {
                ops::put_object_tagging(&ctx, b, k, q.get("versionId"), &req.body).await
            }
            (&Method::PUT, Shape::Object(b, k)) if q.has("retention") => {
                ops::put_object_retention(&ctx, b, k, q.get("versionId"), &req.headers, &req.body)
                    .await
            }
            (&Method::PUT, Shape::Object(b, k)) if q.has("legal-hold") => {
                ops::put_object_legal_hold(&ctx, b, k, q.get("versionId"), &req.body).await
            }
            (&Method::PUT, Shape::Object(b, k)) => {
                self.authorize_object_write(req, b, k).await?;
                self.run_mutation(req, storage_account, async {
                    if req.headers.contains_key("x-amz-copy-source") {
                        self.authorize_copy_source(req).await?;
                        ops::copy_object(&ctx, b, k, &req.headers).await
                    } else {
                        ops::put_object(&ctx, b, k, &req.headers, req.body.clone()).await
                    }
                })
                .await
            }
            (&Method::GET, Shape::Object(b, k)) if q.has(OBJECT_TAGGING_QUERY) => {
                let version = q.get("versionId");
                let action = match version {
                    Some(_) => GET_OBJECT_VERSION_TAGGING,
                    None => GET_OBJECT_TAGGING,
                };
                self.authorize_action(req, action, &format!("arn:aws:s3:::{b}/{k}"))
                    .await?;
                ops::get_object_tagging(&ctx, b, k, version).await
            }
            (&Method::GET, Shape::Object(b, k)) if q.has("retention") => {
                ops::get_object_retention(&ctx, b, k, q.get("versionId")).await
            }
            (&Method::GET, Shape::Object(b, k)) if q.has("legal-hold") => {
                ops::get_object_legal_hold(&ctx, b, k, q.get("versionId")).await
            }
            (&Method::GET, Shape::Object(b, k)) if q.has("attributes") => {
                self.authorize_object_read(req, b, k, q.get("versionId"))
                    .await?;
                ops::get_object_attributes(&ctx, b, k, &req.headers, q.get("versionId")).await
            }
            (&Method::GET, Shape::Object(b, k)) if q.get("uploadId").is_some() => {
                self.authorize_action(
                    req,
                    "s3:ListMultipartUploadParts",
                    &format!("arn:aws:s3:::{b}/{k}"),
                )
                .await?;
                ops::list_parts(
                    &ctx,
                    b,
                    k,
                    q.get("uploadId").expect("guarded upload id"),
                    &q,
                )
                .await
            }
            (&Method::GET, Shape::Object(b, k)) => {
                self.authorize_object_read(req, b, k, q.get("versionId"))
                    .await?;
                ops::get_object(&ctx, b, k, &req.headers, q.get("versionId")).await
            }
            (&Method::HEAD, Shape::Object(b, k)) => {
                self.authorize_object_read(req, b, k, q.get("versionId"))
                    .await?;
                ops::head_object(&ctx, b, k, &req.headers, q.get("versionId")).await
            }
            (&Method::DELETE, Shape::Object(b, k)) if q.has("tagging") => {
                ops::delete_object_tagging(&ctx, b, k, q.get("versionId")).await
            }
            (&Method::DELETE, Shape::Object(b, k)) if q.get("uploadId").is_some() => {
                self.authorize_action(
                    req,
                    "s3:AbortMultipartUpload",
                    &format!("arn:aws:s3:::{b}/{k}"),
                )
                .await?;
                self.run_mutation(
                    req,
                    storage_account,
                    ops::abort_multipart_upload(
                        &ctx,
                        b,
                        k,
                        q.get("uploadId").expect("guarded upload id"),
                    ),
                )
                .await
            }
            (&Method::DELETE, Shape::Object(b, k)) => {
                let action = if q.get("versionId").is_some() {
                    "s3:DeleteObjectVersion"
                } else {
                    "s3:DeleteObject"
                };
                self.authorize_action(req, action, &format!("arn:aws:s3:::{b}/{k}"))
                    .await?;
                if req
                    .headers
                    .get(http::header::IF_MATCH)
                    .is_some_and(|value| value != "*")
                {
                    self.authorize_object_read(req, b, k, q.get("versionId"))
                        .await?;
                }
                self.run_mutation(
                    req,
                    storage_account,
                    ops::delete_object(&ctx, b, k, q.get("versionId"), &req.headers),
                )
                .await
            }
            _ => Err(S3Error::NotImplemented(format!(
                "operation not supported: {} {}",
                req.method,
                req.uri.path()
            ))),
        }
    }
}

#[async_trait]
impl NativeHandler for S3Handler {
    async fn global_endpoint_region(&self, host: &str) -> Option<String> {
        let hostname = host.to_ascii_lowercase();
        let Some(alias) = crate::mrap::data::alias(Some(&hostname)) else {
            return crate::endpoint::global_region(&hostname, &self.store).await;
        };
        self.mrap
            .alias(&alias)
            .ok()?
            .members
            .iter()
            .filter(|member| member.active)
            .min_by(|a, b| a.region.cmp(&b.region))
            .map(|member| member.region.clone())
    }
    async fn has_global_resources(&self, account: &str) -> Result<bool, &'static str> {
        self.mrap
            .list(account)
            .map(|points| !points.is_empty())
            .map_err(|_| "MRAP inventory unavailable")
    }

    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let _admission = self.mutation_lock.lock().await;
        if self.poisoned.load(Ordering::Acquire) {
            let _namespace = self.namespace_gate.write().await;
            self.recover_committed_state()
                .map_err(|_| "S3 committed state is unavailable")?;
        }
        self.store.resource_regions(account).await
    }

    async fn handle(&self, mut request: ServiceRequest) -> Response {
        let host = request.headers.get("host").and_then(|v| v.to_str().ok());
        if is_s3_control(&request, host) {
            if let Some((operation, selector)) =
                crate::mrap::operation(&request.method, request.uri.path())
            {
                if self.poisoned.load(Ordering::Acquire) {
                    return S3Error::InternalError
                        .into_response(request.uri.path(), &request.request_id);
                }
                if locallycloud_core::integration::sigv4::is_asymmetric(&request.headers) {
                    return S3Error::UnsupportedSignature
                        .into_response(request.uri.path(), &request.request_id);
                }
                let (store, buckets, registry) =
                    (self.mrap.clone(), self.store.clone(), self.registry.clone());
                let (mutation, namespace) =
                    (self.mutation_lock.clone(), self.namespace_gate.clone());
                let resource = request.uri.path().to_string();
                let request_id = request.request_id.clone();
                // Admission and commit survive a disconnected client together. In
                // particular, member buckets cannot be deleted during a detached commit.
                let result = tokio::spawn(async move {
                    let _writer = if operation.mutating() {
                        Some(mutation.lock_owned().await)
                    } else {
                        None
                    };
                    let _write = if operation.mutating() {
                        Some(namespace.clone().write_owned().await)
                    } else {
                        None
                    };
                    let _read = if !operation.mutating() {
                        Some(namespace.read_owned().await)
                    } else {
                        None
                    };
                    crate::mrap::handle(&store, &buckets, &registry, &request, operation, &selector)
                        .await
                })
                .await;
                return match result {
                    Ok(Ok(response)) => response,
                    Ok(Err(error)) => error.into_response(&resource, &request_id),
                    Err(_) => S3Error::InternalError.into_response(&resource, &request_id),
                };
            }
        }
        let shape = match self.request_shape(&request) {
            Ok(shape) => shape,
            Err(error) => return error.into_response(request.uri.path(), &request.request_id),
        };
        let q = QueryParams::parse(request.uri.query());
        let unsigned_trailer = request
            .headers
            .get("x-amz-content-sha256")
            .is_some_and(|value| value == "STREAMING-UNSIGNED-PAYLOAD-TRAILER");
        let data_upload = request.method == Method::PUT
            && matches!(shape, Shape::Object(_, _))
            && !is_s3_control(&request, host)
            && !request.headers.contains_key("x-amz-copy-source")
            && (q.only_keys(&[])
                || (q.get("uploadId").is_some()
                    && q.get("partNumber").is_some()
                    && q.only_keys(&["uploadId", "partNumber"])));
        if unsigned_trailer && !data_upload {
            return S3Error::InvalidRequest(
                "Checksum-trailer streaming is supported only for PutObject and UploadPart".into(),
            )
            .into_response(request.uri.path(), &request.request_id);
        }
        let mutating = matches!(
            request.method,
            Method::PUT | Method::POST | Method::PATCH | Method::DELETE
        ) && !(request.method == Method::POST && q.has("select"));
        // Immutable gate lookup does not read bucket metadata. Independent bucket
        // readers never wait on a different bucket's durable SQL mutation.
        let recovering = self.poisoned.load(Ordering::Acquire);
        let _writer = if mutating || recovering || matches!(shape, Shape::Service) {
            Some(self.mutation_lock.lock().await)
        } else {
            None
        };
        let namespace_change =
            mutating && (is_s3_control(&request, host) || Self::bucket_root_request(&shape, &q));
        let _namespace_write = if namespace_change || recovering {
            Some(self.namespace_gate.write().await)
        } else {
            None
        };
        let _namespace_read = if !namespace_change && !recovering {
            Some(self.namespace_gate.read().await)
        } else {
            None
        };
        if recovering && self.recover_committed_state().is_err() {
            return S3Error::InternalError.into_response(request.uri.path(), &request.request_id);
        }
        let shape = match self.request_shape(&request) {
            Ok(shape) => shape,
            Err(error) => return error.into_response(request.uri.path(), &request.request_id),
        };
        let mrap = match crate::mrap::data::resolve(&self.mrap, host, request.uri.path()) {
            Ok(point) => point,
            Err(error) => return error.into_response(request.uri.path(), &request.request_id),
        };
        let asymmetric = locallycloud_core::integration::sigv4::is_asymmetric(&request.headers);
        if asymmetric != mrap.is_some() {
            return S3Error::UnsupportedSignature
                .into_response(request.uri.path(), &request.request_id);
        }
        if let Some((point, _, region)) = mrap {
            if let Err(error) = crate::mrap::data::validate_operation(&request.method, &shape, &q) {
                return error.into_response(request.uri.path(), &request.request_id);
            }
            if (point.public_access_block.block_public_acls
                || self
                    .store
                    .account_public_access_block(&point.account)
                    .is_some_and(|block| block.block_public_acls))
                && request
                    .headers
                    .get("x-amz-acl")
                    .is_some_and(|value| value != "private" && value != "bucket-owner-full-control")
            {
                return S3Error::AccessDenied
                    .into_response(request.uri.path(), &request.request_id);
            }
            if !locallycloud_core::integration::sigv4::region_permitted(&request.headers, &region) {
                return S3Error::AccessDenied
                    .into_response(request.uri.path(), &request.request_id);
            }
            if request.headers.contains_key("x-amz-copy-source") {
                return S3Error::NotImplemented("MRAP CopyObject is not implemented".into())
                    .into_response(request.uri.path(), &request.request_id);
            }
            request.region = region;
        }
        let storage_account = self.storage_account(&request, &shape);
        let gate = match &shape {
            Shape::Bucket(name) | Shape::Object(name, _) if !is_s3_control(&request, host) => {
                self.store.transaction_gate(&storage_account, name)
            }
            _ => None,
        };
        let _bucket_write = if mutating {
            match &gate {
                Some(gate) => Some(gate.write().await),
                None => None,
            }
        } else {
            None
        };
        let _bucket_read = if !mutating {
            match &gate {
                Some(gate) => Some(gate.read().await),
                None => None,
            }
        } else {
            None
        };
        let resource = request.uri.path().to_string();
        let bucket_region = match &shape {
            Shape::Bucket(name) | Shape::Object(name, _) if !is_s3_control(&request, host) => {
                match self.store.resource_bucket(name) {
                    Some((_, bucket)) => Some(bucket.read().await.region.clone()),
                    None => None,
                }
            }
            _ => None,
        };
        let creating_bucket =
            request.method == Method::PUT && Self::bucket_root_request(&shape, &q);
        let redirect = if creating_bucket || crate::mrap::data::alias(host).is_some() {
            None
        } else {
            bucket_region
                .as_deref()
                .and_then(|region| crate::endpoint::redirect(host, &shape, region))
        };
        if mutating {
            self.persisted_in_route.store(false, Ordering::Release);
        }
        let result = if let Some(error) = redirect {
            Err(error)
        } else if self.poisoned.load(Ordering::Acquire) {
            Err(S3Error::InternalError)
        } else {
            self.route(&request, &storage_account).await
        };
        let result = match result {
            Ok(response)
                if mutating
                    && response.status().is_success()
                    && !self.persisted_in_route.load(Ordering::Acquire) =>
            {
                self.persist_request(&request, &storage_account, Vec::new())
                    .map(|()| response)
            }
            other => other,
        };
        if request.method == Method::PUT
            && matches!(shape, Shape::Bucket(_))
            && q.only_keys(&["lifecycle"])
            && q.has("lifecycle")
            && result
                .as_ref()
                .is_ok_and(|response| response.status().is_success())
        {
            self.lifecycle_worker.changed();
        }
        let mut response = match result {
            Ok(response) => response,
            Err(err) => err.into_response(&resource, &request.request_id),
        };
        if let Some(region) = bucket_region {
            if let Ok(value) = HeaderValue::from_str(&region) {
                response.headers_mut().insert("x-amz-bucket-region", value);
            }
        }
        if request.method == Method::HEAD && matches!(shape, Shape::Bucket(_)) {
            *response.body_mut() = Body::empty();
        }
        let host = request
            .headers
            .get("host")
            .and_then(|value| value.to_str().ok());
        if request.method != Method::OPTIONS && !is_s3_control(&request, host) {
            let bucket = match &shape {
                Shape::Bucket(bucket) | Shape::Object(bucket, _) => Some(bucket.as_str()),
                Shape::Service => None,
            };
            let usage_operation = match (&request.method, &shape) {
                (&Method::GET, Shape::Service) => "ListBuckets",
                (&Method::PUT, Shape::Bucket(_)) if q.only_keys(&[]) => "CreateBucket",
                (&Method::DELETE, Shape::Bucket(_)) if q.only_keys(&[]) => "DeleteBucket",
                (&Method::HEAD, Shape::Bucket(_)) => "HeadBucket",
                (&Method::GET, Shape::Bucket(_))
                    if q.only_keys(&[
                        "list-type",
                        "prefix",
                        "delimiter",
                        "marker",
                        "max-keys",
                        "start-after",
                        "encoding-type",
                        "continuation-token",
                        "fetch-owner",
                    ]) =>
                {
                    if q.get("list-type") == Some("2") {
                        "ListObjectsV2"
                    } else {
                        "ListObjects"
                    }
                }
                (&Method::GET, Shape::Object(_, _))
                    if q.only_keys(&["versionId", "partNumber"]) =>
                {
                    "GetObject"
                }
                (&Method::PUT, Shape::Object(_, _)) if q.only_keys(&[]) => "PutObject",
                (&Method::HEAD, Shape::Object(_, _)) => "HeadObject",
                (&Method::DELETE, Shape::Object(_, _)) if q.only_keys(&["versionId"]) => {
                    "DeleteObject"
                }
                _ => "Unknown",
            };
            response
                .extensions_mut()
                .insert(locallycloud_core::metering::UsageOperation(usage_operation));
            if let Some(bucket) = bucket {
                response
                    .extensions_mut()
                    .insert(locallycloud_core::metering::UsageResource(
                        bucket.to_owned(),
                    ));
                let ctx = Ctx {
                    store: &self.store,
                    account: &request.account_id,
                    storage_account: &storage_account,
                    copy_source_account: None,
                    region: &request.region,
                    request_id: &request.request_id,
                    dispatcher: None,
                    identity: None,
                    delegated_identity: None,
                    strict_external: false,
                    kms_call_timeout: self.config.kms_call_timeout(),
                };
                ops::apply_cors_headers(
                    &ctx,
                    bucket,
                    request.method.as_str(),
                    &request.headers,
                    &mut response,
                )
                .await;
            }
        }
        response
    }
}

/// Register S3 as a `Native` REST-XML service in the Core registry.
#[async_trait]
impl locallycloud_core::integration::s3::S3DeliveryAuthorizationApi for S3Handler {
    async fn authorize_delivery(
        &self,
        delivery: locallycloud_core::integration::s3::S3DeliveryAuthorizationRequest,
    ) -> Result<(), locallycloud_core::integration::s3::S3DeliveryAuthorizationError> {
        use locallycloud_core::integration::identity::{CallerIdentity, IdentityPropagator};
        use locallycloud_core::integration::s3::S3DeliveryAuthorizationError as Error;
        if delivery.source_service.as_str().is_empty()
            || !delivery
                .source_service
                .as_str()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !delivery
                .source_arn
                .starts_with(&format!("arn:aws:{}:", delivery.source_service.as_str()))
            || delivery.source_arn.split(':').nth(4) != Some(delivery.account_id.as_str())
            || delivery.key.len() > 1024
        {
            return Err(Error::Denied);
        }
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-locallycloud-verified-internal-scope",
            http::HeaderValue::from_static("1"),
        );
        headers.insert(
            "x-locallycloud-source-arn",
            http::HeaderValue::from_str(&delivery.source_arn).map_err(|_| Error::Denied)?,
        );
        headers.insert(
            "x-locallycloud-source-account",
            http::HeaderValue::from_str(&delivery.account_id).map_err(|_| Error::Denied)?,
        );
        headers.insert(
            "x-amz-acl",
            http::HeaderValue::from_static("bucket-owner-full-control"),
        );
        IdentityPropagator::attach(
            &mut headers,
            &CallerIdentity::ServicePrincipal {
                service: delivery.source_service.as_str().into(),
            },
        );
        let request = ServiceRequest {
            method: Method::PUT,
            uri: http::Uri::from_static("/"),
            headers,
            body: bytes::Bytes::new(),
            region: delivery.region,
            account_id: delivery.account_id,
            request_id: "s3-delivery-preflight".into(),
        };
        self.authorize_object_write(&request, &delivery.bucket, &delivery.key)
            .await
            .map_err(|_| Error::Denied)
    }

    async fn authorize_role_delivery(
        &self,
        delivery: locallycloud_core::integration::s3::S3DeliveryAuthorizationRequest,
        role_arn: &str,
    ) -> Result<(), locallycloud_core::integration::s3::S3DeliveryAuthorizationError> {
        use locallycloud_core::integration::arn::Arn;
        use locallycloud_core::integration::authorization::{
            AuthorizationError, ServiceRoleAuthorizationRequest,
        };
        use locallycloud_core::integration::identity::IdentityPropagator;
        use locallycloud_core::integration::s3::S3DeliveryAuthorizationError as Error;
        const CONFIG_SERVICE: &str = "config";
        const CONFIG_PRINCIPAL: &str = "config.amazonaws.com";
        const GET_BUCKET_ACL: &str = "s3:GetBucketAcl";
        const MAX_OBJECT_KEY_BYTES: usize = 1024;

        let valid_region = |region: &str| {
            !region.is_empty()
                && region
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        };
        let source = Arn::parse(&delivery.source_arn).map_err(|_| Error::Denied)?;
        let role = Arn::parse(role_arn).map_err(|_| Error::Denied)?;
        if delivery.source_service.as_str() != CONFIG_SERVICE
            || source.partition != "aws"
            || source.service != CONFIG_SERVICE
            || source.account_id != delivery.account_id
            || source.resource != "*"
            || !valid_region(&source.region)
            || !valid_region(&delivery.region)
            || role.partition != "aws"
            || role.service != "iam"
            || !role.region.is_empty()
            || !role.has_valid_account()
            || role.account_id != delivery.account_id
            || role
                .resource
                .strip_prefix("role/")
                .is_none_or(str::is_empty)
            || crate::addr::validate_bucket_name(&delivery.bucket).is_err()
            || delivery.key.is_empty()
            || delivery.key.len() > MAX_OBJECT_KEY_BYTES
        {
            return Err(Error::Denied);
        }

        let Some(evaluator) = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .filter(|evaluator| evaluator.strict_sigv4_required())
        else {
            return Ok(());
        };
        let resource = format!("arn:aws:s3:::{}", delivery.bucket);
        evaluator
            .authorize_service_role_trust(ServiceRoleAuthorizationRequest {
                execution_region: Some(delivery.region.clone()),
                delegated_caller: None,
                caller_context: BTreeMap::new(),
                source_arn: Some(delivery.source_arn),
                caller: RequestIdentity {
                    account_id: delivery.account_id.clone(),
                    ..Default::default()
                },
                role_arn: role_arn.to_owned(),
                service_principal: CONFIG_PRINCIPAL.into(),
                action: GET_BUCKET_ACL.into(),
                resource: resource.clone(),
            })
            .map_err(|error| match error {
                AuthorizationError::Denied => Error::Denied,
                AuthorizationError::Unavailable
                | AuthorizationError::InvalidRequest
                | AuthorizationError::Internal => Error::Unavailable,
            })?;

        let mut request = ServiceRequest {
            method: Method::GET,
            uri: http::Uri::from_static("/"),
            headers: http::HeaderMap::new(),
            body: bytes::Bytes::new(),
            region: delivery.region,
            account_id: delivery.account_id,
            request_id: "s3-delivery-preflight".into(),
        };
        request.headers.insert(
            "x-locallycloud-verified-internal-scope",
            HeaderValue::from_static("1"),
        );
        IdentityPropagator::attach(
            &mut request.headers,
            &CallerIdentity::AssumedRole {
                role_arn: role_arn.to_owned(),
                session_name: CONFIG_SERVICE.into(),
            },
        );

        self.authorize_action(&request, GET_BUCKET_ACL, &resource)
            .await
            .map_err(|_| Error::Denied)?;
        request.method = Method::PUT;
        request.headers.insert(
            "x-amz-acl",
            HeaderValue::from_static("bucket-owner-full-control"),
        );
        self.authorize_object_write(&request, &delivery.bucket, &delivery.key)
            .await
            .map_err(|_| Error::Denied)
    }

    async fn delivery_bucket(
        &self,
        bucket: &str,
    ) -> Result<
        Option<locallycloud_core::integration::s3::S3DeliveryBucket>,
        locallycloud_core::integration::s3::S3DeliveryAuthorizationError,
    > {
        use locallycloud_core::integration::s3::S3DeliveryBucket;
        if crate::addr::validate_bucket_name(bucket).is_err() {
            return Ok(None);
        }
        let Some((_, state)) = self.store.resource_bucket(bucket) else {
            return Ok(None);
        };
        let state = state.read().await;
        Ok(Some(S3DeliveryBucket {
            region: state.region.clone(),
            default_retention_enabled: state
                .object_lock
                .as_ref()
                .is_some_and(|configuration| configuration.default_retention.is_some()),
        }))
    }
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
) -> Result<Arc<S3Handler>, String> {
    register_with_state_and_endpoint(registry, state, crate::config::DEFAULT_ENDPOINT)
}

pub fn register_with_state_and_endpoint(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
    endpoint: &str,
) -> Result<Arc<S3Handler>, String> {
    register_with_state_endpoint_and_config(registry, state, endpoint, S3Config::default())
}

pub fn register_with_state_endpoint_and_config(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
    endpoint: &str,
    config: S3Config,
) -> Result<Arc<S3Handler>, String> {
    let sources = Arc::new(S3CredentialSources::default());
    register_with_state_endpoint_config_and_sources(registry, state, endpoint, config, sources)
}

pub fn register_with_state_endpoint_config_and_sources(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
    endpoint: &str,
    config: S3Config,
    credential_sources: Arc<S3CredentialSources>,
) -> Result<Arc<S3Handler>, String> {
    register_from_startup(registry, state, endpoint, config, credential_sources)
        .map_err(|error| error.to_string())
}

pub fn register_from_startup(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
    endpoint: &str,
    config: S3Config,
    credential_sources: Arc<S3CredentialSources>,
) -> Result<Arc<S3Handler>, S3StartupError> {
    config
        .validate()
        .map_err(|_| S3StartupError::Configuration)?;
    let hostname = endpoint
        .parse::<http::Uri>()
        .ok()
        .and_then(|uri| uri.host().map(str::to_ascii_lowercase))
        .ok_or(S3StartupError::Endpoint)?;
    let mut handler = S3Handler::with_state_and_config(
        Arc::downgrade(registry),
        state,
        config,
        credential_sources,
    )?;
    handler.endpoint_hostname = hostname;
    let handler = Arc::new(handler);
    handler.lifecycle_worker.attach(&handler);
    registry.register_native_with_s3_delivery_api(
        ServiceName::new("s3"),
        ServiceMetadata::new(AwsProtocol::RestXml, None),
        handler.clone(),
        handler.clone(),
    );
    Ok(handler)
}

pub fn register(registry: &Arc<ServiceRegistry>) {
    let handler = Arc::new(S3Handler::with_registry(Arc::downgrade(registry)));
    handler.lifecycle_worker.attach(&handler);
    registry.register_native_with_s3_delivery_api(
        ServiceName::new("s3"),
        ServiceMetadata::new(AwsProtocol::RestXml, None),
        handler.clone(),
        handler,
    );
}

#[cfg(test)]
#[path = "blob_isolation_tests.rs"]
mod blob_isolation_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn service_delivery_metadata_describes_only_native_buckets() {
        use crate::store::{DefaultRetention, RetentionMode};
        use locallycloud_core::integration::s3::{S3DeliveryAuthorizationApi, S3DeliveryBucket};
        let handler = S3Handler::with_registry(Weak::new());
        let account = "111111111111";
        let bucket = "config-snapshots";
        let region = "us-west-2";
        handler.store.create(account, bucket, region, true).unwrap();
        let state = handler.store.get(account, bucket).unwrap();
        assert_eq!(
            handler.delivery_bucket(bucket).await.unwrap(),
            Some(S3DeliveryBucket {
                region: region.into(),
                default_retention_enabled: false,
            })
        );
        state
            .write()
            .await
            .object_lock
            .as_mut()
            .unwrap()
            .default_retention = Some(DefaultRetention {
            mode: RetentionMode::Governance,
            days: Some(1),
            years: None,
        });
        assert_eq!(
            handler.delivery_bucket(bucket).await.unwrap(),
            Some(S3DeliveryBucket {
                region: region.into(),
                default_retention_enabled: true,
            })
        );
        for bucket in [
            "missing-snapshots",
            "https://bucket.example/redirect",
            "127.0.0.1",
        ] {
            assert_eq!(handler.delivery_bucket(bucket).await.unwrap(), None);
        }
    }

    #[tokio::test]
    async fn config_preflight_reuses_native_s3_policy_with_an_attested_role() {
        use locallycloud_core::integration::authorization::{
            AuthorizationError, AuthorizationEvaluator, ServiceRoleAuthorizationRequest,
        };
        use locallycloud_core::integration::s3::{
            S3DeliveryAuthorizationApi, S3DeliveryAuthorizationError,
            S3DeliveryAuthorizationRequest,
        };

        #[derive(Default)]
        struct ConfigPolicy {
            trust_calls: Mutex<Vec<ServiceRoleAuthorizationRequest>>,
            actions: Mutex<Vec<AuthorizationRequest>>,
            allow_write: AtomicBool,
        }

        impl AuthorizationEvaluator for ConfigPolicy {
            fn strict_sigv4_required(&self) -> bool {
                true
            }

            fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
                Err(AuthorizationError::Denied)
            }

            fn authorize_service_role_trust(
                &self,
                request: ServiceRoleAuthorizationRequest,
            ) -> Result<(), AuthorizationError> {
                self.trust_calls.lock().unwrap().push(request);
                Ok(())
            }

            fn authorize_resource_policy(
                &self,
                request: AuthorizationRequest,
                document: Option<&str>,
                owner: &str,
            ) -> Result<(), AuthorizationError> {
                assert_eq!(owner, "222222222222");
                assert_eq!(document, Some(r#"{"Statement":[]}"#));
                let allowed =
                    request.action == "s3:GetBucketAcl" || self.allow_write.load(Ordering::SeqCst);
                self.actions.lock().unwrap().push(request);
                if allowed {
                    Ok(())
                } else {
                    Err(AuthorizationError::Denied)
                }
            }
        }

        let registry = ServiceRegistry::with_known_services();
        let policy = Arc::new(ConfigPolicy::default());
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(KmsHttpStub),
            policy.clone(),
        );
        let handler = S3Handler::with_registry(Arc::downgrade(&registry));
        let bucket = "config-snapshots";
        let account = "111111111111";
        let owner = "222222222222";
        let role = format!("arn:aws:iam::{account}:role/recorder");
        handler
            .store
            .create(owner, bucket, "us-west-2", false)
            .unwrap();
        let state = handler.store.get(owner, bucket).unwrap();
        state.write().await.policy = Some(r#"{"Statement":[]}"#.into());
        let request = || S3DeliveryAuthorizationRequest {
            account_id: account.into(),
            region: "us-west-2".into(),
            source_service: ServiceName::new("config"),
            source_arn: format!("arn:aws:config:us-east-1:{account}:*"),
            bucket: bucket.into(),
            key: format!("prefix/AWSLogs/{account}/Config/check"),
        };

        assert_eq!(
            handler.authorize_role_delivery(request(), &role).await,
            Err(S3DeliveryAuthorizationError::Denied)
        );
        let mut foreign = request();
        foreign.source_arn = "arn:aws:config:us-east-1:333333333333:*".into();
        assert_eq!(
            handler.authorize_role_delivery(foreign, &role).await,
            Err(S3DeliveryAuthorizationError::Denied)
        );

        policy.allow_write.store(true, Ordering::SeqCst);
        assert_eq!(
            handler.authorize_role_delivery(request(), &role).await,
            Ok(())
        );
        {
            let calls = policy.trust_calls.lock().unwrap();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0].source_arn, Some(request().source_arn));
            assert_eq!(calls[0].service_principal, "config.amazonaws.com");

            let actions = policy.actions.lock().unwrap();
            assert_eq!(
                actions
                    .iter()
                    .map(|action| action.action.as_str())
                    .collect::<Vec<_>>(),
                [
                    "s3:GetBucketAcl",
                    "s3:PutObject",
                    "s3:GetBucketAcl",
                    "s3:PutObject"
                ]
            );
            for action in actions.iter() {
                assert_eq!(
                    action.delegated_identity,
                    Some(CallerIdentity::AssumedRole {
                        role_arn: role.clone(),
                        session_name: "config".into()
                    })
                );
                assert_eq!(action.context["aws:requestedregion"], ["us-west-2"]);
                assert!(!action.context.contains_key("aws:sourcearn"));
            }
            assert_eq!(
                actions[1].context["s3:x-amz-acl"],
                ["bucket-owner-full-control"]
            );
        }
        assert!(state.read().await.objects.is_empty());
    }

    #[test]
    fn service_delivery_acl_requires_internal_attestation_and_no_other_grants() {
        use locallycloud_core::integration::identity::PRINCIPAL_HEADER;
        let mut req = ServiceRequest {
            method: Method::PUT,
            uri: http::Uri::from_static("/bucket/key"),
            headers: http::HeaderMap::new(),
            body: Bytes::new(),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "test".into(),
        };
        req.headers.insert(
            "x-amz-acl",
            HeaderValue::from_static("bucket-owner-full-control"),
        );
        req.headers.insert(
            PRINCIPAL_HEADER,
            HeaderValue::from_static("cloudtrail.amazonaws.com"),
        );
        assert!(!S3Handler::owner_only_service_delivery(&req));
        req.headers.insert(
            "x-locallycloud-verified-internal-scope",
            HeaderValue::from_static("1"),
        );
        assert!(S3Handler::owner_only_service_delivery(&req));
        req.headers
            .insert("x-amz-grant-read", HeaderValue::from_static("uri=AllUsers"));
        assert!(!S3Handler::owner_only_service_delivery(&req));
        req.headers.remove("x-amz-grant-read");
        req.headers
            .insert("x-amz-acl", HeaderValue::from_static("public-read"));
        assert!(!S3Handler::owner_only_service_delivery(&req));
        req.headers.insert(
            "x-amz-acl",
            HeaderValue::from_static("bucket-owner-full-control"),
        );
        req.headers.insert(
            PRINCIPAL_HEADER,
            HeaderValue::from_static("arn:aws:iam::000000000000:role/test"),
        );
        assert!(!S3Handler::owner_only_service_delivery(&req));
    }

    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;
    use std::time::Duration;

    use axum::body::Body;
    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue};
    use locallycloud_core::integration::kms::{
        KmsDecryptOutput, KmsDecryptRequest, KmsEncryptOutput, KmsEncryptRequest,
        KmsGenerateDataKeyOutput, KmsGenerateDataKeyRequest, KmsInternalApi, KmsInternalError,
        KmsValidateKeyOutput, KmsValidateKeyRequest,
    };
    use locallycloud_core::integration::InternalDispatcher;
    use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};

    pub(super) fn test_state_handler(
        registry: Weak<ServiceRegistry>,
        state: Arc<StateDb>,
    ) -> Result<S3Handler, String> {
        let keys = crate::encryption::StorageKeys::with_master(&state, &[0x42; 32])
            .map_err(|error| error.to_string())?;
        S3Handler::with_storage_keys(registry, state, keys)
    }

    type RecordedRequests = Arc<Mutex<Vec<(String, String)>>>;

    async fn wait_for_count<T>(items: &Arc<Mutex<Vec<T>>>, expected: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while items.lock().unwrap().len() < expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("notification worker did not deliver expected requests");
    }

    struct RecordingEvents {
        status: u16,
        requests: RecordedRequests,
    }

    #[async_trait]
    impl NativeHandler for RecordingEvents {
        async fn handle(&self, request: ServiceRequest) -> Response {
            let target = request
                .headers
                .get("x-amz-target")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let body = String::from_utf8_lossy(&request.body).into_owned();
            self.requests.lock().unwrap().push((target, body));
            Response::builder()
                .status(self.status)
                .body(Body::from(r#"{"FailedEntryCount":0,"Entries":[]}"#))
                .unwrap()
        }
    }

    struct KmsHttpStub;

    #[async_trait]
    impl NativeHandler for KmsHttpStub {
        async fn handle(&self, _request: ServiceRequest) -> Response {
            Response::builder()
                .status(200)
                .body(Body::from("{}"))
                .unwrap()
        }
    }

    #[derive(Default)]
    struct FakeKmsApi {
        requests: Mutex<Vec<KmsValidateKeyRequest>>,
        decrypt_failure: Mutex<Option<KmsInternalError>>,
    }

    impl KmsInternalApi for FakeKmsApi {
        fn resource_aliases(&self, _key_arn: &str) -> Result<Vec<String>, KmsInternalError> {
            Ok(Vec::new())
        }
        fn generate_data_key(
            &self,
            request: KmsGenerateDataKeyRequest,
        ) -> Result<KmsGenerateDataKeyOutput, KmsInternalError> {
            Ok(KmsGenerateDataKeyOutput {
                plaintext: locallycloud_core::integration::kms::SensitiveBytes::new(vec![0x21; 32]),
                ciphertext: locallycloud_core::integration::kms::SensitiveBytes::new(
                    serde_json::to_vec(&request.encryption_context).unwrap(),
                ),
                key_id: request.key_id,
            })
        }

        fn encrypt(
            &self,
            _request: KmsEncryptRequest,
        ) -> Result<KmsEncryptOutput, KmsInternalError> {
            Err(KmsInternalError::Unavailable)
        }

        fn decrypt(
            &self,
            request: KmsDecryptRequest,
        ) -> Result<KmsDecryptOutput, KmsInternalError> {
            if let Some(error) = *self.decrypt_failure.lock().unwrap() {
                return Err(error);
            }
            if serde_json::to_vec(&request.encryption_context).unwrap()
                != request.ciphertext.as_slice()
            {
                return Err(KmsInternalError::InvalidCiphertext);
            }
            Ok(KmsDecryptOutput {
                plaintext: locallycloud_core::integration::kms::SensitiveBytes::new(vec![0x21; 32]),
                key_id: request.key_id.unwrap(),
            })
        }

        fn validate_key(
            &self,
            request: KmsValidateKeyRequest,
        ) -> Result<KmsValidateKeyOutput, KmsInternalError> {
            self.requests.lock().unwrap().push(request.clone());
            match request.key_id.as_str() {
                "alias/aws/s3"
                | "alias/data"
                | "key-123"
                | "arn:aws:kms:us-east-1:000000000000:key/key-123" => Ok(KmsValidateKeyOutput {
                    key_arn: "arn:aws:kms:us-east-1:000000000000:key/key-123".to_string(),
                }),
                "denied" => Err(KmsInternalError::AccessDenied),
                "disabled" => Err(KmsInternalError::Disabled),
                _ => Err(KmsInternalError::NotFound),
            }
        }
    }

    struct FixtureKmsIdentity;
    impl locallycloud_core::integration::authorization::AuthorizationEvaluator for FixtureKmsIdentity {
        fn authorize(
            &self,
            _request: AuthorizationRequest,
        ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
            Ok(())
        }
        fn resolve_caller_arn(
            &self,
            _: &RequestIdentity,
        ) -> Result<Option<String>, locallycloud_core::integration::authorization::AuthorizationError>
        {
            Ok(Some("arn:aws:iam::000000000000:root".into()))
        }
        fn identity_policy_allows(&self, _: AuthorizationRequest) -> bool {
            true
        }
        fn identity_policy_denies(&self, _: AuthorizationRequest) -> bool {
            false
        }
    }

    fn kms_handler() -> (S3Handler, Arc<ServiceRegistry>, Arc<FakeKmsApi>) {
        let registry = ServiceRegistry::with_known_services();
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(KmsHttpStub),
            Arc::new(FixtureKmsIdentity),
        );
        let kms = Arc::new(FakeKmsApi::default());
        registry.register_native_with_kms_api(
            ServiceName::new("kms"),
            ServiceMetadata::new(AwsProtocol::Json11, Some("TrentService")),
            Arc::new(KmsHttpStub),
            kms.clone(),
        );
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".to_string(),
                upstream_timeout: Duration::from_millis(10),
            },
            LegacyHealth::new(false),
            "us-east-1".to_string(),
            "000000000000".to_string(),
        )));
        (
            S3Handler::with_registry(Arc::downgrade(&registry)),
            registry,
            kms,
        )
    }

    #[derive(Debug)]
    struct RecordedDelivery {
        service: &'static str,
        target: String,
        uri: String,
        body: String,
        region: String,
        account: String,
    }

    type RecordedDeliveries = Arc<Mutex<Vec<RecordedDelivery>>>;

    struct RecordingDelivery {
        service: &'static str,
        deliveries: RecordedDeliveries,
    }

    #[async_trait]
    impl NativeHandler for RecordingDelivery {
        async fn handle(&self, request: ServiceRequest) -> Response {
            self.deliveries.lock().unwrap().push(RecordedDelivery {
                service: self.service,
                target: request
                    .headers
                    .get("x-amz-target")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_string(),
                uri: request.uri.to_string(),
                body: String::from_utf8_lossy(&request.body).into_owned(),
                region: request.region,
                account: request.account_id,
            });
            Response::builder()
                .status(200)
                .body(Body::from("{}"))
                .unwrap()
        }
    }

    fn all_target_handler() -> (S3Handler, Arc<ServiceRegistry>, RecordedDeliveries) {
        let registry = ServiceRegistry::with_known_services();
        let deliveries = Arc::new(Mutex::new(Vec::new()));
        for (service, protocol, prefix) in [
            ("lambda", AwsProtocol::RestJson, None),
            ("sqs", AwsProtocol::Json10, Some("AmazonSQS")),
            ("sns", AwsProtocol::Query, None),
            ("events", AwsProtocol::Json11, Some("AWSEvents")),
        ] {
            registry.register_native(
                ServiceName::new(service),
                ServiceMetadata::new(protocol, prefix),
                Arc::new(RecordingDelivery {
                    service,
                    deliveries: deliveries.clone(),
                }),
            );
        }
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".to_string(),
                upstream_timeout: Duration::from_millis(10),
            },
            LegacyHealth::new(false),
            "us-east-1".to_string(),
            "000000000000".to_string(),
        )));
        (
            S3Handler::with_registry(Arc::downgrade(&registry)),
            registry,
            deliveries,
        )
    }

    fn event_handler(status: u16) -> (S3Handler, Arc<ServiceRegistry>, RecordedRequests) {
        let registry = ServiceRegistry::with_known_services();
        let requests = Arc::new(Mutex::new(Vec::new()));
        registry.register_native(
            ServiceName::new("events"),
            ServiceMetadata::new(AwsProtocol::Json11, Some("AWSEvents")),
            Arc::new(RecordingEvents {
                status,
                requests: requests.clone(),
            }),
        );
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".to_string(),
                upstream_timeout: Duration::from_millis(10),
            },
            LegacyHealth::new(false),
            "us-east-1".to_string(),
            "000000000000".to_string(),
        )));
        (
            S3Handler::with_registry(Arc::downgrade(&registry)),
            registry,
            requests,
        )
    }

    fn req(method: Method, path: &str, body: &str, headers: &[(&str, &str)]) -> ServiceRequest {
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("localhost:4566"));
        for (k, v) in headers {
            h.insert(
                http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers: h,
            body: Bytes::copy_from_slice(body.as_bytes()),
            region: "us-east-1".to_string(),
            account_id: "000000000000".to_string(),
            request_id: "rid".to_string(),
        }
    }

    #[test]
    fn configured_notification_channel_is_bounded_without_starting_a_worker() {
        let handler = S3Handler::with_registry_and_config(
            Weak::new(),
            S3Config {
                notification_queue_capacity: 2,
                notification_retry_interval_ms: 2000,
                ..Default::default()
            },
        )
        .unwrap();
        let first = handler.notification_tx.try_reserve().unwrap();
        let second = handler.notification_tx.try_reserve().unwrap();
        assert!(matches!(
            handler.notification_tx.try_reserve(),
            Err(TrySendError::Full(_))
        ));
        assert!(handler.notification_rx.lock().unwrap().is_some());
        drop(first);
        assert!(handler.notification_tx.try_reserve().is_ok());
        drop(second);
    }

    #[tokio::test]
    async fn recreate_global_bucket_in_virginia_preserves_objects_and_private_acl() {
        let handler = S3Handler::new();
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/recreated-bucket", "", &[]))
                .await
                .status(),
            200
        );
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/recreated-bucket/key", "retained", &[]))
                .await
                .status(),
            200
        );
        let response = handler
            .handle(req(Method::PUT, "/recreated-bucket", "", &[]))
            .await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers().get("Location").unwrap(),
            "/recreated-bucket"
        );
        let (status, body) = body_string(
            handler
                .handle(req(Method::GET, "/recreated-bucket/key", "", &[]))
                .await,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body, "retained");
        let (status, body) = body_string(
            handler
                .handle(req(Method::GET, "/recreated-bucket?acl", "", &[]))
                .await,
        )
        .await;
        assert_eq!(status, 200);
        assert!(body.contains("<Permission>FULL_CONTROL</Permission>"));
        assert!(!body.contains("AllUsers"));
        let name = "/bucket-000000000000-us-east-1-an";
        let headers = [("x-amz-bucket-namespace", "account-regional")];
        assert_eq!(
            handler
                .handle(req(Method::PUT, name, "", &headers))
                .await
                .status(),
            200
        );
        let (status, body) =
            body_string(handler.handle(req(Method::PUT, name, "", &headers)).await).await;
        assert_eq!(status, 409);
        assert!(body.contains("<Code>BucketAlreadyOwnedByYou</Code>"));
    }

    struct WritePolicyStub {
        allow: std::sync::atomic::AtomicBool,
        requests: Mutex<Vec<AuthorizationRequest>>,
    }

    impl locallycloud_core::integration::authorization::AuthorizationEvaluator for WritePolicyStub {
        fn authorize_resource_policy(
            &self,
            request: AuthorizationRequest,
            document: Option<&str>,
            _: &str,
        ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
            if document.is_some() {
                return Err(
                    locallycloud_core::integration::authorization::AuthorizationError::Denied,
                );
            }
            self.authorize(request)
        }

        fn authorize(
            &self,
            request: AuthorizationRequest,
        ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
            self.requests.lock().unwrap().push(request);
            if self.allow.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(())
            } else {
                Err(locallycloud_core::integration::authorization::AuthorizationError::Denied)
            }
        }
    }

    fn write_policy_handler() -> (S3Handler, Arc<ServiceRegistry>, Arc<WritePolicyStub>) {
        let registry = ServiceRegistry::with_known_services();
        let policy = Arc::new(WritePolicyStub {
            allow: std::sync::atomic::AtomicBool::new(false),
            requests: Mutex::new(Vec::new()),
        });
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(KmsHttpStub),
            policy.clone(),
        );
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".to_string(),
                upstream_timeout: Duration::from_millis(10),
            },
            LegacyHealth::new(false),
            "us-east-1".to_string(),
            "000000000000".to_string(),
        )));
        (
            S3Handler::with_registry(Arc::downgrade(&registry)),
            registry,
            policy,
        )
    }

    const VERIFIED_WRITE_HEADERS: &[(&str, &str)] = &[
        ("x-locallycloud-verified-external-sigv4", "1"),
        ("authorization", "AWS4-HMAC-SHA256 Credential=AKIATEST/20260925/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=0000"),
    ];

    // https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectTagging.html
    #[tokio::test]
    async fn strict_get_object_tagging_authorizes_the_selected_version() {
        let (handler, _registry, policy) = write_policy_handler();
        for (path, body) in [
            ("/tagged", ""),
            (
                "/tagged?versioning",
                "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
            ),
        ] {
            assert_eq!(
                handler
                    .handle(req(Method::PUT, path, body, &[]))
                    .await
                    .status(),
                200
            );
        }
        let first = handler
            .handle(req(
                Method::PUT,
                "/tagged/key",
                "old",
                &[("x-amz-tagging", "stage=old")],
            ))
            .await;
        let version = first.headers()["x-amz-version-id"].to_str().unwrap();
        assert_eq!(
            handler
                .handle(req(
                    Method::PUT,
                    "/tagged/key",
                    "new",
                    &[("x-amz-tagging", "stage=new")]
                ))
                .await
                .status(),
            200,
        );
        let version_path = format!("/tagged/key?tagging&versionId={version}");
        for (path, action, tag, expected_version) in [
            (
                "/tagged/key?tagging&x-id=GetObjectTagging",
                "s3:GetObjectTagging",
                "new",
                None,
            ),
            (
                version_path.as_str(),
                "s3:GetObjectVersionTagging",
                "old",
                Some(version),
            ),
        ] {
            policy.allow.store(false, Ordering::SeqCst);
            let (status, body) = body_string(
                handler
                    .handle(req(Method::GET, path, "", VERIFIED_WRITE_HEADERS))
                    .await,
            )
            .await;
            assert_eq!(status, 403);
            assert!(body.contains("<Code>AccessDenied</Code>"));
            policy.allow.store(true, Ordering::SeqCst);
            let response = handler
                .handle(req(Method::GET, path, "", VERIFIED_WRITE_HEADERS))
                .await;
            if let Some(version) = expected_version {
                assert_eq!(response.headers()["x-amz-version-id"], version);
            }
            let (status, body) = body_string(response).await;
            assert_eq!(status, 200);
            assert!(body.contains(&format!("<Value>{tag}</Value>")));
            let seen = policy.requests.lock().unwrap();
            for request in seen.iter().rev().take(2) {
                assert_eq!(request.action, action);
                assert_eq!(request.resource, "arn:aws:s3:::tagged/key");
                assert_eq!(request.context["s3:existingobjecttag/stage"], [tag]);
                assert_eq!(
                    request
                        .context
                        .get("s3:versionid")
                        .map(|values| values[0].as_str()),
                    expected_version,
                );
            }
        }
        assert_eq!(
            handler
                .handle(req(
                    Method::GET,
                    "/tagged/key?tagging&uploadId=other",
                    "",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            501,
        );
    }

    #[tokio::test]
    async fn sdk_v3_x_id_preserves_strict_action_authorization_and_unknown_rejection() {
        let (handler, _registry, policy) = write_policy_handler();
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/bucket", "", &[]))
                .await
                .status(),
            200
        );
        // SDK v3 ListBuckets must reach the existing IAM evaluator, including Deny.
        assert_eq!(
            handler
                .handle(req(
                    Method::GET,
                    "/?x-id=ListBuckets",
                    "",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            403
        );
        policy
            .allow
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            handler
                .handle(req(
                    Method::GET,
                    "/?x-id=ListBuckets",
                    "",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            200
        );
        assert!(policy
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| request.action == "s3:ListAllMyBuckets" && request.resource == "*"));
        // Spoofing the advisory value cannot substitute ListBuckets permission for PutObject.
        policy
            .allow
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            handler
                .handle(req(
                    Method::PUT,
                    "/bucket/key?x-id=ListBuckets",
                    "blocked",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            403
        );
        assert_eq!(
            handler
                .handle(req(Method::GET, "/bucket/key", "", &[]))
                .await
                .status(),
            404
        );
        policy
            .allow
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            handler
                .handle(req(
                    Method::PUT,
                    "/bucket/key?x-id=PutObject",
                    "payload",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            200
        );
        let before = {
            let seen = policy.requests.lock().unwrap();
            assert!(seen
                .iter()
                .skip(2)
                .all(|request| request.action == "s3:PutObject"
                    && request.resource == "arn:aws:s3:::bucket/key"));
            seen.len()
        };
        assert_eq!(
            handler
                .handle(req(
                    Method::GET,
                    "/bucket?unsupported&x-id=ListBuckets",
                    "",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            501
        );
        assert_eq!(policy.requests.lock().unwrap().len(), before);
        assert_eq!(
            body_string(
                handler
                    .handle(req(Method::GET, "/bucket/key", "", &[]))
                    .await
            )
            .await
            .1,
            "payload"
        );
    }

    #[tokio::test]
    async fn verified_external_object_writes_require_put_object_before_mutation() {
        let (handler, _registry, policy) = write_policy_handler();
        // An internal service call creates the fixture without external IAM enforcement.
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/bucket", "", &[]))
                .await
                .status(),
            200
        );
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/bucket/source", "original", &[]))
                .await
                .status(),
            200
        );
        let denied_put = handler
            .handle(req(
                Method::PUT,
                "/bucket/a%20b",
                "blocked",
                VERIFIED_WRITE_HEADERS,
            ))
            .await;
        assert_eq!(denied_put.status(), 403);
        assert_eq!(
            handler
                .handle(req(Method::GET, "/bucket/a%20b", "", &[]))
                .await
                .status(),
            404
        );
        let mut copy_headers = VERIFIED_WRITE_HEADERS.to_vec();
        copy_headers.push(("x-amz-copy-source", "/bucket/source"));
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/bucket/copied", "", &copy_headers))
                .await
                .status(),
            403
        );
        assert_eq!(
            handler
                .handle(req(Method::GET, "/bucket/copied", "", &[]))
                .await
                .status(),
            404
        );
        let initiated = handler
            .handle(req(Method::POST, "/bucket/final?uploads", "", &[]))
            .await;
        let upload_id = xml_value(&body_string(initiated).await.1, "UploadId");
        let part = handler
            .handle(req(
                Method::PUT,
                &format!("/bucket/final?uploadId={upload_id}&partNumber=1"),
                "part",
                &[],
            ))
            .await;
        let etag = part
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let completion = format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>");
        assert_eq!(
            handler
                .handle(req(
                    Method::POST,
                    &format!("/bucket/final?uploadId={upload_id}"),
                    &completion,
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            403
        );
        assert_eq!(
            handler
                .handle(req(Method::GET, "/bucket/final", "", &[]))
                .await
                .status(),
            404
        );
        let calls = policy.requests.lock().unwrap().clone();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].action, "s3:PutObject");
        assert_eq!(calls[0].resource, "arn:aws:s3:::bucket/a b");
        assert_eq!(calls[0].request_identity.account_id, "000000000000");
        assert_eq!(
            calls[0].request_identity.access_key_id.as_deref(),
            Some("AKIATEST")
        );
        assert_eq!(calls[1].resource, "arn:aws:s3:::bucket/copied");
        assert_eq!(calls[2].resource, "arn:aws:s3:::bucket/final");

        policy
            .allow
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            handler
                .handle(req(
                    Method::PUT,
                    "/bucket/a%20b",
                    "allowed",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            200
        );
        assert_eq!(
            body_string(
                handler
                    .handle(req(Method::GET, "/bucket/a%20b", "", &[]))
                    .await
            )
            .await
            .1,
            "allowed"
        );
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/bucket/copied", "", &copy_headers))
                .await
                .status(),
            200
        );
        assert_eq!(
            body_string(
                handler
                    .handle(req(Method::GET, "/bucket/copied", "", &[]))
                    .await
            )
            .await
            .1,
            "original"
        );
        assert_eq!(
            handler
                .handle(req(
                    Method::POST,
                    &format!("/bucket/final?uploadId={upload_id}"),
                    &completion,
                    VERIFIED_WRITE_HEADERS,
                ))
                .await
                .status(),
            200
        );
        assert_eq!(
            body_string(
                handler
                    .handle(req(Method::GET, "/bucket/final", "", &[]))
                    .await
            )
            .await
            .1,
            "part"
        );
    }

    #[tokio::test]
    async fn verified_external_read_list_and_delete_require_matching_policy() {
        let (handler, _registry, policy) = write_policy_handler();
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/bucket", "", &[]))
                .await
                .status(),
            200
        );
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/bucket/a%20b", "secret", &[]))
                .await
                .status(),
            200
        );
        for (method, uri, action, resource) in [
            (Method::GET, "/", "s3:ListAllMyBuckets", "*"),
            (
                Method::GET,
                "/bucket?list-type=2",
                "s3:ListBucket",
                "arn:aws:s3:::bucket",
            ),
            (
                Method::GET,
                "/bucket/a%20b",
                "s3:GetObject",
                "arn:aws:s3:::bucket/a b",
            ),
            (
                Method::HEAD,
                "/bucket/a%20b",
                "s3:GetObject",
                "arn:aws:s3:::bucket/a b",
            ),
            (
                Method::DELETE,
                "/bucket/a%20b",
                "s3:DeleteObject",
                "arn:aws:s3:::bucket/a b",
            ),
        ] {
            assert_eq!(
                handler
                    .handle(req(method, uri, "", VERIFIED_WRITE_HEADERS))
                    .await
                    .status(),
                403
            );
            let call = policy.requests.lock().unwrap().last().cloned().unwrap();
            assert_eq!(
                (call.action.as_str(), call.resource.as_str()),
                (action, resource)
            );
        }
        assert_eq!(
            body_string(
                handler
                    .handle(req(Method::GET, "/bucket/a%20b", "", &[]))
                    .await
            )
            .await
            .1,
            "secret"
        );
    }

    #[tokio::test]
    async fn strict_multipart_and_version_listing_use_native_iam_actions() {
        let (h, _registry, policy) = write_policy_handler();
        h.handle(req(Method::PUT, "/bucket", "", &[])).await;
        let initiated = h
            .handle(req(Method::POST, "/bucket/a%20b?uploads", "", &[]))
            .await;
        let id = xml_value(&body_string(initiated).await.1, "UploadId");
        let part_path = format!("/bucket/a%20b?uploadId={id}&partNumber=1");
        assert_eq!(
            h.handle(req(Method::PUT, &part_path, "part", &[]))
                .await
                .status(),
            200
        );
        let list_parts = format!("/bucket/a%20b?uploadId={id}");
        let cases = [
            (
                Method::GET,
                "/bucket?versions".to_string(),
                "s3:ListBucketVersions",
                "arn:aws:s3:::bucket",
            ),
            (
                Method::GET,
                "/bucket?uploads".to_string(),
                "s3:ListBucketMultipartUploads",
                "arn:aws:s3:::bucket",
            ),
            (
                Method::GET,
                list_parts.clone(),
                "s3:ListMultipartUploadParts",
                "arn:aws:s3:::bucket/a b",
            ),
            (
                Method::DELETE,
                list_parts.clone(),
                "s3:AbortMultipartUpload",
                "arn:aws:s3:::bucket/a b",
            ),
        ];
        let versioning =
            "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
        for (method, body, action) in [
            (Method::PUT, versioning, "s3:PutBucketVersioning"),
            (Method::GET, "", "s3:GetBucketVersioning"),
        ] {
            assert_eq!(
                h.handle(req(
                    method,
                    "/bucket?versioning",
                    body,
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
                403
            );
            let call = policy.requests.lock().unwrap().last().cloned().unwrap();
            assert_eq!(
                (call.action.as_str(), call.resource.as_str()),
                (action, "arn:aws:s3:::bucket")
            );
        }
        assert!(!body_string(
            h.handle(req(Method::GET, "/bucket?versioning", "", &[]))
                .await
        )
        .await
        .1
        .contains("Enabled"));
        for (method, path, action, resource) in &cases {
            assert_eq!(
                h.handle(req(method.clone(), path, "", VERIFIED_WRITE_HEADERS))
                    .await
                    .status(),
                403
            );
            let call = policy.requests.lock().unwrap().last().cloned().unwrap();
            assert_eq!(
                (call.action.as_str(), call.resource.as_str()),
                (*action, *resource)
            );
        }
        assert_eq!(
            h.handle(req(Method::GET, &list_parts, "", &[]))
                .await
                .status(),
            200
        );
        policy
            .allow
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/bucket?versioning",
                versioning,
                VERIFIED_WRITE_HEADERS
            ))
            .await
            .status(),
            200
        );
        assert!(body_string(
            h.handle(req(
                Method::GET,
                "/bucket?versioning",
                "",
                VERIFIED_WRITE_HEADERS
            ))
            .await
        )
        .await
        .1
        .contains("Enabled"));
        for (method, path, _, _) in cases {
            let expected = if method == Method::DELETE { 204 } else { 200 };
            assert_eq!(
                h.handle(req(method, &path, "", VERIFIED_WRITE_HEADERS))
                    .await
                    .status(),
                expected
            );
        }
        assert_eq!(
            h.handle(req(Method::GET, &list_parts, "", &[]))
                .await
                .status(),
            404
        );
    }

    #[tokio::test]
    async fn legacy_kms_body_requires_migration_for_verified_or_delegated_reads() {
        let (h, _registry, policy) = write_policy_handler();
        h.handle(req(Method::PUT, "/bucket", "", &[])).await;
        h.handle(req(Method::PUT, "/bucket/source", "legacy secret", &[]))
            .await;
        {
            let bucket = h.store.get("000000000000", "bucket").unwrap();
            let mut guard = bucket.write().await;
            let object = guard.objects.get_mut("source").unwrap();
            object.body = crate::store::StoredBody::Inline(Bytes::from_static(b"legacy secret"));
            object.encryption.algorithm = crate::store::SseAlgorithm::AwsKms;
        }
        policy
            .allow
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let ordinary = h.handle(req(Method::GET, "/bucket/source", "", &[])).await;
        assert_eq!(
            ordinary.headers()["x-locallycloud-storage-format"],
            "legacy-plaintext"
        );
        assert_eq!(body_string(ordinary).await.1, "legacy secret");
        let mut delegated = req(
            Method::GET,
            "/bucket/source",
            "",
            &[("x-locallycloud-verified-internal-scope", "1")],
        );
        locallycloud_core::integration::identity::IdentityPropagator::attach(
            &mut delegated.headers,
            &CallerIdentity::AssumedRole {
                role_arn: "arn:aws:iam::000000000000:role/path/worker".into(),
                session_name: "session".into(),
            },
        );
        for request in [
            req(Method::GET, "/bucket/source", "", VERIFIED_WRITE_HEADERS),
            delegated,
        ] {
            let denied = h.handle(request.clone()).await;
            let (status, body) = body_string(denied).await;
            assert_eq!(status, 403);
            assert!(body.contains("migrate-s3-encryption"));
            assert!(!body.contains("legacy secret"));
            let mut copy = request;
            copy.method = Method::PUT;
            copy.uri = "/bucket/copy".parse().unwrap();
            copy.headers.insert(
                "x-amz-copy-source",
                HeaderValue::from_static("/bucket/source"),
            );
            assert_eq!(h.handle(copy).await.status(), 403);
        }
        let initiated = h
            .handle(req(Method::POST, "/bucket/final?uploads", "", &[]))
            .await;
        let upload = xml_value(&body_string(initiated).await.1, "UploadId");
        let part = format!("/bucket/final?uploadId={upload}&partNumber=1");
        let mut copied = VERIFIED_WRITE_HEADERS.to_vec();
        copied.push(("x-amz-copy-source", "/bucket/source"));
        assert_eq!(
            h.handle(req(Method::PUT, &part, "", &copied))
                .await
                .status(),
            403
        );
        let uploaded = h.handle(req(Method::PUT, &part, "legacy part", &[])).await;
        let etag = uploaded.headers()["etag"].to_str().unwrap().to_string();
        {
            let bucket = h.store.get("000000000000", "bucket").unwrap();
            let mut guard = bucket.write().await;
            let staged = guard.uploads.get_mut(&upload).unwrap();
            staged.encryption.algorithm = crate::store::SseAlgorithm::AwsKms;
            staged.key_envelope = None;
            staged.parts.get_mut(&1).unwrap().body =
                crate::store::StoredBody::Inline(Bytes::from_static(b"legacy part"));
        }
        let completed = format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>");
        assert_eq!(
            h.handle(req(
                Method::POST,
                &format!("/bucket/final?uploadId={upload}"),
                &completed,
                VERIFIED_WRITE_HEADERS
            ))
            .await
            .status(),
            403
        );
        assert_eq!(
            h.handle(req(
                Method::GET,
                &format!("/bucket/final?uploadId={upload}"),
                "",
                &[]
            ))
            .await
            .status(),
            200
        );
        assert_eq!(
            h.handle(req(Method::GET, "/bucket/final", "", &[]))
                .await
                .status(),
            404
        );
        assert_eq!(
            h.handle(req(
                Method::HEAD,
                "/bucket/source",
                "",
                VERIFIED_WRITE_HEADERS
            ))
            .await
            .status(),
            200
        );
        assert_eq!(
            h.handle(req(Method::GET, "/bucket/copy", "", &[]))
                .await
                .status(),
            404
        );
    }

    #[tokio::test]
    async fn strict_unmapped_subresource_fails_before_mutation() {
        let (handler, _registry, policy) = write_policy_handler();
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/bucket", "", &[]))
                .await
                .status(),
            200
        );
        let notification =
            "<NotificationConfiguration><EventBridgeConfiguration/></NotificationConfiguration>";
        assert_eq!(
            handler
                .handle(req(
                    Method::PUT,
                    "/bucket?notification",
                    notification,
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            403
        );
        assert!(!body_string(
            handler
                .handle(req(Method::GET, "/bucket?notification", "", &[]))
                .await
        )
        .await
        .1
        .contains("EventBridgeConfiguration"));
        policy
            .allow
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            handler
                .handle(req(
                    Method::PUT,
                    "/bucket?notification",
                    notification,
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            200
        );
        assert!(body_string(
            handler
                .handle(req(
                    Method::GET,
                    "/bucket?notification",
                    "",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
        )
        .await
        .1
        .contains("EventBridgeConfiguration"));
        assert_eq!(
            handler
                .handle(req(
                    Method::PUT,
                    "/bucket?policy",
                    "{}",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            501
        );
        assert_eq!(
            handler
                .handle(req(Method::GET, "/bucket?policy", "", &[]))
                .await
                .status(),
            404
        );
    }

    #[tokio::test]
    async fn bucket_reads_preserve_subresource_priority_and_listing_fallbacks() {
        let handler = S3Handler::new();
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/bucket-read-priority", "", &[]))
                .await
                .status(),
            200
        );
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/bucket-read-priority/key", "value", &[]))
                .await
                .status(),
            200
        );
        assert_eq!(
            handler
                .handle(req(
                    Method::PUT,
                    "/bucket-read-priority?versioning",
                    "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
                    &[],
                ))
                .await
                .status(),
            200
        );
        for (query, status, marker) in [
            (
                "versioning&location&list-type=2",
                200,
                "<LocationConstraint",
            ),
            ("versioning&policy", 404, "<Code>NoSuchBucketPolicy</Code>"),
            (
                "uploads&versioning&list-type=2",
                200,
                "<VersioningConfiguration",
            ),
            ("list-type=2", 200, "<KeyCount>1</KeyCount>"),
            ("list-type=1", 200, "<Marker></Marker>"),
            ("list-type=unknown", 200, "<Marker></Marker>"),
        ] {
            let (actual_status, body) = body_string(
                handler
                    .handle(req(
                        Method::GET,
                        &format!("/bucket-read-priority?{query}"),
                        "",
                        &[],
                    ))
                    .await,
            )
            .await;
            assert_eq!(actual_status, status, "query: {query}");
            assert!(body.contains(marker), "query: {query}; body: {body}");
        }
    }

    async fn body_string(resp: Response) -> (u16, String) {
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn xml_value(body: &str, tag: &str) -> String {
        let start = format!("<{tag}>");
        let end = format!("</{tag}>");
        body.split_once(&start)
            .and_then(|(_, tail)| tail.split_once(&end))
            .map(|(value, _)| value.to_string())
            .unwrap()
    }

    fn assert_kms_headers(response: &Response) {
        assert_eq!(
            response.headers()["x-amz-server-side-encryption"],
            "aws:kms"
        );
        assert_eq!(
            response.headers()["x-amz-server-side-encryption-aws-kms-key-id"],
            "arn:aws:kms:us-east-1:000000000000:key/key-123"
        );
        assert_eq!(
            response.headers()["x-amz-server-side-encryption-bucket-key-enabled"],
            "false"
        );
    }

    #[tokio::test]
    async fn strict_bucket_object_lock_authorizes_create_and_configuration() {
        let (handler, registry, _kms) = kms_handler();
        let policy = Arc::new(WritePolicyStub {
            allow: std::sync::atomic::AtomicBool::new(true),
            requests: Mutex::new(Vec::new()),
        });
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(KmsHttpStub),
            policy.clone(),
        );
        let mut create_headers = VERIFIED_WRITE_HEADERS.to_vec();
        create_headers.push(("x-amz-bucket-object-lock-enabled", "TRUE"));
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/locked", "", &create_headers))
                .await
                .status(),
            200
        );
        {
            let mut requests = policy.requests.lock().unwrap();
            assert_eq!(
                requests
                    .iter()
                    .map(|request| request.action.as_str())
                    .collect::<Vec<_>>(),
                [
                    "s3:CreateBucket",
                    PUT_BUCKET_OBJECT_LOCK,
                    PUT_BUCKET_VERSIONING
                ]
            );
            requests.clear();
        }

        policy
            .allow
            .store(false, std::sync::atomic::Ordering::SeqCst);
        for method in [Method::GET, Method::PUT] {
            let response = handler
                .handle(req(
                    method,
                    "/locked?object-lock",
                    "",
                    VERIFIED_WRITE_HEADERS,
                ))
                .await;
            assert_eq!(response.status(), 403);
        }
        let requests = policy.requests.lock().unwrap();
        assert_eq!(
            requests
                .iter()
                .map(|request| request.action.as_str())
                .collect::<Vec<_>>(),
            [GET_BUCKET_OBJECT_LOCK, PUT_BUCKET_OBJECT_LOCK]
        );
        assert!(requests
            .iter()
            .all(|request| request.resource == "arn:aws:s3:::locked"));
    }

    // https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateBucket.html
    #[tokio::test]
    async fn strict_create_bucket_accepts_only_the_private_canned_acl() {
        let (handler, _registry, policy) = write_policy_handler();
        policy.allow.store(true, Ordering::SeqCst);
        let mut headers = VERIFIED_WRITE_HEADERS.to_vec();
        headers.push(("x-amz-acl", "private"));
        let location = "<CreateBucketConfiguration><LocationConstraint>us-west-2</LocationConstraint></CreateBucketConfiguration>";
        let mut request = req(
            Method::PUT,
            "/private-bucket?x-id=CreateBucket",
            location,
            &headers,
        );
        request.region = "us-west-2".to_owned();
        let (status, body) = body_string(handler.handle(request).await).await;
        assert_eq!(status, 200, "{body}");
        assert!(handler.store.exists("000000000000", "private-bucket"));
        {
            let requests = policy.requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].action, "s3:CreateBucket");
            assert_eq!(requests[0].resource, "arn:aws:s3:::private-bucket");
        }

        for path in ["/private-bucket", "/private-bucket?x-id=CreateBucket"] {
            let mut request = req(Method::PUT, path, location, &headers);
            request.region = "us-west-2".to_owned();
            request
                .headers
                .insert("host", HeaderValue::from_static("s3.amazonaws.com"));
            let (status, body) = body_string(handler.handle(request).await).await;
            assert_eq!(status, 409, "{body}");
            assert!(body.contains("<Code>BucketAlreadyOwnedByYou</Code>"));
        }

        for extra in [
            [("x-amz-acl", "public-read")].as_slice(),
            [("x-amz-acl", "private"), ("x-amz-grant-read", "id=someone")].as_slice(),
        ] {
            let headers = [VERIFIED_WRITE_HEADERS, extra].concat();
            let response = handler
                .handle(req(Method::PUT, "/rejected-bucket", "", &headers))
                .await;
            let (status, body) = body_string(response).await;
            assert_eq!(status, 400, "{body}");
            assert!(body.contains("<Code>InvalidBucketAclWithObjectOwnership</Code>"));
            assert!(!handler.store.exists("000000000000", "rejected-bucket"));
        }

        policy.allow.store(false, Ordering::SeqCst);
        let denied = handler
            .handle(req(Method::PUT, "/denied-bucket", "", &headers))
            .await;
        assert_eq!(denied.status(), 403);
        assert!(!handler.store.exists("000000000000", "denied-bucket"));
    }

    #[tokio::test]
    async fn strict_bucket_encryption_authorizes_each_action_before_mutation() {
        let (handler, registry, _kms) = kms_handler();
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/buck", "", &[]))
                .await
                .status(),
            200
        );
        let configuration = concat!(
            "<ServerSideEncryptionConfiguration><Rule>",
            "<ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm>",
            "<KMSMasterKeyID>alias/data</KMSMasterKeyID>",
            "</ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>"
        );
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/buck?encryption", configuration, &[]))
                .await
                .status(),
            200
        );
        let original = body_string(
            handler
                .handle(req(Method::GET, "/buck?encryption", "", &[]))
                .await,
        )
        .await
        .1;
        assert!(original.contains("<SSEAlgorithm>aws:kms</SSEAlgorithm>"));
        // The fixture isolates admission; real IAM/resource-policy composition is
        // covered by bucket_policy_enforcement's separate service-boundary tests.
        let policy = Arc::new(WritePolicyStub {
            allow: std::sync::atomic::AtomicBool::new(false),
            requests: Mutex::new(Vec::new()),
        });
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(KmsHttpStub),
            policy.clone(),
        );
        for (method, action) in [
            (Method::GET, "s3:GetEncryptionConfiguration"),
            (Method::PUT, "s3:PutEncryptionConfiguration"),
            (Method::DELETE, "s3:PutEncryptionConfiguration"),
        ] {
            policy.requests.lock().unwrap().clear();
            let (status, error) = body_string(
                handler
                    .handle(req(
                        method,
                        "/buck?encryption",
                        "malformed",
                        VERIFIED_WRITE_HEADERS,
                    ))
                    .await,
            )
            .await;
            assert_eq!(status, 403);
            assert!(error.contains("<Code>AccessDenied</Code>"));
            {
                let requests = policy.requests.lock().unwrap();
                assert_eq!(requests.len(), 1);
                assert_eq!(requests[0].action, action);
                assert_eq!(requests[0].resource, "arn:aws:s3:::buck");
            }
            assert_eq!(
                body_string(
                    handler
                        .handle(req(Method::GET, "/buck?encryption", "", &[]))
                        .await
                )
                .await
                .1,
                original
            );
        }
        policy
            .allow
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut wrong_owner = VERIFIED_WRITE_HEADERS.to_vec();
        wrong_owner.push(("x-amz-expected-bucket-owner", "111111111111"));
        for method in [Method::GET, Method::PUT, Method::DELETE] {
            assert_eq!(
                handler
                    .handle(req(
                        method.clone(),
                        "/buck?encryption",
                        configuration,
                        &wrong_owner
                    ))
                    .await
                    .status(),
                403
            );
            assert_eq!(
                handler
                    .handle(req(
                        method,
                        "/buck?encryption&unknown=1",
                        configuration,
                        VERIFIED_WRITE_HEADERS
                    ))
                    .await
                    .status(),
                501
            );
            assert_eq!(
                body_string(
                    handler
                        .handle(req(Method::GET, "/buck?encryption", "", &[]))
                        .await
                )
                .await
                .1,
                original
            );
        }
        assert_eq!(
            handler
                .handle(req(
                    Method::GET,
                    "/buck?encryption",
                    "",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            200
        );
        let aes = "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
        assert_eq!(
            handler
                .handle(req(
                    Method::PUT,
                    "/buck?encryption",
                    aes,
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            200
        );
        assert!(body_string(
            handler
                .handle(req(
                    Method::GET,
                    "/buck?encryption",
                    "",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
        )
        .await
        .1
        .contains("<SSEAlgorithm>AES256</SSEAlgorithm>"));
        assert_eq!(
            handler
                .handle(req(
                    Method::PUT,
                    "/buck?encryption",
                    configuration,
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            200
        );
        assert_eq!(
            handler
                .handle(req(
                    Method::DELETE,
                    "/buck?encryption",
                    "",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
                .status(),
            204
        );
        assert!(body_string(
            handler
                .handle(req(
                    Method::GET,
                    "/buck?encryption",
                    "",
                    VERIFIED_WRITE_HEADERS
                ))
                .await
        )
        .await
        .1
        .contains("<SSEAlgorithm>AES256</SSEAlgorithm>"));
    }

    #[tokio::test]
    async fn bucket_encryption_defers_key_resolution_until_object_write() {
        let (h, _registry, kms) = kms_handler();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;

        let default = body_string(
            h.handle(req(Method::GET, "/buck?encryption", "", &[]))
                .await,
        )
        .await
        .1;
        assert!(default.contains("<SSEAlgorithm>AES256</SSEAlgorithm>"));

        let kms_configuration = concat!(
            "<ServerSideEncryptionConfiguration><Rule>",
            "<ApplyServerSideEncryptionByDefault>",
            "<SSEAlgorithm>aws:kms</SSEAlgorithm>",
            "<KMSMasterKeyID>alias/data</KMSMasterKeyID>",
            "</ApplyServerSideEncryptionByDefault>",
            "<BucketKeyEnabled>false</BucketKeyEnabled>",
            "</Rule></ServerSideEncryptionConfiguration>"
        );
        assert_eq!(
            h.handle(req(Method::PUT, "/buck?encryption", kms_configuration, &[],))
                .await
                .status(),
            200
        );
        let configured = body_string(
            h.handle(req(Method::GET, "/buck?encryption", "", &[]))
                .await,
        )
        .await
        .1;
        assert!(configured.contains("<SSEAlgorithm>aws:kms</SSEAlgorithm>"));
        assert!(configured.contains("<KMSMasterKeyID>alias/data</KMSMasterKeyID>"));
        assert!(configured.contains("<BucketKeyEnabled>false</BucketKeyEnabled>"));
        assert!(kms.requests.lock().unwrap().is_empty());

        for (invalid_key, expected_status) in [
            ("alias/missing", 400),
            ("missing-key", 400),
            ("arn:aws:kms:us-east-1:111111111111:key/missing", 400),
            ("disabled", 400),
            ("denied", 403),
        ] {
            let invalid_configuration = kms_configuration.replace("alias/data", invalid_key);
            assert_eq!(
                h.handle(req(
                    Method::PUT,
                    "/buck?encryption",
                    &invalid_configuration,
                    &[],
                ))
                .await
                .status(),
                200
            );
            let stored = body_string(
                h.handle(req(Method::GET, "/buck?encryption", "", &[]))
                    .await,
            )
            .await
            .1;
            assert!(stored.contains(invalid_key));
            let failed_write = h
                .handle(req(Method::PUT, "/buck/unavailable", "private", &[]))
                .await;
            assert_eq!(failed_write.status(), expected_status);
            if invalid_key.contains("missing") {
                assert!(body_string(failed_write)
                    .await
                    .1
                    .contains("KMS.NotFoundException"));
            }
            assert_eq!(
                h.handle(req(Method::GET, "/buck/unavailable", "", &[]))
                    .await
                    .status(),
                404
            );
        }

        assert_eq!(
            h.handle(req(Method::DELETE, "/buck?encryption", "", &[]))
                .await
                .status(),
            204
        );
        let reset = body_string(
            h.handle(req(Method::GET, "/buck?encryption", "", &[]))
                .await,
        )
        .await
        .1;
        assert!(reset.contains("<SSEAlgorithm>AES256</SSEAlgorithm>"));
        assert!(!reset.contains("KMSMasterKeyID"));
    }

    #[tokio::test]
    async fn put_and_copy_encryption_headers_override_bucket_defaults() {
        let (h, _registry, _kms) = kms_handler();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let kms_configuration = "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>key-123</KMSMasterKeyID></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>false</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>";
        h.handle(req(Method::PUT, "/buck?encryption", kms_configuration, &[]))
            .await;

        let inherited = h
            .handle(req(Method::PUT, "/buck/inherited", "kms", &[]))
            .await;
        assert_kms_headers(&inherited);
        let head = h
            .handle(req(Method::HEAD, "/buck/inherited", "", &[]))
            .await;
        assert_kms_headers(&head);

        let overridden = h
            .handle(req(
                Method::PUT,
                "/buck/overridden",
                "aes",
                &[("x-amz-server-side-encryption", "AES256")],
            ))
            .await;
        assert_eq!(
            overridden.headers()["x-amz-server-side-encryption"],
            "AES256"
        );
        assert!(!overridden
            .headers()
            .contains_key("x-amz-server-side-encryption-aws-kms-key-id"));
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/buck/overridden",
                "mutated",
                &[("x-amz-server-side-encryption", "aws:kms")],
            ))
            .await
            .status(),
            200
        );
        let unchanged = h
            .handle(req(Method::GET, "/buck/overridden", "", &[]))
            .await;
        assert_eq!(
            unchanged.headers()["x-amz-server-side-encryption"],
            "aws:kms"
        );
        assert_eq!(body_string(unchanged).await.1, "mutated");

        for headers in [
            vec![
                ("x-amz-server-side-encryption", "AES256"),
                ("x-amz-server-side-encryption-aws-kms-key-id", "key-123"),
            ],
            vec![("x-amz-server-side-encryption-aws-kms-key-id", "key-123")],
            vec![
                ("x-amz-server-side-encryption", "AES256"),
                ("x-amz-server-side-encryption-bucket-key-enabled", "true"),
            ],
        ] {
            assert_eq!(
                h.handle(req(Method::PUT, "/buck/illegal", "data", &headers))
                    .await
                    .status(),
                400
            );
        }
        assert_eq!(
            h.handle(req(Method::GET, "/buck/illegal", "", &[]))
                .await
                .status(),
            404
        );
        let mut invalid_header = req(Method::PUT, "/buck/invalid-header", "data", &[]);
        invalid_header.headers.insert(
            "x-amz-server-side-encryption",
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert_eq!(h.handle(invalid_header).await.status(), 400);
        assert_eq!(
            h.handle(req(Method::GET, "/buck/invalid-header", "", &[]))
                .await
                .status(),
            404
        );

        let aes_configuration = "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>false</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>";
        h.handle(req(Method::PUT, "/buck?encryption", aes_configuration, &[]))
            .await;
        let copied = h
            .handle(req(
                Method::PUT,
                "/buck/copied",
                "",
                &[
                    ("x-amz-copy-source", "/buck/inherited"),
                    ("x-amz-server-side-encryption", "aws:kms"),
                    ("x-amz-server-side-encryption-aws-kms-key-id", "alias/data"),
                    ("x-amz-server-side-encryption-bucket-key-enabled", "false"),
                ],
            ))
            .await;
        assert_kms_headers(&copied);
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/buck/copied",
                "",
                &[
                    ("x-amz-copy-source", "/buck/overridden"),
                    ("x-amz-server-side-encryption", "aws:kms"),
                    (
                        "x-amz-server-side-encryption-aws-kms-key-id",
                        "alias/missing",
                    ),
                ],
            ))
            .await
            .status(),
            400
        );
        let copied_get = h.handle(req(Method::GET, "/buck/copied", "", &[])).await;
        assert_kms_headers(&copied_get);
        assert_eq!(body_string(copied_get).await.1, "kms");

        let reciphered = h
            .handle(req(
                Method::PUT,
                "/buck/copied",
                "",
                &[
                    ("x-amz-copy-source", "/buck/copied"),
                    ("x-amz-server-side-encryption", "AES256"),
                ],
            ))
            .await;
        assert_eq!(reciphered.status(), 200);
        assert_eq!(
            reciphered.headers()["x-amz-server-side-encryption"],
            "AES256"
        );
        let reciphered_get = h.handle(req(Method::GET, "/buck/copied", "", &[])).await;
        assert_eq!(
            reciphered_get.headers()["x-amz-server-side-encryption"],
            "AES256"
        );
        assert_eq!(body_string(reciphered_get).await.1, "kms");
    }

    #[tokio::test]
    async fn unusable_kms_key_returns_native_s3_error_without_plaintext() {
        let (h, _registry, kms) = kms_handler();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/buck/private",
                "protected invoice",
                &[
                    ("x-amz-server-side-encryption", "aws:kms"),
                    ("x-amz-server-side-encryption-aws-kms-key-id", "alias/data"),
                ]
            ))
            .await
            .status(),
            200
        );
        for (error, code) in [
            (KmsInternalError::Disabled, "KMS.DisabledException"),
            (
                KmsInternalError::InvalidState,
                "KMS.KMSInvalidStateException",
            ),
        ] {
            *kms.decrypt_failure.lock().unwrap() = Some(error);
            let (status, body) =
                body_string(h.handle(req(Method::GET, "/buck/private", "", &[])).await).await;
            assert_eq!(status, 400);
            assert!(body.contains(&format!("<Code>{code}</Code>")));
            assert!(!body.contains("protected invoice"));
        }
        *kms.decrypt_failure.lock().unwrap() = None;
        assert_eq!(
            body_string(h.handle(req(Method::GET, "/buck/private", "", &[])).await)
                .await
                .1,
            "protected invoice"
        );
    }

    #[tokio::test]
    async fn multipart_encryption_is_fixed_at_initiation_and_propagated() {
        let (h, _registry, _kms) = kms_handler();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        h.handle(req(Method::PUT, "/buck/source", "source", &[]))
            .await;
        let kms_configuration = "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>alias/data</KMSMasterKeyID></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>false</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>";
        h.handle(req(Method::PUT, "/buck?encryption", kms_configuration, &[]))
            .await;

        let initiated = h
            .handle(req(Method::POST, "/buck/final?uploads", "", &[]))
            .await;
        assert_kms_headers(&initiated);
        let upload_id = xml_value(&body_string(initiated).await.1, "UploadId");
        let aes_configuration = "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
        h.handle(req(Method::PUT, "/buck?encryption", aes_configuration, &[]))
            .await;

        let uploaded = h
            .handle(req(
                Method::PUT,
                &format!("/buck/final?uploadId={upload_id}&partNumber=1"),
                "part",
                &[],
            ))
            .await;
        assert_kms_headers(&uploaded);
        let copied = h
            .handle(req(
                Method::PUT,
                &format!("/buck/final?uploadId={upload_id}&partNumber=1"),
                "",
                &[("x-amz-copy-source", "/buck/source")],
            ))
            .await;
        assert_kms_headers(&copied);
        let copied_etag = xml_value(&body_string(copied).await.1, "ETag");
        let complete_body = format!(
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{copied_etag}</ETag></Part></CompleteMultipartUpload>"
        );
        let completed = h
            .handle(req(
                Method::POST,
                &format!("/buck/final?uploadId={upload_id}"),
                &complete_body,
                &[],
            ))
            .await;
        assert_kms_headers(&completed);
        let get = h.handle(req(Method::GET, "/buck/final", "", &[])).await;
        assert_kms_headers(&get);
        assert_eq!(body_string(get).await.1, "source");
    }

    #[tokio::test]
    async fn event_bridge_notification_round_trips_and_clears() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let configured = concat!(
            "<NotificationConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
            "<EventBridgeConfiguration></EventBridgeConfiguration>",
            "</NotificationConfiguration>"
        );
        assert_eq!(
            h.handle(req(Method::PUT, "/buck?notification", configured, &[]))
                .await
                .status(),
            200
        );
        let (_, body) = body_string(
            h.handle(req(Method::GET, "/buck?notification", "", &[]))
                .await,
        )
        .await;
        assert_eq!(
            body,
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                "<NotificationConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
                "<EventBridgeConfiguration/>",
                "</NotificationConfiguration>"
            )
        );

        let empty =
            "<NotificationConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/>";
        h.handle(req(Method::PUT, "/buck?notification", empty, &[]))
            .await;
        let (_, body) = body_string(
            h.handle(req(Method::GET, "/buck?notification", "", &[]))
                .await,
        )
        .await;
        assert!(!body.contains("EventBridgeConfiguration"));

        let malformed = h
            .handle(req(
                Method::PUT,
                "/buck?notification",
                "<WrongRoot><EventBridgeConfiguration/></WrongRoot>",
                &[],
            ))
            .await;
        assert_eq!(malformed.status(), 400);
    }

    #[tokio::test]
    async fn recorder_receives_filtered_records_for_all_four_targets() {
        let (handler, _registry, deliveries) = all_target_handler();
        handler.handle(req(Method::PUT, "/buck", "", &[])).await;
        let configuration = concat!(
            "<NotificationConfiguration>",
            "<QueueConfiguration><Id>queue-id</Id><Queue>arn:aws:sqs:us-east-1:000000000000:queue</Queue><Event>s3:ObjectCreated:*</Event><Filter><S3Key><FilterRule><Name>prefix</Name><Value>in/</Value></FilterRule><FilterRule><Name>suffix</Name><Value>.txt</Value></FilterRule></S3Key></Filter></QueueConfiguration>",
            "<TopicConfiguration><Id>topic-id</Id><Topic>arn:aws:sns:us-east-1:000000000000:topic</Topic><Event>s3:ObjectCreated:Put</Event></TopicConfiguration>",
            "<LambdaFunctionConfiguration><Id>lambda-id</Id><LambdaFunctionArn>arn:aws:lambda:us-east-1:000000000000:function:fn</LambdaFunctionArn><Event>s3:ObjectCreated:Put</Event></LambdaFunctionConfiguration>",
            "<EventBridgeConfiguration/>",
            "</NotificationConfiguration>"
        );
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/buck?notification", configuration, &[],))
                .await
                .status(),
            200
        );
        let (_, stored) = body_string(
            handler
                .handle(req(Method::GET, "/buck?notification", "", &[]))
                .await,
        )
        .await;
        assert!(stored.contains("<Id>queue-id</Id>"));
        assert!(stored.contains("<LambdaFunctionConfiguration>"));
        assert!(stored.contains("<Name>prefix</Name><Value>in/</Value>"));

        assert_eq!(
            handler
                .handle(req(Method::PUT, "/buck/in/a%20b.txt", "data", &[]))
                .await
                .status(),
            200
        );
        wait_for_count(&deliveries, 4).await;
        let deliveries = deliveries.lock().unwrap();
        assert_eq!(deliveries.len(), 4);
        assert!(deliveries
            .iter()
            .all(|delivery| delivery.region == "us-east-1" && delivery.account == "000000000000"));

        let lambda = deliveries
            .iter()
            .find(|delivery| delivery.service == "lambda")
            .unwrap();
        assert_eq!(lambda.uri, "/2015-03-31/functions/fn/invocations");
        let lambda_body: serde_json::Value = serde_json::from_str(&lambda.body).unwrap();
        assert_eq!(lambda_body["Records"][0]["eventVersion"], "2.1");
        assert_eq!(
            lambda_body["Records"][0]["s3"]["object"]["key"],
            "in%2Fa+b.txt"
        );
        assert_eq!(
            lambda_body["Records"][0]["s3"]["configurationId"],
            "lambda-id"
        );

        let sqs = deliveries
            .iter()
            .find(|delivery| delivery.service == "sqs")
            .unwrap();
        assert_eq!(sqs.target, "AmazonSQS.SendMessage");
        let sqs_body: serde_json::Value = serde_json::from_str(&sqs.body).unwrap();
        assert!(sqs_body["MessageBody"]
            .as_str()
            .unwrap()
            .contains("\"Records\""));

        let sns = deliveries
            .iter()
            .find(|delivery| delivery.service == "sns")
            .unwrap();
        assert!(sns.body.starts_with("Action=Publish&TopicArn="));
        assert!(sns.body.contains("Message=%7B%22Records%22"));

        let events = deliveries
            .iter()
            .find(|delivery| delivery.service == "events")
            .unwrap();
        assert_eq!(events.target, "AWSEvents.PutEvents");
        assert!(events.body.contains("\"Source\":\"aws.s3\""));
    }

    #[tokio::test]
    async fn oversized_notification_batch_rejects_before_delete_mutates() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let handler = test_state_handler(Weak::new(), state.clone()).unwrap();
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/batch-cap", "", &[]))
                .await
                .status(),
            200
        );
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/batch-cap/retained", "value", &[]))
                .await
                .status(),
            200
        );

        let mut config = String::from("<NotificationConfiguration>");
        for index in 0..101 {
            config.push_str(&format!(
                "<QueueConfiguration><Id>q{index}</Id><Queue>arn:aws:sqs:us-east-1:000000000000:q{index}</Queue><Event>s3:ObjectRemoved:*</Event></QueueConfiguration>"
            ));
        }
        config.push_str("</NotificationConfiguration>");
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/batch-cap?notification", &config, &[]))
                .await
                .status(),
            200
        );

        let mut body = String::from("<Delete>");
        body.push_str("<Object><Key>retained</Key></Object>");
        for index in 1..1000 {
            body.push_str(&format!("<Object><Key>missing-{index}</Key></Object>"));
        }
        body.push_str("</Delete>");
        let response = handler
            .handle(req(Method::POST, "/batch-cap?delete", &body, &[]))
            .await;
        assert_eq!(response.status(), 503);
        assert_eq!(
            handler
                .handle(req(Method::GET, "/batch-cap/retained", "", &[]))
                .await
                .status(),
            200
        );
        let pending: i64 = state
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM s3_notification_outbox", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(pending, 0);

        assert_eq!(
            handler
                .handle(req(
                    Method::PUT,
                    "/batch-cap?notification",
                    "<NotificationConfiguration/>",
                    &[]
                ))
                .await
                .status(),
            200
        );
        assert_eq!(
            handler
                .handle(req(
                    Method::POST,
                    "/batch-cap?delete",
                    "<Delete><Object><Key>retained</Key></Object></Delete>",
                    &[]
                ))
                .await
                .status(),
            200
        );
        assert_eq!(
            handler
                .handle(req(Method::GET, "/batch-cap/retained", "", &[]))
                .await
                .status(),
            404
        );
    }

    #[tokio::test]
    async fn replication_replays_after_restart_without_replicating_existing_versions() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let registry = ServiceRegistry::with_known_services();
        let first = test_state_handler(Arc::downgrade(&registry), state.clone()).unwrap();
        for bucket in ["replication-source", "replication-destination"] {
            assert_eq!(
                first
                    .handle(req(Method::PUT, &format!("/{bucket}"), "", &[]))
                    .await
                    .status(),
                200
            );
            assert_eq!(first.handle(req(Method::PUT, &format!("/{bucket}?versioning"), "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>", &[])).await.status(), 200);
        }
        assert_eq!(
            first
                .handle(req(
                    Method::PUT,
                    "/replication-source/archive/existing",
                    "old",
                    &[]
                ))
                .await
                .status(),
            200
        );
        let xml = concat!(
            "<ReplicationConfiguration><Role>arn:aws:iam::000000000000:role/replicator</Role>",
            "<Rule><ID>archive</ID><Status>Enabled</Status><Priority>10</Priority>",
            "<Filter><Prefix>archive/</Prefix></Filter>",
            "<DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication>",
            "<Destination><Bucket>arn:aws:s3:::replication-destination</Bucket></Destination></Rule>",
            "</ReplicationConfiguration>"
        );
        assert_eq!(
            first
                .handle(req(
                    Method::PUT,
                    "/replication-source?replication",
                    xml,
                    &[]
                ))
                .await
                .status(),
            200
        );
        assert_eq!(
            first
                .handle(req(
                    Method::PUT,
                    "/replication-source?versioning",
                    "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>",
                    &[]
                ))
                .await
                .status(),
            400
        );
        let uploaded = first
            .handle(req(
                Method::PUT,
                "/replication-source/archive/new",
                "replicate",
                &[],
            ))
            .await;
        assert_eq!(uploaded.status(), 200);
        let version = uploaded.headers()["x-amz-version-id"].clone();
        let pending = first
            .handle(req(
                Method::HEAD,
                "/replication-source/archive/new",
                "",
                &[],
            ))
            .await;
        assert_eq!(pending.headers()["x-amz-replication-status"], "PENDING");
        let forged = first
            .handle(req(
                Method::POST,
                "/replication-destination?locallycloud-replication",
                "{}",
                &[],
            ))
            .await;
        assert_eq!(forged.status(), 403);
        drop(first);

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
        let reopened =
            Arc::new(test_state_handler(Arc::downgrade(&registry), state.clone()).unwrap());
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            reopened.clone(),
        );
        let config = reopened
            .handle(req(Method::GET, "/replication-source?replication", "", &[]))
            .await;
        assert_eq!(
            axum::body::to_bytes(config.into_body(), 2048)
                .await
                .unwrap(),
            xml
        );
        let replica = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let response = reopened
                    .handle(req(
                        Method::GET,
                        "/replication-destination/archive/new",
                        "",
                        &[],
                    ))
                    .await;
                if response.status() == 200 {
                    break response;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(replica.headers()["x-amz-version-id"], version);
        assert_eq!(replica.headers()["x-amz-replication-status"], "REPLICA");
        assert_eq!(
            axum::body::to_bytes(replica.into_body(), 64).await.unwrap(),
            "replicate"
        );
        let source = reopened
            .handle(req(
                Method::HEAD,
                "/replication-source/archive/new",
                "",
                &[],
            ))
            .await;
        assert_eq!(source.headers()["x-amz-replication-status"], "COMPLETED");
        assert_eq!(
            reopened
                .handle(req(
                    Method::GET,
                    "/replication-destination/archive/existing",
                    "",
                    &[]
                ))
                .await
                .status(),
            404
        );
        let marker = reopened
            .handle(req(
                Method::DELETE,
                "/replication-source/archive/new",
                "",
                &[],
            ))
            .await;
        assert_eq!(marker.status(), 204);
        let marker_version = marker.headers()["x-amz-version-id"].clone();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let response = reopened
                    .handle(req(
                        Method::GET,
                        "/replication-destination/archive/new",
                        "",
                        &[],
                    ))
                    .await;
                if response.status() == 404 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let versions = reopened
            .handle(req(
                Method::GET,
                "/replication-destination?versions",
                "",
                &[],
            ))
            .await;
        let body = axum::body::to_bytes(versions.into_body(), 4096)
            .await
            .unwrap();
        let xml = std::str::from_utf8(&body).unwrap();
        let marker_version = marker_version.to_str().unwrap();
        assert!(xml.contains(&format!(
            "<DeleteMarker><Key>archive/new</Key><VersionId>{marker_version}</VersionId>"
        )));
        let persisted = test_state_handler(Arc::downgrade(&registry), state).unwrap();
        let source = persisted
            .store
            .get("000000000000", "replication-source")
            .unwrap();
        let guard = source.read().await;
        let source_marker = &guard.versions["archive/new"][0];
        assert_eq!(source_marker.id, marker_version);
        assert!(matches!(
            source_marker.marker_replication,
            Some(crate::replication::MarkerReplication::Tracked(
                crate::replication::Status::Completed
            ))
        ));
        drop(guard);
        assert_eq!(
            reopened
                .handle(req(
                    Method::DELETE,
                    "/replication-source?replication",
                    "",
                    &[]
                ))
                .await
                .status(),
            204
        );
        assert_eq!(
            reopened
                .handle(req(Method::GET, "/replication-source?replication", "", &[]))
                .await
                .status(),
            404
        );
    }

    #[tokio::test]
    async fn committed_notification_replays_after_restart() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let registry = ServiceRegistry::with_known_services();
        let first = test_state_handler(Arc::downgrade(&registry), state.clone()).unwrap();
        assert_eq!(
            first
                .handle(req(Method::PUT, "/durable-events", "", &[]))
                .await
                .status(),
            200
        );
        let config =
            "<NotificationConfiguration><EventBridgeConfiguration/></NotificationConfiguration>";
        assert_eq!(
            first
                .handle(req(
                    Method::PUT,
                    "/durable-events?notification",
                    config,
                    &[]
                ))
                .await
                .status(),
            200
        );
        assert_eq!(
            first
                .handle(req(Method::PUT, "/durable-events/key", "payload", &[]))
                .await
                .status(),
            200
        );
        let pending: i64 = state
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM s3_notification_outbox", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(pending, 1);
        drop(first);
        drop(registry);

        let (_unused, failing_registry, failed_requests) = event_handler(500);
        let failing = test_state_handler(Arc::downgrade(&failing_registry), state.clone()).unwrap();
        wait_for_count(&failed_requests, 3).await;
        let pending: i64 = state
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM s3_notification_outbox", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(pending, 1);
        drop(failing);
        drop(failing_registry);

        let (_unused, registry, requests) = event_handler(200);
        let reopened = test_state_handler(Arc::downgrade(&registry), state.clone()).unwrap();
        wait_for_count(&requests, 1).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let pending: i64 = state
                    .connection()
                    .unwrap()
                    .query_row("SELECT count(*) FROM s3_notification_outbox", [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                if pending == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(requests.lock().unwrap().len(), 1);
        drop(reopened);
    }

    #[tokio::test]
    async fn configured_mutations_publish_canonical_put_events() {
        let (h, _registry, requests) = event_handler(200);
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        h.handle(req(Method::PUT, "/buck/source", "source", &[]))
            .await;
        assert!(requests.lock().unwrap().is_empty());

        let config =
            "<NotificationConfiguration><EventBridgeConfiguration/></NotificationConfiguration>";
        h.handle(req(Method::PUT, "/buck?notification", config, &[]))
            .await;
        h.handle(req(Method::PUT, "/buck/folder/a%20b.txt", "data", &[]))
            .await;
        h.handle(req(
            Method::PUT,
            "/buck/copied",
            "",
            &[("x-amz-copy-source", "/buck/source")],
        ))
        .await;
        h.handle(req(Method::DELETE, "/buck/copied", "", &[])).await;
        h.handle(req(Method::PUT, "/buck/k1", "1", &[])).await;
        h.handle(req(Method::PUT, "/buck/k2", "2", &[])).await;
        h.handle(req(
            Method::POST,
            "/buck?delete",
            "<Delete><Object><Key>k1</Key></Object><Object><Key>k2</Key></Object></Delete>",
            &[],
        ))
        .await;

        wait_for_count(&requests, 6).await;
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 6);
        assert!(requests
            .iter()
            .all(|(target, _)| target == "AWSEvents.PutEvents"));
        let bodies = requests
            .iter()
            .map(|(_, body)| body.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(bodies.contains("\"Source\":\"aws.s3\""));
        assert!(bodies.contains("\"DetailType\":\"Object Created\""));
        assert!(bodies.contains("\"DetailType\":\"Object Deleted\""));
        assert!(bodies.contains("\\\"key\\\":\\\"folder/a b.txt\\\""));
        assert!(bodies.contains("\\\"reason\\\":\\\"PutObject\\\""));
        assert!(bodies.contains("\\\"reason\\\":\\\"CopyObject\\\""));
        assert_eq!(
            bodies
                .matches("\\\"reason\\\":\\\"DeleteObject\\\"")
                .count(),
            3
        );
        assert!(bodies.contains("\"Resources\":[\"arn:aws:s3:::buck\"]"));
    }

    struct BlockingEvents {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl NativeHandler for BlockingEvents {
        async fn handle(&self, _request: ServiceRequest) -> Response {
            self.entered.notify_one();
            self.release.notified().await;
            Response::builder()
                .status(200)
                .body(Body::from("{}"))
                .unwrap()
        }
    }

    #[tokio::test]
    async fn full_notification_queue_rejects_put_before_object_mutation() {
        let (handler, registry, _requests) = event_handler(200);
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/buck", "", &[]))
                .await
                .status(),
            200
        );
        let config =
            "<NotificationConfiguration><EventBridgeConfiguration/></NotificationConfiguration>";
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/buck?notification", config, &[]))
                .await
                .status(),
            200
        );

        // Keep the receiver alive but undrained to model a saturated worker.
        let _receiver = handler.notification_rx.lock().unwrap().take().unwrap();
        let dispatcher = registry.internal_dispatcher().unwrap();
        for _ in 0..S3Config::default().notification_queue_capacity {
            handler
                .notification_tx
                .try_send(NotificationJob {
                    dispatcher: dispatcher.clone(),
                    request_id: "queued".to_string(),
                    account_id: "000000000000".to_string(),
                    region: "us-east-1".to_string(),
                    deliveries: Vec::new(),
                })
                .unwrap();
        }

        let response = handler
            .handle(req(Method::PUT, "/buck/key", "payload", &[]))
            .await;
        assert_eq!(response.status(), 503);
        assert_eq!(response.headers()["content-type"], "application/xml");
        let (_, body) = body_string(response).await;
        assert!(body.contains("<Code>SlowDown</Code>"), "{body}");
        assert_eq!(
            handler
                .handle(req(Method::GET, "/buck/key", "", &[]))
                .await
                .status(),
            404
        );
    }

    #[tokio::test]
    async fn object_write_finishes_while_notification_target_is_blocked() {
        let registry = ServiceRegistry::with_known_services();
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        registry.register_native(
            ServiceName::new("events"),
            ServiceMetadata::new(AwsProtocol::Json11, Some("AWSEvents")),
            Arc::new(BlockingEvents {
                entered: entered.clone(),
                release: release.clone(),
            }),
        );
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".to_string(),
                upstream_timeout: Duration::from_millis(10),
            },
            LegacyHealth::new(false),
            "us-east-1".to_string(),
            "000000000000".to_string(),
        )));
        let handler = S3Handler::with_registry(Arc::downgrade(&registry));
        handler.handle(req(Method::PUT, "/buck", "", &[])).await;
        handler
            .handle(req(
                Method::PUT,
                "/buck?notification",
                "<NotificationConfiguration><EventBridgeConfiguration/></NotificationConfiguration>",
                &[],
            ))
            .await;
        let response = tokio::time::timeout(
            Duration::from_secs(1),
            handler.handle(req(Method::PUT, "/buck/key", "value", &[])),
        )
        .await
        .expect("object write waited on the notification target");
        assert_eq!(response.status(), 200);
        tokio::time::timeout(Duration::from_secs(1), entered.notified())
            .await
            .expect("notification was not dispatched");
        let object = handler.handle(req(Method::GET, "/buck/key", "", &[])).await;
        assert_eq!(body_string(object).await.1, "value");
        release.notify_one();
    }

    #[tokio::test]
    async fn event_bridge_failure_does_not_fail_mutation() {
        let (h, _registry, requests) = event_handler(500);
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let config =
            "<NotificationConfiguration><EventBridgeConfiguration/></NotificationConfiguration>";
        h.handle(req(Method::PUT, "/buck?notification", config, &[]))
            .await;
        let response = h.handle(req(Method::PUT, "/buck/key", "body", &[])).await;
        assert_eq!(response.status(), 200);
        wait_for_count(&requests, 3).await;
        assert_eq!(requests.lock().unwrap().len(), 3);
        let get = h.handle(req(Method::GET, "/buck/key", "", &[])).await;
        assert_eq!(body_string(get).await.1, "body");
    }

    #[tokio::test]
    async fn bucket_and_object_lifecycle() {
        let h = S3Handler::new();
        let created = h.handle(req(Method::PUT, "/my-bucket", "", &[])).await;
        assert_eq!(created.status(), 200);
        assert_eq!(
            created
                .extensions()
                .get::<locallycloud_core::metering::UsageOperation>()
                .unwrap()
                .0,
            "CreateBucket"
        );

        let put = h
            .handle(req(
                Method::PUT,
                "/my-bucket/hello.txt",
                "hello",
                &[("content-type", "text/plain")],
            ))
            .await;
        assert_eq!(put.status(), 200);
        assert_eq!(
            put.headers().get("ETag").unwrap(),
            "\"5d41402abc4b2a76b9719d911017c592\""
        );

        let get = h
            .handle(req(Method::GET, "/my-bucket/hello.txt", "", &[]))
            .await;
        let (status, body) = body_string(get).await;
        assert_eq!(status, 200);
        assert_eq!(body, "hello");
    }

    #[tokio::test]
    async fn get_missing_key_is_404() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let resp = h.handle(req(Method::GET, "/buck/missing", "", &[])).await;
        assert_eq!(resp.status(), 404);
    }

    #[tokio::test]
    async fn get_missing_bucket_is_404() {
        let h = S3Handler::new();
        let resp = h.handle(req(Method::GET, "/nope/key", "", &[])).await;
        let (status, body) = body_string(resp).await;
        assert_eq!(status, 404);
        assert!(body.contains("<Code>NoSuchBucket</Code>"));
    }

    #[tokio::test]
    async fn range_request_returns_206() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        h.handle(req(Method::PUT, "/buck/k", "0123456789", &[]))
            .await;
        let resp = h
            .handle(req(Method::GET, "/buck/k", "", &[("range", "bytes=2-5")]))
            .await;
        let status = resp.status().as_u16();
        assert_eq!(status, 206);
        let (_, body) = body_string(resp).await;
        assert_eq!(body, "2345");
    }

    #[tokio::test]
    async fn listings_reject_invalid_max_keys_and_preserve_valid_limits() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        for key in ["a", "b"] {
            h.handle(req(Method::PUT, &format!("/buck/{key}"), "x", &[]))
                .await;
        }
        for listing in ["", "list-type=2&", "versions&"] {
            for invalid in ["", "text", "1.5", "-1", "18446744073709551616"] {
                let response = h
                    .handle(req(
                        Method::GET,
                        &format!("/buck?{listing}max-keys={invalid}"),
                        "",
                        &[],
                    ))
                    .await;
                let (status, body) = body_string(response).await;
                assert_eq!(status, 400, "{listing}max-keys={invalid}: {body}");
                assert!(body.contains("<Code>InvalidArgument</Code>"), "{body}");
            }
            for (parameter, max_keys, keys) in
                [("", 1000, 2), ("max-keys=0", 0, 0), ("max-keys=1", 1, 1)]
            {
                let response = h
                    .handle(req(
                        Method::GET,
                        &format!("/buck?{listing}{parameter}"),
                        "",
                        &[],
                    ))
                    .await;
                let (status, body) = body_string(response).await;
                assert_eq!(status, 200, "{body}");
                assert!(
                    body.contains(&format!("<MaxKeys>{max_keys}</MaxKeys>")),
                    "{body}"
                );
                assert_eq!(body.matches("<Key>").count(), keys, "{body}");
            }
        }
    }

    #[tokio::test]
    async fn list_objects_v2_with_prefix_and_delimiter() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        for k in ["a/1", "a/2", "b/1", "top"] {
            h.handle(req(Method::PUT, &format!("/buck/{k}"), "x", &[]))
                .await;
        }
        let resp = h
            .handle(req(Method::GET, "/buck?list-type=2&delimiter=/", "", &[]))
            .await;
        let (status, body) = body_string(resp).await;
        assert_eq!(status, 200);
        assert!(body.contains("<CommonPrefixes><Prefix>a/</Prefix></CommonPrefixes>"));
        assert!(body.contains("<CommonPrefixes><Prefix>b/</Prefix></CommonPrefixes>"));
        assert!(body.contains("<Key>top</Key>"));
    }

    #[tokio::test]
    async fn list_objects_v2_url_encoding_encodes_keys_and_prefixes() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        h.handle(req(Method::PUT, "/buck/a%25b/item%2520x", "x", &[]))
            .await;
        let response = h
            .handle(req(
                Method::GET,
                "/buck?list-type=2&encoding-type=url&prefix=a%25b%2F",
                "",
                &[],
            ))
            .await;
        let (status, body) = body_string(response).await;
        assert_eq!(status, 200);
        assert!(body.contains("<EncodingType>url</EncodingType>"));
        assert!(body.contains("<Prefix>a%25b/</Prefix>"));
        assert!(body.contains("<Key>a%25b/item%2520x</Key>"));

        let response = h
            .handle(req(
                Method::GET,
                "/buck?list-type=2&encoding-type=url&start-after=a%25b%2Fitem%2520x",
                "",
                &[],
            ))
            .await;
        let (_, body) = body_string(response).await;
        assert!(body.contains("<StartAfter>a%25b/item%2520x</StartAfter>"));

        let response = h
            .handle(req(
                Method::GET,
                "/buck?list-type=2&encoding-type=url&delimiter=%2F",
                "",
                &[],
            ))
            .await;
        let (_, body) = body_string(response).await;
        assert!(body.contains("<CommonPrefixes><Prefix>a%25b/</Prefix></CommonPrefixes>"));
    }

    #[tokio::test]
    async fn delete_bucket_not_empty_is_409() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        h.handle(req(Method::PUT, "/buck/k", "x", &[])).await;
        let resp = h.handle(req(Method::DELETE, "/buck", "", &[])).await;
        assert_eq!(resp.status(), 409);
    }

    #[tokio::test]
    async fn delete_objects_batch() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        h.handle(req(Method::PUT, "/buck/k1", "x", &[])).await;
        h.handle(req(Method::PUT, "/buck/k2", "y", &[])).await;
        let body = "<Delete><Object><Key>k1</Key></Object><Object><Key>k2</Key></Object></Delete>";
        let resp = h.handle(req(Method::POST, "/buck?delete", body, &[])).await;
        let (status, out) = body_string(resp).await;
        assert_eq!(status, 200);
        assert!(out.contains("<Deleted><Key>k1</Key></Deleted>"));
    }

    #[tokio::test]
    async fn copy_object() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        h.handle(req(Method::PUT, "/buck/src", "data", &[])).await;
        let resp = h
            .handle(req(
                Method::PUT,
                "/buck/dst",
                "",
                &[("x-amz-copy-source", "/buck/src")],
            ))
            .await;
        let (status, body) = body_string(resp).await;
        assert_eq!(status, 200);
        assert!(body.contains("<CopyObjectResult>"));
        let get = h.handle(req(Method::GET, "/buck/dst", "", &[])).await;
        assert_eq!(body_string(get).await.1, "data");
    }

    #[tokio::test]
    async fn checksums_are_validated_persisted_and_returned() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let sha256 = crate::integrity::checksum_base64(
            crate::integrity::ChecksumAlgorithm::Sha256,
            b"hello",
        );
        let put = h
            .handle(req(
                Method::PUT,
                "/buck/key",
                "hello",
                &[("x-amz-checksum-sha256", &sha256)],
            ))
            .await;
        assert_eq!(put.status(), 200);
        assert_eq!(put.headers()["x-amz-checksum-sha256"], sha256);

        let bad = h
            .handle(req(
                Method::PUT,
                "/buck/key",
                "changed",
                &[("x-amz-checksum-sha256", &sha256)],
            ))
            .await;
        assert_eq!(bad.status(), 400);
        let get = h.handle(req(Method::GET, "/buck/key", "", &[])).await;
        assert_eq!(get.headers()["x-amz-checksum-sha256"], sha256);
        assert_eq!(body_string(get).await.1, "hello");

        let sdk = h
            .handle(req(
                Method::PUT,
                "/buck/sdk",
                "hello",
                &[("x-amz-sdk-checksum-algorithm", "CRC32C")],
            ))
            .await;
        let crc32c = crate::integrity::checksum_base64(
            crate::integrity::ChecksumAlgorithm::Crc32c,
            b"hello",
        );
        assert_eq!(sdk.status(), 200);
        assert_eq!(sdk.headers()["x-amz-checksum-crc32c"], crc32c);

        let unknown = h
            .handle(req(
                Method::PUT,
                "/buck/other",
                "x",
                &[("x-amz-sdk-checksum-algorithm", "NOPE")],
            ))
            .await;
        assert_eq!(unknown.status(), 400);
    }

    #[tokio::test]
    async fn aws_chunked_decodes_before_storage_and_rejects_malformed_without_mutation() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let signature = "0".repeat(64);
        let checksum = crate::integrity::checksum_base64(
            crate::integrity::ChecksumAlgorithm::Crc32,
            b"Wikipedia",
        );
        let wire = format!(
            "4;chunk-signature={signature}\r\nWiki\r\n5;chunk-signature={signature}\r\npedia\r\n0;chunk-signature={signature}\r\nx-amz-checksum-crc32:{checksum}\r\n\r\n"
        );
        let put = h
            .handle(req(
                Method::PUT,
                "/buck/key",
                &wire,
                &[
                    ("content-encoding", "aws-chunked"),
                    ("x-amz-decoded-content-length", "9"),
                ],
            ))
            .await;
        assert_eq!(put.status(), 200);
        let get = h.handle(req(Method::GET, "/buck/key", "", &[])).await;
        assert_eq!(get.headers()["content-length"], "9");
        assert_eq!(get.headers()["x-amz-checksum-crc32"], checksum);
        assert_eq!(body_string(get).await.1, "Wikipedia");

        let malformed = "4;chunk-signature=nope\r\ntest\r\n";
        let failed = h
            .handle(req(
                Method::PUT,
                "/buck/key",
                malformed,
                &[
                    ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
                    ("x-amz-decoded-content-length", "4"),
                ],
            ))
            .await;
        assert_eq!(failed.status(), 400);
        let get = h.handle(req(Method::GET, "/buck/key", "", &[])).await;
        assert_eq!(body_string(get).await.1, "Wikipedia");
    }

    #[tokio::test]
    async fn unsigned_trailer_uploads_decode_before_object_and_part_mutations() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let checksum = crate::integrity::checksum_base64(
            crate::integrity::ChecksumAlgorithm::Crc32,
            b"Wikipedia",
        );
        let wire =
            format!("4\r\nWiki\r\n5\r\npedia\r\n0\r\nx-amz-checksum-crc32:{checksum}\r\n\r\n");
        let headers = [
            ("content-encoding", "aws-chunked"),
            ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
            ("x-amz-decoded-content-length", "9"),
            ("x-amz-trailer", "x-amz-checksum-crc32"),
            ("x-amz-sdk-checksum-algorithm", "CRC32"),
        ];
        let put = h
            .handle(req(Method::PUT, "/buck/key", &wire, &headers))
            .await;
        assert_eq!(put.status(), 200);
        assert_eq!(put.headers()["x-amz-checksum-crc32"], checksum);
        let damaged = wire.replace("Wiki", "Wikx");
        let failed = h
            .handle(req(Method::PUT, "/buck/key", &damaged, &headers))
            .await;
        assert_eq!(failed.status(), 400);
        assert!(body_string(failed)
            .await
            .1
            .contains("<Code>BadDigest</Code>"));
        for trailer in [
            "x-amz-checksum-sha256",
            "",
            "x-amz-checksum-crc32,x-amz-checksum-sha1",
        ] {
            let mut invalid_headers = headers;
            invalid_headers[3].1 = trailer;
            assert_eq!(
                h.handle(req(Method::PUT, "/buck/key", &wire, &invalid_headers))
                    .await
                    .status(),
                400
            );
        }
        let mut mismatch = headers;
        mismatch[4].1 = "SHA256";
        assert_eq!(
            h.handle(req(Method::PUT, "/buck/key", &wire, &mismatch))
                .await
                .status(),
            400
        );
        let missing_trailer = headers
            .into_iter()
            .filter(|(name, _)| *name != "x-amz-trailer")
            .collect::<Vec<_>>();
        assert_eq!(
            h.handle(req(Method::PUT, "/buck/key", &wire, &missing_trailer))
                .await
                .status(),
            400
        );
        let get = h.handle(req(Method::GET, "/buck/key", "", &[])).await;
        assert_eq!(body_string(get).await.1, "Wikipedia");

        let created = h
            .handle(req(Method::POST, "/buck/multipart?uploads", "", &[]))
            .await;
        let id = xml_value(&body_string(created).await.1, "UploadId");
        let path = format!("/buck/multipart?uploadId={id}&partNumber=1");
        let part = h.handle(req(Method::PUT, &path, &wire, &headers)).await;
        assert_eq!(part.status(), 200);
        assert_eq!(part.headers()["x-amz-checksum-crc32"], checksum);
        let etag = part.headers()["etag"].to_str().unwrap().to_owned();
        assert_eq!(
            h.handle(req(Method::PUT, &path, &damaged, &headers))
                .await
                .status(),
            400
        );
        let completion = format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>");
        assert_eq!(
            h.handle(req(
                Method::POST,
                &format!("/buck/multipart?uploadId={id}"),
                &completion,
                &[]
            ))
            .await
            .status(),
            200
        );
        let get = h.handle(req(Method::GET, "/buck/multipart", "", &[])).await;
        assert_eq!(body_string(get).await.1, "Wikipedia");
    }

    #[tokio::test]
    async fn unsigned_trailer_authorization_exposes_the_authenticated_payload_mode() {
        let (h, _registry, policy) = write_policy_handler();
        assert_eq!(
            h.handle(req(Method::PUT, "/bucket", "", &[]))
                .await
                .status(),
            200
        );
        let mut headers = VERIFIED_WRITE_HEADERS.to_vec();
        headers.extend([
            ("content-encoding", "aws-chunked"),
            ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
            ("x-amz-decoded-content-length", "0"),
            ("x-amz-trailer", "x-amz-checksum-crc32"),
        ]);
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/bucket/key",
                "0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n",
                &headers
            ))
            .await
            .status(),
            403
        );
        let requests = policy.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].context["s3:x-amz-content-sha256"],
            ["STREAMING-UNSIGNED-PAYLOAD-TRAILER"]
        );
    }

    #[tokio::test]
    async fn unsigned_trailer_marker_cannot_bypass_control_or_copy_body_validation() {
        let registry = ServiceRegistry::with_known_services();
        locallycloud_iam_sts::register(&registry);
        let h = S3Handler::with_registry(Arc::downgrade(&registry));
        assert_eq!(
            h.handle(req(Method::PUT, "/buck", "", &[])).await.status(),
            200
        );
        let policy = r#"{"Version":"2012-10-17","Statement":[{"Sid":"original","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::buck/*"}]}"#;
        assert_eq!(
            h.handle(req(Method::PUT, "/buck?policy", policy, &[]))
                .await
                .status(),
            204
        );
        let headers = [
            ("content-encoding", "aws-chunked"),
            ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
            ("x-amz-decoded-content-length", "1"),
            ("x-amz-trailer", "x-amz-checksum-crc32"),
        ];
        // A valid raw policy must not be consumed under a streaming marker.
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/buck?policy",
                &policy.replace("original", "changed"),
                &headers
            ))
            .await
            .status(),
            400
        );
        let get = h.handle(req(Method::GET, "/buck?policy", "", &[])).await;
        assert_eq!(body_string(get).await.1, policy);
        assert_eq!(
            h.handle(req(Method::PUT, "/created", "", &headers))
                .await
                .status(),
            400
        );
        assert_eq!(
            h.handle(req(Method::HEAD, "/created", "", &[]))
                .await
                .status(),
            404
        );

        assert_eq!(
            h.handle(req(Method::PUT, "/buck/source", "source", &[]))
                .await
                .status(),
            200
        );
        assert_eq!(
            h.handle(req(Method::PUT, "/buck/destination", "original", &[]))
                .await
                .status(),
            200
        );
        let mut copy_headers = headers.to_vec();
        copy_headers.push(("x-amz-copy-source", "/buck/source"));
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/buck/destination",
                "ignored body",
                &copy_headers
            ))
            .await
            .status(),
            400
        );
        assert_eq!(
            body_string(
                h.handle(req(Method::GET, "/buck/destination", "", &[]))
                    .await
            )
            .await
            .1,
            "original"
        );
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/buck/destination?tagging",
                "<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>",
                &headers
            ))
            .await
            .status(),
            400
        );
        let tags = h
            .handle(req(Method::GET, "/buck/destination?tagging", "", &[]))
            .await;
        assert!(!body_string(tags).await.1.contains("<Key>k</Key>"));

        let created = h
            .handle(req(Method::POST, "/buck/final?uploads", "", &[]))
            .await;
        let id = xml_value(&body_string(created).await.1, "UploadId");
        let path = format!("/buck/final?uploadId={id}&partNumber=1");
        let part = h.handle(req(Method::PUT, &path, "original", &[])).await;
        assert_eq!(part.status(), 200);
        let etag = part.headers()["etag"].to_str().unwrap().to_owned();
        assert_eq!(
            h.handle(req(Method::PUT, &path, "ignored body", &copy_headers))
                .await
                .status(),
            400
        );
        let completion = format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>");
        assert_eq!(
            h.handle(req(
                Method::POST,
                &format!("/buck/final?uploadId={id}"),
                &completion,
                &[]
            ))
            .await
            .status(),
            200
        );
        assert_eq!(
            body_string(h.handle(req(Method::GET, "/buck/final", "", &[])).await)
                .await
                .1,
            "original"
        );
    }

    #[tokio::test]
    async fn conditional_reads_honor_precedence_and_writes_are_guarded() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let first = h.handle(req(Method::PUT, "/buck/key", "old", &[])).await;
        let etag = first.headers()["etag"].to_str().unwrap().to_string();

        let mismatch = h
            .handle(req(
                Method::PUT,
                "/buck/key",
                "new",
                &[("if-match", "\"not-the-etag\"")],
            ))
            .await;
        assert_eq!(mismatch.status(), 412);
        let absent = h
            .handle(req(
                Method::PUT,
                "/buck/missing",
                "new",
                &[("if-match", "*")],
            ))
            .await;
        assert_eq!(absent.status(), 412);
        let matched = h
            .handle(req(Method::PUT, "/buck/key", "new", &[("if-match", &etag)]))
            .await;
        assert_eq!(matched.status(), 200);
        let new_etag = matched.headers()["etag"].to_str().unwrap().to_string();

        let precedence = h
            .handle(req(
                Method::GET,
                "/buck/key",
                "",
                &[
                    ("if-match", &new_etag),
                    ("if-unmodified-since", "Sat, 01 Jan 2000 00:00:00 GMT"),
                    ("if-none-match", "\"different\""),
                    ("if-modified-since", "Tue, 01 Jan 2999 00:00:00 GMT"),
                ],
            ))
            .await;
        assert_eq!(precedence.status(), 200);
        let read_mismatch = h
            .handle(req(
                Method::GET,
                "/buck/key",
                "",
                &[("if-match", "\"different\"")],
            ))
            .await;
        assert_eq!(read_mismatch.status(), 412);
        let modified_since = h
            .handle(req(
                Method::GET,
                "/buck/key",
                "",
                &[("if-modified-since", "Tue, 01 Jan 2999 00:00:00 GMT")],
            ))
            .await;
        assert_eq!(modified_since.status(), 304);
        let not_modified = h
            .handle(req(
                Method::GET,
                "/buck/key",
                "",
                &[("if-none-match", &new_etag)],
            ))
            .await;
        assert_eq!(not_modified.status(), 304);
        let stale = h
            .handle(req(
                Method::GET,
                "/buck/key",
                "",
                &[("if-unmodified-since", "Sat, 01 Jan 2000 00:00:00 GMT")],
            ))
            .await;
        assert_eq!(stale.status(), 412);

        let create = h
            .handle(req(
                Method::PUT,
                "/buck/create",
                "once",
                &[("if-none-match", "*")],
            ))
            .await;
        assert_eq!(create.status(), 200);
        let retry = h
            .handle(req(
                Method::PUT,
                "/buck/create",
                "twice",
                &[("if-none-match", "*")],
            ))
            .await;
        assert_eq!(retry.status(), 412);
        let get = h.handle(req(Method::GET, "/buck/create", "", &[])).await;
        assert_eq!(body_string(get).await.1, "once");
    }

    #[tokio::test]
    async fn copy_directives_conditions_and_attributes() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let source = h
            .handle(req(
                Method::PUT,
                "/buck/src",
                "source-data",
                &[
                    ("content-type", "text/source"),
                    ("x-amz-meta-origin", "source"),
                    ("x-amz-tagging", "a=1"),
                ],
            ))
            .await;
        let source_etag = source.headers()["etag"].to_str().unwrap().to_string();
        let failed = h
            .handle(req(
                Method::PUT,
                "/buck/nope",
                "",
                &[
                    ("x-amz-copy-source", "/buck/src"),
                    ("x-amz-copy-source-if-match", "\"wrong\""),
                ],
            ))
            .await;
        assert_eq!(failed.status(), 412);
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/buck/src",
                "",
                &[("x-amz-copy-source", "/buck/src")],
            ))
            .await
            .status(),
            400
        );
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/buck/missing-copy",
                "",
                &[("x-amz-copy-source", "/buck/missing")],
            ))
            .await
            .status(),
            404
        );
        let copied = h
            .handle(req(
                Method::PUT,
                "/buck/dst",
                "",
                &[
                    ("x-amz-copy-source", "/buck/src"),
                    ("x-amz-copy-source-if-match", &source_etag),
                    ("x-amz-metadata-directive", "REPLACE"),
                    ("content-type", "text/replaced"),
                    ("x-amz-meta-origin", "replacement"),
                    ("x-amz-tagging-directive", "REPLACE"),
                    ("x-amz-tagging", "b=2"),
                ],
            ))
            .await;
        assert_eq!(copied.status(), 200);
        let get = h.handle(req(Method::GET, "/buck/dst", "", &[])).await;
        assert_eq!(get.headers()["content-type"], "text/replaced");
        assert_eq!(get.headers()["x-amz-meta-origin"], "replacement");
        assert_eq!(body_string(get).await.1, "source-data");

        let excessive = (0..11)
            .map(|index| format!("k{index}=v"))
            .collect::<Vec<_>>()
            .join("&");
        let invalid_tags = h
            .handle(req(
                Method::PUT,
                "/buck/dst",
                "",
                &[
                    ("x-amz-copy-source", "/buck/src"),
                    ("x-amz-tagging-directive", "REPLACE"),
                    ("x-amz-tagging", &excessive),
                ],
            ))
            .await;
        assert_eq!(invalid_tags.status(), 400);
        assert_eq!(
            body_string(h.handle(req(Method::GET, "/buck/dst", "", &[])).await)
                .await
                .1,
            "source-data"
        );

        let attrs = h
            .handle(req(
                Method::GET,
                "/buck/dst?attributes",
                "",
                &[("x-amz-object-attributes", "ETag,ObjectSize")],
            ))
            .await;
        let (_, attrs) = body_string(attrs).await;
        assert!(attrs.contains("<ETag>"));
        assert!(!attrs.contains("<ETag>\""));
        assert!(attrs.contains("<ObjectSize>11</ObjectSize>"));
        assert!(!attrs.contains("<StorageClass>"));
    }

    #[tokio::test]
    async fn multipart_upload_copy_validation_listing_and_completion() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        h.handle(req(Method::PUT, "/buck/source", "0123456789", &[]))
            .await;
        let excessive = (0..11)
            .map(|index| format!("k{index}=v"))
            .collect::<Vec<_>>()
            .join("&");
        assert_eq!(
            h.handle(req(
                Method::POST,
                "/buck/rejected?uploads",
                "",
                &[("x-amz-tagging", &excessive)],
            ))
            .await
            .status(),
            400
        );
        assert!(
            !body_string(h.handle(req(Method::GET, "/buck?uploads", "", &[])).await)
                .await
                .1
                .contains("<Key>rejected</Key>")
        );
        let initiated = h
            .handle(req(
                Method::POST,
                "/buck/final?uploads",
                "",
                &[("content-type", "text/plain"), ("x-amz-meta-kind", "multi")],
            ))
            .await;
        let upload_id = xml_value(&body_string(initiated).await.1, "UploadId");

        let missing_upload = h
            .handle(req(
                Method::PUT,
                "/buck/final?uploadId=missing&partNumber=0",
                "x",
                &[],
            ))
            .await;
        assert_eq!(missing_upload.status(), 404);
        let copied = h
            .handle(req(
                Method::PUT,
                &format!("/buck/final?uploadId={upload_id}&partNumber=1"),
                "",
                &[
                    ("x-amz-copy-source", "/buck/source"),
                    ("x-amz-copy-source-range", "bytes=2-5"),
                ],
            ))
            .await;
        let (_, copied_body) = body_string(copied).await;
        let part_etag = xml_value(&copied_body, "ETag");

        let zero = h
            .handle(req(
                Method::GET,
                &format!("/buck/final?uploadId={upload_id}&max-parts=0"),
                "",
                &[],
            ))
            .await;
        let (_, zero_body) = body_string(zero).await;
        assert!(!zero_body.contains("<Part><PartNumber>"));
        assert!(zero_body.contains("<IsTruncated>true</IsTruncated>"));

        let invalid = "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"bad\"</ETag></Part></CompleteMultipartUpload>";
        assert_eq!(
            h.handle(req(
                Method::POST,
                &format!("/buck/final?uploadId={upload_id}"),
                invalid,
                &[],
            ))
            .await
            .status(),
            400
        );
        assert_eq!(
            h.handle(req(
                Method::GET,
                &format!("/buck/final?uploadId={upload_id}"),
                "",
                &[],
            ))
            .await
            .status(),
            200
        );

        let complete = format!(
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{part_etag}</ETag></Part></CompleteMultipartUpload>"
        );
        assert_eq!(
            h.handle(req(
                Method::POST,
                &format!("/buck/final?uploadId={upload_id}"),
                &complete,
                &[],
            ))
            .await
            .status(),
            200
        );
        let get = h.handle(req(Method::GET, "/buck/final", "", &[])).await;
        assert_eq!(get.headers()["content-type"], "text/plain");
        assert_eq!(get.headers()["x-amz-meta-kind"], "multi");
        assert_eq!(body_string(get).await.1, "2345");
        assert_eq!(
            h.handle(req(
                Method::GET,
                &format!("/buck/final?uploadId={upload_id}"),
                "",
                &[],
            ))
            .await
            .status(),
            404
        );
    }

    #[tokio::test]
    async fn complete_multipart_rejects_malformed_requests_without_consuming_upload() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let initiated = h
            .handle(req(Method::POST, "/buck/final?uploads", "", &[]))
            .await;
        let upload_id = xml_value(&body_string(initiated).await.1, "UploadId");
        let uploaded = h
            .handle(req(
                Method::PUT,
                &format!("/buck/final?uploadId={upload_id}&partNumber=1"),
                "small",
                &[],
            ))
            .await;
        let etag = uploaded.headers()["etag"].to_str().unwrap().to_string();

        for path in [
            "/buck/final?uploadId=missing".to_string(),
            format!("/buck/wrong-key?uploadId={upload_id}"),
        ] {
            let response = h.handle(req(Method::POST, &path, "<broken", &[])).await;
            let (status, body) = body_string(response).await;
            assert_eq!(status, 404);
            assert!(body.contains("<Code>NoSuchUpload</Code>"));
        }

        let malformed = [
            format!(
                "<WrongRoot><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></WrongRoot>"
            ),
            format!(
                "<CompleteMultipartUpload><Wrapper><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></Wrapper></CompleteMultipartUpload>"
            ),
            format!(
                "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
            ),
            format!(
                "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
            ),
            format!(
                "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part>"
            ),
        ];
        for body in malformed {
            let response = h
                .handle(req(
                    Method::POST,
                    &format!("/buck/final?uploadId={upload_id}"),
                    &body,
                    &[],
                ))
                .await;
            let (status, body) = body_string(response).await;
            assert_eq!(status, 400);
            assert!(body.contains("<Code>MalformedXML</Code>"));
        }

        let invalid_part = format!(
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>\"missing\"</ETag></Part></CompleteMultipartUpload>"
        );
        let invalid_part = h
            .handle(req(
                Method::POST,
                &format!("/buck/final?uploadId={upload_id}"),
                &invalid_part,
                &[],
            ))
            .await;
        let (status, body) = body_string(invalid_part).await;
        assert_eq!(status, 400);
        assert!(body.contains("<Code>InvalidPart</Code>"));

        assert_eq!(
            h.handle(req(
                Method::GET,
                &format!("/buck/final?uploadId={upload_id}"),
                "",
                &[],
            ))
            .await
            .status(),
            200
        );
    }

    #[tokio::test]
    async fn multipart_upload_markers_resume_after_key_or_pair() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let first_a = h
            .handle(req(Method::POST, "/buck/a?uploads", "", &[]))
            .await;
        let first_a = xml_value(&body_string(first_a).await.1, "UploadId");
        let second_a = h
            .handle(req(Method::POST, "/buck/a?uploads", "", &[]))
            .await;
        let second_a = xml_value(&body_string(second_a).await.1, "UploadId");
        let b = h
            .handle(req(Method::POST, "/buck/b?uploads", "", &[]))
            .await;
        let b = xml_value(&body_string(b).await.1, "UploadId");
        let mut a_ids = [first_a, second_a];
        a_ids.sort();

        let after_key = h
            .handle(req(Method::GET, "/buck?uploads&key-marker=a", "", &[]))
            .await;
        let (_, after_key) = body_string(after_key).await;
        assert!(!after_key.contains(&format!("<UploadId>{}</UploadId>", a_ids[0])));
        assert!(!after_key.contains(&format!("<UploadId>{}</UploadId>", a_ids[1])));
        assert!(after_key.contains(&format!("<UploadId>{b}</UploadId>")));

        let after_pair = h
            .handle(req(
                Method::GET,
                &format!("/buck?uploads&key-marker=a&upload-id-marker={}", a_ids[0]),
                "",
                &[],
            ))
            .await;
        let (_, after_pair) = body_string(after_pair).await;
        assert!(!after_pair.contains(&format!("<UploadId>{}</UploadId>", a_ids[0])));
        assert!(after_pair.contains(&format!("<UploadId>{}</UploadId>", a_ids[1])));
        assert!(after_pair.contains(&format!("<UploadId>{b}</UploadId>")));
    }

    #[tokio::test]
    async fn multipart_listing_encodes_keys_and_excludes_prefixes_at_the_marker() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        for key in ["photos/a", "reading%20space.txt", "videos/a"] {
            let path = format!("/buck/{key}?uploads");
            assert_eq!(
                h.handle(req(Method::POST, &path, "", &[])).await.status(),
                200
            );
        }
        let response = h
            .handle(req(
                Method::GET,
                "/buck?uploads&key-marker=photos%2F&delimiter=%2F&encoding-type=url",
                "",
                &[],
            ))
            .await;
        let (status, body) = body_string(response).await;
        assert_eq!(status, 200);
        assert_eq!(xml_value(&body, "Delimiter"), "/");
        assert_eq!(xml_value(&body, "EncodingType"), "url");
        assert_eq!(xml_value(&body, "Key"), "reading%20space.txt");
        assert!(!body.contains("<CommonPrefixes><Prefix>photos/</Prefix>"));
        assert!(body.contains("<CommonPrefixes><Prefix>videos/</Prefix>"));
    }

    #[tokio::test]
    async fn upload_part_checksums_replacement_abort_and_upload_listing() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let first = h
            .handle(req(Method::POST, "/buck/a?uploads", "", &[]))
            .await;
        let first_id = xml_value(&body_string(first).await.1, "UploadId");
        let second = h
            .handle(req(Method::POST, "/buck/b?uploads", "", &[]))
            .await;
        let second_id = xml_value(&body_string(second).await.1, "UploadId");

        let page = h
            .handle(req(Method::GET, "/buck?uploads&max-uploads=1", "", &[]))
            .await;
        let (_, page) = body_string(page).await;
        assert!(page.contains("<IsTruncated>true</IsTruncated>"));
        assert_eq!(xml_value(&page, "NextKeyMarker"), "a");
        assert_eq!(xml_value(&page, "NextUploadIdMarker"), first_id);
        let next = h
            .handle(req(
                Method::GET,
                &format!("/buck?uploads&key-marker=a&upload-id-marker={first_id}&max-uploads=1"),
                "",
                &[],
            ))
            .await;
        assert!(body_string(next).await.1.contains(&second_id));

        let wrong = crate::integrity::checksum_base64(
            crate::integrity::ChecksumAlgorithm::Sha256,
            b"wrong",
        );
        assert_eq!(
            h.handle(req(
                Method::PUT,
                &format!("/buck/a?uploadId={first_id}&partNumber=1"),
                "first",
                &[("x-amz-checksum-sha256", &wrong)],
            ))
            .await
            .status(),
            400
        );
        assert_eq!(
            h.handle(req(
                Method::PUT,
                &format!("/buck/a?uploadId={first_id}&partNumber=0"),
                "bad",
                &[],
            ))
            .await
            .status(),
            400
        );
        let checksum = crate::integrity::checksum_base64(
            crate::integrity::ChecksumAlgorithm::Sha256,
            b"first",
        );
        let original = h
            .handle(req(
                Method::PUT,
                &format!("/buck/a?uploadId={first_id}&partNumber=1"),
                "first",
                &[("x-amz-checksum-sha256", &checksum)],
            ))
            .await;
        let original_etag = original.headers()["etag"].to_str().unwrap().to_string();
        let replacement = h
            .handle(req(
                Method::PUT,
                &format!("/buck/a?uploadId={first_id}&partNumber=1"),
                "replacement",
                &[],
            ))
            .await;
        let replacement_etag = replacement.headers()["etag"].to_str().unwrap().to_string();
        assert_ne!(original_etag, replacement_etag);
        let second_part = h
            .handle(req(
                Method::PUT,
                &format!("/buck/a?uploadId={first_id}&partNumber=2"),
                "last",
                &[],
            ))
            .await;
        let second_etag = second_part.headers()["etag"].to_str().unwrap();
        let too_small = format!(
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{replacement_etag}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{second_etag}</ETag></Part></CompleteMultipartUpload>"
        );
        assert_eq!(
            h.handle(req(
                Method::POST,
                &format!("/buck/a?uploadId={first_id}"),
                &too_small,
                &[],
            ))
            .await
            .status(),
            400
        );
        let listed = h
            .handle(req(
                Method::GET,
                &format!("/buck/a?uploadId={first_id}"),
                "",
                &[],
            ))
            .await;
        let (_, listed) = body_string(listed).await;
        assert_eq!(listed.matches("<Part><PartNumber>").count(), 2);
        assert_eq!(
            h.handle(req(
                Method::DELETE,
                &format!("/buck/a?uploadId={first_id}"),
                "",
                &[],
            ))
            .await
            .status(),
            204
        );
        let uploads = h.handle(req(Method::GET, "/buck?uploads", "", &[])).await;
        let (_, uploads) = body_string(uploads).await;
        assert!(!uploads.contains(&first_id));
        assert!(uploads.contains(&second_id));
    }

    #[tokio::test]
    async fn versioning_delete_markers_targeted_access_and_suspension() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let initial = h
            .handle(req(Method::GET, "/buck?versioning", "", &[]))
            .await;
        assert!(body_string(initial).await.1.is_empty());
        let wrong_root = h
            .handle(req(
                Method::PUT,
                "/buck?versioning",
                "<WrongRoot><Status>Enabled</Status></WrongRoot>",
                &[],
            ))
            .await;
        let (status, body) = body_string(wrong_root).await;
        assert_eq!(status, 400);
        assert!(body.contains("<Code>MalformedXML</Code>"));
        let unchanged = h
            .handle(req(Method::GET, "/buck?versioning", "", &[]))
            .await;
        assert!(body_string(unchanged).await.1.is_empty());
        h.handle(req(
            Method::PUT,
            "/buck?versioning",
            "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
            &[],
        ))
        .await;
        let first = h.handle(req(Method::PUT, "/buck/key", "one", &[])).await;
        let first_id = first.headers()["x-amz-version-id"]
            .to_str()
            .unwrap()
            .to_string();
        let second = h.handle(req(Method::PUT, "/buck/key", "two", &[])).await;
        let second_id = second.headers()["x-amz-version-id"]
            .to_str()
            .unwrap()
            .to_string();
        let old = h
            .handle(req(
                Method::GET,
                &format!("/buck/key?versionId={first_id}"),
                "",
                &[],
            ))
            .await;
        assert_eq!(body_string(old).await.1, "one");

        let deleted = h.handle(req(Method::DELETE, "/buck/key", "", &[])).await;
        assert_eq!(deleted.headers()["x-amz-delete-marker"], "true");
        let marker_id = deleted.headers()["x-amz-version-id"]
            .to_str()
            .unwrap()
            .to_string();
        let latest = h.handle(req(Method::GET, "/buck/key", "", &[])).await;
        assert_eq!(latest.status(), 404);
        assert_eq!(latest.headers()["x-amz-delete-marker"], "true");
        let marker = h
            .handle(req(
                Method::HEAD,
                &format!("/buck/key?versionId={marker_id}"),
                "",
                &[],
            ))
            .await;
        assert_eq!(marker.status(), 405);
        assert_eq!(marker.headers()["x-amz-delete-marker"], "true");

        let versions = h
            .handle(req(Method::GET, "/buck?versions&prefix=key", "", &[]))
            .await;
        let (_, versions) = body_string(versions).await;
        assert!(versions.contains("<DeleteMarker>"));
        assert_eq!(versions.matches("<IsLatest>true</IsLatest>").count(), 1);
        assert!(versions.find(&marker_id).unwrap() < versions.find(&second_id).unwrap());

        let first_page = h
            .handle(req(
                Method::GET,
                "/buck?versions&prefix=key&max-keys=1",
                "",
                &[],
            ))
            .await;
        let (_, first_page) = body_string(first_page).await;
        assert!(first_page.contains("<IsTruncated>true</IsTruncated>"));
        let next_key = xml_value(&first_page, "NextKeyMarker");
        let next_version = xml_value(&first_page, "NextVersionIdMarker");
        let second_page = h
            .handle(req(
                Method::GET,
                &format!(
                    "/buck?versions&prefix=key&max-keys=1&key-marker={next_key}&version-id-marker={next_version}"
                ),
                "",
                &[],
            ))
            .await;
        let (_, second_page) = body_string(second_page).await;
        assert!(second_page.contains(&second_id));

        assert_eq!(
            h.handle(req(
                Method::DELETE,
                &format!("/buck/key?versionId={marker_id}"),
                "",
                &[],
            ))
            .await
            .status(),
            204
        );
        assert_eq!(
            body_string(h.handle(req(Method::GET, "/buck/key", "", &[])).await)
                .await
                .1,
            "two"
        );

        h.handle(req(
            Method::PUT,
            "/buck?versioning",
            "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>",
            &[],
        ))
        .await;
        let suspended = h.handle(req(Method::PUT, "/buck/key", "null", &[])).await;
        assert_eq!(suspended.headers()["x-amz-version-id"], "null");
        let null_delete = h.handle(req(Method::DELETE, "/buck/key", "", &[])).await;
        assert_eq!(null_delete.headers()["x-amz-version-id"], "null");
        let suspended_versions = h
            .handle(req(Method::GET, "/buck?versions&prefix=key", "", &[]))
            .await;
        let (_, suspended_versions) = body_string(suspended_versions).await;
        assert_eq!(
            suspended_versions
                .matches("<VersionId>null</VersionId>")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn tagging_is_validated_before_mutation_and_tracks_versions() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        h.handle(req(
            Method::PUT,
            "/buck?versioning",
            "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
            &[],
        ))
        .await;
        let first = h
            .handle(req(
                Method::PUT,
                "/buck/key",
                "one",
                &[("x-amz-tagging", "stage=one")],
            ))
            .await;
        let first_id = first.headers()["x-amz-version-id"]
            .to_str()
            .unwrap()
            .to_string();
        h.handle(req(
            Method::PUT,
            "/buck/key?tagging",
            "<Tagging><TagSet><Tag><Key>stage</Key><Value>updated</Value></Tag></TagSet></Tagging>",
            &[],
        ))
        .await;
        let tags = body_string(
            h.handle(req(
                Method::GET,
                &format!("/buck/key?tagging&versionId={first_id}"),
                "",
                &[],
            ))
            .await,
        )
        .await
        .1;
        assert!(tags.contains("<Value>updated</Value>"));

        let excessive = (0..11)
            .map(|index| format!("k{index}=v"))
            .collect::<Vec<_>>()
            .join("&");
        let failed = h
            .handle(req(
                Method::PUT,
                "/buck/key",
                "mutated",
                &[("x-amz-tagging", &excessive)],
            ))
            .await;
        let (status, body) = body_string(failed).await;
        assert_eq!(status, 400);
        assert!(body.contains("<Code>InvalidTag</Code>"));
        assert_eq!(
            body_string(h.handle(req(Method::GET, "/buck/key", "", &[])).await)
                .await
                .1,
            "one"
        );
    }

    #[tokio::test]
    async fn object_lock_enables_versioning_and_enforces_modes_and_legal_holds() {
        let h = S3Handler::new();
        h.handle(req(
            Method::PUT,
            "/locked",
            "",
            &[("x-amz-bucket-object-lock-enabled", "true")],
        ))
        .await;
        let versioning = body_string(
            h.handle(req(Method::GET, "/locked?versioning", "", &[]))
                .await,
        )
        .await
        .1;
        assert!(versioning.contains("<Status>Enabled</Status>"));
        let suspend = h
            .handle(req(
                Method::PUT,
                "/locked?versioning",
                "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>",
                &[],
            ))
            .await;
        let (status, body) = body_string(suspend).await;
        assert_eq!(status, 400);
        assert!(body.contains("<Code>InvalidRequest</Code>"));
        let versioning = body_string(
            h.handle(req(Method::GET, "/locked?versioning", "", &[]))
                .await,
        )
        .await
        .1;
        assert!(versioning.contains("<Status>Enabled</Status>"));
        assert_eq!(
            h.handle(req(Method::GET, "/locked?object-lock", "", &[]))
                .await
                .status(),
            200
        );

        h.handle(req(
            Method::PUT,
            "/locked/governed",
            "one",
            &[
                ("x-amz-object-lock-mode", "GOVERNANCE"),
                (
                    "x-amz-object-lock-retain-until-date",
                    "2999-01-01T00:00:00Z",
                ),
            ],
        ))
        .await;
        let shorter_governance = concat!(
            "<Retention><Mode>GOVERNANCE</Mode>",
            "<RetainUntilDate>2998-01-01T00:00:00Z</RetainUntilDate></Retention>"
        );
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/locked/governed?retention",
                shorter_governance,
                &[],
            ))
            .await
            .status(),
            403
        );
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/locked/governed?retention",
                shorter_governance,
                &[("x-amz-bypass-governance-retention", "true")],
            ))
            .await
            .status(),
            200
        );
        // A write over a locked object adds a version; the locked version stays.
        assert_eq!(
            h.handle(req(Method::PUT, "/locked/governed", "two", &[]))
                .await
                .status(),
            200
        );
        h.handle(req(
            Method::PUT,
            "/locked/governed?legal-hold",
            "<LegalHold><Status>ON</Status></LegalHold>",
            &[],
        ))
        .await;
        let held = h
            .handle(req(Method::HEAD, "/locked/governed", "", &[]))
            .await;
        let held_version = held.headers()["x-amz-version-id"]
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(
            h.handle(req(
                Method::DELETE,
                &format!("/locked/governed?versionId={held_version}"),
                "",
                &[("x-amz-bypass-governance-retention", "true")],
            ))
            .await
            .status(),
            403
        );

        let compliant = h
            .handle(req(
                Method::PUT,
                "/locked/compliant",
                "one",
                &[
                    ("x-amz-object-lock-mode", "COMPLIANCE"),
                    (
                        "x-amz-object-lock-retain-until-date",
                        "2999-01-01T00:00:00Z",
                    ),
                ],
            ))
            .await;
        let compliant_version = compliant.headers()["x-amz-version-id"]
            .to_str()
            .unwrap()
            .to_string();
        let weaker_compliance = concat!(
            "<Retention><Mode>GOVERNANCE</Mode>",
            "<RetainUntilDate>3000-01-01T00:00:00Z</RetainUntilDate></Retention>"
        );
        assert_eq!(
            h.handle(req(
                Method::PUT,
                "/locked/compliant?retention",
                weaker_compliance,
                &[("x-amz-bypass-governance-retention", "true")],
            ))
            .await
            .status(),
            403
        );
        assert_eq!(
            h.handle(req(
                Method::DELETE,
                &format!("/locked/compliant?versionId={compliant_version}"),
                "",
                &[("x-amz-bypass-governance-retention", "true")],
            ))
            .await
            .status(),
            403
        );
        // A simple delete adds a delete marker and keeps the locked version.
        assert_eq!(
            h.handle(req(Method::DELETE, "/locked/compliant", "", &[]))
                .await
                .status(),
            204
        );
        assert_eq!(
            body_string(
                h.handle(req(
                    Method::GET,
                    &format!("/locked/compliant?versionId={compliant_version}"),
                    "",
                    &[],
                ))
                .await
            )
            .await
            .1,
            "one"
        );
    }

    #[tokio::test]
    async fn copy_object_over_locked_object_adds_a_version() {
        let h = S3Handler::new();
        h.handle(req(
            Method::PUT,
            "/locked",
            "",
            &[("x-amz-bucket-object-lock-enabled", "true")],
        ))
        .await;
        h.handle(req(Method::PUT, "/locked/source", "source", &[]))
            .await;
        let protected_version = locked_put(&h, "/locked/target", "protected").await;

        let copied = h
            .handle(req(
                Method::PUT,
                "/locked/target",
                "",
                &[("x-amz-copy-source", "/locked/source")],
            ))
            .await;
        assert_eq!(copied.status(), 200);
        assert_eq!(copied.headers()["x-amz-server-side-encryption"], "AES256");
        assert_eq!(
            body_string(h.handle(req(Method::GET, "/locked/target", "", &[])).await)
                .await
                .1,
            "source"
        );
        assert_version_body(&h, "/locked/target", &protected_version, "protected").await;
    }

    /// PUT an object under a far-future GOVERNANCE retention and return its version ID.
    async fn locked_put(h: &S3Handler, path: &str, body: &str) -> String {
        let put = h
            .handle(req(
                Method::PUT,
                path,
                body,
                &[
                    ("x-amz-object-lock-mode", "GOVERNANCE"),
                    (
                        "x-amz-object-lock-retain-until-date",
                        "2999-01-01T00:00:00Z",
                    ),
                ],
            ))
            .await;
        put.headers()["x-amz-version-id"]
            .to_str()
            .unwrap()
            .to_string()
    }

    async fn assert_version_body(h: &S3Handler, path: &str, version: &str, expected: &str) {
        let read = h
            .handle(req(
                Method::GET,
                &format!("{path}?versionId={version}"),
                "",
                &[],
            ))
            .await;
        assert_eq!(body_string(read).await.1, expected);
    }

    #[tokio::test]
    async fn complete_multipart_over_locked_object_adds_a_version() {
        let h = S3Handler::new();
        h.handle(req(
            Method::PUT,
            "/locked",
            "",
            &[("x-amz-bucket-object-lock-enabled", "true")],
        ))
        .await;
        let protected_version = locked_put(&h, "/locked/target", "protected").await;
        let initiated = h
            .handle(req(Method::POST, "/locked/target?uploads", "", &[]))
            .await;
        let upload_id = xml_value(&body_string(initiated).await.1, "UploadId");
        let part = h
            .handle(req(
                Method::PUT,
                &format!("/locked/target?uploadId={upload_id}&partNumber=1"),
                "replacement",
                &[],
            ))
            .await;
        let part_etag = part.headers()["etag"].to_str().unwrap().to_string();
        let complete = format!(
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{part_etag}</ETag></Part></CompleteMultipartUpload>"
        );

        let completed = h
            .handle(req(
                Method::POST,
                &format!("/locked/target?uploadId={upload_id}"),
                &complete,
                &[],
            ))
            .await;
        assert_eq!(completed.status(), 200);
        assert_eq!(
            completed.headers()["x-amz-server-side-encryption"],
            "AES256"
        );
        assert_eq!(
            body_string(h.handle(req(Method::GET, "/locked/target", "", &[])).await)
                .await
                .1,
            "replacement"
        );
        assert_version_body(&h, "/locked/target", &protected_version, "protected").await;
        assert_eq!(
            h.handle(req(
                Method::GET,
                &format!("/locked/target?uploadId={upload_id}"),
                "",
                &[],
            ))
            .await
            .status(),
            404
        );
    }

    /// Contract: API_CompleteMultipartUpload If-Match / If-None-Match return 412 when the
    /// condition does not hold against the current object.
    #[tokio::test]
    async fn complete_multipart_enforces_conditional_write_headers() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/cond", "", &[])).await;
        let existing = h
            .handle(req(Method::PUT, "/cond/target", "original", &[]))
            .await;
        let existing_etag = existing.headers()["etag"].to_str().unwrap().to_string();
        let initiated = h
            .handle(req(Method::POST, "/cond/target?uploads", "", &[]))
            .await;
        let upload_id = xml_value(&body_string(initiated).await.1, "UploadId");
        let part = h
            .handle(req(
                Method::PUT,
                &format!("/cond/target?uploadId={upload_id}&partNumber=1"),
                "replacement",
                &[],
            ))
            .await;
        let part_etag = part.headers()["etag"].to_str().unwrap().to_string();
        let complete = format!(
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{part_etag}</ETag></Part></CompleteMultipartUpload>"
        );
        let path = format!("/cond/target?uploadId={upload_id}");

        for condition in [("if-match", "\"not-the-etag\""), ("if-none-match", "*")] {
            let rejected = h
                .handle(req(Method::POST, &path, &complete, &[condition]))
                .await;
            assert_eq!(rejected.status(), 412, "{condition:?}");
            assert!(body_string(rejected)
                .await
                .1
                .contains("<Code>PreconditionFailed</Code>"));
            assert_eq!(
                body_string(h.handle(req(Method::GET, "/cond/target", "", &[])).await)
                    .await
                    .1,
                "original"
            );
            assert_eq!(
                h.handle(req(Method::GET, &path, "", &[])).await.status(),
                200,
                "a failed precondition keeps the upload"
            );
        }

        let completed = h
            .handle(req(
                Method::POST,
                &path,
                &complete,
                &[("if-match", &existing_etag)],
            ))
            .await;
        assert_eq!(completed.status(), 200);
        assert_eq!(
            body_string(h.handle(req(Method::GET, "/cond/target", "", &[])).await)
                .await
                .1,
            "replacement"
        );
    }

    #[tokio::test]
    async fn delete_objects_enforces_governance_bypass_before_batch_mutation() {
        let h = S3Handler::new();
        h.handle(req(
            Method::PUT,
            "/locked",
            "",
            &[("x-amz-bucket-object-lock-enabled", "true")],
        ))
        .await;
        let protected_version = locked_put(&h, "/locked/protected", "protected").await;
        h.handle(req(Method::PUT, "/locked/free", "free", &[]))
            .await;
        let delete = format!(
            "<Delete><Object><Key>free</Key></Object><Object><Key>protected</Key><VersionId>{protected_version}</VersionId></Object></Delete>"
        );
        let delete = delete.as_str();

        assert_eq!(
            h.handle(req(Method::POST, "/locked?delete", delete, &[]))
                .await
                .status(),
            403
        );
        assert_eq!(
            body_string(h.handle(req(Method::GET, "/locked/free", "", &[])).await)
                .await
                .1,
            "free"
        );
        assert_eq!(
            body_string(
                h.handle(req(Method::GET, "/locked/protected", "", &[]))
                    .await
            )
            .await
            .1,
            "protected"
        );

        assert_eq!(
            h.handle(req(
                Method::POST,
                "/locked?delete",
                delete,
                &[("x-amz-bypass-governance-retention", "true")],
            ))
            .await
            .status(),
            200
        );
        assert_eq!(
            h.handle(req(Method::GET, "/locked/free", "", &[]))
                .await
                .status(),
            404
        );
        assert_eq!(
            h.handle(req(Method::GET, "/locked/protected", "", &[]))
                .await
                .status(),
            404
        );
    }

    #[tokio::test]
    async fn simple_deletes_of_locked_objects_add_delete_markers() {
        let h = S3Handler::new();
        h.handle(req(
            Method::PUT,
            "/locked",
            "",
            &[("x-amz-bucket-object-lock-enabled", "true")],
        ))
        .await;
        let single = locked_put(&h, "/locked/single", "single").await;
        let batched = locked_put(&h, "/locked/batched", "batched").await;

        assert_eq!(
            h.handle(req(Method::DELETE, "/locked/single", "", &[]))
                .await
                .status(),
            204
        );
        let batch = "<Delete><Object><Key>batched</Key></Object></Delete>";
        assert_eq!(
            h.handle(req(Method::POST, "/locked?delete", batch, &[]))
                .await
                .status(),
            200
        );
        for (path, version, body) in [
            ("/locked/single", &single, "single"),
            ("/locked/batched", &batched, "batched"),
        ] {
            assert_eq!(
                h.handle(req(Method::GET, path, "", &[])).await.status(),
                404
            );
            assert_version_body(&h, path, version, body).await;
        }
    }

    #[tokio::test]
    async fn bucket_configuration_cors_acl_and_encryption_reads_are_guarded() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let cors = "<CORSConfiguration><CORSRule><ID>browser-rule</ID><AllowedOrigin>https://example.test</AllowedOrigin><AllowedMethod>GET</AllowedMethod><AllowedHeader>x-test-*</AllowedHeader><ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>60</MaxAgeSeconds></CORSRule></CORSConfiguration>";
        assert_eq!(
            h.handle(req(Method::PUT, "/buck?cors", cors, &[]))
                .await
                .status(),
            200
        );
        assert!(
            body_string(h.handle(req(Method::GET, "/buck?cors", "", &[])).await)
                .await
                .1
                .contains("<ID>browser-rule</ID>")
        );
        let preflight = h
            .handle(req(
                Method::OPTIONS,
                "/buck/key",
                "",
                &[
                    ("origin", "https://example.test"),
                    ("access-control-request-method", "GET"),
                    ("access-control-request-headers", "x-test-one"),
                ],
            ))
            .await;
        assert_eq!(preflight.status(), 200);
        assert_eq!(
            preflight.headers()["access-control-allow-origin"],
            "https://example.test"
        );
        assert_eq!(
            preflight.headers()["access-control-allow-headers"],
            "x-test-one"
        );
        let cors_miss = h
            .handle(req(
                Method::OPTIONS,
                "/buck/key",
                "",
                &[
                    ("origin", "https://example.test"),
                    ("access-control-request-method", "GET"),
                    ("access-control-request-headers", "x-other"),
                ],
            ))
            .await;
        assert_eq!(cors_miss.status(), 403);

        let put = h.handle(req(Method::PUT, "/buck/key", "data", &[])).await;
        assert_eq!(put.headers()["x-amz-server-side-encryption"], "AES256");
        let get = h
            .handle(req(
                Method::GET,
                "/buck/key",
                "",
                &[("origin", "https://example.test")],
            ))
            .await;
        assert_eq!(get.headers()["x-amz-server-side-encryption"], "AES256");
        assert_eq!(
            get.headers()["access-control-allow-origin"],
            "https://example.test"
        );
        let missing = h
            .handle(req(
                Method::GET,
                "/buck/missing",
                "",
                &[("origin", "https://example.test")],
            ))
            .await;
        assert_eq!(missing.status(), 404);
        assert_eq!(
            missing.headers()["access-control-allow-origin"],
            "https://example.test"
        );
        assert_eq!(
            h.handle(req(Method::DELETE, "/buck?cors", "", &[]))
                .await
                .status(),
            204
        );
        assert_eq!(
            h.handle(req(Method::GET, "/buck?cors", "", &[]))
                .await
                .status(),
            404
        );
        assert_eq!(
            h.handle(req(
                Method::OPTIONS,
                "/buck/key",
                "",
                &[
                    ("origin", "https://example.test"),
                    ("access-control-request-method", "GET"),
                ],
            ))
            .await
            .status(),
            403
        );
        let acl = body_string(h.handle(req(Method::GET, "/buck?acl", "", &[])).await)
            .await
            .1;
        assert!(acl.contains("<Permission>FULL_CONTROL</Permission>"));
        let encryption = body_string(
            h.handle(req(Method::GET, "/buck?encryption", "", &[]))
                .await,
        )
        .await
        .1;
        assert!(encryption.contains("<SSEAlgorithm>AES256</SSEAlgorithm>"));

        // Standalone handlers cannot accept unvalidated opaque documents.
        assert_eq!(
            h.handle(req(Method::PUT, "/buck?policy", "{}", &[]))
                .await
                .status(),
            501
        );
        assert_eq!(
            h.handle(req(Method::GET, "/buck?policy", "", &[]))
                .await
                .status(),
            404
        );
        h.handle(req(Method::DELETE, "/buck?policy", "", &[])).await;
        assert_eq!(
            h.handle(req(Method::GET, "/buck?policy", "", &[]))
                .await
                .status(),
            404
        );

        let website = "<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument></WebsiteConfiguration>";
        h.handle(req(Method::PUT, "/buck?website", website, &[]))
            .await;
        assert_eq!(
            body_string(h.handle(req(Method::GET, "/buck?website", "", &[])).await)
                .await
                .1,
            website
        );
        assert_eq!(
            h.handle(req(Method::DELETE, "/buck?website", "", &[]))
                .await
                .status(),
            501
        );
    }

    #[tokio::test]
    async fn bucket_tagging_distinguishes_empty_configuration_from_deleted() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let empty = "<Tagging><TagSet/></Tagging>";
        assert_eq!(
            h.handle(req(Method::PUT, "/buck?tagging", empty, &[]))
                .await
                .status(),
            204
        );
        let get = h.handle(req(Method::GET, "/buck?tagging", "", &[])).await;
        let (status, body) = body_string(get).await;
        assert_eq!(status, 200);
        assert!(body.contains("<TagSet></TagSet>"));
        assert_eq!(
            h.handle(req(Method::DELETE, "/buck?tagging", "", &[]))
                .await
                .status(),
            204
        );
        assert_eq!(
            h.handle(req(Method::GET, "/buck?tagging", "", &[]))
                .await
                .status(),
            404
        );
    }

    #[tokio::test]
    async fn bucket_and_account_public_access_block_are_distinct() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        let block = "<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>false</RestrictPublicBuckets></PublicAccessBlockConfiguration>";
        h.handle(req(Method::PUT, "/buck?publicAccessBlock", block, &[]))
            .await;
        assert!(body_string(
            h.handle(req(Method::GET, "/buck?publicAccessBlock", "", &[]))
                .await
        )
        .await
        .1
        .contains("<BlockPublicAcls>true</BlockPublicAcls>"));
        assert_eq!(
            h.handle(req(Method::DELETE, "/buck?publicAccessBlock", "", &[],))
                .await
                .status(),
            204
        );
        assert_eq!(
            h.handle(req(Method::GET, "/buck?publicAccessBlock", "", &[]))
                .await
                .status(),
            404
        );

        let control_path = "/v20180820/configuration/publicAccessBlock";
        assert_eq!(
            h.handle(req(
                Method::PUT,
                control_path,
                block,
                &[("x-amz-account-id", "111122223333")],
            ))
            .await
            .status(),
            200
        );
        let account = h
            .handle(req(
                Method::GET,
                control_path,
                "",
                &[("host", "111122223333.s3-control.localhost")],
            ))
            .await;
        assert_eq!(account.status(), 200);
        assert!(body_string(account)
            .await
            .1
            .contains("<BlockPublicPolicy>true</BlockPublicPolicy>"));
        h.handle(req(
            Method::DELETE,
            "/111122223333/v20180820/configuration/publicAccessBlock",
            "",
            &[],
        ))
        .await;
        assert_eq!(
            h.handle(req(
                Method::GET,
                control_path,
                "",
                &[("x-amz-account-id", "111122223333")],
            ))
            .await
            .status(),
            404
        );
    }

    #[tokio::test]
    async fn s3_control_resource_tags_share_the_bucket_tag_set() {
        let handler = S3Handler::new();
        let create = "<CreateBucketConfiguration><Tags><Tag><Key>stage</Key><Value>local</Value></Tag></Tags></CreateBucketConfiguration>";
        assert_eq!(
            handler
                .handle(req(Method::PUT, "/tagged-bucket", create, &[]))
                .await
                .status(),
            200
        );
        let path = "/v20180820/tags/arn%3Aaws%3As3%3A%3A%3Atagged-bucket";
        let account = [("x-amz-account-id", "000000000000")];
        let result = handler.handle(req(Method::GET, path, "", &account)).await;
        let (status, body) = body_string(result).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<Key>stage</Key><Value>local</Value>"));
        let add = "<TagResourceRequest><Tags><Tag><Key>owner</Key><Value>ops</Value></Tag></Tags></TagResourceRequest>";
        assert_eq!(
            handler
                .handle(req(Method::POST, path, add, &account))
                .await
                .status(),
            204
        );
        let (_, body) = body_string(
            handler
                .handle(req(Method::GET, "/tagged-bucket?tagging", "", &[]))
                .await,
        )
        .await;
        assert!(body.contains("<Key>owner</Key><Value>ops</Value>"));
        let remove = format!("{path}?tagKeys=stage&tagKeys=owner");
        assert_eq!(
            handler
                .handle(req(Method::DELETE, &remove, "", &account))
                .await
                .status(),
            204
        );
        let (_, body) =
            body_string(handler.handle(req(Method::GET, path, "", &account)).await).await;
        assert!(body.contains("<Tags></Tags>"));
        assert_eq!(
            handler
                .handle(req(
                    Method::GET,
                    path,
                    "",
                    &[("x-amz-account-id", "123456789012")]
                ))
                .await
                .status(),
            403
        );
    }

    #[tokio::test]
    async fn s3_control_path_detection_does_not_capture_normal_buckets() {
        let h = S3Handler::new();
        assert_eq!(
            h.handle(req(
                Method::GET,
                "/other-control-surface",
                "",
                &[("x-amz-account-id", "111122223333")],
            ))
            .await
            .status(),
            501
        );
        assert_eq!(
            h.handle(req(Method::PUT, "/v20180820", "", &[]))
                .await
                .status(),
            200
        );
        assert_eq!(
            h.handle(req(Method::PUT, "/v20180820/key", "data", &[]))
                .await
                .status(),
            200
        );
        assert_eq!(
            body_string(h.handle(req(Method::GET, "/v20180820/key", "", &[])).await)
                .await
                .1,
            "data"
        );
    }

    #[tokio::test]
    async fn batch_deleting_last_version_removes_empty_version_chain() {
        let h = S3Handler::new();
        h.handle(req(Method::PUT, "/buck", "", &[])).await;
        h.handle(req(
            Method::PUT,
            "/buck?versioning",
            "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
            &[],
        ))
        .await;
        let put = h.handle(req(Method::PUT, "/buck/key", "data", &[])).await;
        let version = put.headers()["x-amz-version-id"].to_str().unwrap();
        let body = format!(
            "<Delete><Object><Key>key</Key><VersionId>{version}</VersionId></Object></Delete>"
        );
        assert_eq!(
            h.handle(req(Method::POST, "/buck?delete", &body, &[]))
                .await
                .status(),
            200
        );
        assert_eq!(
            h.handle(req(Method::DELETE, "/buck", "", &[]))
                .await
                .status(),
            204
        );
    }
}

#[cfg(test)]
mod restart_persistence_tests {
    use super::*;
    use bytes::Bytes;
    use http::HeaderMap;
    use std::os::unix::fs::PermissionsExt;

    fn request(method: Method, path: &str, body: Bytes) -> ServiceRequest {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost:4566"));
        ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers,
            body,
            region: "us-east-1".into(),
            account_id: "000000000001".into(),
            request_id: "restart-gate".into(),
        }
    }

    struct StorageScopeEvaluator;
    impl locallycloud_core::integration::authorization::AuthorizationEvaluator
        for StorageScopeEvaluator
    {
        fn strict_sigv4_required(&self) -> bool {
            true
        }
        fn authorize(
            &self,
            _: locallycloud_core::integration::authorization::AuthorizationRequest,
        ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
            Ok(())
        }
        fn authorize_resource_policy(
            &self,
            _: locallycloud_core::integration::authorization::AuthorizationRequest,
            _: Option<&str>,
            _: &str,
        ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
            Ok(())
        }
    }

    // Authorization composition is covered by the real-IAM service-boundary suite.
    // This fixture isolates durable owner scope and namespace deletion after admission.
    #[tokio::test]
    async fn admitted_foreign_mutations_persist_under_owner_and_delete_owner_namespace() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let registry = Arc::new(ServiceRegistry::new());
        let handler =
            super::tests::test_state_handler(Arc::downgrade(&registry), state.clone()).unwrap();
        assert_eq!(
            handler
                .handle(request(Method::PUT, "/owner-durable", Bytes::new()))
                .await
                .status(),
            200
        );
        locallycloud_iam_sts::register(&registry);
        let iam = registry.native_handler(&ServiceName::new("iam")).unwrap();
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            iam,
            Arc::new(StorageScopeEvaluator),
        );
        let foreign = |method, path: &str, body| {
            let mut req = request(method, path, body);
            req.account_id = "111111111111".into();
            req.headers.insert(
                "x-locallycloud-verified-external-sigv4",
                HeaderValue::from_static("1"),
            );
            req
        };
        assert_eq!(
            handler
                .handle(foreign(
                    Method::PUT,
                    "/owner-durable/key",
                    Bytes::from_static(b"foreign-write")
                ))
                .await
                .status(),
            200
        );
        drop(handler);
        let handler =
            super::tests::test_state_handler(Arc::downgrade(&registry), state.clone()).unwrap();
        let response = handler
            .handle(foreign(Method::GET, "/owner-durable/key", Bytes::new()))
            .await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 100)
                .await
                .unwrap(),
            Bytes::from_static(b"foreign-write")
        );
        assert!(handler.store.get("111111111111", "owner-durable").is_none());
        assert!(handler.store.get("000000000001", "owner-durable").is_some());
        assert_eq!(
            handler
                .handle(foreign(Method::DELETE, "/owner-durable/key", Bytes::new()))
                .await
                .status(),
            204
        );
        assert_eq!(
            handler
                .handle(foreign(Method::DELETE, "/owner-durable", Bytes::new()))
                .await
                .status(),
            204
        );
        drop(handler);
        let handler = super::tests::test_state_handler(Arc::downgrade(&registry), state).unwrap();
        assert!(handler.store.resource_bucket("owner-durable").is_none());
    }

    #[tokio::test]
    async fn compact_migration_preserves_null_versions_and_versioning_transitions() {
        use crate::store::{StoredVersion, VersionValue};
        use base64::{engine::general_purpose::STANDARD, Engine};
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let handler = super::tests::test_state_handler(Weak::new(), state.clone()).unwrap();
        assert!(handler
            .handle(request(Method::PUT, "/compact", Bytes::new()))
            .await
            .status()
            .is_success());
        let original = Bytes::from(vec![b'x'; 1024]);
        assert!(handler
            .handle(request(Method::PUT, "/compact/key", original.clone()))
            .await
            .status()
            .is_success());
        let connection = state.connection().unwrap();
        let (account, payload): (String, Vec<u8>) = connection
            .query_row(
                "SELECT account,payload FROM s3_entries WHERE kind='object'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(
            payload.len() < 3000,
            "inline ciphertext must use compact encoding"
        );
        let versions: i64 = connection
            .query_row(
                "SELECT count(*) FROM s3_entries WHERE kind='versions'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(versions, 0);
        let mut legacy: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        let inline = &mut legacy["body"]["Encrypted"]["ciphertext"]["Inline"];
        *inline = serde_json::json!(STANDARD.decode(inline.as_str().unwrap()).unwrap());
        let object = serde_json::from_value(legacy.clone()).unwrap();
        let version = StoredVersion {
            id: "null".into(),
            last_modified: serde_json::from_value(legacy["last_modified"].clone()).unwrap(),
            value: VersionValue::Object(Box::new(object)),
            marker_replication: None,
        };
        let mut chain = serde_json::to_value(vec![version]).unwrap();
        chain[0]["value"]["Object"] = legacy.clone();
        let old_payload = serde_json::to_vec(&legacy).unwrap();
        connection
            .execute(
                "UPDATE s3_entries SET payload=?1 WHERE kind='object'",
                [&old_payload],
            )
            .unwrap();
        connection.execute("INSERT INTO s3_entries(account,bucket,kind,key,subkey,payload) VALUES(?1,'compact','versions','key','',?2)", rusqlite::params![account, serde_json::to_vec(&chain).unwrap()]).unwrap();
        connection
            .execute("UPDATE s3_metadata SET version=2", [])
            .unwrap();
        drop(handler);
        connection.execute_batch("CREATE TRIGGER reject_compaction BEFORE UPDATE ON s3_entries BEGIN SELECT RAISE(ABORT,'injected migration failure'); END").unwrap();
        assert!(super::tests::test_state_handler(Weak::new(), state.clone()).is_err());
        let unchanged: Vec<u8> = connection
            .query_row(
                "SELECT payload FROM s3_entries WHERE kind='object'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unchanged, old_payload);
        assert_eq!(
            connection
                .query_row("SELECT version FROM s3_metadata", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
        connection
            .execute_batch("DROP TRIGGER reject_compaction")
            .unwrap();
        let handler = super::tests::test_state_handler(Weak::new(), state.clone()).unwrap();
        assert_eq!(
            connection
                .query_row(
                    "SELECT count(*) FROM s3_entries WHERE kind='versions'",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        for uri in ["/compact/key", "/compact/key?versionId=null"] {
            let response = handler
                .handle(request(Method::GET, uri, Bytes::new()))
                .await;
            assert_eq!(response.status(), 200);
            assert_eq!(
                axum::body::to_bytes(response.into_body(), 2000)
                    .await
                    .unwrap(),
                original
            );
        }
        let listed = handler
            .handle(request(Method::GET, "/compact?versions", Bytes::new()))
            .await;
        let body = axum::body::to_bytes(listed.into_body(), 10000)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("<VersionId>null</VersionId>"));
        assert!(handler
            .handle(request(
                Method::PUT,
                "/compact?versioning",
                Bytes::from_static(
                    b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"
                )
            ))
            .await
            .status()
            .is_success());
        drop(handler);
        let handler = super::tests::test_state_handler(Weak::new(), state.clone()).unwrap();
        assert!(handler
            .handle(request(
                Method::PUT,
                "/compact/key",
                Bytes::from_static(b"new version")
            ))
            .await
            .status()
            .is_success());
        assert!(handler.handle(request(Method::PUT, "/compact?versioning", Bytes::from_static(b"<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>"))).await.status().is_success());
        assert!(handler
            .handle(request(Method::DELETE, "/compact/key", Bytes::new()))
            .await
            .status()
            .is_success());
        drop(handler);
        let handler = super::tests::test_state_handler(Weak::new(), state).unwrap();
        assert_eq!(
            handler
                .handle(request(Method::GET, "/compact/key", Bytes::new()))
                .await
                .status(),
            404
        );
        let listed = handler
            .handle(request(Method::GET, "/compact?versions", Bytes::new()))
            .await;
        let body = axum::body::to_bytes(listed.into_body(), 10000)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert_eq!(body.matches("<DeleteMarker>").count(), 1);
        assert_eq!(body.matches("<Version>").count(), 1);
    }

    #[tokio::test]
    async fn writes_touch_only_changed_objects_and_survive_reopen() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let handler = super::tests::test_state_handler(Weak::new(), state.clone()).unwrap();
        for path in ["/first", "/second", "/first/untouched", "/second/untouched"] {
            let body = if path.ends_with("/untouched") {
                Bytes::from_static(b"old")
            } else {
                Bytes::new()
            };
            assert!(handler
                .handle(request(Method::PUT, path, body))
                .await
                .status()
                .is_success());
        }
        state.connection().unwrap().execute_batch("CREATE TRIGGER preserve_untouched BEFORE UPDATE ON s3_entries WHEN OLD.kind='object' AND OLD.key='untouched' BEGIN SELECT RAISE(FAIL, 'unrelated object rewritten'); END;").unwrap();
        assert!(handler
            .handle(request(
                Method::PUT,
                "/first/new",
                Bytes::from_static(b"new")
            ))
            .await
            .status()
            .is_success());

        drop(handler);
        let reopened = super::tests::test_state_handler(Weak::new(), state).unwrap();
        let response = reopened
            .handle(request(Method::GET, "/first/new", Bytes::new()))
            .await;
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 100)
                .await
                .unwrap(),
            Bytes::from_static(b"new")
        );
    }

    #[tokio::test]
    async fn readers_and_region_discovery_wait_for_durable_commit_admission() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let handler =
            Arc::new(super::tests::test_state_handler(Weak::new(), state.clone()).unwrap());
        assert_eq!(
            handler
                .handle(request(Method::PUT, "/admission", Bytes::new()))
                .await
                .status(),
            200
        );
        let writer = handler.mutation_lock.lock().await;
        let gate = handler
            .store
            .transaction_gate("000000000001", "admission")
            .unwrap();
        let bucket_writer = gate.write().await;
        let read_handler = handler.clone();
        let mut read = tokio::spawn(async move {
            read_handler
                .handle(request(Method::HEAD, "/admission", Bytes::new()))
                .await
                .status()
        });
        let catalog_handler = handler.clone();
        let mut catalog =
            tokio::spawn(async move { catalog_handler.resource_regions("000000000001").await });
        // Bucket readers wait on their commit gate; region discovery retains global admission.
        assert!(tokio::time::timeout(Duration::from_millis(30), &mut read)
            .await
            .is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut catalog)
                .await
                .is_err()
        );
        handler
            .persist_bucket("000000000001", Some("admission"), Vec::new())
            .unwrap();
        drop(bucket_writer);
        drop(writer);
        assert_eq!(read.await.unwrap(), 200);
        assert_eq!(catalog.await.unwrap().unwrap(), vec!["us-east-1"]);
        assert!(!handler.poisoned.load(Ordering::Acquire));
        assert_eq!(
            handler
                .handle(request(
                    Method::PUT,
                    "/admission/ledger",
                    Bytes::from_static(b"canonical")
                ))
                .await
                .status(),
            200
        );
        drop(handler);
        let reopened = super::tests::test_state_handler(Weak::new(), state).unwrap();
        let response = reopened
            .handle(request(Method::GET, "/admission/ledger", Bytes::new()))
            .await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap(),
            Bytes::from_static(b"canonical")
        );
    }

    #[tokio::test]
    async fn acknowledged_small_and_large_objects_survive_reopen() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
        let handler = super::tests::test_state_handler(Weak::new(), state.clone()).unwrap();
        assert!(handler
            .handle(request(Method::PUT, "/durable", Bytes::new()))
            .await
            .status()
            .is_success());
        for (key, data) in [("small", vec![1_u8; 8]), ("large", vec![2_u8; 70_000])] {
            assert!(handler
                .handle(request(
                    Method::PUT,
                    &format!("/durable/{key}"),
                    Bytes::from(data)
                ))
                .await
                .status()
                .is_success());
        }
        drop(handler);
        let reopened = super::tests::test_state_handler(Weak::new(), state).unwrap();
        for (key, expected) in [("small", vec![1_u8; 8]), ("large", vec![2_u8; 70_000])] {
            let response = reopened
                .handle(request(
                    Method::GET,
                    &format!("/durable/{key}"),
                    Bytes::new(),
                ))
                .await;
            assert!(response.status().is_success());
            assert_eq!(
                axum::body::to_bytes(response.into_body(), 100_000)
                    .await
                    .unwrap(),
                Bytes::from(expected)
            );
        }
    }
}

#[cfg(test)]
mod encryption_storage_tests {
    use super::*;
    use crate::store::{StoredBody, VersionValue};
    use bytes::Bytes;
    use http::StatusCode;

    fn request(method: Method, uri: &str, body: Bytes) -> ServiceRequest {
        ServiceRequest {
            method,
            uri: uri.parse().unwrap(),
            headers: http::HeaderMap::new(),
            body,
            account_id: "000000000000".into(),
            region: "us-east-1".into(),
            request_id: "encryption-gate".into(),
        }
    }

    #[tokio::test]
    async fn explicit_legacy_migration_preserves_versions_and_restart_data() {
        let root = tempfile::tempdir().unwrap();
        let state = Arc::new(StateDb::open(root.path().join("private/state.sqlite3")).unwrap());
        let handler = super::tests::test_state_handler(Weak::new(), state.clone()).unwrap();
        handler
            .handle(request(Method::PUT, "/legacy-orders", Bytes::new()))
            .await;
        handler
            .handle(request(
                Method::PUT,
                "/legacy-orders?versioning",
                Bytes::from_static(
                    b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
                ),
            ))
            .await;
        handler
            .handle(request(
                Method::PUT,
                "/legacy-orders/invoice",
                Bytes::from_static(b"old invoice bytes"),
            ))
            .await;
        let bucket = handler.store.get("000000000000", "legacy-orders").unwrap();
        let (version, etag) = {
            let mut guard = bucket.write().await;
            let object = guard.objects.get_mut("invoice").unwrap();
            object.body = StoredBody::Inline(Bytes::from_static(b"old invoice bytes"));
            let etag = object.etag.clone();
            let version = &mut guard.versions.get_mut("invoice").unwrap()[0];
            if let VersionValue::Object(object) = &mut version.value {
                object.body = StoredBody::Inline(Bytes::from_static(b"old invoice bytes"));
            }
            (version.id.clone(), etag)
        };
        handler.persist(Vec::new()).unwrap();
        let old = handler
            .handle(request(Method::GET, "/legacy-orders/invoice", Bytes::new()))
            .await;
        assert_eq!(
            old.headers()["x-locallycloud-storage-format"],
            "legacy-plaintext"
        );
        assert!(!old.headers().contains_key("x-amz-server-side-encryption"));
        assert_eq!(
            axum::body::to_bytes(old.into_body(), 1000).await.unwrap(),
            Bytes::from_static(b"old invoice bytes")
        );
        let migrate = request(Method::POST, "/", Bytes::new());
        let before = handler
            .persistence
            .as_ref()
            .unwrap()
            .load()
            .unwrap()
            .unwrap();
        state.connection().unwrap().execute_batch("CREATE TRIGGER migration_failure BEFORE UPDATE ON s3_entries BEGIN SELECT RAISE(FAIL, 'migration interrupted'); END;").unwrap();
        assert!(handler.migrate_legacy_encryption(&migrate).await.is_err());
        assert_eq!(
            bucket.read().await.objects["invoice"]
                .body
                .read_all()
                .unwrap(),
            Bytes::from_static(b"old invoice bytes")
        );
        let failed = handler
            .persistence
            .as_ref()
            .unwrap()
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(before, failed);
        state
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER migration_failure;")
            .unwrap();
        drop(handler);
        let handler = super::tests::test_state_handler(Weak::new(), state.clone()).unwrap();

        assert_eq!(
            handler.migrate_legacy_encryption(&migrate).await.unwrap(),
            2
        );
        assert_eq!(
            handler.migrate_legacy_encryption(&migrate).await.unwrap(),
            0
        );
        let payload = handler
            .persistence
            .as_ref()
            .unwrap()
            .load()
            .unwrap()
            .unwrap();
        assert!(!payload
            .windows(17)
            .any(|bytes| bytes == b"old invoice bytes"));
        let blobs = handler.persistence.as_ref().unwrap().blobs.clone();
        for path in std::fs::read_dir(blobs).unwrap() {
            let bytes = std::fs::read(path.unwrap().path()).unwrap();
            assert!(!bytes.windows(17).any(|bytes| bytes == b"old invoice bytes"));
        }
        drop(handler);
        let reopened = super::tests::test_state_handler(Weak::new(), state).unwrap();
        for uri in [
            "/legacy-orders/invoice".to_string(),
            format!("/legacy-orders/invoice?versionId={version}"),
        ] {
            let response = reopened
                .handle(request(Method::GET, &uri, Bytes::new()))
                .await;
            assert_eq!(response.headers()["ETag"], etag);
            assert_eq!(response.headers()["x-amz-server-side-encryption"], "AES256");
            assert_eq!(
                axum::body::to_bytes(response.into_body(), 1000)
                    .await
                    .unwrap(),
                Bytes::from_static(b"old invoice bytes")
            );
        }
    }

    #[tokio::test]
    async fn bucket_keys_configuration_does_not_fake_writes_without_kms() {
        let handler = S3Handler::new();
        handler
            .handle(request(Method::PUT, "/bucket-keys", Bytes::new()))
            .await;
        let mut put = request(
            Method::PUT,
            "/bucket-keys/unsupported",
            Bytes::from_static(b"private"),
        );
        put.headers.insert(
            "x-amz-server-side-encryption",
            HeaderValue::from_static("aws:kms"),
        );
        put.headers.insert(
            "x-amz-server-side-encryption-bucket-key-enabled",
            HeaderValue::from_static("true"),
        );
        assert_eq!(
            handler.handle(put).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            handler
                .handle(request(
                    Method::GET,
                    "/bucket-keys/unsupported",
                    Bytes::new()
                ))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        let body = Bytes::from_static(b"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>true</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>");
        assert_eq!(
            handler
                .handle(request(Method::PUT, "/bucket-keys?encryption", body))
                .await
                .status(),
            StatusCode::OK
        );
        let bucket = handler.store.get("000000000000", "bucket-keys").unwrap();
        let encryption = bucket.read().await.encryption.clone();
        assert_eq!(encryption.algorithm, crate::store::SseAlgorithm::AwsKms);
        assert!(encryption.bucket_key_enabled);
        assert_eq!(encryption.kms_key_arn, None);
    }
}

#[cfg(test)]
#[path = "visibility_tests.rs"]
mod visibility_tests;

#[cfg(test)]
mod bucket_configuration_tests;

#[cfg(test)]
#[path = "reinvent_tests.rs"]
mod reinvent_tests;
