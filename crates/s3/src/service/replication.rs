use http::HeaderMap;
use std::collections::{BTreeMap, BTreeSet};

use locallycloud_core::integration::authorization::{
    verified_caller, AuthorizationError, ServiceRoleAuthorizationRequest,
};
use locallycloud_core::integration::identity::{IdentityPropagator, PRINCIPAL_HEADER};
use locallycloud_core::integration::request_context::verified_request_context;

use super::*;
use crate::notifications::{DeliveryRequest, EventType};
use crate::replication::{
    Configuration, Job, MarkerReplication, Status, ACTION_PUT, ACTION_READ_TAGS,
    ACTION_READ_VERSION, ACTION_REPLICATE, ACTION_REPLICATE_DELETE, ACTION_REPLICATE_TAGS,
    JOB_QUERY, SERVICE_PRINCIPAL,
};
use crate::store::{SseAlgorithm, StoredVersion, VersionValue, VersioningState};

const MAX_JOB_BYTES: usize = 16 * 1024;
const REPLICATION_SESSION: &str = "s3-replication";

fn role_error(error: AuthorizationError) -> S3Error {
    match error {
        AuthorizationError::Denied | AuthorizationError::InvalidRequest => S3Error::AccessDenied,
        AuthorizationError::Unavailable | AuthorizationError::Internal => S3Error::InternalError,
    }
}

fn role_authorization(
    account: &str,
    region: &str,
    source: &str,
    role: &str,
    action: &str,
    resource: String,
) -> ServiceRoleAuthorizationRequest {
    ServiceRoleAuthorizationRequest {
        execution_region: Some(region.into()),
        delegated_caller: None,
        caller_context: Default::default(),
        // S3 uses a global bucket ARN in the trust-policy SourceArn condition.
        source_arn: Some(format!("arn:aws:s3:::{source}")),
        caller: RequestIdentity {
            account_id: account.into(),
            access_key_id: None,
            arn: None,
        },
        role_arn: role.into(),
        service_principal: SERVICE_PRINCIPAL.into(),
        action: action.into(),
        resource,
    }
}

impl S3Handler {
    pub(super) async fn put_replication(
        &self,
        request: &ServiceRequest,
        account: &str,
        name: &str,
    ) -> Result<Response, S3Error> {
        let configuration = Configuration::parse(&request.body)?;
        if account != request.account_id
            || !crate::replication::valid_role(&configuration.role, account)
        {
            return Err(S3Error::AccessDenied);
        }
        let bucket = self.store.get(account, name).ok_or(S3Error::NoSuchBucket)?;
        {
            let bucket = bucket.read().await;
            check_bucket(&bucket)?;
        }
        for rule in &configuration.rules {
            if rule.destination == name {
                return Err(S3Error::InvalidArgument(
                    "Replication destination must differ from the source".into(),
                ));
            }
            let destination =
                self.store
                    .get(account, &rule.destination)
                    .ok_or(S3Error::InvalidRequest(
                        "Replication requires a destination bucket in the same account".into(),
                    ))?;
            check_bucket(&*destination.read().await)?;
        }
        let strict = Self::strict_external(request) || self.strict_request(request);
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")));
        if let Some(evaluator) = evaluator {
            let mut authorization = role_authorization(
                account,
                &request.region,
                name,
                &configuration.role,
                ACTION_PUT,
                format!("arn:aws:s3:::{name}"),
            );
            if strict {
                (authorization.caller, authorization.delegated_caller) =
                    verified_caller(evaluator.as_ref(), request).map_err(role_error)?;
                authorization.caller_context = verified_request_context(request);
            }
            evaluator
                .authorize_service_role_assignment(authorization)
                .map_err(role_error)?;
        } else if strict {
            return Err(S3Error::AccessDenied);
        }
        bucket.write().await.replication = Some(configuration);
        Ok(ops::status_only(200, &request.request_id))
    }

    pub(super) fn queue_replication(
        &self,
        account: &str,
        events: &[notifications::ObjectEvent],
    ) -> Result<Vec<DeliveryRequest>, S3Error> {
        let mut deliveries = Vec::new();
        for event in events {
            let delete_marker = event.event_type == EventType::ObjectRemovedDeleteMarkerCreated;
            if !delete_marker
                && !matches!(
                    event.event_type,
                    EventType::ObjectCreatedPut
                        | EventType::ObjectCreatedCopy
                        | EventType::ObjectCreatedPost
                        | EventType::ObjectCreatedCompleteMultipartUpload
                )
            {
                continue;
            }
            let Some(version_id) = event.version_id.as_ref().filter(|id| id.as_str() != "null")
            else {
                continue;
            };
            let Some(source) = self.store.get(account, &event.bucket) else {
                continue;
            };
            let (role, source_created, destinations) = {
                let source = source.try_read().map_err(|_| S3Error::InternalError)?;
                let Some(configuration) = source.replication.as_ref() else {
                    continue;
                };
                let Some(version) = source_version(&source, &event.key, version_id) else {
                    continue;
                };
                let tags = match &version.value {
                    VersionValue::Object(object)
                        if object.encryption.algorithm == SseAlgorithm::Aes256 =>
                    {
                        object.tags.clone()
                    }
                    VersionValue::Object(_) => continue,
                    VersionValue::DeleteMarker => BTreeMap::new(),
                };
                let destinations = configuration
                    .matching(&event.key, &tags, delete_marker)
                    .into_iter()
                    .map(|(name, rule)| (name.to_owned(), rule.storage_class.clone()))
                    .collect::<Vec<_>>();
                (
                    configuration.role.clone(),
                    source.creation_date,
                    destinations,
                )
            };
            let mut queued = BTreeSet::new();
            let mut failed = false;
            for (name, storage_class) in destinations {
                let Some(destination) = self.store.get(account, &name) else {
                    failed = true;
                    continue;
                };
                let destination = destination.try_read().map_err(|_| S3Error::InternalError)?;
                let job = Job {
                    source: event.bucket.clone(),
                    destination: name,
                    source_created,
                    destination_created: destination.creation_date,
                    key: event.key.clone(),
                    version: version_id.clone(),
                    role: role.clone(),
                    storage_class,
                    delete_marker,
                };
                match delivery(&job, &destination.region) {
                    Ok(delivery) => {
                        queued.insert(job.destination);
                        deliveries.push(delivery);
                    }
                    Err(_) => {
                        failed = true;
                        log_service_error(
                            "s3",
                            Some("QueueReplication"),
                            version_id,
                            "replication_outbox_request_invalid",
                            500,
                        );
                    }
                }
            }
            if !queued.is_empty() || failed {
                let status = if queued.is_empty() {
                    Status::Failed
                } else {
                    Status::Pending {
                        destinations: queued,
                        failed,
                    }
                };
                let mut source = source.try_write().map_err(|_| S3Error::InternalError)?;
                update_version_status(&mut source, &event.key, version_id, |_| Some(status));
            }
        }
        Ok(deliveries)
    }

    pub(super) async fn receive_replication(
        &self,
        request: &ServiceRequest,
        ctx: &ops::Ctx<'_>,
        bucket: &str,
    ) -> Result<Response, S3Error> {
        if request.method != Method::POST
            || request
                .headers
                .get("x-locallycloud-verified-internal-scope")
                .is_none_or(|value| value != "1")
            || request
                .headers
                .get(PRINCIPAL_HEADER)
                .is_none_or(|value| value != SERVICE_PRINCIPAL)
        {
            return Err(S3Error::AccessDenied);
        }
        if request.body.len() > MAX_JOB_BYTES {
            return Err(S3Error::InvalidArgument(
                "Replication job exceeds its size limit".into(),
            ));
        }
        let job: Job = serde_json::from_slice(&request.body)
            .map_err(|_| S3Error::InvalidArgument("Invalid replication job".into()))?;
        if job.destination != bucket
            || job.source == job.destination
            || ctx.account != ctx.storage_account
            || !crate::replication::valid_role(&job.role, ctx.account)
        {
            return Err(S3Error::AccessDenied);
        }
        let source_gate = self.store.transaction_gate(ctx.account, &job.source);
        // Keep the source read gate closed before either visible copy is changed.
        // handle already holds write admission and the destination transaction gate.
        let _source_guard = match source_gate.as_ref() {
            Some(gate) => Some(gate.write().await),
            None => None,
        };
        let outcome = self.apply_replica(request, ctx, &job).await;
        let terminal = matches!(
            &outcome,
            Err(S3Error::AccessDenied
                | S3Error::AccessDeniedExplained(_)
                | S3Error::InvalidRequest(_)
                | S3Error::NotImplemented(_))
        );
        if source_gate.is_none() || (outcome.is_err() && !terminal) {
            return outcome;
        }
        let Some(source) = self.store.get(ctx.account, &job.source) else {
            return outcome;
        };
        let mut source = source.try_write().map_err(|_| {
            if self.persistence.is_some() {
                self.poisoned.store(true, Ordering::Release);
            }
            S3Error::InternalError
        })?;
        if source.creation_date == job.source_created {
            update_version_status(&mut source, &job.key, &job.version, |status| match status {
                Some(Status::Pending {
                    mut destinations,
                    failed,
                }) => {
                    if !destinations.remove(&job.destination) {
                        return Some(Status::Pending {
                            destinations,
                            failed,
                        });
                    }
                    let failed = failed || terminal;
                    Some(if destinations.is_empty() {
                        if failed {
                            Status::Failed
                        } else {
                            Status::Completed
                        }
                    } else {
                        Status::Pending {
                            destinations,
                            failed,
                        }
                    })
                }
                status => status,
            });
        }
        drop(source);
        self.persist_buckets(ctx.account, &[Some(&job.source), Some(bucket)], Vec::new())?;
        outcome
    }

    async fn apply_replica(
        &self,
        request: &ServiceRequest,
        ctx: &ops::Ctx<'_>,
        job: &Job,
    ) -> Result<Response, S3Error> {
        let bucket = job.destination.as_str();
        let Some(source) = self.store.get(ctx.account, &job.source) else {
            return Ok(ops::status_only(204, ctx.request_id));
        };
        let (version, source_region) = {
            let source = source.read().await;
            if source.creation_date != job.source_created {
                return Ok(ops::status_only(204, ctx.request_id));
            }
            let Some(version) = source_version(&source, &job.key, &job.version) else {
                // Permanent deletion of a particular source version is not replicated.
                return Ok(ops::status_only(204, ctx.request_id));
            };
            (version.clone(), source.region.clone())
        };
        let destination = self.store.get(ctx.account, bucket).ok_or_else(|| {
            S3Error::InvalidRequest("Replication destination bucket no longer exists".into())
        })?;
        let (destination_region, destination_encryption) = {
            let destination = destination.read().await;
            if destination.creation_date != job.destination_created {
                return Err(S3Error::InvalidRequest(
                    "Replication destination bucket has been replaced".into(),
                ));
            }
            if source_version(&destination, &job.key, &job.version).is_some() {
                return Ok(ops::status_only(204, ctx.request_id));
            }
            check_bucket(&destination)?;
            (destination.region.clone(), destination.encryption.clone())
        };
        if job.delete_marker != matches!(version.value, VersionValue::DeleteMarker) {
            return Err(S3Error::InvalidArgument(
                "Replication job does not match the source version".into(),
            ));
        }
        let identity = CallerIdentity::AssumedRole {
            role_arn: job.role.clone(),
            session_name: REPLICATION_SESSION.into(),
        };
        let strict = self.strict_request(request);
        let action = if job.delete_marker {
            ACTION_REPLICATE_DELETE
        } else {
            ACTION_REPLICATE
        };
        let destination_arn = format!("arn:aws:s3:::{bucket}/{}", job.key);
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")));
        if let Some(evaluator) = evaluator {
            evaluator
                .authorize_service_role_trust(role_authorization(
                    ctx.account,
                    &destination_region,
                    &job.source,
                    &job.role,
                    action,
                    destination_arn.clone(),
                ))
                .map_err(role_error)?;
        } else if strict {
            return Err(S3Error::AccessDenied);
        }
        if strict {
            let mut authorized_request = request.clone();
            IdentityPropagator::attach(&mut authorized_request.headers, &identity);
            let source_arn = format!("arn:aws:s3:::{}/{}", job.source, job.key);
            authorized_request.region.clone_from(&source_region);
            self.authorize_action(&authorized_request, ACTION_READ_VERSION, &source_arn)
                .await?;
            authorized_request.region = destination_region.clone();
            self.authorize_action(&authorized_request, action, &destination_arn)
                .await?;
            if matches!(&version.value, VersionValue::Object(object) if !object.tags.is_empty()) {
                authorized_request.region = source_region;
                self.authorize_action(&authorized_request, ACTION_READ_TAGS, &source_arn)
                    .await?;
                authorized_request.region = destination_region.clone();
                self.authorize_action(&authorized_request, ACTION_REPLICATE_TAGS, &destination_arn)
                    .await?;
            }
        }
        let value = match version.value {
            VersionValue::DeleteMarker => VersionValue::DeleteMarker,
            VersionValue::Object(mut object) => {
                let destination_context = ops::Ctx {
                    region: &destination_region,
                    delegated_identity: Some(identity),
                    store: ctx.store,
                    account: ctx.account,
                    storage_account: ctx.storage_account,
                    copy_source_account: ctx.copy_source_account,
                    request_id: ctx.request_id,
                    dispatcher: ctx.dispatcher.clone(),
                    identity: ctx.identity.clone(),
                    strict_external: ctx.strict_external,
                    kms_call_timeout: ctx.kms_call_timeout,
                };
                let plain =
                    ops::open_body(ctx, &job.source, &job.key, &object.body, &object.encryption)
                        .await?;
                object.body = ops::encrypt_body(
                    &destination_context,
                    bucket,
                    &job.key,
                    &plain,
                    &destination_encryption,
                )
                .await?;
                object.encryption = destination_encryption;
                if let Some(storage_class) = &job.storage_class {
                    object.storage_class.clone_from(storage_class);
                }
                object.multipart_upload = None;
                object.replication_status = Some(Status::Replica);
                VersionValue::Object(object)
            }
        };
        let mut destination = destination.write().await;
        let chain = destination.versions.entry(job.key.clone()).or_default();
        let offset =
            chain.partition_point(|existing| existing.last_modified >= version.last_modified);
        chain.insert(
            offset,
            StoredVersion {
                id: job.version.clone(),
                last_modified: version.last_modified,
                value,
                marker_replication: job
                    .delete_marker
                    .then_some(MarkerReplication::Tracked(Status::Replica)),
            },
        );
        if offset == 0 {
            let object = match &chain[0].value {
                VersionValue::Object(object) => Some(object.as_ref().clone()),
                VersionValue::DeleteMarker => None,
            };
            if let Some(object) = object {
                destination.objects.insert(job.key.clone(), object);
            } else {
                destination.objects.remove(&job.key);
            }
        }
        Ok(ops::status_only(204, ctx.request_id))
    }
}

fn update_version_status(
    bucket: &mut crate::store::BucketState,
    key: &str,
    version_id: &str,
    update: impl FnOnce(Option<Status>) -> Option<Status>,
) {
    let Some(chain) = bucket.versions.get_mut(key) else {
        return;
    };
    let Some(index) = chain.iter().position(|version| version.id == version_id) else {
        return;
    };
    let version = &mut chain[index];
    match &mut version.value {
        VersionValue::Object(object) => {
            object.replication_status = update(object.replication_status.take());
            if index == 0 {
                if let Some(current) = bucket.objects.get_mut(key) {
                    current
                        .replication_status
                        .clone_from(&object.replication_status);
                }
            }
        }
        VersionValue::DeleteMarker => {
            let (status, fallback) = match version.marker_replication.take() {
                Some(MarkerReplication::Tracked(status)) => (Some(status), None),
                untracked => (None, untracked),
            };
            version.marker_replication =
                update(status).map(MarkerReplication::Tracked).or(fallback);
        }
    }
}

fn check_bucket(bucket: &crate::store::BucketState) -> Result<(), S3Error> {
    if bucket.versioning != VersioningState::Enabled {
        return Err(S3Error::InvalidRequest(
            "Replication requires both buckets to have versioning enabled".into(),
        ));
    }
    if bucket.object_lock.is_some() || bucket.encryption.algorithm != SseAlgorithm::Aes256 {
        return Err(S3Error::NotImplemented(
            "Native replication currently supports SSE-S3 buckets without Object Lock".into(),
        ));
    }
    Ok(())
}

fn source_version<'a>(
    bucket: &'a crate::store::BucketState,
    key: &str,
    id: &str,
) -> Option<&'a StoredVersion> {
    bucket
        .versions
        .get(key)?
        .iter()
        .find(|version| version.id == id)
}

fn delivery(job: &Job, region: &str) -> Result<DeliveryRequest, S3Error> {
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("localhost"));
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!(
            "AWS4-HMAC-SHA256 Credential=locallycloud/19700101/{region}/s3/aws4_request"
        ))
        .map_err(|_| S3Error::InternalError)?,
    );
    let uri = format!("/{}?{JOB_QUERY}", job.destination)
        .parse()
        .map_err(|_| S3Error::InternalError)?;
    Ok(DeliveryRequest {
        target: DeliveryTarget::Replication,
        arn: None,
        method: Method::POST,
        uri,
        headers,
        body: serde_json::to_vec(job)
            .map_err(|_| S3Error::InternalError)?
            .into(),
    })
}
