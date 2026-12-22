//! Validates a delivery channel against the native S3 destination without writing an object.
use std::sync::Arc;

use locallycloud_core::integration::s3::{
    S3DeliveryAuthorizationError, S3DeliveryAuthorizationRequest,
};
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use rusqlite::Connection;

use super::model::{Channel, PutChannel, Recorder};
use super::{
    valid_name, Access, Arn, Error, Operation, RecordingError, Scope, Slot, Store, WriteCondition,
    SERVICE,
};

const MAX_PREFLIGHT_ATTEMPTS: usize = 3;
const MAX_S3_OBJECT_KEY_BYTES: usize = 1024;
const CONFIG_LOG_DIRECTORY: &str = "Config";
const AWS_LOG_DIRECTORY: &str = "AWSLogs";
const WRITABILITY_CHECK_FILE: &str = "ConfigWritabilityCheckFile";
const CONFIG_TRUST_SOURCE_RESOURCE: &str = "*";

#[derive(PartialEq, Eq)]
struct Destination {
    bucket: String,
    kms_region: Option<String>,
    probe_key: String,
}

impl Destination {
    fn from_channel(channel: &Channel, scope: &Scope) -> Result<Self, Error> {
        let bucket = channel.s3_bucket_name.as_deref().ok_or(Error::Validation)?;
        if bucket.is_empty()
            || bucket.bytes().any(|byte| {
                byte.is_ascii_whitespace()
                    || byte.is_ascii_control()
                    || matches!(byte, b'/' | b'\\')
            })
        {
            return Err(RecordingError::Bucket.into());
        }
        let probe_key = writability_check_key(channel.s3_key_prefix.as_deref(), &scope.account)?;
        let kms_region = channel
            .s3_kms_key_arn
            .as_deref()
            .map(|input| {
                let arn = Arn::parse(input).map_err(|_| RecordingError::KeyArn)?;
                if arn.service != "kms"
                    || arn.region.is_empty()
                    || !arn.has_valid_account()
                    || arn.resource.strip_prefix("key/").is_none_or(str::is_empty)
                {
                    return Err(RecordingError::KeyArn);
                }
                Ok(arn.region)
            })
            .transpose()?;
        if channel.sns_topic_arn.as_ref().is_some_and(|input| {
            Arn::parse(input).map_or(true, |arn| {
                arn.service != "sns"
                    || arn.region.is_empty()
                    || !arn.has_valid_account()
                    || arn.resource.is_empty()
            })
        }) {
            return Err(RecordingError::TopicArn.into());
        }
        Ok(Self {
            bucket: bucket.to_owned(),
            kms_region,
            probe_key,
        })
    }

    async fn validate(
        &self,
        registry: &ServiceRegistry,
        scope: &Scope,
        role_arn: &str,
    ) -> Result<(), Error> {
        let s3 = registry
            .s3_delivery_api(&ServiceName::new("s3"))
            .ok_or(Error::Unsupported(
                "Delivery channels require native Amazon S3",
            ))?;
        let bucket = s3
            .delivery_bucket(&self.bucket)
            .await
            .map_err(|_| Error::Internal)?
            .ok_or(RecordingError::Bucket)?;
        if bucket.default_retention_enabled {
            return Err(RecordingError::BucketRetention.into());
        }
        if self
            .kms_region
            .as_ref()
            .is_some_and(|region| *region != bucket.region)
        {
            return Err(RecordingError::KeyArn.into());
        }
        s3.authorize_role_delivery(
            S3DeliveryAuthorizationRequest {
                account_id: scope.account.clone(),
                region: bucket.region,
                source_service: ServiceName::new(SERVICE),
                source_arn: Arn::for_resource(
                    SERVICE,
                    &scope.region,
                    &scope.account,
                    CONFIG_TRUST_SOURCE_RESOURCE,
                )
                .to_arn_string(),
                bucket: self.bucket.clone(),
                key: self.probe_key.clone(),
            },
            role_arn,
        )
        .await
        .map_err(|error| match error {
            S3DeliveryAuthorizationError::Denied => RecordingError::BucketPolicy.into(),
            S3DeliveryAuthorizationError::Unavailable => Error::Internal,
        })
    }
}

fn writability_check_key(prefix: Option<&str>, account: &str) -> Result<String, Error> {
    let prefix = prefix.unwrap_or_default();
    if prefix.len() > MAX_S3_OBJECT_KEY_BYTES || prefix.chars().any(char::is_control) {
        return Err(RecordingError::KeyPrefix.into());
    }
    let prefix = prefix.trim().trim_end_matches('/');
    let root =
        format!("{AWS_LOG_DIRECTORY}/{account}/{CONFIG_LOG_DIRECTORY}/{WRITABILITY_CHECK_FILE}");
    let key = if prefix.is_empty() {
        root
    } else {
        format!("{prefix}/{root}")
    };
    if key.len() > MAX_S3_OBJECT_KEY_BYTES {
        return Err(RecordingError::KeyPrefix.into());
    }
    Ok(key)
}

fn prepare_channel(
    store: &Store,
    conn: &Connection,
    scope: &Scope,
    mut channel: Channel,
    condition: WriteCondition,
) -> Result<(Channel, Destination, String), Error> {
    if !valid_name(&channel.name) {
        return Err(RecordingError::ChannelName.into());
    }
    let existing: Option<Channel> = Slot::Channel.read(store, conn, scope)?;
    Slot::Channel.check_put(
        condition,
        existing.as_ref().map(|item| item.name.as_str()),
        &channel.name,
    )?;
    if let (WriteCondition::Unconditional, Some(existing)) = (condition, existing) {
        channel.s3_bucket_name = channel.s3_bucket_name.or(existing.s3_bucket_name);
        channel.s3_key_prefix = channel.s3_key_prefix.or(existing.s3_key_prefix);
        channel.s3_kms_key_arn = channel.s3_kms_key_arn.or(existing.s3_kms_key_arn);
        channel.sns_topic_arn = channel.sns_topic_arn.or(existing.sns_topic_arn);
        channel.config_snapshot_delivery_properties = channel
            .config_snapshot_delivery_properties
            .or(existing.config_snapshot_delivery_properties);
    }
    let destination = Destination::from_channel(&channel, scope)?;
    let recorder = Slot::Recorder
        .read::<Recorder>(store, conn, scope)?
        .ok_or(RecordingError::NoRecorder)?;
    Ok((channel, destination, recorder.role_arn))
}

enum Save {
    Applied,
    DestinationChanged,
}

pub(crate) async fn put_delivery_channel(
    registry: &ServiceRegistry,
    store: Arc<Store>,
    scope: Scope,
    access: Access,
    body: &[u8],
    condition: WriteCondition,
) -> Result<(), Error> {
    let operation = Operation::PutDeliveryChannel;
    let input: PutChannel = operation.decode(body)?;
    let channel = input.delivery_channel;
    let access = Arc::new(access);
    for _ in 0..MAX_PREFLIGHT_ATTEMPTS {
        let (destination, role_arn) = store
            .clone()
            .execute(false, {
                let (channel, scope, access) = (channel.clone(), scope.clone(), access.clone());
                move |store, conn| {
                    access.check(operation, "*", None, [])?;
                    let (_, destination, role_arn) =
                        prepare_channel(store, conn, &scope, channel, condition)?;
                    Ok((destination, role_arn))
                }
            })
            .await?;
        destination.validate(registry, &scope, &role_arn).await?;
        let saved = store
            .clone()
            .execute(true, {
                let (channel, scope) = (channel.clone(), scope.clone());
                move |store, conn| {
                    // Merge again inside the write transaction. Another request may have
                    // changed inherited settings while the destination was checked.
                    let (candidate, current, current_role) =
                        prepare_channel(store, conn, &scope, channel, condition)?;
                    if current != destination || current_role != role_arn {
                        return Ok(Save::DestinationChanged);
                    }
                    Slot::Channel.write(store, conn, &scope, &candidate)?;
                    Ok(Save::Applied)
                }
            })
            .await?;
        if let Save::Applied = saved {
            return Ok(());
        }
    }
    Err(Error::Internal)
}
