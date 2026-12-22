//! Validates a delivery channel against the native S3 destination without writing an object.
use std::sync::Arc;

use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use rusqlite::Connection;

use super::model::{Channel, PutChannel, Recorder};
use super::{
    valid_name, Access, Arn, Error, Operation, RecordingError, Scope, Slot, Store, WriteCondition,
};

const MAX_PREFLIGHT_ATTEMPTS: usize = 3;
const MAX_S3_KEY_PREFIX: usize = 1024;

#[derive(PartialEq, Eq)]
struct Destination {
    bucket: String,
    kms_region: Option<String>,
}

impl Destination {
    fn from_channel(channel: &Channel) -> Result<Self, Error> {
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
        if channel.s3_key_prefix.as_ref().is_some_and(|prefix| {
            prefix.len() > MAX_S3_KEY_PREFIX || prefix.chars().any(char::is_control)
        }) {
            return Err(RecordingError::KeyPrefix.into());
        }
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
        })
    }

    async fn validate(&self, registry: &ServiceRegistry) -> Result<(), Error> {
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
        Ok(())
    }
}

fn prepare_channel(
    store: &Store,
    conn: &Connection,
    scope: &Scope,
    mut channel: Channel,
    condition: WriteCondition,
) -> Result<(Channel, Destination), Error> {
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
    let destination = Destination::from_channel(&channel)?;
    if Slot::Recorder
        .read::<Recorder>(store, conn, scope)?
        .is_none()
    {
        return Err(RecordingError::NoRecorder.into());
    }
    Ok((channel, destination))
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
        let destination = store
            .clone()
            .execute(false, {
                let (channel, scope, access) = (channel.clone(), scope.clone(), access.clone());
                move |store, conn| {
                    access.check(operation, "*", None, [])?;
                    let (_, destination) =
                        prepare_channel(store, conn, &scope, channel, condition)?;
                    Ok(destination)
                }
            })
            .await?;
        destination.validate(registry).await?;
        let saved = store
            .clone()
            .execute(true, {
                let (channel, scope) = (channel.clone(), scope.clone());
                move |store, conn| {
                    // Merge again inside the write transaction. Another request may have
                    // changed inherited settings while the destination was checked.
                    let (candidate, current) =
                        prepare_channel(store, conn, &scope, channel, condition)?;
                    if current != destination {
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
