//! Customer-managed AWS Config recorder and delivery channel metadata.
mod model;

use super::{Access, Arn, Error, Operation, Scope, Store, WriteCondition, SERVICE};
use model::{
    Channel, ChannelName, ChannelSelector, PutChannel, PutRecorder, Recorder, RecorderName,
    RecorderSelector, SnapshotChannelName, DEFAULT_NAME, MAX_NAME,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

const RECORDER_PATH: &str = "configuration-recorder";
const SERVICE_LINKED_PREFIX: &str = "AWSConfigurationRecorderFor";
const MAX_S3_KEY_PREFIX: usize = 1024;

#[derive(Debug)]
pub(super) enum RecordingError {
    RecorderName,
    ChannelName,
    RecordingGroup,
    Role,
    Bucket,
    KeyPrefix,
    KeyArn,
    TopicArn,
    MissingRecorder,
    MissingChannel,
    NoRecorder,
    NoChannel,
    RecorderLimit,
    ChannelLimit,
}

impl From<RecordingError> for Error {
    fn from(error: RecordingError) -> Self {
        Self::Recording(error)
    }
}

impl RecordingError {
    pub(super) fn wire(self) -> (&'static str, &'static str, u16) {
        let (code, message) = match self {
            Self::RecorderName => ("InvalidConfigurationRecorderNameException", "Invalid configuration recorder name"),
            Self::ChannelName => ("InvalidDeliveryChannelNameException", "Invalid delivery channel name"),
            Self::RecordingGroup => ("InvalidRecordingGroupException", "Invalid recording group"),
            Self::Role => ("InvalidRoleException", "Invalid AWS Config role ARN"),
            Self::Bucket => ("NoSuchBucketException", "Invalid delivery bucket name"),
            Self::KeyPrefix => ("InvalidS3KeyPrefixException", "Invalid delivery bucket key prefix"),
            Self::KeyArn => ("InvalidS3KmsKeyArnException", "Invalid delivery bucket KMS key ARN"),
            Self::TopicArn => ("InvalidSNSTopicARNException", "Invalid delivery SNS topic ARN"),
            Self::MissingRecorder => ("NoSuchConfigurationRecorderException", "The configuration recorder does not exist"),
            Self::MissingChannel => ("NoSuchDeliveryChannelException", "The delivery channel does not exist"),
            Self::NoRecorder => ("NoAvailableConfigurationRecorderException", "Create a configuration recorder before creating a delivery channel"),
            Self::NoChannel => ("NoAvailableDeliveryChannelException", "Create a delivery channel before starting the configuration recorder"),
            Self::RecorderLimit => ("MaxNumberOfConfigurationRecordersExceededException", "Only one customer-managed configuration recorder is allowed per account and Region"),
            Self::ChannelLimit => ("MaxNumberOfDeliveryChannelsExceededException", "Only one delivery channel is allowed per account and Region"),
        };
        (code, message, 400)
    }
}

#[derive(Clone, Copy)]
enum Slot {
    Recorder,
    Channel,
}

impl Slot {
    fn key(self) -> &'static str {
        match self {
            Self::Recorder => RECORDER_PATH,
            Self::Channel => "delivery-channel",
        }
    }

    fn missing(self) -> RecordingError {
        match self {
            Self::Recorder => RecordingError::MissingRecorder,
            Self::Channel => RecordingError::MissingChannel,
        }
    }

    fn check_put(
        self,
        condition: WriteCondition,
        existing: Option<&str>,
        requested: &str,
    ) -> Result<(), Error> {
        match (condition, existing) {
            (WriteCondition::Update, Some(name)) if name == requested => Ok(()),
            (WriteCondition::Update, _) => Err(self.missing().into()),
            (WriteCondition::Unconditional, Some(name)) if name == requested => Ok(()),
            (WriteCondition::Create | WriteCondition::Unconditional, None) => Ok(()),
            (WriteCondition::Create | WriteCondition::Unconditional, Some(_)) => Err(match self {
                Self::Recorder => RecordingError::RecorderLimit,
                Self::Channel => RecordingError::ChannelLimit,
            }
            .into()),
        }
    }

    fn context(self, scope: &Scope) -> [&str; 4] {
        [SERVICE, &scope.account, &scope.region, self.key()]
    }

    fn read<T: DeserializeOwned>(
        self,
        store: &Store,
        conn: &Connection,
        scope: &Scope,
    ) -> Result<Option<T>, Error> {
        let record: Option<Vec<u8>> = conn
            .query_row(
                "SELECT record FROM aws_config_recording WHERE account=?1 AND region=?2 AND resource=?3",
                params![scope.account, scope.region, self.key()],
                |row| row.get(0),
            )
            .optional()?;
        record
            .map(|record| self.decode(store, scope, &record))
            .transpose()
    }

    fn decode<T: DeserializeOwned>(
        self,
        store: &Store,
        scope: &Scope,
        record: &[u8],
    ) -> Result<T, Error> {
        let record = store
            .cipher
            .open(&self.context(scope), record)
            .map_err(|_| Error::Internal)?;
        serde_json::from_slice(&record).map_err(|_| Error::Internal)
    }

    fn write<T: Serialize>(
        self,
        store: &Store,
        conn: &Connection,
        scope: &Scope,
        value: &T,
    ) -> Result<(), Error> {
        let record = serde_json::to_vec(value).map_err(|_| Error::Internal)?;
        let record = store
            .cipher
            .seal(&self.context(scope), &record)
            .map_err(|_| Error::Internal)?;
        conn.execute(
            "INSERT INTO aws_config_recording (account,region,resource,record) VALUES (?1,?2,?3,?4)
             ON CONFLICT(account,region,resource) DO UPDATE SET record=excluded.record",
            params![scope.account, scope.region, self.key(), record],
        )?;
        Ok(())
    }

    fn delete(self, conn: &Connection, scope: &Scope) -> Result<(), Error> {
        conn.execute(
            "DELETE FROM aws_config_recording WHERE account=?1 AND region=?2 AND resource=?3",
            params![scope.account, scope.region, self.key()],
        )?;
        Ok(())
    }
}

pub(super) fn initialize(store: &Store, conn: &Connection) -> Result<(), Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS aws_config_recording (
            account TEXT NOT NULL, region TEXT NOT NULL, resource TEXT NOT NULL, record BLOB NOT NULL,
            PRIMARY KEY(account,region,resource)
        );",
    )?;
    let first: Option<(String, String, String, Vec<u8>)> = conn
        .query_row(
            "SELECT account,region,resource,record FROM aws_config_recording LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    if let Some((account, region, resource, record)) = first {
        let scope = Scope { account, region };
        match resource.as_str() {
            RECORDER_PATH => Slot::Recorder
                .decode::<Recorder>(store, &scope, &record)
                .map(drop)?,
            resource if resource == Slot::Channel.key() => Slot::Channel
                .decode::<Channel>(store, &scope, &record)
                .map(drop)?,
            _ => return Err(Error::Internal),
        }
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.chars().count() <= MAX_NAME && !name.chars().any(char::is_control)
}

fn selector(names: &[String]) -> Result<Option<&str>, Error> {
    match names {
        [] => Ok(None),
        [name] if valid_name(name) => Ok(Some(name)),
        _ => Err(Error::Validation),
    }
}

fn named<T>(
    slot: Slot,
    item: Option<T>,
    name: &str,
    get_name: impl Fn(&T) -> &str,
) -> Result<T, Error> {
    item.filter(|item| get_name(item) == name)
        .ok_or_else(|| slot.missing().into())
}

fn resource_arn(scope: &Scope, name: &str) -> String {
    let id = uuid::Uuid::new_v4().simple();
    Arn::for_resource(
        SERVICE,
        &scope.region,
        &scope.account,
        &format!("{RECORDER_PATH}/{name}/{id}"),
    )
    .to_arn_string()
}

fn put_recorder(
    store: &Store,
    conn: &Connection,
    scope: &Scope,
    access: &Access,
    input: PutRecorder,
    condition: WriteCondition,
) -> Result<Option<Value>, Error> {
    let request = input.configuration_recorder;
    if !input.tags.is_empty() {
        return Err(Error::Unsupported(
            "Configuration recorder Tags are unsupported",
        ));
    }
    for (present, field) in [
        (request.arn.is_some(), "ConfigurationRecorder.arn"),
        (
            request.service_principal.is_some(),
            "ConfigurationRecorder.servicePrincipal",
        ),
        (
            request.recording_scope.is_some(),
            "ConfigurationRecorder.recordingScope",
        ),
        (
            request.connector_arn.is_some(),
            "ConfigurationRecorder.connectorArn",
        ),
        (
            request.scope_configuration.is_some(),
            "ConfigurationRecorder.scopeConfiguration",
        ),
    ] {
        if present {
            return Err(Error::Unsupported(field));
        }
    }
    let name = request.name.unwrap_or_else(|| DEFAULT_NAME.into());
    if !valid_name(&name)
        || name.starts_with(SERVICE_LINKED_PREFIX)
        || name
            .bytes()
            .any(|value| matches!(value, b'/' | b'*' | b'?'))
    {
        return Err(RecordingError::RecorderName.into());
    }
    let role_arn = request.role_arn.ok_or(RecordingError::Role)?;
    let role = Arn::parse(&role_arn).map_err(|_| RecordingError::Role)?;
    if role.service != "iam"
        || !role.region.is_empty()
        || role.account_id != scope.account
        || role
            .resource
            .strip_prefix("role/")
            .is_none_or(str::is_empty)
        || role_arn
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'*' | b'?'))
    {
        return Err(RecordingError::Role.into());
    }
    let group = request.recording_group.unwrap_or_default();
    group.validate()?;
    let mode = request.recording_mode.unwrap_or_default();
    mode.validate()?;
    let existing: Option<Recorder> = Slot::Recorder.read(store, conn, scope)?;
    let arn = existing
        .as_ref()
        .filter(|item| item.name == name)
        .map_or_else(|| resource_arn(scope, &name), |item| item.arn.clone());
    access.check(Operation::PutConfigurationRecorder, &arn, None, [])?;
    access.pass_config_role(&role_arn)?;
    Slot::Recorder.check_put(
        condition,
        existing.as_ref().map(|item| item.name.as_str()),
        &name,
    )?;
    let recorder = Recorder {
        name,
        arn,
        role_arn,
        recording_group: group,
        recording_mode: mode,
    };
    Slot::Recorder.write(store, conn, scope, &recorder)?;
    Ok((condition != WriteCondition::Unconditional)
        .then(|| json!({"ConfigurationRecorder": recorder})))
}

impl Channel {
    fn validate(&self) -> Result<(), Error> {
        let bucket = self.s3_bucket_name.as_deref().ok_or(Error::Validation)?;
        if bucket.is_empty()
            || bucket.bytes().any(|byte| {
                byte.is_ascii_whitespace()
                    || byte.is_ascii_control()
                    || matches!(byte, b'/' | b'\\')
            })
        {
            return Err(RecordingError::Bucket.into());
        }
        if self.s3_key_prefix.as_ref().is_some_and(|prefix| {
            prefix.len() > MAX_S3_KEY_PREFIX || prefix.chars().any(char::is_control)
        }) {
            return Err(RecordingError::KeyPrefix.into());
        }
        if self.s3_kms_key_arn.as_ref().is_some_and(|input| {
            Arn::parse(input).map_or(true, |arn| {
                arn.service != "kms"
                    || arn.region.is_empty()
                    || !arn.has_valid_account()
                    || arn.resource.strip_prefix("key/").is_none_or(str::is_empty)
            })
        }) {
            return Err(RecordingError::KeyArn.into());
        }
        if self.sns_topic_arn.as_ref().is_some_and(|input| {
            Arn::parse(input).map_or(true, |arn| {
                arn.service != "sns"
                    || arn.region.is_empty()
                    || !arn.has_valid_account()
                    || arn.resource.is_empty()
            })
        }) {
            return Err(RecordingError::TopicArn.into());
        }
        Ok(())
    }
}

fn put_channel(
    store: &Store,
    conn: &Connection,
    scope: &Scope,
    mut channel: Channel,
    condition: WriteCondition,
) -> Result<Option<Value>, Error> {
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
    channel.validate()?;
    if Slot::Recorder
        .read::<Recorder>(store, conn, scope)?
        .is_none()
    {
        return Err(RecordingError::NoRecorder.into());
    }
    Slot::Channel.write(store, conn, scope, &channel)?;
    Ok(None)
}

pub(super) fn dispatch(
    store: &Store,
    conn: &Connection,
    scope: &Scope,
    access: &Access,
    operation: Operation,
    body: &[u8],
    condition: WriteCondition,
) -> Result<Option<Value>, Error> {
    match operation {
        Operation::PutConfigurationRecorder => put_recorder(
            store,
            conn,
            scope,
            access,
            operation.decode(body)?,
            condition,
        ),
        Operation::DescribeConfigurationRecorders
        | Operation::DescribeConfigurationRecorderStatus => {
            let input: RecorderSelector = operation.decode(body)?;
            let name = selector(&input.configuration_recorder_names)?;
            if input.service_principal.is_some() {
                return Err(Error::Unsupported(
                    "Service-linked configuration recorders are unsupported",
                ));
            }
            if input.arn.is_some() && name.is_some() {
                return Err(Error::Validation);
            }
            let mut records: Option<Recorder> = Slot::Recorder.read(store, conn, scope)?;
            access.check(
                operation,
                records.as_ref().map_or("*", |item| item.arn.as_str()),
                None,
                [],
            )?;
            if let Some(name) = name {
                records = Some(named(Slot::Recorder, records, name, |item| &item.name)?);
            }
            if let Some(arn) = input.arn {
                records = Some(named(Slot::Recorder, records, &arn, |item| &item.arn)?);
            }
            let value = if matches!(operation, Operation::DescribeConfigurationRecorderStatus) {
                let rows: Vec<_> = records
                    .into_iter()
                    .map(|item| json!({"arn":item.arn, "name":item.name, "recording":false}))
                    .collect();
                json!({"ConfigurationRecordersStatus": rows})
            } else {
                json!({"ConfigurationRecorders": records.into_iter().collect::<Vec<_>>()})
            };
            Ok(Some(value))
        }
        Operation::DeleteConfigurationRecorder
        | Operation::StartConfigurationRecorder
        | Operation::StopConfigurationRecorder => {
            let input: RecorderName = operation.decode(body)?;
            let name = input.configuration_recorder_name;
            if !valid_name(&name) {
                return Err(Error::Validation);
            }
            let record: Option<Recorder> = Slot::Recorder.read(store, conn, scope)?;
            let arn = record
                .as_ref()
                .filter(|item| item.name == name)
                .map_or_else(|| resource_arn(scope, &name), |item| item.arn.clone());
            access.check(operation, &arn, None, [])?;
            named(Slot::Recorder, record, &name, |item| &item.name)?;
            if matches!(operation, Operation::DeleteConfigurationRecorder) {
                Slot::Recorder.delete(conn, scope)?;
            } else if matches!(operation, Operation::StartConfigurationRecorder) {
                if Slot::Channel.read::<Channel>(store, conn, scope)?.is_none() {
                    return Err(RecordingError::NoChannel.into());
                }
                return Err(Error::Unsupported("Configuration recording is unsupported"));
            }
            Ok(None)
        }
        Operation::PutDeliveryChannel => {
            let input: PutChannel = operation.decode(body)?;
            access.check(operation, "*", None, [])?;
            put_channel(store, conn, scope, input.delivery_channel, condition)
        }
        Operation::DescribeDeliveryChannels | Operation::DescribeDeliveryChannelStatus => {
            let input: ChannelSelector = operation.decode(body)?;
            access.check(operation, "*", None, [])?;
            let mut channels: Option<Channel> = Slot::Channel.read(store, conn, scope)?;
            if let Some(name) = selector(&input.delivery_channel_names)? {
                channels = Some(named(Slot::Channel, channels, name, |item| &item.name)?);
            }
            if matches!(operation, Operation::DescribeDeliveryChannelStatus) {
                let rows: Vec<_> = channels
                    .into_iter()
                    .map(|item| json!({"name":item.name}))
                    .collect();
                Ok(Some(json!({"DeliveryChannelsStatus": rows})))
            } else {
                Ok(Some(
                    json!({"DeliveryChannels": channels.into_iter().collect::<Vec<_>>()}),
                ))
            }
        }
        Operation::DeleteDeliveryChannel | Operation::DeliverConfigSnapshot => {
            let name = if matches!(operation, Operation::DeleteDeliveryChannel) {
                operation.decode::<ChannelName>(body)?.delivery_channel_name
            } else {
                operation
                    .decode::<SnapshotChannelName>(body)?
                    .delivery_channel_name
            };
            if !valid_name(&name) {
                return Err(Error::Validation);
            }
            access.check(operation, "*", None, [])?;
            named(
                Slot::Channel,
                Slot::Channel.read::<Channel>(store, conn, scope)?,
                &name,
                |item| &item.name,
            )?;
            if matches!(operation, Operation::DeliverConfigSnapshot) {
                return Err(Error::Unsupported(
                    "Configuration snapshot delivery is unsupported",
                ));
            }
            Slot::Channel.delete(conn, scope)?;
            Ok(None)
        }
        _ => Err(Error::Internal),
    }
}
