//! Firehose resources are backed by the owning service's native control plane.
use super::*;

enum DestinationUpdate<'a> {
    Apply(&'static str, Value),
    RestoreLegacyExtendedS3(&'a Value),
}

impl Provisioner {
    /// Recover pre-journal Iceberg buffering rollbacks using the actual service configuration.
    pub(crate) async fn restore_firehose_buffering(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let described = self
            .call_aws_json_11(
                "firehose",
                "Firehose_20150804.DescribeDeliveryStream",
                json!({"DeliveryStreamName":current.ref_value}),
                logical,
            )
            .await?;
        let destination = described["DeliveryStreamDescription"]["Destinations"]
            .as_array()
            .and_then(|values| values.first())
            .ok_or(CfnError::Internal)?;
        let actual = destination["IcebergDestinationDescription"]
            .get("BufferingHints")
            .filter(|value| value.is_object())
            .ok_or_else(|| {
                CfnError::Validation(
                    "Legacy rollback recovery requires an Iceberg buffering destination".into(),
                )
            })?;
        let normalized = firehose_api_properties(previous)?;
        let expected = normalized
            .get("IcebergDestinationConfiguration")
            .and_then(Value::as_object)
            .ok_or(CfnError::Internal)?;
        for (field, value) in expected {
            if field == "BufferingHints" {
                continue;
            }
            let matches = if field == "DestinationTableConfigurationList" {
                let mut actual = destination["IcebergDestinationDescription"][field].clone();
                if let Some(tables) = actual.as_array_mut() {
                    for table in tables {
                        if table.get("PartitionSpec").is_some_and(Value::is_null) {
                            if let Some(table) = table.as_object_mut() {
                                table.remove("PartitionSpec");
                            }
                        }
                    }
                }
                actual == *value
            } else if field == "S3Configuration" {
                value.as_object().is_some_and(|fields| {
                    fields.iter().all(|(key, value)| {
                        let actual = &destination["IcebergDestinationDescription"]
                            ["S3DestinationDescription"][key];
                        // Legacy Iceberg descriptions omitted the only supported compression format.
                        actual == value
                            || (key == "CompressionFormat"
                                && value == "UNCOMPRESSED"
                                && actual.is_null())
                    })
                })
            } else {
                destination["IcebergDestinationDescription"][field] == *value
            };
            if !matches {
                return Err(CfnError::Validation(format!("Legacy rollback cannot verify the prior Iceberg {field}; refusing an incomplete restoration")));
            }
        }
        if previous["IcebergDestinationConfiguration"]
            .get("BufferingHints")
            .is_none()
        {
            return Err(CfnError::Validation(
                "Previous Iceberg BufferingHints are unavailable".into(),
            ));
        }
        let mut applied = previous.clone();
        applied["IcebergDestinationConfiguration"]["BufferingHints"] = actual.clone();
        self.update_firehose_stream(logical, current, &applied, previous, Replacement::Rollback)
            .await
    }

    pub(super) async fn firehose_stream(
        &self,
        logical: &str,
        stack: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_known_properties(
            logical,
            "AWS::KinesisFirehose::DeliveryStream",
            props,
            &[
                "DeliveryStreamName",
                "DeliveryStreamType",
                "DeliveryStreamEncryptionConfigurationInput",
                "ExtendedS3DestinationConfiguration",
                "IcebergDestinationConfiguration",
                "KinesisStreamSourceConfiguration",
            ],
        )?;
        let mut body = firehose_api_properties(props)?;
        let name = match props.get("DeliveryStreamName") {
            Some(Value::String(name)) if !name.is_empty() => name.clone(),
            None => generate_name(stack, logical, 64),
            _ => {
                return Err(CfnError::Validation(
                    "DeliveryStreamName must be a non-empty string".into(),
                ))
            }
        };
        body.insert("DeliveryStreamName".into(), json!(name));
        let created = self
            .call_aws_json_11(
                "firehose",
                "Firehose_20150804.CreateDeliveryStream",
                Value::Object(body),
                logical,
            )
            .await?;
        match required_response_string(&created, "DeliveryStreamARN", logical) {
            Ok(arn) => Ok(ResolvedResource {
                ref_value: name,
                attributes: [("Arn".into(), arn)].into(),
            }),
            Err(primary) => match self.delete_firehose_stream(&name).await {
                Ok(()) => Err(primary),
                Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
            },
        }
    }

    pub(super) async fn update_firehose_stream(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
        replacement: Replacement,
    ) -> Result<ResolvedResource, CfnError> {
        let update = match (replacement, props.get("ExtendedS3DestinationConfiguration")) {
            (Replacement::Rollback, Some(expected)) if previous == props => {
                DestinationUpdate::RestoreLegacyExtendedS3(expected)
            }
            _ => {
                let attempted_fields = if matches!(replacement, Replacement::Rollback)
                    && props.get("ExtendedS3DestinationConfiguration").is_some()
                {
                    // Failed updates can have a rollback journal even when the
                    // attempted template was rejected before Firehose was called.
                    match firehose_destination_update(
                        logical,
                        props,
                        previous,
                        Replacement::Update(ResourcePolicy::Delete),
                    ) {
                        Ok(None) | Err(CfnError::ResourceFailed(_) | CfnError::Validation(_)) => {
                            return Ok(current.clone());
                        }
                        Ok(Some((_, fields))) => Some(fields),
                        Err(error) => return Err(error),
                    }
                } else {
                    None
                };
                let Some((member, mut config)) =
                    firehose_destination_update(logical, previous, props, replacement)?
                else {
                    return Ok(current.clone());
                };
                if let Some(attempted_fields) = attempted_fields {
                    config
                        .as_object_mut()
                        .ok_or(CfnError::Internal)?
                        .retain(|field, _| attempted_fields.get(field).is_some());
                }
                DestinationUpdate::Apply(member, config)
            }
        };
        let described = self
            .call_aws_json_11(
                "firehose",
                "Firehose_20150804.DescribeDeliveryStream",
                json!({"DeliveryStreamName":current.ref_value}),
                logical,
            )
            .await?;
        let description = &described["DeliveryStreamDescription"];
        let version = required_response_string(description, "VersionId", logical)?;
        let destination = description["Destinations"]
            .as_array()
            .and_then(|destinations| destinations.first())
            .ok_or(CfnError::Internal)?;
        let id = required_response_string(destination, "DestinationId", logical)?;
        let (member, configuration) = match update {
            DestinationUpdate::Apply(member, mut config) => {
                if matches!(replacement, Replacement::Rollback)
                    && member == "ExtendedS3DestinationUpdate"
                {
                    let actual = destination["ExtendedS3DestinationDescription"]
                        .as_object()
                        .ok_or(CfnError::Internal)?;
                    let changes = config.as_object_mut().ok_or(CfnError::Internal)?;
                    changes.retain(|field, desired| actual.get(field) != Some(desired));
                    if changes.is_empty() {
                        return Ok(current.clone());
                    }
                }
                (member, config)
            }
            DestinationUpdate::RestoreLegacyExtendedS3(expected) => {
                let Some(update) = restore_extended_s3_prefix(destination, expected, logical)?
                else {
                    return Ok(current.clone());
                };
                ("ExtendedS3DestinationUpdate", update)
            }
        };
        self.call_aws_json_11(
            "firehose",
            "Firehose_20150804.UpdateDestination",
            json!({
                "DeliveryStreamName":current.ref_value,
                "CurrentDeliveryStreamVersionId":version,
                "DestinationId":id,
                (member):configuration
            }),
            logical,
        )
        .await?;
        Ok(current.clone())
    }

    pub(super) async fn delete_firehose_stream(&self, name: &str) -> Result<(), CfnError> {
        self.delete_aws_json_11(
            "firehose",
            "Firehose_20150804.DeleteDeliveryStream",
            json!({"DeliveryStreamName":name}),
            name,
            &["ResourceNotFoundException"],
        )
        .await
    }
}

fn firehose_destination_update(
    logical: &str,
    previous: &Value,
    props: &Value,
    replacement: Replacement,
) -> Result<Option<(&'static str, Value)>, CfnError> {
    let mut old = firehose_api_properties(previous)?;
    let mut new = firehose_api_properties(props)?;
    if old == new {
        return Ok(None);
    }
    let unsupported = || {
        CfnError::ResourceFailed(format!(
            "Only Iceberg BufferingHints and Extended S3 Prefix and EncryptionConfiguration updates are supported for {logical}"
        ))
    };
    let (destination, fields, update) = match (
        new.contains_key("IcebergDestinationConfiguration"),
        new.contains_key("ExtendedS3DestinationConfiguration"),
    ) {
        (true, false) => (
            "IcebergDestinationConfiguration",
            &["BufferingHints"][..],
            "IcebergDestinationUpdate",
        ),
        (false, true) => (
            "ExtendedS3DestinationConfiguration",
            &["Prefix", "EncryptionConfiguration"][..],
            "ExtendedS3DestinationUpdate",
        ),
        _ => return Err(unsupported()),
    };
    let remove_field = |properties: &mut serde_json::Map<String, Value>, field: &str| {
        properties
            .get_mut(destination)
            .and_then(Value::as_object_mut)
            .and_then(|config| config.remove(field))
            .filter(|value| {
                field != "EncryptionConfiguration"
                    || !(value.is_null()
                        || value.as_object().is_some_and(|fields| fields.is_empty()))
            })
    };
    let mut changes = serde_json::Map::new();
    for &field in fields {
        let prior = remove_field(&mut old, field);
        let desired = remove_field(&mut new, field);
        if prior == desired {
            continue;
        }
        if field == "EncryptionConfiguration"
            && desired.is_none()
            && prior.as_ref() == Some(&json!({"NoEncryptionConfig":"NoEncryption"}))
            && !matches!(replacement, Replacement::Rollback)
        {
            continue;
        }
        let desired = match (field, desired) {
            // An omitted UpdateDestination member preserves the live value, while
            // removing a managed setting from the template restores its default.
            ("EncryptionConfiguration", None) => json!({"NoEncryptionConfig":"NoEncryption"}),
            ("Prefix", None) if matches!(replacement, Replacement::Rollback) => json!(""),
            (_, Some(value)) => value,
            (_, None) => return Err(unsupported()),
        };
        match field {
            "Prefix" if !desired.is_string() => {
                return Err(CfnError::Validation("Prefix must be a string".into()));
            }
            "EncryptionConfiguration" if !desired.is_object() => {
                return Err(CfnError::Validation(
                    "EncryptionConfiguration must be an object".into(),
                ));
            }
            _ => {}
        }
        changes.insert(field.into(), desired);
    }
    if old != new {
        return Err(unsupported());
    }
    Ok((!changes.is_empty()).then_some((update, Value::Object(changes))))
}

fn restore_extended_s3_prefix(
    destination: &Value,
    expected: &Value,
    logical: &str,
) -> Result<Option<Value>, CfnError> {
    let actual = destination
        .get("ExtendedS3DestinationDescription")
        .and_then(Value::as_object)
        .ok_or(CfnError::Internal)?;
    let expected = expected.as_object().ok_or(CfnError::Internal)?;
    for (field, value) in expected {
        if field != "Prefix" && !value.is_null() && actual.get(field) != Some(value) {
            return Err(CfnError::Validation(format!(
                "{logical}: rollback cannot verify the prior Extended S3 {field}"
            )));
        }
    }
    let prefix = expected
        .get("Prefix")
        .and_then(Value::as_str)
        .ok_or(CfnError::Internal)?;
    let actual_prefix = actual
        .get("Prefix")
        .and_then(Value::as_str)
        .ok_or(CfnError::Internal)?;
    Ok((actual_prefix != prefix).then(|| json!({"Prefix": prefix})))
}

fn firehose_api_properties(props: &Value) -> Result<serde_json::Map<String, Value>, CfnError> {
    let mut body = props.as_object().cloned().ok_or(CfnError::Internal)?;
    if let Some(destination) = body
        .get_mut("IcebergDestinationConfiguration")
        .and_then(Value::as_object_mut)
    {
        if let Some(mode) = destination.remove("s3BackupMode") {
            if destination.insert("S3BackupMode".into(), mode).is_some() {
                return Err(CfnError::Validation(
                    "IcebergDestinationConfiguration cannot specify both s3BackupMode and S3BackupMode".into(),
                ));
            }
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn firehose_extended_s3_encryption_update_sends_only_changed_fields() {
        let original = json!({"ExtendedS3DestinationConfiguration":{"Prefix":"old/"}});
        let kms = json!({"KMSEncryptionConfig":{
            "AWSKMSKeyARN":"arn:aws:kms:us-east-1:123456789012:key/example"
        }});
        let mut encrypted = original.clone();
        encrypted["ExtendedS3DestinationConfiguration"]["EncryptionConfiguration"] = kms.clone();
        let change = |before: &Value, after: &Value| {
            firehose_destination_update(
                "Stream",
                before,
                after,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .unwrap()
            .unwrap()
        };
        assert_eq!(
            change(&original, &encrypted),
            (
                "ExtendedS3DestinationUpdate",
                json!({"EncryptionConfiguration":kms})
            )
        );
        let mut moved = encrypted.clone();
        moved["ExtendedS3DestinationConfiguration"]["Prefix"] = json!("new/");
        assert_eq!(change(&encrypted, &moved).1, json!({"Prefix":"new/"}));
        assert_eq!(
            change(&original, &moved).1,
            json!({"Prefix":"new/","EncryptionConfiguration":kms})
        );
        assert_eq!(
            change(&encrypted, &original).1,
            json!({"EncryptionConfiguration":{"NoEncryptionConfig":"NoEncryption"}})
        );
        moved["ExtendedS3DestinationConfiguration"]["BucketARN"] = json!("arn:aws:s3:::other");
        assert!(firehose_destination_update(
            "Stream",
            &original,
            &moved,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .is_err());
    }

    #[test]
    fn firehose_extended_s3_encryption_defaults_clear_kms_without_rewriting_live_defaults() {
        let template = |configuration: Option<Value>| {
            let mut props = json!({"ExtendedS3DestinationConfiguration":{"Prefix":"prefix/"}});
            if let Some(configuration) = configuration {
                props["ExtendedS3DestinationConfiguration"]["EncryptionConfiguration"] =
                    configuration;
            }
            props
        };
        let encrypted = template(Some(json!({
            "KMSEncryptionConfig":{"AWSKMSKeyARN":"arn:aws:kms:us-east-1:123456789012:key/example"}
        })));
        let defaults = [
            template(None),
            template(Some(json!(null))),
            template(Some(json!({}))),
        ];
        for replacement in [
            Replacement::Update(ResourcePolicy::Delete),
            Replacement::Rollback,
        ] {
            for default in &defaults {
                let clear = firehose_destination_update("Stream", &encrypted, default, replacement)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    clear.1,
                    json!({"EncryptionConfiguration":{"NoEncryptionConfig":"NoEncryption"}})
                );
                let enable =
                    firehose_destination_update("Stream", default, &encrypted, replacement)
                        .unwrap()
                        .unwrap();
                assert_eq!(
                    enable.1["EncryptionConfiguration"],
                    encrypted["ExtendedS3DestinationConfiguration"]["EncryptionConfiguration"]
                );
                for other in &defaults {
                    assert!(
                        firehose_destination_update("Stream", default, other, replacement)
                            .unwrap()
                            .is_none()
                    );
                }
            }
        }
        let explicitly_clear = template(Some(json!({"NoEncryptionConfig":"NoEncryption"})));
        let clear = firehose_destination_update(
            "Stream",
            &defaults[0],
            &explicitly_clear,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            clear.1,
            json!({"EncryptionConfiguration":{"NoEncryptionConfig":"NoEncryption"}})
        );
        assert!(firehose_destination_update(
            "Stream",
            &explicitly_clear,
            &defaults[0],
            Replacement::Update(ResourcePolicy::Delete),
        )
        .unwrap()
        .is_none());
    }

    #[tokio::test]
    async fn firehose_extended_s3_encryption_rollback_uses_live_version_and_preserves_prefix() {
        struct Recorder(Mutex<Vec<Value>>);
        #[async_trait::async_trait]
        impl locallycloud_core::handler::NativeHandler for Recorder {
            async fn handle(
                &self,
                request: locallycloud_core::handler::ServiceRequest,
            ) -> axum::response::Response {
                let response = match request.headers["x-amz-target"].to_str().unwrap() {
                    "Firehose_20150804.DescribeDeliveryStream" => {
                        self.0.lock().unwrap().push(json!({"describe":true}));
                        json!({
                            "DeliveryStreamDescription":{
                                "VersionId":"7",
                                "Destinations":[{
                                    "DestinationId":"destinationId-000000000001",
                                    "ExtendedS3DestinationDescription":{
                                        "Prefix":"external-change/",
                                        "EncryptionConfiguration":{"KMSEncryptionConfig":{
                                            "AWSKMSKeyARN":"arn:aws:kms:us-east-1:123456789012:key/example"
                                        }}
                                    }
                                }]
                            }
                        })
                    }
                    "Firehose_20150804.UpdateDestination" => {
                        self.0
                            .lock()
                            .unwrap()
                            .push(serde_json::from_slice(&request.body).unwrap());
                        json!({})
                    }
                    operation => panic!("unexpected operation {operation}"),
                };
                http::Response::builder()
                    .status(200)
                    .body(axum::body::Body::from(response.to_string()))
                    .unwrap()
            }
        }

        let registry = Arc::new(locallycloud_core::registry::ServiceRegistry::new());
        let recorder = Arc::new(Recorder(Mutex::new(Vec::new())));
        registry.register_native(
            locallycloud_core::registry::ServiceName::new("firehose"),
            locallycloud_core::registry::ServiceMetadata::new(
                locallycloud_core::registry::AwsProtocol::Json11,
                Some("Firehose_20150804"),
            ),
            recorder.clone(),
        );
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "123456789012".into(),
        );
        let current = ResolvedResource {
            ref_value: "stream".into(),
            attributes: Default::default(),
        };
        let prior = json!({"ExtendedS3DestinationConfiguration":{
            "Prefix":"template/","EncryptionConfiguration":{}
        }});
        let mut applied = prior.clone();
        applied["ExtendedS3DestinationConfiguration"]["EncryptionConfiguration"] = json!({
            "KMSEncryptionConfig":{"AWSKMSKeyARN":"arn:aws:kms:us-east-1:123456789012:key/example"}
        });
        let restored = provisioner
            .update_firehose_stream("Stream", &current, &applied, &prior, Replacement::Rollback)
            .await
            .unwrap();
        assert_eq!(restored.ref_value, "stream");
        assert_eq!(
            *recorder.0.lock().unwrap(),
            [
                json!({"describe":true}),
                json!({
                    "DeliveryStreamName":"stream",
                    "CurrentDeliveryStreamVersionId":"7",
                    "DestinationId":"destinationId-000000000001",
                    "ExtendedS3DestinationUpdate":{
                        "EncryptionConfiguration":{"NoEncryptionConfig":"NoEncryption"}
                    }
                })
            ]
        );
        recorder.0.lock().unwrap().clear();
        for mut invalid in [prior.clone(), applied] {
            invalid["ExtendedS3DestinationConfiguration"]["BucketARN"] =
                json!("arn:aws:s3:::other");
            let rejected = provisioner
                .update_firehose_stream(
                    "Stream",
                    &current,
                    &prior,
                    &invalid,
                    Replacement::Update(ResourcePolicy::Delete),
                )
                .await;
            assert!(matches!(rejected, Err(CfnError::ResourceFailed(_))));
            provisioner
                .update_firehose_stream("Stream", &current, &invalid, &prior, Replacement::Rollback)
                .await
                .unwrap();
        }
        assert!(recorder.0.lock().unwrap().is_empty());

        let prior_explicit = json!({"ExtendedS3DestinationConfiguration":{
            "Prefix":"template/","EncryptionConfiguration":{"NoEncryptionConfig":"NoEncryption"}
        }});
        let changed_prefix = json!({"ExtendedS3DestinationConfiguration":{"Prefix":"changed/"}});
        provisioner
            .update_firehose_stream(
                "Stream",
                &current,
                &changed_prefix,
                &prior_explicit,
                Replacement::Rollback,
            )
            .await
            .unwrap();
        assert_eq!(
            recorder.0.lock().unwrap()[1]["ExtendedS3DestinationUpdate"],
            json!({"Prefix":"template/"})
        );
    }

    #[test]
    fn iceberg_backup_property_uses_aws_api_casing_and_preserves_configuration() {
        let props = json!({"DeliveryStreamName":"accounting-iceberg",
        "IcebergDestinationConfiguration":{
            "s3BackupMode":"FailedDataOnly",
            "S3Configuration":{"BufferingHints":{"SizeInMBs":64,"IntervalInSeconds":300}},
            "ProcessingConfiguration":{"Enabled":true,"Processors":[{"Type":"MetadataExtraction"}]}
        }});
        let mapped = Value::Object(firehose_api_properties(&props).unwrap());
        assert_eq!(
            mapped["IcebergDestinationConfiguration"]["S3BackupMode"],
            "FailedDataOnly"
        );
        assert!(mapped["IcebergDestinationConfiguration"]
            .get("s3BackupMode")
            .is_none());
        for field in ["S3Configuration", "ProcessingConfiguration"] {
            assert_eq!(
                mapped["IcebergDestinationConfiguration"][field],
                props["IcebergDestinationConfiguration"][field]
            );
        }
        assert!(props["IcebergDestinationConfiguration"]
            .get("s3BackupMode")
            .is_some());
        let conflicting = json!({"IcebergDestinationConfiguration":{
            "s3BackupMode":"FailedDataOnly","S3BackupMode":"AllData"}});
        assert!(firehose_api_properties(&conflicting).is_err());
    }
}
