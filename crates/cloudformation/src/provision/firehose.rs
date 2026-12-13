//! Firehose resources are backed by the owning service's native control plane.
use super::*;

enum DestinationUpdate<'a> {
    Apply(&'static str, Value),
    RestoreExtendedS3(&'a Value),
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
            (Replacement::Rollback, Some(expected)) => {
                DestinationUpdate::RestoreExtendedS3(expected)
            }
            _ => {
                let Some((member, config)) = firehose_destination_update(logical, previous, props)?
                else {
                    return Ok(current.clone());
                };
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
            DestinationUpdate::Apply(member, config) => (member, config),
            DestinationUpdate::RestoreExtendedS3(expected) => {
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
) -> Result<Option<(&'static str, Value)>, CfnError> {
    let mut old = firehose_api_properties(previous)?;
    let mut new = firehose_api_properties(props)?;
    if old == new {
        return Ok(None);
    }
    let unsupported = || {
        CfnError::ResourceFailed(format!(
            "Only Iceberg BufferingHints and Extended S3 Prefix updates are supported for {logical}"
        ))
    };
    let (destination, field, update) = match (
        new.contains_key("IcebergDestinationConfiguration"),
        new.contains_key("ExtendedS3DestinationConfiguration"),
    ) {
        (true, false) => (
            "IcebergDestinationConfiguration",
            "BufferingHints",
            "IcebergDestinationUpdate",
        ),
        (false, true) => (
            "ExtendedS3DestinationConfiguration",
            "Prefix",
            "ExtendedS3DestinationUpdate",
        ),
        _ => return Err(unsupported()),
    };
    let remove_field = |properties: &mut serde_json::Map<String, Value>| {
        properties
            .get_mut(destination)
            .and_then(Value::as_object_mut)
            .and_then(|config| config.remove(field))
    };
    let desired = remove_field(&mut new).ok_or_else(unsupported)?;
    remove_field(&mut old);
    if old != new {
        return Err(unsupported());
    }
    if field == "Prefix" && !desired.is_string() {
        return Err(CfnError::Validation("Prefix must be a string".into()));
    }
    Ok(Some((update, json!({ (field): desired }))))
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
