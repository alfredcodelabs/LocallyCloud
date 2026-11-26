//! Firehose resources are backed by the owning service's native control plane.
use super::*;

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
        self.update_firehose_stream(logical, current, &applied, previous)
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
    ) -> Result<ResolvedResource, CfnError> {
        if previous == props {
            return Ok(current.clone());
        }
        let mut old = firehose_api_properties(previous)?;
        let mut new = firehose_api_properties(props)?;
        let buffering = new
            .get_mut("IcebergDestinationConfiguration")
            .and_then(Value::as_object_mut)
            .and_then(|destination| destination.remove("BufferingHints"))
            .ok_or_else(|| {
                CfnError::ResourceFailed(format!(
                    "Only Iceberg BufferingHints updates are supported for {logical}"
                ))
            })?;
        if let Some(destination) = old
            .get_mut("IcebergDestinationConfiguration")
            .and_then(Value::as_object_mut)
        {
            destination.remove("BufferingHints");
        }
        if old != new {
            return Err(CfnError::ResourceFailed(format!(
                "Only Iceberg BufferingHints updates are supported for {logical}"
            )));
        }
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
        self.call_aws_json_11(
            "firehose",
            "Firehose_20150804.UpdateDestination",
            json!({
                "DeliveryStreamName":current.ref_value,
                "CurrentDeliveryStreamVersionId":version,
                "DestinationId":id,
                "IcebergDestinationUpdate":{"BufferingHints":buffering}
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
