//! Translate the supported S3 control-plane configuration and preflight before creating buckets.
use super::*;
use std::borrow::Cow;
pub(super) mod replication;

fn invalid() -> CfnError {
    CfnError::Validation("Invalid or unsupported S3 bucket configuration".into())
}
fn known(logical: &str, value: &Value, fields: &[&str]) -> Result<(), CfnError> {
    if !value.is_object() {
        return Err(invalid());
    }
    ensure_known_properties(logical, "AWS::S3::Bucket.Configuration", value, fields)
}
fn string<'a>(value: &'a Value, field: &str) -> Result<&'a str, CfnError> {
    value.get(field).and_then(Value::as_str).ok_or_else(invalid)
}
fn element(name: &str, value: &str) -> String {
    format!("<{name}>{}</{name}>", xml_escape(value))
}
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html
const MAX_RETENTION_DAYS: u64 = 36_500;
const MAX_RETENTION_YEARS: u64 = 100;
pub(super) const OBJECT_LOCK_QUERY: &str = "object-lock";
pub(super) const OBJECT_LOCK_CONFIGURATION: &str = "ObjectLockConfiguration";
pub(super) const OBJECT_LOCK_ENABLED: &str = "ObjectLockEnabled";
pub(super) const PUT_OBJECT_LOCK: &str = "PutObjectLockConfiguration";
pub(super) const NO_DEFAULT_RETENTION: &str =
    "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>";

pub(super) fn object_lock_requested(props: &Value) -> bool {
    props.get(OBJECT_LOCK_ENABLED).and_then(Value::as_bool) == Some(true)
}

pub(super) fn object_lock(logical: &str, value: &Value) -> Result<String, CfnError> {
    let invalid = || {
        CfnError::Validation(format!(
        "AWS::S3::Bucket {logical} ObjectLockConfiguration requires Enabled and a default retention Mode with either Days or Years"
    ))
    };
    known(logical, value, &[OBJECT_LOCK_ENABLED, "Rule"])?;
    if value
        .get(OBJECT_LOCK_ENABLED)
        .is_some_and(|enabled| enabled.as_str() != Some("Enabled"))
    {
        return Err(invalid());
    }
    let Some(rule) = value.get("Rule") else {
        return Ok(NO_DEFAULT_RETENTION.into());
    };
    known(logical, rule, &["DefaultRetention"])?;
    let retention = rule.get("DefaultRetention").ok_or_else(invalid)?;
    known(logical, retention, &["Mode", "Days", "Years"])?;
    let mode = retention
        .get("Mode")
        .and_then(Value::as_str)
        .filter(|mode| matches!(*mode, "GOVERNANCE" | "COMPLIANCE"))
        .ok_or_else(invalid)?;
    let (unit, duration, limit) = match (retention.get("Days"), retention.get("Years")) {
        (Some(days), None) => ("Days", days, MAX_RETENTION_DAYS),
        (None, Some(years)) => ("Years", years, MAX_RETENTION_YEARS),
        _ => return Err(invalid()),
    };
    let duration = duration
        .as_u64()
        .filter(|value| (1..=limit).contains(value))
        .ok_or_else(|| {
            CfnError::Validation(format!(
            "AWS::S3::Bucket {logical} ObjectLockConfiguration {unit} must be between 1 and {limit}"
        ))
        })?;
    Ok(format!(
        "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>{}{}</DefaultRetention></Rule></ObjectLockConfiguration>",
        element("Mode", mode), element(unit, &duration.to_string())
    ))
}

pub(super) fn default_storage_class(logical: &str, value: &Value) -> Result<String, CfnError> {
    let class = value
        .as_str()
        .filter(|class| matches!(*class, "STANDARD" | "INTELLIGENT_TIERING"))
        .ok_or_else(|| {
            CfnError::Validation(format!(
            "AWS::S3::Bucket {logical} DefaultStorageClass must be STANDARD or INTELLIGENT_TIERING"
        ))
        })?;
    Ok(format!(
        "<DefaultStorageClassConfiguration>{}</DefaultStorageClassConfiguration>",
        element("DefaultStorageClass", class)
    ))
}
pub(super) fn notification(logical: &str, value: &Value) -> Result<String, CfnError> {
    known(
        logical,
        value,
        &[
            "EventBridgeConfiguration",
            "QueueConfigurations",
            "TopicConfigurations",
            "LambdaConfigurations",
        ],
    )?;
    let mut xml = String::from("<NotificationConfiguration>");
    if let Some(bridge) = value.get("EventBridgeConfiguration") {
        known(logical, bridge, &["EventBridgeEnabled"])?;
        match bridge.get("EventBridgeEnabled").and_then(Value::as_bool) {
            Some(true) => xml.push_str("<EventBridgeConfiguration/>"),
            Some(false) => {}
            None => return Err(invalid()),
        }
    }
    for (property, tag, target, target_tag) in [
        (
            "QueueConfigurations",
            "QueueConfiguration",
            "Queue",
            "Queue",
        ),
        (
            "TopicConfigurations",
            "TopicConfiguration",
            "Topic",
            "Topic",
        ),
        (
            "LambdaConfigurations",
            "CloudFunctionConfiguration",
            "Function",
            "CloudFunction",
        ),
    ] {
        let Some(entries) = value.get(property) else {
            continue;
        };
        for entry in entries.as_array().ok_or_else(invalid)? {
            known(logical, entry, &["Event", target, "Filter"])?;
            xml.push_str(&format!("<{tag}>"));
            xml.push_str(&element(target_tag, string(entry, target)?));
            xml.push_str(&element("Event", string(entry, "Event")?));
            if let Some(filter) = entry.get("Filter") {
                known(logical, filter, &["S3Key"])?;
                let key = filter.get("S3Key").ok_or_else(invalid)?;
                known(logical, key, &["Rules"])?;
                let rules = key
                    .get("Rules")
                    .and_then(Value::as_array)
                    .ok_or_else(invalid)?;
                xml.push_str("<Filter><S3Key>");
                for rule in rules {
                    known(logical, rule, &["Name", "Value"])?;
                    xml.push_str("<FilterRule>");
                    xml.push_str(&element("Name", string(rule, "Name")?));
                    xml.push_str(&element("Value", string(rule, "Value")?));
                    xml.push_str("</FilterRule>");
                }
                xml.push_str("</S3Key></Filter>");
            }
            xml.push_str(&format!("</{tag}>"));
        }
    }
    xml.push_str("</NotificationConfiguration>");
    locallycloud_s3::notifications::parse_configuration(xml.as_bytes()).map_err(|error| {
        CfnError::Validation(format!(
            "S3 notification configuration for {logical}: {error}"
        ))
    })?;
    Ok(xml)
}
fn optional(
    xml: &mut String,
    value: &Value,
    source: &str,
    target: &str,
    number: bool,
) -> Result<(), CfnError> {
    if let Some(value) = value.get(source) {
        let value = if number {
            value
                .as_u64()
                .map(|value| value.to_string())
                .ok_or_else(invalid)?
        } else {
            value.as_str().map(str::to_owned).ok_or_else(invalid)?
        };
        xml.push_str(&element(target, &value));
    }
    Ok(())
}
pub(super) fn ownership(logical: &str, value: &Value) -> Result<String, CfnError> {
    known(logical, value, &["Rules"])?;
    let rules = value
        .get("Rules")
        .and_then(Value::as_array)
        .filter(|v| v.len() == 1)
        .ok_or_else(invalid)?;
    let rule = rules.first().ok_or_else(invalid)?;
    known(logical, rule, &["ObjectOwnership"])?;
    if string(rule, "ObjectOwnership")? != "BucketOwnerEnforced" {
        return Err(CfnError::Validation(
            "Only BucketOwnerEnforced S3 ownership is supported".into(),
        ));
    }
    Ok("<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>".into())
}
pub(super) fn logging(logical: &str, value: &Value) -> Result<String, CfnError> {
    known(logical, value, &["DestinationBucketName", "LogFilePrefix"])?;
    let target = string(value, "DestinationBucketName")?;
    if target.is_empty() || target.len() > 63 {
        return Err(invalid());
    }
    let prefix = match value.get("LogFilePrefix") {
        Some(Value::String(prefix)) if prefix.len() <= 1024 => prefix.as_str(),
        None => "",
        _ => return Err(invalid()),
    };
    Ok(format!(
        "<BucketLoggingStatus><LoggingEnabled>{}{}</LoggingEnabled></BucketLoggingStatus>",
        element("TargetBucket", target),
        element("TargetPrefix", prefix)
    ))
}
// https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-rule.html
const MAX_LIFECYCLE_SIZE_DIGITS: usize = 20;

pub(super) fn lifecycle(logical: &str, value: &Value) -> Result<String, CfnError> {
    known(logical, value, &["Rules"])?;
    let rules = value
        .get("Rules")
        .and_then(Value::as_array)
        .filter(|v| !v.is_empty() && v.len() <= 1000)
        .ok_or_else(invalid)?;
    let mut xml = String::from("<LifecycleConfiguration>");
    for rule in rules {
        known(
            logical,
            rule,
            &[
                "Id",
                "Status",
                "Prefix",
                "TagFilters",
                "ObjectSizeGreaterThan",
                "ObjectSizeLessThan",
                "ExpirationInDays",
                "ExpirationDate",
                "ExpiredObjectDeleteMarker",
                "Transitions",
                "Transition",
                "NoncurrentVersionExpiration",
                "NoncurrentVersionExpirationInDays",
                "NoncurrentVersionTransitions",
                "NoncurrentVersionTransition",
                "AbortIncompleteMultipartUpload",
            ],
        )?;
        xml.push_str("<Rule>");
        optional(&mut xml, rule, "Id", "ID", false)?;
        xml.push_str(&element("Status", string(rule, "Status")?));
        let mut filters = String::new();
        optional(&mut filters, rule, "Prefix", "Prefix", false)?;
        let mut count = usize::from(rule.get("Prefix").is_some());
        for field in ["ObjectSizeGreaterThan", "ObjectSizeLessThan"] {
            if let Some(size) = rule.get(field) {
                let digits = match size {
                    Value::String(digits) => Some(Cow::Borrowed(digits.as_str())),
                    Value::Number(number) => number.as_u64().map(|n| Cow::Owned(n.to_string())),
                    _ => None,
                };
                let digits = digits
                    .filter(|digits| {
                        !digits.is_empty()
                            && digits.len() <= MAX_LIFECYCLE_SIZE_DIGITS
                            && digits.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    .ok_or_else(|| {
                        CfnError::Validation(format!(
                            "AWS::S3::Bucket {logical} LifecycleConfiguration.Rules.{field} must be a nonnegative integer or a string of up to {MAX_LIFECYCLE_SIZE_DIGITS} decimal digits"
                        ))
                    })?;
                filters.push_str(&element(field, &digits));
                count += 1;
            }
        }
        if let Some(tags) = rule.get("TagFilters") {
            let tags = tags
                .as_array()
                .filter(|tags| !tags.is_empty() && tags.len() <= 10)
                .ok_or_else(invalid)?;
            for tag in tags {
                known(logical, tag, &["Key", "Value"])?;
                filters.push_str(&format!(
                    "<Tag>{}{}</Tag>",
                    element("Key", string(tag, "Key")?),
                    element("Value", string(tag, "Value")?)
                ));
            }
            count += tags.len();
        }
        xml.push_str("<Filter>");
        if count > 1 {
            xml.push_str("<And>");
        }
        xml.push_str(&filters);
        if count > 1 {
            xml.push_str("</And>");
        }
        xml.push_str("</Filter>");
        let expiration = [
            "ExpirationInDays",
            "ExpirationDate",
            "ExpiredObjectDeleteMarker",
        ]
        .iter()
        .filter(|field| rule.get(**field).is_some())
        .count();
        if expiration > 1 {
            return Err(invalid());
        }
        if expiration == 1 {
            xml.push_str("<Expiration>");
            optional(&mut xml, rule, "ExpirationInDays", "Days", true)?;
            optional(&mut xml, rule, "ExpirationDate", "Date", false)?;
            if let Some(value) = rule.get("ExpiredObjectDeleteMarker") {
                xml.push_str(&element(
                    "ExpiredObjectDeleteMarker",
                    &value.as_bool().ok_or_else(invalid)?.to_string(),
                ));
            }
            xml.push_str("</Expiration>");
        }
        let legacy_expiration = "NoncurrentVersionExpirationInDays";
        let noncurrent_expiration = rule.get("NoncurrentVersionExpiration");
        if rule.get(legacy_expiration).is_some() && noncurrent_expiration.is_some() {
            return Err(invalid());
        }
        if let Some(expiration) = noncurrent_expiration {
            known(
                logical,
                expiration,
                &["NoncurrentDays", "NewerNoncurrentVersions"],
            )?;
            if expiration.get("NoncurrentDays").is_none() {
                return Err(invalid());
            }
            xml.push_str("<NoncurrentVersionExpiration>");
            optional(
                &mut xml,
                expiration,
                "NoncurrentDays",
                "NoncurrentDays",
                true,
            )?;
            optional(
                &mut xml,
                expiration,
                "NewerNoncurrentVersions",
                "NewerNoncurrentVersions",
                true,
            )?;
            xml.push_str("</NoncurrentVersionExpiration>");
        } else if rule.get(legacy_expiration).is_some() {
            xml.push_str("<NoncurrentVersionExpiration>");
            optional(&mut xml, rule, legacy_expiration, "NoncurrentDays", true)?;
            xml.push_str("</NoncurrentVersionExpiration>");
        }
        for (field, tag, noncurrent) in [
            ("Transitions", "Transition", false),
            (
                "NoncurrentVersionTransitions",
                "NoncurrentVersionTransition",
                true,
            ),
        ] {
            let transitions = match (rule.get(tag), rule.get(field)) {
                (None, None) => continue,
                (Some(single), None) => std::slice::from_ref(single),
                (None, Some(many)) => many
                    .as_array()
                    .filter(|values| !values.is_empty() && values.len() <= 10)
                    .ok_or_else(invalid)?
                    .as_slice(),
                (Some(_), Some(_)) => return Err(invalid()),
            };
            for transition in transitions {
                known(
                    logical,
                    transition,
                    if noncurrent {
                        &[
                            "StorageClass",
                            "TransitionInDays",
                            "NewerNoncurrentVersions",
                        ]
                    } else {
                        &["StorageClass", "TransitionInDays", "TransitionDate"]
                    },
                )?;
                xml.push_str(&format!("<{tag}>"));
                xml.push_str(&element(
                    "StorageClass",
                    string(transition, "StorageClass")?,
                ));
                optional(
                    &mut xml,
                    transition,
                    "TransitionInDays",
                    if noncurrent { "NoncurrentDays" } else { "Days" },
                    true,
                )?;
                if noncurrent {
                    optional(
                        &mut xml,
                        transition,
                        "NewerNoncurrentVersions",
                        "NewerNoncurrentVersions",
                        true,
                    )?;
                } else {
                    optional(&mut xml, transition, "TransitionDate", "Date", false)?;
                }
                xml.push_str(&format!("</{tag}>"));
            }
        }
        if let Some(abort) = rule.get("AbortIncompleteMultipartUpload") {
            known(logical, abort, &["DaysAfterInitiation"])?;
            xml.push_str("<AbortIncompleteMultipartUpload>");
            optional(
                &mut xml,
                abort,
                "DaysAfterInitiation",
                "DaysAfterInitiation",
                true,
            )?;
            xml.push_str("</AbortIncompleteMultipartUpload>");
        }
        xml.push_str("</Rule>");
    }
    xml.push_str("</LifecycleConfiguration>");
    locallycloud_s3::ops::validate_lifecycle_configuration(xml.as_bytes()).map_err(|error| {
        CfnError::Validation(format!("S3 lifecycle configuration for {logical}: {error}"))
    })?;
    Ok(xml)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    #[test]
    fn unsupported_and_malformed_properties_are_rejected_during_preflight() {
        for value in [
            json!(null),
            json!(true),
            json!("GLACIER"),
            json!({"DefaultStorageClass":"STANDARD"}),
        ] {
            assert!(default_storage_class("Bucket", &value).is_err());
        }
        for properties in [
            json!({"Rules":[]}),
            json!({"Rules":[{"Status":"Enabled","Unknown":1}]}),
            json!({"Rules":[{"Status":"Enabled","ExpirationInDays":-1}]}),
            json!({"Rules":[{"Status":"Enabled","ExpirationInDays":1,"ExpiredObjectDeleteMarker":true}]}),
            json!({"Rules":[{"Status":"Enabled","Transitions":[{"StorageClass":"UNKNOWN","TransitionInDays":1}]}]}),
            json!({"Rules":[{"Status":"Enabled","ExpirationInDays":3,"ObjectSizeGreaterThan":"100","ObjectSizeLessThan":"100"}]}),
            json!({"Rules":[{"Status":"Enabled","NoncurrentVersionExpiration":{"NoncurrentDays":3},"NoncurrentVersionExpirationInDays":3}]}),
            json!({"Rules":[{"Status":"Enabled","Transition":{"StorageClass":"GLACIER","TransitionInDays":1},"Transitions":[{"StorageClass":"GLACIER","TransitionInDays":1}]}]}),
        ] {
            assert!(lifecycle("Bucket", &properties).is_err(), "{properties}");
        }
        for field in ["ObjectSizeGreaterThan", "ObjectSizeLessThan"] {
            let mut properties = json!({"Rules":[{"Status":"Enabled","ExpirationInDays":3}]});
            for value in [json!(131072), json!("131072")] {
                properties["Rules"][0][field] = value;
                assert!(lifecycle("Bucket", &properties)
                    .unwrap()
                    .contains(&format!("<{field}>131072</{field}>")));
            }
            for value in [
                json!(-1),
                json!(1.5),
                json!(true),
                json!(""),
                json!("+1"),
                json!("1".repeat(MAX_LIFECYCLE_SIZE_DIGITS + 1)),
            ] {
                properties["Rules"][0][field] = value;
                assert!(matches!(
                    lifecycle("Bucket", &properties),
                    Err(CfnError::Validation(message)) if message.contains(field)
                ));
            }
        }
        assert!(ownership(
            "Bucket",
            &json!({"Rules":[{"ObjectOwnership":"ObjectWriter"}]})
        )
        .is_err());
        assert!(logging(
            "Bucket",
            &json!({"DestinationBucketName":"target","LogFilePrefix":false})
        )
        .is_err());
        let xml = lifecycle("Bucket",&json!({"Rules":[{"Id":"tagged","Status":"Enabled","Prefix":"parquet/","TagFilters":[{"Key":"archive","Value":"true"}],"Transitions":[{"StorageClass":"GLACIER_IR","TransitionInDays":0}]}]})).unwrap();
        assert!(xml.contains("<And><Prefix>parquet/</Prefix><Tag>"));
    }

    #[test]
    fn notification_targets_and_filters_use_native_validation() {
        let xml = notification("Bucket", &json!({
            "EventBridgeConfiguration":{"EventBridgeEnabled":true},
            "QueueConfigurations":[{"Event":"s3:MultipartUpload:PartUploaded", "Queue":"arn:aws:sqs:us-east-1:000000000000:parts", "Filter":{"S3Key":{"Rules":[{"Name":"prefix", "Value":"incoming/&"}]}}}],
            "LambdaConfigurations":[{"Event":"s3:ObjectCreated:Put", "Function":"arn:aws:lambda:us-east-1:000000000000:function:processor"}],
            "TopicConfigurations":[{"Event":"s3:ObjectCreated:Copy", "Topic":"arn:aws:sns:us-east-1:000000000000:copies"}]
        })).unwrap();
        let parsed = locallycloud_s3::notifications::parse_configuration(xml.as_bytes()).unwrap();
        assert!(parsed.event_bridge);
        assert_eq!(parsed.queues.len(), 1);
        assert_eq!(parsed.lambdas.len(), 1);
        assert_eq!(parsed.topics.len(), 1);
        assert!(xml.contains("incoming/&amp;"));
        for value in [
            json!({"QueueConfigurations":[{"Event":"s3:Unknown", "Queue":"arn:aws:sqs:us-east-1:000000000000:parts"}]}),
            json!({"QueueConfigurations":[{"Event":"s3:ObjectCreated:Put", "Queue":"bad-arn"}]}),
            json!({"EventBridgeConfiguration":{"EventBridgeEnabled":"true"}}),
            json!({"LambdaConfigurations":[{"Event":"s3:ObjectCreated:Put", "Function":"arn:aws:lambda:us-east-1:000000000000:function:processor", "Filter":{"S3Key":{"Rules":[{"Name":"unknown", "Value":"x"}]}}}]}),
        ] {
            assert!(notification("Bucket", &value).is_err(), "{value}");
        }
    }
    #[tokio::test]
    async fn native_configs_are_updated_removed_and_rolled_back_from_actual_backend_snapshot() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_s3::register(&registry);
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-2".into(),
            "000000000000".into(),
        );
        provisioner
            .s3_bucket(
                "Logs",
                "review",
                &json!({"BucketName":"review-access-logs"}),
            )
            .await
            .unwrap();
        let properties = json!({
            "BucketName": "review-source",
            "LifecycleConfiguration": {"Rules": [{
                "Id": "archive",
                "Status": "Enabled",
                "Prefix": "parquet/",
                "ObjectSizeGreaterThan": 131072,
                "ObjectSizeLessThan": "1048576",
                "ExpirationInDays": 365,
                "Transition": {"StorageClass": "GLACIER", "TransitionInDays": 60},
                "NoncurrentVersionExpirationInDays": 365,
                "NoncurrentVersionTransition": {"StorageClass": "GLACIER_IR", "TransitionInDays": 30}
            }]},
            "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
            "LoggingConfiguration": {"DestinationBucketName": "review-access-logs", "LogFilePrefix": "access/"}
        });
        let resource = provisioner
            .s3_bucket("Source", "review", &properties)
            .await
            .unwrap();
        let get = |query: &str| format!("/review-source?{query}");
        for query in ["lifecycle", "ownershipControls", "logging"] {
            assert_eq!(
                provisioner
                    .call("s3", Method::GET, &get(query), path_host(), Bytes::new())
                    .await
                    .unwrap()
                    .0,
                200
            );
        }
        let (_, lifecycle_xml) = provisioner
            .call(
                "s3",
                Method::GET,
                &get("lifecycle"),
                path_host(),
                Bytes::new(),
            )
            .await
            .unwrap();
        let lifecycle_xml = std::str::from_utf8(&lifecycle_xml).unwrap();
        assert!(lifecycle_xml.contains("<And><Prefix>parquet/</Prefix><ObjectSizeGreaterThan>131072</ObjectSizeGreaterThan><ObjectSizeLessThan>1048576</ObjectSizeLessThan></And>"));
        assert!(lifecycle_xml.contains("<NoncurrentVersionExpiration><NoncurrentDays>365</NoncurrentDays></NoncurrentVersionExpiration>"));
        assert!(lifecycle_xml.contains(
            "<Transition><StorageClass>GLACIER</StorageClass><Days>60</Days></Transition>"
        ));
        assert!(lifecycle_xml.contains("<NoncurrentVersionTransition><StorageClass>GLACIER_IR</StorageClass><NoncurrentDays>30</NoncurrentDays></NoncurrentVersionTransition>"));
        let out_of_band = lifecycle(
            "Source",
            &json!({"Rules":[{"Id":"manual","Status":"Enabled","ExpirationInDays":7}]}),
        )
        .unwrap();
        provisioner
            .put_s3_bucket_configuration(
                "Source",
                "review-source",
                "lifecycle",
                "PutBucketLifecycleConfiguration",
                out_of_band,
            )
            .await
            .unwrap();
        let mut changed = properties.clone();
        changed["LifecycleConfiguration"]["Rules"][0]["ExpirationInDays"] = json!(366);
        changed["LoggingConfiguration"]["DestinationBucketName"] = json!("missing-access-logs");
        assert!(provisioner
            .update_s3_bucket(
                "Source",
                &resource,
                &properties,
                &changed,
                Replacement::Update(ResourcePolicy::Delete)
            )
            .await
            .is_err());
        let restored = provisioner
            .call(
                "s3",
                Method::GET,
                &get("lifecycle"),
                path_host(),
                Bytes::new(),
            )
            .await
            .unwrap();
        let restored = String::from_utf8(restored.1.to_vec()).unwrap();
        assert!(restored.contains("<ID>manual</ID>"));
        assert!(restored.contains("<Days>7</Days>"));
        let removed = json!({"BucketName":"review-source"});
        provisioner
            .update_s3_bucket(
                "Source",
                &resource,
                &properties,
                &removed,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        for query in ["lifecycle", "ownershipControls"] {
            assert_eq!(
                provisioner
                    .call("s3", Method::GET, &get(query), path_host(), Bytes::new())
                    .await
                    .unwrap()
                    .0,
                404
            );
        }
        let logging = provisioner
            .call(
                "s3",
                Method::GET,
                &get("logging"),
                path_host(),
                Bytes::new(),
            )
            .await
            .unwrap();
        assert_eq!(logging.0, 200);
        assert!(!String::from_utf8(logging.1.to_vec())
            .unwrap()
            .contains("LoggingEnabled"));
        provisioner.delete_bucket("review-source").await.unwrap();
        provisioner
            .delete_bucket("review-access-logs")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn object_lock_configuration_is_applied_updated_and_removed_without_disabling_lock() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_s3::register(&registry);
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-2".into(),
            "000000000000".into(),
        );
        let original = json!({
            "BucketName": "cfn-object-lock",
            "ObjectLockEnabled": true,
            "VersioningConfiguration": {"Status": "Enabled"},
            "ObjectLockConfiguration": {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 5}}
            },
        });
        let mut invalid = original.clone();
        invalid["ObjectLockConfiguration"]["Rule"]["DefaultRetention"]["Years"] = json!(1);
        assert!(provisioner
            .s3_bucket("Bucket", "test", &invalid)
            .await
            .is_err());
        assert_eq!(
            provisioner
                .call(
                    "s3",
                    Method::HEAD,
                    "/cfn-object-lock",
                    path_host(),
                    Bytes::new()
                )
                .await
                .unwrap()
                .0,
            404
        );

        let resource = provisioner
            .s3_bucket("Bucket", "test", &original)
            .await
            .unwrap();
        let get = || {
            provisioner.call(
                "s3",
                Method::GET,
                "/cfn-object-lock?object-lock",
                path_host(),
                Bytes::new(),
            )
        };
        let (status, xml) = get().await.unwrap();
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&xml).contains("<Mode>GOVERNANCE</Mode><Days>5</Days>"));

        // Out-of-band changes to the live retention rule must survive a failed update.
        let drift = json!({"Rule": {"DefaultRetention": {"Mode":"GOVERNANCE", "Days": 7}}});
        provisioner
            .put_s3_bucket_configuration(
                "Bucket",
                &resource.ref_value,
                OBJECT_LOCK_QUERY,
                PUT_OBJECT_LOCK,
                object_lock("Bucket", &drift).unwrap(),
            )
            .await
            .unwrap();
        let mut next = original.clone();
        next[OBJECT_LOCK_CONFIGURATION] =
            json!({"Rule": {"DefaultRetention": {"Mode":"COMPLIANCE", "Years": 1}}});
        let mut rejected = next.clone();
        rejected["LoggingConfiguration"] =
            json!({"DestinationBucketName": "nonexistent-lock-logs"});
        assert!(provisioner
            .update_s3_bucket(
                "Bucket",
                &resource,
                &original,
                &rejected,
                Replacement::Update(ResourcePolicy::Delete)
            )
            .await
            .is_err());
        let (_, restored) = get().await.unwrap();
        assert!(
            String::from_utf8_lossy(&restored).contains("<Mode>GOVERNANCE</Mode><Days>7</Days>")
        );

        provisioner
            .update_s3_bucket(
                "Bucket",
                &resource,
                &original,
                &next,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        let (_, updated) = get().await.unwrap();
        assert!(
            String::from_utf8_lossy(&updated).contains("<Mode>COMPLIANCE</Mode><Years>1</Years>")
        );

        let disabled = json!({"BucketName":"cfn-object-lock", "ObjectLockEnabled":false});
        let disable_error = provisioner
            .update_s3_bucket(
                "Bucket",
                &resource,
                &next,
                &disabled,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap_err();
        assert!(disable_error
            .to_string()
            .contains("Object Lock cannot be disabled"));
        let (_, unchanged) = get().await.unwrap();
        assert_eq!(unchanged, updated);

        let removed = json!({"BucketName":"cfn-object-lock", "ObjectLockEnabled":true});
        provisioner
            .update_s3_bucket(
                "Bucket",
                &resource,
                &next,
                &removed,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        let (status, xml) = get().await.unwrap();
        assert_eq!(status, 200);
        let xml = String::from_utf8_lossy(&xml);
        assert!(xml.contains("<ObjectLockEnabled>Enabled</ObjectLockEnabled>"));
        assert!(!xml.contains("<Rule>"));
        let (_, versioning) = provisioner
            .call(
                "s3",
                Method::GET,
                "/cfn-object-lock?versioning",
                path_host(),
                Bytes::new(),
            )
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&versioning).contains("<Status>Enabled</Status>"));

        let unlocked = json!({"BucketName":"cfn-unlocked-bucket"});
        let resource = provisioner
            .s3_bucket("Bucket", "test", &unlocked)
            .await
            .unwrap();
        let enable = json!({"BucketName":"cfn-unlocked-bucket", "ObjectLockEnabled":true});
        let enable_error = provisioner
            .update_s3_bucket(
                "Bucket",
                &resource,
                &unlocked,
                &enable,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap_err();
        assert!(matches!(enable_error, CfnError::Unsupported(_)));
        assert_eq!(
            provisioner
                .call(
                    "s3",
                    Method::GET,
                    "/cfn-unlocked-bucket?object-lock",
                    path_host(),
                    Bytes::new()
                )
                .await
                .unwrap()
                .0,
            404
        );
    }

    #[tokio::test]
    async fn default_storage_class_is_reset_and_actual_snapshot_is_restored_on_failure() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_s3::register(&registry);
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-2".into(),
            "000000000000".into(),
        );
        let original =
            json!({"BucketName":"class-defaults", "DefaultStorageClass":"INTELLIGENT_TIERING"});
        let resource = provisioner
            .s3_bucket("Bucket", "test", &original)
            .await
            .unwrap();
        let get = || {
            provisioner.call(
                "s3",
                Method::GET,
                "/class-defaults?default-storage-class",
                path_host(),
                Bytes::new(),
            )
        };
        let (_, xml) = get().await.unwrap();
        assert!(String::from_utf8_lossy(&xml).contains("INTELLIGENT_TIERING"));

        let failed = json!({"BucketName":"class-defaults", "DefaultStorageClass":"STANDARD", "LoggingConfiguration":{"DestinationBucketName":"missing-log-bucket"}});
        assert!(provisioner
            .update_s3_bucket(
                "Bucket",
                &resource,
                &original,
                &failed,
                Replacement::Update(ResourcePolicy::Delete)
            )
            .await
            .is_err());
        let (_, xml) = get().await.unwrap();
        assert!(String::from_utf8_lossy(&xml).contains("INTELLIGENT_TIERING"));

        // Backend drift must survive rollback rather than being overwritten with the old template.
        provisioner
            .put_s3_bucket_configuration(
                "Bucket",
                "class-defaults",
                "default-storage-class",
                "PutBucketDefaultStorageClass",
                default_storage_class("Bucket", &json!("STANDARD")).unwrap(),
            )
            .await
            .unwrap();
        let failed = json!({"BucketName":"class-defaults", "DefaultStorageClass":"STANDARD", "LoggingConfiguration":{"DestinationBucketName":"missing-log-bucket"}});
        assert!(provisioner
            .update_s3_bucket(
                "Bucket",
                &resource,
                &original,
                &failed,
                Replacement::Update(ResourcePolicy::Delete)
            )
            .await
            .is_err());
        let (_, xml) = get().await.unwrap();
        assert!(String::from_utf8_lossy(&xml)
            .contains("<DefaultStorageClass>STANDARD</DefaultStorageClass>"));

        let standard = json!({"BucketName":"class-defaults"});
        provisioner
            .update_s3_bucket(
                "Bucket",
                &resource,
                &original,
                &standard,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        let (_, xml) = get().await.unwrap();
        assert!(String::from_utf8_lossy(&xml)
            .contains("<DefaultStorageClass>STANDARD</DefaultStorageClass>"));
        let invalid = json!({"BucketName":"invalid-class-bucket", "DefaultStorageClass":"GLACIER"});
        assert!(provisioner
            .s3_bucket("Invalid", "test", &invalid)
            .await
            .is_err());
        assert_eq!(
            provisioner
                .call(
                    "s3",
                    Method::HEAD,
                    "/invalid-class-bucket",
                    path_host(),
                    Bytes::new()
                )
                .await
                .unwrap()
                .0,
            404
        );
    }
}
