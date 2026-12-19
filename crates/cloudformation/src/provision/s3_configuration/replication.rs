//! https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-replicationconfiguration.html
use super::{element, invalid, known, string};
use crate::error::CfnError;
use serde_json::Value;

pub(in crate::provision) const PROPERTY: &str = "ReplicationConfiguration";
pub(in crate::provision) const QUERY: &str = "replication";

pub(in crate::provision) fn configuration(
    logical: &str,
    value: &Value,
) -> Result<String, CfnError> {
    known(logical, value, &["Role", "Rules"])?;
    let rules = value
        .get("Rules")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    let mut xml = String::from("<ReplicationConfiguration>");
    xml.push_str(&element("Role", string(value, "Role")?));
    for rule in rules {
        append_rule(&mut xml, logical, rule)?;
    }
    xml.push_str("</ReplicationConfiguration>");
    locallycloud_s3::validate_replication_configuration(xml.as_bytes()).map_err(|error| {
        CfnError::Validation(format!(
            "AWS::S3::Bucket {logical} replication configuration: {error}"
        ))
    })?;
    Ok(xml)
}

fn append_rule(xml: &mut String, logical: &str, rule: &Value) -> Result<(), CfnError> {
    known(
        logical,
        rule,
        &[
            "Id",
            "Status",
            "Priority",
            "Prefix",
            "Filter",
            "Destination",
            "DeleteMarkerReplication",
        ],
    )?;
    xml.push_str("<Rule>");
    optional_string(xml, rule, "Id", "ID")?;
    xml.push_str(&element("Status", string(rule, "Status")?));
    optional_string(xml, rule, "Prefix", "Prefix")?;
    if let Some(priority) = rule.get("Priority") {
        let priority = priority.as_u64().ok_or_else(invalid)?;
        xml.push_str(&element("Priority", &priority.to_string()));
    }
    if let Some(marker) = rule.get("DeleteMarkerReplication") {
        known(logical, marker, &["Status"])?;
        xml.push_str("<DeleteMarkerReplication>");
        xml.push_str(&element("Status", string(marker, "Status")?));
        xml.push_str("</DeleteMarkerReplication>");
    }
    if let Some(filter) = rule.get("Filter") {
        append_filter(xml, logical, filter)?;
    }
    let destination = rule.get("Destination").ok_or_else(invalid)?;
    known(logical, destination, &["Bucket", "StorageClass"])?;
    xml.push_str("<Destination>");
    xml.push_str(&element("Bucket", string(destination, "Bucket")?));
    optional_string(xml, destination, "StorageClass", "StorageClass")?;
    xml.push_str("</Destination></Rule>");
    Ok(())
}

fn append_filter(xml: &mut String, logical: &str, filter: &Value) -> Result<(), CfnError> {
    known(logical, filter, &["Prefix", "TagFilter", "And"])?;
    xml.push_str("<Filter>");
    optional_string(xml, filter, "Prefix", "Prefix")?;
    if let Some(tag) = filter.get("TagFilter") {
        append_tag(xml, logical, tag)?;
    }
    if let Some(and) = filter.get("And") {
        known(logical, and, &["Prefix", "TagFilters"])?;
        xml.push_str("<And>");
        optional_string(xml, and, "Prefix", "Prefix")?;
        if let Some(tags) = and.get("TagFilters") {
            for tag in tags.as_array().ok_or_else(invalid)? {
                append_tag(xml, logical, tag)?;
            }
        }
        xml.push_str("</And>");
    }
    xml.push_str("</Filter>");
    Ok(())
}

fn append_tag(xml: &mut String, logical: &str, tag: &Value) -> Result<(), CfnError> {
    known(logical, tag, &["Key", "Value"])?;
    xml.push_str("<Tag>");
    xml.push_str(&element("Key", string(tag, "Key")?));
    xml.push_str(&element("Value", string(tag, "Value")?));
    xml.push_str("</Tag>");
    Ok(())
}

fn optional_string(xml: &mut String, props: &Value, key: &str, tag: &str) -> Result<(), CfnError> {
    if let Some(value) = props.get(key) {
        xml.push_str(&element(tag, value.as_str().ok_or_else(invalid)?));
    }
    Ok(())
}
