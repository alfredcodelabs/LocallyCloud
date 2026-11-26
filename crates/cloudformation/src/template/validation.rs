//! Template shape and quotas are checked before transformation or resource effects.
use super::*;

const MAX_RESOURCES: usize = 500;
const MAX_OUTPUTS: usize = 200;
const MAX_MAPPINGS: usize = 200;
const MAX_MAPPING_ATTRIBUTES: usize = 200;
const MAX_NAME_CHARACTERS: usize = 255;
const MAX_DESCRIPTION_BYTES: usize = 1024;
pub(super) const MAX_DOCUMENT_DEPTH: usize = 128;

pub(super) fn validate_shape(raw: &Value) -> Result<(), CfnError> {
    for (field, maximum) in [
        ("Resources", MAX_RESOURCES),
        ("Outputs", MAX_OUTPUTS),
        ("Mappings", MAX_MAPPINGS),
    ] {
        if let Some(value) = raw.get(field) {
            let entries = value
                .as_object()
                .ok_or_else(|| CfnError::Validation(format!("{field} must be an object")))?;
            if entries.len() > maximum {
                return Err(CfnError::Validation(format!(
                    "Template exceeds {maximum} {field}"
                )));
            }
            for name in entries.keys() {
                validate_logical_name(name)?;
            }
        }
    }
    if raw.get("Description").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|text| text.len() > MAX_DESCRIPTION_BYTES)
    }) {
        return Err(CfnError::Validation(format!(
            "Template Description must be a string of at most {MAX_DESCRIPTION_BYTES} bytes"
        )));
    }
    if let Some(mappings) = raw.get("Mappings").and_then(Value::as_object) {
        for mapping in mappings.values() {
            let attributes = mapping
                .as_object()
                .ok_or_else(|| CfnError::Validation("Each mapping must be an object".into()))?;
            if attributes.len() > MAX_MAPPING_ATTRIBUTES {
                return Err(CfnError::Validation(format!(
                    "Mapping exceeds {MAX_MAPPING_ATTRIBUTES} attributes"
                )));
            }
            for (name, value) in attributes {
                validate_name(name)?;
                let fields = value.as_object().ok_or_else(|| {
                    CfnError::Validation("Mapping entries must be objects".into())
                })?;
                for name in fields.keys() {
                    validate_name(name)?;
                }
            }
        }
    }
    let mut pending = vec![(raw, 0)];
    while let Some((value, depth)) = pending.pop() {
        if depth > MAX_DOCUMENT_DEPTH {
            return Err(CfnError::Validation("Template nesting is too deep".into()));
        }
        match value {
            Value::Object(map) => {
                if map.len() == 1 {
                    if let Some(name) = map.keys().next().filter(|name| name.starts_with("Fn::")) {
                        if !matches!(
                            name.as_str(),
                            "Fn::GetAtt"
                                | "Fn::Sub"
                                | "Fn::Join"
                                | "Fn::Select"
                                | "Fn::Split"
                                | "Fn::If"
                                | "Fn::FindInMap"
                                | "Fn::ImportValue"
                                | "Fn::Equals"
                                | "Fn::Not"
                                | "Fn::And"
                                | "Fn::Or"
                        ) {
                            return Err(unsupported_intrinsic(name));
                        }
                    }
                }
                pending.extend(map.values().map(|value| (value, depth + 1)));
            }
            Value::Array(values) => pending.extend(values.iter().map(|value| (value, depth + 1))),
            _ => {}
        }
    }
    Ok(())
}
pub(super) fn validate_name(name: &str) -> Result<(), CfnError> {
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARACTERS {
        return Err(CfnError::Validation(format!(
            "Template names must contain 1 to {MAX_NAME_CHARACTERS} characters"
        )));
    }
    Ok(())
}

pub(super) fn validate_logical_name(name: &str) -> Result<(), CfnError> {
    validate_name(name)?;
    if !name.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(CfnError::Validation(
            "Logical names must contain only ASCII letters and digits".into(),
        ));
    }
    Ok(())
}

// Recognized AWS functions without an evaluator remain an explicit feature boundary.
pub(super) fn unsupported_intrinsic(name: &str) -> CfnError {
    match name {
        "Fn::GetAtt"
        | "Fn::Sub"
        | "Fn::Join"
        | "Fn::Select"
        | "Fn::Split"
        | "Fn::If"
        | "Fn::FindInMap"
        | "Fn::ImportValue"
        | "Fn::Equals"
        | "Fn::Not"
        | "Fn::And"
        | "Fn::Or"
        | "Fn::GetStackOutput"
        | "Fn::AccountIdFromAlias"
        | "Fn::GetConstantAZs"
        | "Fn::Base64"
        | "Fn::GetAZs"
        | "Fn::Cidr"
        | "Fn::Contains"
        | "Fn::EachMemberEquals"
        | "Fn::EachMemberIn"
        | "Fn::ValueOf"
        | "Fn::ValueOfAll"
        | "Fn::RefAll"
        | "Fn::ForEach"
        | "Fn::Length"
        | "Fn::ToJsonString"
        | "Fn::Transform" => {
            CfnError::Unsupported(format!("Intrinsic function {name} is not implemented"))
        }
        _ => CfnError::Validation(format!(
            "Template Error: Encountered unsupported function: {name}"
        )),
    }
}
