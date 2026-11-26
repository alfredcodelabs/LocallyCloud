//! Parameter constraints shared by validation, admission and execution.
use super::*;

const MAX_PARAMETER_BYTES: usize = 4096;
const MAX_PARAMETERS: usize = 200;

#[derive(Clone, Copy)]
enum Kind {
    String,
    Number,
    Strings,
    Numbers,
}
impl Kind {
    fn parse(definition: &Value) -> Result<Self, CfnError> {
        match definition.get("Type").and_then(Value::as_str) {
            Some("String") => Ok(Self::String),
            Some("Number") => Ok(Self::Number),
            Some("CommaDelimitedList") => Ok(Self::Strings),
            Some("List<Number>") => Ok(Self::Numbers),
            Some(name) => Err(CfnError::Unsupported(format!(
                "Parameter type {name} is not implemented"
            ))),
            None => Err(CfnError::Validation("Parameter Type is required".into())),
        }
    }
    fn list(self) -> bool {
        matches!(self, Self::Strings | Self::Numbers)
    }
    fn number(self) -> bool {
        matches!(self, Self::Number | Self::Numbers)
    }
}

impl Template {
    pub(crate) fn validate_parameter_definitions(&self) -> Result<(), CfnError> {
        let definitions = self.parameter_declarations();
        if definitions.len() > MAX_PARAMETERS {
            return Err(CfnError::Validation(format!(
                "Template exceeds {MAX_PARAMETERS} parameters"
            )));
        }
        for (name, definition) in definitions {
            validation::validate_logical_name(&name)?;
            let kind = Kind::parse(&definition)?;
            if definition.get("NoEcho").is_some_and(|value| {
                !value.is_boolean() && !matches!(value.as_str(), Some("true" | "false"))
            }) {
                return Err(CfnError::Validation(format!(
                    "NoEcho for parameter {name} must be boolean"
                )));
            }
            for key in ["MinLength", "MaxLength", "MinValue", "MaxValue"] {
                if let Some(value) = definition.get(key) {
                    let length = key.ends_with("Length");
                    if value.as_f64().is_none_or(|number| !number.is_finite())
                        || length && value.as_u64().is_none()
                    {
                        return Err(CfnError::Validation(format!(
                            "Invalid {key} for parameter {name}"
                        )));
                    }
                }
            }
            for (min, max) in [("MinLength", "MaxLength"), ("MinValue", "MaxValue")] {
                if definition
                    .get(min)
                    .and_then(Value::as_f64)
                    .zip(definition.get(max).and_then(Value::as_f64))
                    .is_some_and(|(a, b)| a > b)
                {
                    return Err(CfnError::Validation(format!(
                        "Invalid constraint range for parameter {name}"
                    )));
                }
            }
            if let Some(values) = definition.get("AllowedValues") {
                if values.as_array().is_none_or(|values| {
                    values.is_empty()
                        || values
                            .iter()
                            .any(|value| !value.is_string() && !value.is_number())
                }) {
                    return Err(CfnError::Validation(format!(
                        "Invalid AllowedValues for parameter {name}"
                    )));
                }
            }
            parameter_pattern(&name, &definition)?;
            if let Some(default) = definition.get("Default") {
                if !default.is_string() && !(kind.number() && default.is_number()) {
                    return Err(CfnError::Validation(format!(
                        "Invalid default type for parameter {name}"
                    )));
                }
                validate_value(&name, &definition, &text(default))?;
            }
        }
        Ok(())
    }

    pub(crate) fn validate_parameters(
        &self,
        values: &BTreeMap<String, String>,
    ) -> Result<(), CfnError> {
        for (name, definition) in self.parameter_declarations() {
            let value = values.get(&name).ok_or_else(|| {
                CfnError::Validation(format!("Parameter {name} requires a value"))
            })?;
            validate_value(&name, &definition, value)?;
        }
        Ok(())
    }

    pub(super) fn parameter_ref(&self, name: &str, value: &str) -> Result<Value, CfnError> {
        let definition = self
            .raw
            .get("Parameters")
            .and_then(|values| values.get(name));
        match definition.map(Kind::parse).transpose()? {
            Some(kind) if kind.list() => Ok(Value::Array(
                value
                    .split(',')
                    .map(|part| Value::String(part.trim().into()))
                    .collect(),
            )),
            _ => Ok(Value::String(value.into())),
        }
    }
}

fn text(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string())
}
fn parameter_pattern(name: &str, definition: &Value) -> Result<Option<regex::Regex>, CfnError> {
    definition.get("AllowedPattern").map(|value| {
        let pattern = value.as_str().ok_or_else(|| CfnError::Validation(format!("AllowedPattern for parameter {name} must be a string")))?;
        regex::Regex::new(&format!("\\A(?:{pattern})\\z")).map_err(|_| CfnError::Unsupported(format!("AllowedPattern for parameter {name} uses unsupported regular-expression syntax")))
    }).transpose()
}
fn validate_value(name: &str, definition: &Value, value: &str) -> Result<(), CfnError> {
    let invalid = || {
        CfnError::Validation(format!(
            "Parameter {name} does not satisfy its declared type or constraints"
        ))
    };
    if value.len() > MAX_PARAMETER_BYTES {
        return Err(invalid());
    }
    let kind = Kind::parse(definition)?;
    let pattern = parameter_pattern(name, definition)?;
    let parts = if kind.list() {
        value.split(',').map(str::trim).collect::<Vec<_>>()
    } else {
        vec![value]
    };
    for part in parts {
        if kind.number() {
            let number = part
                .parse::<f64>()
                .ok()
                .filter(|number| number.is_finite())
                .ok_or_else(invalid)?;
            if definition
                .get("MinValue")
                .and_then(Value::as_f64)
                .is_some_and(|bound| number < bound)
                || definition
                    .get("MaxValue")
                    .and_then(Value::as_f64)
                    .is_some_and(|bound| number > bound)
            {
                return Err(invalid());
            }
        }
        let length = part.chars().count() as u64;
        if definition
            .get("MinLength")
            .and_then(Value::as_u64)
            .is_some_and(|bound| length < bound)
            || definition
                .get("MaxLength")
                .and_then(Value::as_u64)
                .is_some_and(|bound| length > bound)
            || pattern
                .as_ref()
                .is_some_and(|pattern| !pattern.is_match(part))
        {
            return Err(invalid());
        }
        if let Some(allowed) = definition.get("AllowedValues").and_then(Value::as_array) {
            let matches = allowed.iter().any(|value| {
                if kind.number() {
                    text(value).parse::<f64>().ok() == part.parse::<f64>().ok()
                } else {
                    text(value) == part
                }
            });
            if !matches {
                return Err(invalid());
            }
        }
    }
    Ok(())
}
