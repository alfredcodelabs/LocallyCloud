//! Parameter constraints shared by validation, admission and execution.
use super::*;

const MAX_PARAMETER_BYTES: usize = 4096;
const MAX_PARAMETERS: usize = 200;
const PATTERN_BACKTRACK_LIMIT: usize = 10_000;

#[derive(Clone, Copy)]
enum Kind {
    String,
    SsmString,
    Number,
    Strings,
    Numbers,
}
impl Kind {
    fn parse(definition: &Value) -> Result<Self, CfnError> {
        match definition.get("Type").and_then(Value::as_str) {
            Some("String") => Ok(Self::String),
            Some("AWS::SSM::Parameter::Value<String>") => Ok(Self::SsmString),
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
    pub(crate) fn ssm_parameter_names(&self) -> impl Iterator<Item = String> {
        self.parameter_declarations()
            .into_iter()
            .filter_map(|(name, definition)| {
                matches!(Kind::parse(&definition), Ok(Kind::SsmString)).then_some(name)
            })
    }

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
                let typed_default = default.is_string() || (kind.number() && default.is_number());
                if !typed_default {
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
fn parameter_pattern(
    name: &str,
    definition: &Value,
) -> Result<Option<fancy_regex::Regex>, CfnError> {
    definition
        .get("AllowedPattern")
        .map(|value| {
            let pattern = value.as_str().ok_or_else(|| {
                CfnError::Validation(format!(
                    "AllowedPattern for parameter {name} must be a string"
                ))
            })?;
            fancy_regex::RegexBuilder::new(&format!("\\A(?:{pattern})\\z"))
                .backtrack_limit(PATTERN_BACKTRACK_LIMIT)
                .build()
                .map_err(|_| {
                    CfnError::Validation(format!("Invalid AllowedPattern for parameter {name}"))
                })
        })
        .transpose()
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
        {
            return Err(invalid());
        }
        if let Some(pattern) = &pattern {
            let matches = pattern.is_match(part).map_err(|_| {
                CfnError::Validation(format!(
                    "AllowedPattern for parameter {name} exceeded its evaluation limit"
                ))
            })?;
            if !matches {
                return Err(invalid());
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_support_lookaround_and_backreferences_and_reject_invalid_defaults() {
        for (pattern, good, bad) in [
            ("(?=a)a", "a", "b"),
            (r"(a)\1", "aa", "ab"),
            ("a(?!b).", "ac", "ab"),
        ] {
            let mut raw = serde_json::json!({"Resources":{"Queue":{"Type":"AWS::SQS::Queue"}},"Parameters":{"Mode":{"Type":"String","AllowedPattern":pattern,"Default":good}}});
            let template = Template::parse(&raw.to_string()).unwrap();
            assert!(template
                .validate_parameters(&BTreeMap::from([("Mode".into(), good.into())]))
                .is_ok());
            assert!(matches!(
                template.validate_parameters(&BTreeMap::from([("Mode".into(), bad.into())])),
                Err(CfnError::Validation(_))
            ));
            raw["Parameters"]["Mode"]["Default"] = Value::String(bad.into());
            assert!(matches!(
                Template::parse(&raw.to_string()),
                Err(CfnError::Validation(_))
            ));
        }
        assert!(matches!(
            parameter_pattern("Mode", &serde_json::json!({"AllowedPattern":"["})),
            Err(CfnError::Validation(_))
        ));
    }

    #[test]
    fn maximum_parameter_lists_bound_aggregate_pattern_work() {
        // https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-limits.html
        // Exercise successful backtracking before a fallback, across every list member.
        for (pattern, part) in [(r"(?=a)(a)\1?", "a"), (r"(?:(a|aa)+b|a+)", "aaaaaaaaaaaa")] {
            let value = std::iter::repeat_n(part, (MAX_PARAMETER_BYTES + 1) / (part.len() + 1))
                .collect::<Vec<_>>()
                .join(",");
            let definitions: serde_json::Map<String, Value> = (0..MAX_PARAMETERS)
                .map(|i| {
                    (
                        format!("Param{i}"),
                        serde_json::json!({"Type":"CommaDelimitedList", "AllowedPattern":pattern}),
                    )
                })
                .collect();
            let values = definitions
                .keys()
                .map(|key| (key.clone(), value.clone()))
                .collect();
            let started = std::time::Instant::now();
            let template = Template::parse(&serde_json::json!({"Resources":{"Queue":{"Type":"AWS::SQS::Queue"}}, "Parameters": definitions}).to_string()).unwrap();
            template.validate_parameters(&values).unwrap();
            eprintln!("aggregate AllowedPattern: {MAX_PARAMETERS} parameters, {} bytes each, pattern {pattern:?}, elapsed {:?}", value.len(), started.elapsed());
        }
    }

    #[test]
    fn pathological_backtracking_fails_with_a_bounded_validation_error() {
        let definition = serde_json::json!({"Type":"String","AllowedPattern":r"(a|aa)+\1"});
        let err =
            validate_value("Mode", &definition, &format!("{}b", "a".repeat(100))).unwrap_err();
        assert!(
            matches!(err, CfnError::Validation(ref reason) if reason.contains("evaluation limit")),
            "{err}"
        );
    }
}
