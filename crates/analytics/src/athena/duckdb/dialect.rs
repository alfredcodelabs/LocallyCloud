//! Adapts Athena timestamp expressions after DuckDB has parsed and validated the SELECT.

use serde_json::{json, Map, Value};

pub(super) const ISO8601_TIMESTAMP_FUNCTION: &str = "from_iso8601_timestamp";
const ZONED_TIMESTAMP: &str = "TIMESTAMP WITH TIME ZONE";
const MICROSECOND_PRECISION: i64 = 6;
const MAX_AST_DEPTH: usize = 128;

#[derive(Default)]
pub(super) struct Compatibility {
    pub(super) rewrote_cast: bool,
    pub(super) uses_iso8601_timestamp: bool,
}

pub(super) fn normalize(ast: &mut Value) -> Compatibility {
    let mut compatibility = Compatibility::default();
    visit(ast, 0, &mut compatibility);
    compatibility
}

fn visit(value: &mut Value, depth: usize, compatibility: &mut Compatibility) {
    if depth >= MAX_AST_DEPTH {
        return;
    }
    match value {
        Value::Object(object) => {
            match object.get("class").and_then(Value::as_str) {
                Some("CAST") => {
                    if let Some(cast_type) =
                        object.get_mut("cast_type").and_then(Value::as_object_mut)
                    {
                        compatibility.rewrote_cast |= normalize_cast_type(cast_type);
                    }
                }
                Some("FUNCTION") => {
                    compatibility.uses_iso8601_timestamp |=
                        object.get("function_name").and_then(Value::as_str)
                            == Some(ISO8601_TIMESTAMP_FUNCTION);
                }
                _ => {}
            }
            for child in object.values_mut() {
                visit(child, depth + 1, compatibility);
            }
        }
        Value::Array(values) => {
            for child in values {
                visit(child, depth + 1, compatibility);
            }
        }
        _ => {}
    }
}

fn normalize_cast_type(cast_type: &mut Map<String, Value>) -> bool {
    let Some(info) = cast_type.get("type_info") else {
        return false;
    };
    if cast_type.get("id").and_then(Value::as_str) != Some("UNBOUND")
        || info["type"] != "UNBOUND_TYPE_INFO"
        || info["name"] != ZONED_TIMESTAMP
        || info["catalog"] != ""
        || info["schema"] != ""
    {
        return false;
    }
    let Some([precision]) = info["user_type_modifiers"].as_array().map(Vec::as_slice) else {
        return false;
    };
    if precision["value"].as_i64() != Some(MICROSECOND_PRECISION) {
        return false;
    }

    // DuckDB's zoned timestamp already has microsecond precision.
    cast_type.insert("id".into(), json!(ZONED_TIMESTAMP));
    cast_type.insert("type_info".into(), Value::Null);
    true
}

pub(super) fn iso8601_timestamp_macro() -> String {
    // Match the documented millisecond precision. Interpret inputs without a zone in UTC.
    // https://trino.io/docs/current/functions/datetime.html#from_iso8601_timestamp
    const DATE: &str = "[0-9]{4}-[0-9]{2}-[0-9]{2}";
    const CLOCK: &str = "[Tt]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]+)?";
    const ZONE: &str = "[Zz]|[+-]([01][0-9]|2[0-3])(:?[0-5][0-9])?";
    format!(
        "CREATE TEMP MACRO {ISO8601_TIMESTAMP_FUNCTION}(value) AS CASE
           WHEN value IS NULL THEN NULL
           WHEN regexp_full_match(value, '{DATE}{CLOCK}({ZONE})')
             THEN date_trunc('milliseconds', CAST(upper(value) AS TIMESTAMPTZ))
           WHEN regexp_full_match(value, '{DATE}({CLOCK})?')
             THEN date_trunc('milliseconds', timezone('UTC', CAST(upper(value) AS TIMESTAMP)))
           ELSE error('Invalid ISO-8601 timestamp')
         END;\n"
    )
}
