//! IAM policy parsing and the evaluation engine.
//!
//! Parses policy documents into statements, matches actions/resources with case-insensitive
//! globbing, evaluates condition operators, and applies the AWS order of precedence
//! (explicit Deny overrides; default deny; boundary/session withhold when present-but-
//! unmatched). Shared by the `Simulate*` APIs and by strict-mode enforcement.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde_json::Value;

use crate::error::IamStsError;
use locallycloud_core::integration::authorization::DenialReason;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}

/// One parsed policy statement.
#[derive(Debug, Clone)]
pub struct Statement {
    pub effect: Effect,
    pub actions: Vec<String>,
    pub not_actions: Vec<String>,
    pub resources: Vec<String>,
    pub not_resources: Vec<String>,
    /// operator → (condition key → candidate values).
    pub conditions: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

/// A parsed policy document.
#[derive(Debug, Clone, Default)]
pub struct PolicyDocument {
    pub statements: Vec<Statement>,
}

/// An evaluation request: the action, the target resource ARN, and the lowercased
/// condition context.
#[derive(Debug, Clone)]
pub struct EvalRequest {
    pub action: String,
    pub resource: String,
    pub context: BTreeMap<String, Vec<String>>,
}

/// Evaluation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    ImplicitDeny,
    ExplicitDeny,
}

impl PolicyDocument {
    /// Parse an identity or resource policy document.
    pub fn parse(doc: &str) -> Result<PolicyDocument, IamStsError> {
        Self::parse_with_options(doc, true)
    }

    /// Parse a role trust policy, where the role itself is the implicit resource.
    pub fn parse_trust(doc: &str) -> Result<PolicyDocument, IamStsError> {
        Self::parse_with_options(doc, false)
    }

    fn parse_with_options(
        doc: &str,
        resource_required: bool,
    ) -> Result<PolicyDocument, IamStsError> {
        let root: Value = serde_json::from_str(doc)
            .map_err(|e| IamStsError::MalformedPolicyDocument(format!("invalid JSON: {e}")))?;
        let statements_value = root.get("Statement").ok_or_else(|| {
            IamStsError::MalformedPolicyDocument("policy has no Statement".into())
        })?;
        let raw = match statements_value {
            Value::Array(items) if !items.is_empty() => items.clone(),
            Value::Array(_) => {
                return Err(IamStsError::MalformedPolicyDocument(
                    "Statement must not be empty".into(),
                ))
            }
            Value::Object(_) => vec![statements_value.clone()],
            _ => {
                return Err(IamStsError::MalformedPolicyDocument(
                    "Statement must be an object or array".into(),
                ))
            }
        };
        let mut statements = Vec::with_capacity(raw.len());
        for item in &raw {
            statements.push(parse_statement(item, resource_required)?);
        }
        Ok(PolicyDocument { statements })
    }
}

/// Minimal service-principal trust check. Unsupported trust constructs deny the role.
pub fn service_trust_allows(
    document: &str,
    service: &str,
    role_arn: &str,
    context: &BTreeMap<String, Vec<String>>,
) -> bool {
    let Ok(root) = serde_json::from_str::<Value>(document) else {
        return false;
    };
    let Some(statement) = root.get("Statement") else {
        return false;
    };
    let statements = match statement {
        Value::Array(items) if !items.is_empty() => items.iter().collect::<Vec<_>>(),
        Value::Object(_) => vec![statement],
        _ => return false,
    };
    // Step Functions also uses its regional principal in generated execution-role trust.
    // SourceArn is supplied by the service and validated before this trust check.
    let regional_service = context
        .get("aws:sourcearn")
        .and_then(|values| values.first())
        .filter(|_| service == "states.amazonaws.com")
        .and_then(|source| {
            let parts: Vec<_> = source.splitn(6, ':').collect();
            match parts.as_slice() {
                ["arn", "aws", "states", region, _, resource]
                    if !region.is_empty()
                        && region
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                        && resource.starts_with("stateMachine:") =>
                {
                    Some(format!("states.{region}.amazonaws.com"))
                }
                _ => None,
            }
        });
    let mut allowed = false;
    for statement in statements {
        if statement.get("NotPrincipal").is_some()
            || statement.get("NotAction").is_some()
            || statement.get("NotResource").is_some()
        {
            return false;
        }
        let Ok(parsed) = parse_statement(statement, false) else {
            return false;
        };
        // Unknown operators fail closed even with IfExists or an explicit Deny.
        if parsed.conditions.keys().any(|operator| {
            !matches!(
                operator.as_str(),
                "StringEquals"
                    | "StringLike"
                    | "ArnEquals"
                    | "ArnLike"
                    | "Null"
                    | "StringEqualsIfExists"
                    | "StringLikeIfExists"
                    | "ArnEqualsIfExists"
                    | "ArnLikeIfExists"
            )
        }) {
            return false;
        }
        let principal = statement.get("Principal");
        let principal_matches = match principal {
            Some(Value::String(value)) if value == "*" => true,
            Some(Value::Object(map)) => {
                if map.iter().any(|(kind, values)| {
                    !matches!(kind.as_str(), "AWS" | "Service")
                        || parse_string_set(kind, Some(values)).is_err()
                }) {
                    return false;
                }
                map.get("Service")
                    .and_then(|value| parse_string_set("Service", Some(value)).ok())
                    .is_some_and(|services| {
                        any_glob(&services, service)
                            || regional_service
                                .as_ref()
                                .is_some_and(|regional| any_glob(&services, regional))
                    })
            }
            _ => false,
        };
        let request = EvalRequest {
            action: "sts:AssumeRole".into(),
            resource: role_arn.into(),
            context: context.clone(),
        };
        if !principal_matches || !parsed.matches(&request) {
            continue;
        }
        if parsed.effect == Effect::Deny {
            return false;
        }
        allowed = true;
    }
    allowed
}

fn parse_statement(item: &Value, resource_required: bool) -> Result<Statement, IamStsError> {
    let obj = item.as_object().ok_or_else(|| {
        IamStsError::MalformedPolicyDocument("statement must be an object".into())
    })?;
    let effect = match obj.get("Effect") {
        Some(Value::String(value)) if value == "Allow" => Effect::Allow,
        Some(Value::String(value)) if value == "Deny" => Effect::Deny,
        Some(Value::String(value)) => {
            return Err(IamStsError::MalformedPolicyDocument(format!(
                "invalid Effect: {value}"
            )))
        }
        Some(_) => {
            return Err(IamStsError::MalformedPolicyDocument(
                "Effect must be a string".into(),
            ))
        }
        None => {
            return Err(IamStsError::MalformedPolicyDocument(
                "statement has no Effect".into(),
            ))
        }
    };
    let actions = parse_string_set("Action", obj.get("Action"))?;
    let not_actions = parse_string_set("NotAction", obj.get("NotAction"))?;
    require_exactly_one("Action", &actions, "NotAction", &not_actions, true)?;
    let resources = parse_string_set("Resource", obj.get("Resource"))?;
    let not_resources = parse_string_set("NotResource", obj.get("NotResource"))?;
    require_exactly_one(
        "Resource",
        &resources,
        "NotResource",
        &not_resources,
        resource_required,
    )?;
    let conditions = parse_conditions(obj.get("Condition"))?;
    Ok(Statement {
        effect,
        actions,
        not_actions,
        resources,
        not_resources,
        conditions,
    })
}

fn require_exactly_one(
    first_name: &str,
    first: &[String],
    second_name: &str,
    second: &[String],
    required: bool,
) -> Result<(), IamStsError> {
    if (!first.is_empty() && !second.is_empty())
        || (required && first.is_empty() && second.is_empty())
    {
        return Err(IamStsError::MalformedPolicyDocument(format!(
            "statement must contain exactly one of {first_name} or {second_name}"
        )));
    }
    Ok(())
}

fn parse_conditions(
    value: Option<&Value>,
) -> Result<BTreeMap<String, BTreeMap<String, Vec<String>>>, IamStsError> {
    let mut out = BTreeMap::new();
    let Some(map) = value else { return Ok(out) };
    let map = map.as_object().ok_or_else(|| {
        IamStsError::MalformedPolicyDocument("Condition must be an object".into())
    })?;
    for (operator, keys) in map {
        if !supports_condition_operator(operator) {
            return Err(IamStsError::MalformedPolicyDocument(
                "Unsupported condition operator".into(),
            ));
        }
        let keys = keys.as_object().ok_or_else(|| {
            IamStsError::MalformedPolicyDocument("condition operator must map keys".into())
        })?;
        let mut key_map = BTreeMap::new();
        for (key, value) in keys {
            let values = condition_values(value)?;
            if condition_operator(operator)
                .is_some_and(|(_, base, _)| matches!(base, "IpAddress" | "NotIpAddress"))
                && values.iter().any(|value| parse_cidr(value).is_none())
            {
                return Err(IamStsError::MalformedPolicyDocument(
                    "IP conditions require valid IPv4 or IPv6 CIDRs".into(),
                ));
            }
            if condition_operator(operator).is_some_and(|(_, base, _)| base.starts_with("Date"))
                && values.iter().any(|value| date_value(value).is_none())
            {
                return Err(IamStsError::MalformedPolicyDocument(
                    "Date conditions require a valid RFC3339 timestamp or Unix epoch".into(),
                ));
            }
            key_map.insert(key.to_ascii_lowercase(), values);
        }
        out.insert(operator.clone(), key_map);
    }
    Ok(out)
}

fn parse_string_set(field: &str, value: Option<&Value>) -> Result<Vec<String>, IamStsError> {
    let values = match value {
        None => return Ok(Vec::new()),
        Some(Value::String(value)) => vec![value.clone()],
        Some(Value::Array(items)) if !items.is_empty() => items
            .iter()
            .map(|item| match item {
                Value::String(value) => Ok(value.clone()),
                _ => Err(IamStsError::MalformedPolicyDocument(format!(
                    "{field} array values must be strings"
                ))),
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(Value::Array(_)) => {
            return Err(IamStsError::MalformedPolicyDocument(format!(
                "{field} must not be empty"
            )))
        }
        Some(_) => {
            return Err(IamStsError::MalformedPolicyDocument(format!(
                "{field} must be a string or array of strings"
            )))
        }
    };
    if values.iter().any(String::is_empty) {
        return Err(IamStsError::MalformedPolicyDocument(format!(
            "{field} values must not be empty"
        )));
    }
    Ok(values)
}

fn condition_values(value: &Value) -> Result<Vec<String>, IamStsError> {
    fn scalar(value: &Value) -> Option<String> {
        match value {
            Value::String(value) => Some(value.clone()),
            Value::Bool(value) => Some(value.to_string()),
            Value::Number(value) => Some(value.to_string()),
            _ => None,
        }
    }

    match value {
        Value::Array(items) if !items.is_empty() => items
            .iter()
            .map(|item| {
                scalar(item).ok_or_else(|| {
                    IamStsError::MalformedPolicyDocument(
                        "Condition array values must be scalar".into(),
                    )
                })
            })
            .collect(),
        Value::Array(_) => Err(IamStsError::MalformedPolicyDocument(
            "Condition values must not be empty".into(),
        )),
        _ => scalar(value).map(|value| vec![value]).ok_or_else(|| {
            IamStsError::MalformedPolicyDocument("Condition values must be scalar".into())
        }),
    }
}

/// Case-insensitive glob: `*` matches any sequence (incl. empty), `?` exactly one char.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_case_sensitive(&pattern.to_ascii_lowercase(), &text.to_ascii_lowercase())
}

fn glob_match_case_sensitive(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // Iterative wildcard match with backtracking.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn any_glob(patterns: &[String], text: &str) -> bool {
    patterns.iter().any(|p| glob_match(p, text))
}

impl Statement {
    /// Whether this statement applies to the request (action, resource, conditions).
    fn matches(&self, req: &EvalRequest) -> bool {
        let action_ok = if !self.actions.is_empty() {
            any_glob(&self.actions, &req.action)
        } else if !self.not_actions.is_empty() {
            !any_glob(&self.not_actions, &req.action)
        } else {
            false
        };
        if !action_ok {
            return false;
        }
        let resource_ok = if !self.resources.is_empty() {
            self.resources
                .iter()
                .any(|pattern| glob_match_case_sensitive(pattern, &req.resource))
        } else if !self.not_resources.is_empty() {
            !self
                .not_resources
                .iter()
                .any(|pattern| glob_match_case_sensitive(pattern, &req.resource))
        } else {
            // No resource constraint is treated as `*`.
            true
        };
        if !resource_ok {
            return false;
        }
        self.conditions_satisfied(&req.context)
    }

    fn conditions_satisfied(&self, context: &BTreeMap<String, Vec<String>>) -> bool {
        self.conditions.iter().all(|(op, keys)| {
            keys.iter()
                .all(|(k, vals)| eval_condition(op, k, vals, context))
        })
    }
}

/// Evaluate one condition `operator`/`key`/`values` against the request context.
/// AND across operator blocks/keys (caller), OR across candidate values (here).
#[derive(Clone, Copy)]
enum ConditionSet {
    Default,
    Any,
    All,
}

pub(crate) fn supports_condition_operator(operator: &str) -> bool {
    condition_operator(operator).is_some()
}

pub(crate) fn condition_operator_base(operator: &str) -> Option<&str> {
    condition_operator(operator).map(|(_, base, _)| base)
}

fn condition_operator(operator: &str) -> Option<(ConditionSet, &str, bool)> {
    let (set, operator) = match operator.split_once(':') {
        Some(("ForAnyValue", base)) => (ConditionSet::Any, base),
        Some(("ForAllValues", base)) => (ConditionSet::All, base),
        Some(_) => return None,
        None => (ConditionSet::Default, operator),
    };
    let (base, if_exists) = match operator.strip_suffix("IfExists") {
        Some(b) => (b, true),
        None => (operator, false),
    };
    let supported = match base {
        "Null" => matches!(set, ConditionSet::Default) && !if_exists,
        "IpAddress" | "NotIpAddress" => true,
        _ => apply_operator(base, "", "").is_some(),
    };
    supported.then_some((set, base, if_exists))
}

fn eval_condition(
    operator: &str,
    key: &str,
    values: &[String],
    context: &BTreeMap<String, Vec<String>>,
) -> bool {
    let Some((set, base, if_exists)) = condition_operator(operator) else {
        return false;
    };
    let actual = context.get(key).or_else(|| {
        context
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(key))
            .map(|(_, values)| values)
    });
    if base == "Null" {
        // {"Null": {"key": "true"}} ⇒ matches iff the key is absent.
        let present = actual.is_some_and(|values| !values.is_empty());
        return values.iter().any(|v| (v == "true") != present);
    }
    let negated = matches!(
        base,
        "StringNotEquals"
            | "StringNotEqualsIgnoreCase"
            | "StringNotLike"
            | "ArnNotLike"
            | "ArnNotEquals"
            | "NumericNotEquals"
            | "DateNotEquals"
            | "NotIpAddress"
    );
    let ctx_values = match actual {
        Some(v) if !v.is_empty() => v,
        _ => {
            return match set {
                ConditionSet::Any => false,
                ConditionSet::All => true,
                ConditionSet::Default => if_exists || negated,
            }
        }
    };
    let matches_value = |cv: &String| {
        if negated {
            values
                .iter()
                .all(|pv| apply_operator(base, pv, cv) == Some(true))
        } else {
            values
                .iter()
                .any(|pv| apply_operator(base, pv, cv) == Some(true))
        }
    };
    match (set, negated) {
        (ConditionSet::All, _) | (ConditionSet::Default, true) => {
            ctx_values.iter().all(matches_value)
        }
        (ConditionSet::Any, _) | (ConditionSet::Default, false) => {
            ctx_values.iter().any(matches_value)
        }
    }
}

fn apply_operator(op: &str, policy_value: &str, ctx_value: &str) -> Option<bool> {
    let result = match op {
        "StringEquals" => policy_value == ctx_value,
        "StringNotEquals" => policy_value != ctx_value,
        "StringEqualsIgnoreCase" => policy_value.eq_ignore_ascii_case(ctx_value),
        "StringNotEqualsIgnoreCase" => !policy_value.eq_ignore_ascii_case(ctx_value),
        "StringLike" | "ArnLike" | "ArnEquals" => {
            glob_match_case_sensitive(policy_value, ctx_value)
        }
        "StringNotLike" | "ArnNotLike" | "ArnNotEquals" => {
            !glob_match_case_sensitive(policy_value, ctx_value)
        }
        "Bool" => policy_value.eq_ignore_ascii_case(ctx_value),
        "NumericEquals" => num(policy_value) == num(ctx_value),
        "NumericNotEquals" => num(policy_value) != num(ctx_value),
        "NumericLessThan" => num(ctx_value) < num(policy_value),
        "NumericLessThanEquals" => num(ctx_value) <= num(policy_value),
        "NumericGreaterThan" => num(ctx_value) > num(policy_value),
        "NumericGreaterThanEquals" => num(ctx_value) >= num(policy_value),
        "DateEquals" => date_matches(policy_value, ctx_value, |actual, expected| {
            actual == expected
        }),
        "DateNotEquals" => date_matches(policy_value, ctx_value, |actual, expected| {
            actual != expected
        }),
        "DateLessThan" => date_matches(policy_value, ctx_value, |actual, expected| {
            actual < expected
        }),
        "DateLessThanEquals" => date_matches(policy_value, ctx_value, |actual, expected| {
            actual <= expected
        }),
        "DateGreaterThan" => date_matches(policy_value, ctx_value, |actual, expected| {
            actual > expected
        }),
        "DateGreaterThanEquals" => date_matches(policy_value, ctx_value, |actual, expected| {
            actual >= expected
        }),
        "IpAddress" => return ip_in_cidr(ctx_value, policy_value),
        "NotIpAddress" => return ip_in_cidr(ctx_value, policy_value).map(|matches| !matches),
        _ => return None,
    };
    Some(
        result
            && (!op.starts_with("Numeric")
                || (num(policy_value).is_some() && num(ctx_value).is_some())),
    )
}

fn date_matches(policy: &str, actual: &str, compare: impl FnOnce(i128, i128) -> bool) -> bool {
    match (date_value(policy), date_value(actual)) {
        (Some(expected), Some(actual)) => compare(actual, expected),
        _ => false,
    }
}

fn date_value(value: &str) -> Option<i128> {
    if let Ok(date) =
        time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
    {
        return Some(date.unix_timestamp_nanos());
    }
    let (seconds, fraction) = match value.split_once('.') {
        Some((seconds, fraction)) if !fraction.is_empty() => (seconds, fraction),
        Some(_) => return None,
        None => (value, ""),
    };
    if fraction.len() > 9 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let seconds = i128::from(seconds.parse::<i64>().ok()?);
    let nanos = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<i128>().ok()? * 10_i128.pow(9 - fraction.len() as u32)
    };
    let epoch = seconds * 1_000_000_000
        + if value.starts_with('-') {
            -nanos
        } else {
            nanos
        };
    time::OffsetDateTime::from_unix_timestamp_nanos(epoch)
        .ok()
        .map(|date| date.unix_timestamp_nanos())
}

fn num(s: &str) -> Option<f64> {
    s.parse::<f64>().ok().filter(|value| value.is_finite())
}

fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = cidr
        .split_once('/')
        .map_or((cidr, None), |(address, prefix)| (address, Some(prefix)));
    let address = address.parse::<IpAddr>().ok()?;
    let maximum = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(value) if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) => {
            value.parse::<u8>().ok()?
        }
        Some(_) => return None,
        None => 32,
    };
    (prefix <= maximum).then_some((address, prefix))
}

/// Compare matching address families; malformed values never satisfy a condition.
fn ip_in_cidr(ip: &str, cidr: &str) -> Option<bool> {
    let address = ip.parse::<IpAddr>().ok()?;
    let (network, prefix) = parse_cidr(cidr)?;
    Some(match (address, network) {
        (IpAddr::V4(address), IpAddr::V4(network)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            (u32::from(address) & mask) == (u32::from(network) & mask)
        }
        (IpAddr::V6(address), IpAddr::V6(network)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            (u128::from(address) & mask) == (u128::from(network) & mask)
        }
        _ => false,
    })
}

/// Evaluate the AWS order of precedence across identity policies, with optional permission
/// boundary and session policy sets (each withholds when present-but-unmatched).
pub fn evaluate(
    identity: &[PolicyDocument],
    boundary: Option<&[PolicyDocument]>,
    session: Option<&[PolicyDocument]>,
    req: &EvalRequest,
) -> Decision {
    // Explicit Deny anywhere overrides everything.
    if identity
        .iter()
        .chain(boundary.into_iter().flatten())
        .chain(session.into_iter().flatten())
        .any(|doc| has_matching(doc, Effect::Deny, req))
    {
        return Decision::ExplicitDeny;
    }
    let identity_allows = identity
        .iter()
        .any(|doc| has_matching(doc, Effect::Allow, req));
    let boundary_allows = boundary.map(|b| b.iter().any(|d| has_matching(d, Effect::Allow, req)));
    let session_allows = session.map(|s| s.iter().any(|d| has_matching(d, Effect::Allow, req)));
    let allowed =
        identity_allows && boundary_allows.unwrap_or(true) && session_allows.unwrap_or(true);
    if allowed {
        Decision::Allowed
    } else {
        Decision::ImplicitDeny
    }
}

/// The policy type AWS names when `evaluate` denies; `None` when the request is allowed.
pub(crate) fn denial_reason(
    identity: &[PolicyDocument],
    boundary: Option<&[PolicyDocument]>,
    session: Option<&[PolicyDocument]>,
    req: &EvalRequest,
) -> Option<DenialReason> {
    let denies =
        |docs: &[PolicyDocument]| docs.iter().any(|doc| has_matching(doc, Effect::Deny, req));
    let allows =
        |docs: &[PolicyDocument]| docs.iter().any(|doc| has_matching(doc, Effect::Allow, req));
    if denies(identity) {
        Some(DenialReason::IdentityExplicitDeny)
    } else if boundary.is_some_and(denies) {
        Some(DenialReason::BoundaryExplicitDeny)
    } else if session.is_some_and(denies) {
        Some(DenialReason::SessionExplicitDeny)
    } else if !allows(identity) {
        Some(DenialReason::NoIdentityAllow)
    } else if boundary.is_some_and(|docs| !allows(docs)) {
        Some(DenialReason::NoBoundaryAllow)
    } else if session.is_some_and(|docs| !allows(docs)) {
        Some(DenialReason::NoSessionAllow)
    } else {
        None
    }
}

fn has_matching(doc: &PolicyDocument, effect: Effect, req: &EvalRequest) -> bool {
    doc.statements
        .iter()
        .any(|s| s.effect == effect && s.matches(req))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn condition_context_keys_are_case_insensitive_without_folding_values() {
        let deny = PolicyDocument::parse(r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},{"Effect":"Deny","Action":"iam:PassRole","Resource":"*","Condition":{"StringEquals":{"iam:PassedToService":"lambda.amazonaws.com"}}}]}"#).unwrap();
        for key in [
            "iam:passedtoservice",
            "iam:PassedToService",
            "IAM:PASSEDtoSERVICE",
        ] {
            let mut req = EvalRequest {
                action: "iam:PassRole".into(),
                resource: "*".into(),
                context: BTreeMap::from([(key.into(), vec!["lambda.amazonaws.com".into()])]),
            };
            assert_eq!(
                evaluate(std::slice::from_ref(&deny), None, None, &req),
                Decision::ExplicitDeny
            );
            assert!(!eval_condition(
                "Null",
                "iam:passedtoservice",
                &["true".into()],
                &req.context
            ));
            req.context.get_mut(key).unwrap()[0] = "Lambda.amazonaws.com".into();
            assert_eq!(
                evaluate(std::slice::from_ref(&deny), None, None, &req),
                Decision::Allowed
            );
        }
    }

    #[test]
    fn regional_states_trust_is_bound_to_source_region_and_preserves_explicit_deny() {
        let role = "arn:aws:iam::000000000000:role/workflow";
        let context = BTreeMap::from([(
            "aws:sourcearn".into(),
            vec!["arn:aws:states:us-east-2:000000000000:stateMachine:workflow".into()],
        )]);
        let policy = |principal: &str| {
            format!(
                r#"{{"Statement":{{"Effect":"Allow","Principal":{{"Service":"{principal}"}},"Action":"sts:AssumeRole"}}}}"#
            )
        };
        assert!(service_trust_allows(
            &policy("states.us-east-2.amazonaws.com"),
            "states.amazonaws.com",
            role,
            &context
        ));
        assert!(service_trust_allows(
            &policy("states.amazonaws.com"),
            "states.amazonaws.com",
            role,
            &context
        ));
        assert!(!service_trust_allows(
            &policy("states.us-east-1.amazonaws.com"),
            "states.amazonaws.com",
            role,
            &context
        ));
        assert!(!service_trust_allows(
            &policy("states.us-east-2.amazonaws.com"),
            "states.amazonaws.com",
            role,
            &BTreeMap::new()
        ));
        assert!(!service_trust_allows(
            &policy("states.us-east-2.amazonaws.com"),
            "lambda.amazonaws.com",
            role,
            &context
        ));
        for denied in ["states.amazonaws.com", "states.us-east-2.amazonaws.com"] {
            let document = format!(
                r#"{{"Statement":[{{"Effect":"Allow","Principal":{{"Service":"states.amazonaws.com"}},"Action":"sts:AssumeRole"}},{{"Effect":"Deny","Principal":{{"Service":"{denied}"}},"Action":"sts:AssumeRole"}}]}}"#
            );
            assert!(!service_trust_allows(
                &document,
                "states.amazonaws.com",
                role,
                &context
            ));
        }
    }

    fn req(action: &str, resource: &str) -> EvalRequest {
        EvalRequest {
            action: action.to_string(),
            resource: resource.to_string(),
            context: BTreeMap::new(),
        }
    }

    #[test]
    fn service_trust_matches_its_principal_in_a_mixed_principal_statement_and_keeps_deny() {
        let role = "arn:aws:iam::000000000000:role/mixed";
        let mixed = serde_json::json!({"Effect":"Allow","Action":"sts:AssumeRole","Principal":{
            "Service":["lambda.amazonaws.com","cloudformation.amazonaws.com"],
            "AWS":"arn:aws:iam::000000000000:user/creator"
        }});
        let document = serde_json::json!({"Statement":[mixed.clone()]}).to_string();
        assert!(service_trust_allows(
            &document,
            "lambda.amazonaws.com",
            role,
            &BTreeMap::new()
        ));
        assert!(service_trust_allows(
            &document,
            "cloudformation.amazonaws.com",
            role,
            &BTreeMap::new()
        ));
        assert!(!service_trust_allows(
            &document,
            "events.amazonaws.com",
            role,
            &BTreeMap::new()
        ));
        let mut denied = mixed.clone();
        denied["Effect"] = serde_json::json!("Deny");
        let document = serde_json::json!({"Statement":[mixed, denied]}).to_string();
        assert!(!service_trust_allows(
            &document,
            "lambda.amazonaws.com",
            role,
            &BTreeMap::new()
        ));
        let aws_only = serde_json::json!({"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"*"}}}).to_string();
        assert!(!service_trust_allows(
            &aws_only,
            "lambda.amazonaws.com",
            role,
            &BTreeMap::new()
        ));
    }

    #[test]
    fn resource_case_and_negated_value_sets_are_preserved() {
        let document = PolicyDocument::parse(r#"{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/Key"}}"#).unwrap();
        assert_eq!(
            evaluate(
                std::slice::from_ref(&document),
                None,
                None,
                &req("s3:getobject", "arn:aws:s3:::bucket/Key")
            ),
            Decision::Allowed
        );
        assert_eq!(
            evaluate(
                &[document],
                None,
                None,
                &req("s3:GetObject", "arn:aws:s3:::bucket/key")
            ),
            Decision::ImplicitDeny
        );
        let context = BTreeMap::from([("key".into(), vec!["a".into()])]);
        assert!(!eval_condition(
            "StringNotEquals",
            "key",
            &["a".into(), "b".into()],
            &context
        ));
        assert!(eval_condition(
            "StringNotEquals",
            "missing",
            &["a".into()],
            &context
        ));
    }

    #[test]
    fn glob_matches_wildcards() {
        assert!(glob_match("s3:*", "s3:GetObject"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("s3:Get?bject", "s3:GetObject"));
        assert!(!glob_match("s3:Put*", "s3:GetObject"));
        assert!(glob_match("ARN:AWS:*", "arn:aws:s3:::bucket")); // case-insensitive
    }

    #[test]
    fn parse_rejects_invalid_json() {
        assert!(matches!(
            PolicyDocument::parse("{not json"),
            Err(IamStsError::MalformedPolicyDocument(_))
        ));
    }

    #[test]
    fn parse_requires_valid_explicit_effect() {
        for document in [
            r#"{"Statement":{"Action":"s3:*","Resource":"*"}}"#,
            r#"{"Statement":{"Effect":null,"Action":"s3:*","Resource":"*"}}"#,
            r#"{"Statement":{"Effect":"Permit","Action":"s3:*","Resource":"*"}}"#,
        ] {
            assert!(matches!(
                PolicyDocument::parse(document),
                Err(IamStsError::MalformedPolicyDocument(_))
            ));
        }
    }

    #[test]
    fn parse_rejects_mixed_or_ambiguous_sets() {
        for document in [
            r#"{"Statement":{"Effect":"Allow","Action":["s3:*",7],"Resource":"*"}}"#,
            r#"{"Statement":{"Effect":"Allow","Action":"s3:*","NotAction":"iam:*","Resource":"*"}}"#,
            r#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":["*",null]}}"#,
            r#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","NotResource":"arn:aws:s3:::private/*"}}"#,
        ] {
            assert!(matches!(
                PolicyDocument::parse(document),
                Err(IamStsError::MalformedPolicyDocument(_))
            ));
        }
    }

    #[test]
    fn trust_policy_allows_implicit_role_resource() {
        PolicyDocument::parse_trust(
            r#"{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"lambda.amazonaws.com"}}}"#,
        )
        .unwrap();
    }

    #[test]
    fn parse_single_statement_object() {
        let doc = PolicyDocument::parse(
            r#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}"#,
        )
        .unwrap();
        assert_eq!(doc.statements.len(), 1);
        assert_eq!(doc.statements[0].effect, Effect::Allow);
    }

    #[test]
    fn explicit_deny_overrides_allow() {
        let allow = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
        )
        .unwrap();
        let deny = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"}]}"#,
        )
        .unwrap();
        let d = evaluate(&[allow, deny], None, None, &req("s3:DeleteBucket", "*"));
        assert_eq!(d, Decision::ExplicitDeny);
    }

    #[test]
    fn default_deny_without_allow() {
        let doc = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#,
        )
        .unwrap();
        assert_eq!(
            evaluate(&[doc], None, None, &req("s3:PutObject", "*")),
            Decision::ImplicitDeny
        );
    }

    #[test]
    fn boundary_withholds_when_unmatched() {
        let identity = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
        )
        .unwrap();
        let boundary = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#,
        )
        .unwrap();
        // Allowed by identity but outside the boundary ⇒ implicit deny.
        assert_eq!(
            evaluate(
                std::slice::from_ref(&identity),
                Some(std::slice::from_ref(&boundary)),
                None,
                &req("ec2:RunInstances", "*")
            ),
            Decision::ImplicitDeny
        );
        // Within the boundary ⇒ allowed.
        assert_eq!(
            evaluate(
                &[identity],
                Some(&[boundary]),
                None,
                &req("s3:GetObject", "*")
            ),
            Decision::Allowed
        );
    }

    #[test]
    fn string_condition_gates_match() {
        let doc = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{"StringEquals":{"aws:username":"alice"}}}]}"#,
        )
        .unwrap();
        let mut r = req("s3:GetObject", "*");
        assert_eq!(
            evaluate(std::slice::from_ref(&doc), None, None, &r),
            Decision::ImplicitDeny
        );
        r.context
            .insert("aws:username".into(), vec!["alice".into()]);
        assert_eq!(evaluate(&[doc], None, None, &r), Decision::Allowed);
    }

    #[test]
    fn null_condition_checks_presence() {
        let doc = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Null":{"aws:TokenIssueTime":"true"}}}]}"#,
        )
        .unwrap();
        // Key absent ⇒ Null:true satisfied ⇒ allowed.
        assert_eq!(
            evaluate(&[doc], None, None, &req("s3:Get", "*")),
            Decision::Allowed
        );
    }

    #[test]
    fn ip_cidr_matching() {
        for (address, cidr, expected) in [
            ("10.0.0.5", "10.0.0.0/24", true),
            ("10.0.1.5", "10.0.0.0/24", false),
            ("192.168.1.1", "192.168.1.1", true),
            ("192.168.1.1", "0.0.0.0/0", true),
            ("192.168.1.1", "192.168.1.1/32", true),
            ("::1", "::/0", true),
            ("::1", "::1/128", true),
            ("2001:db8:ffff::5", "2001:db8::1", true),
            ("::2", "::1/128", false),
            ("2001:db8:1::1234", "2001:db8:1::/64", true),
            ("2001:db8:2::1234", "2001:db8:1::/64", false),
            ("::1", "0.0.0.0/0", false),
            ("127.0.0.1", "::/0", false),
        ] {
            assert_eq!(
                ip_in_cidr(address, cidr),
                Some(expected),
                "{address} in {cidr}"
            );
        }
    }

    #[test]
    fn ipv6_ip_conditions_preserve_explicit_deny_and_negation() {
        let allow = PolicyDocument::parse(
            r#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#,
        )
        .unwrap();
        for operator in ["IpAddress", "NotIpAddress"] {
            let deny = PolicyDocument::parse(
                &serde_json::json!({"Statement":{
                    "Effect":"Deny","Action":"kms:Encrypt","Resource":"*",
                    "Condition":{operator:{"aws:SourceIp":"2001:db8:1::/64"}}
                }})
                .to_string(),
            )
            .unwrap();
            for (address, inside) in [
                ("2001:db8:1::42", true),
                ("2001:db8:2::42", false),
                ("127.0.0.1", false),
            ] {
                let mut request = req("kms:Encrypt", "*");
                request
                    .context
                    .insert("aws:sourceip".into(), vec![address.into()]);
                let denied = if operator == "IpAddress" {
                    inside
                } else {
                    !inside
                };
                assert_eq!(
                    evaluate(&[allow.clone(), deny.clone()], None, None, &request),
                    if denied {
                        Decision::ExplicitDeny
                    } else {
                        Decision::Allowed
                    },
                    "{operator} {address}"
                );
            }
        }
    }

    #[test]
    fn invalid_ip_prefixes_are_rejected_instead_of_defaulting_to_host_masks() {
        for operator in ["IpAddress", "NotIpAddress", "ForAnyValue:IpAddressIfExists"] {
            for value in [
                "10.0.0.1/33",
                "::/129",
                "10.0.0.1/no-prefix",
                "::/no-prefix",
                "::/-1",
                "::/+1",
                "::/256",
                "::/64/1",
                "[::1]/128",
                "bad-address",
                "::/",
            ] {
                let document = serde_json::json!({"Statement":{
                    "Effect":"Allow","Action":"*","Resource":"*","Condition":{operator:{"aws:SourceIp":value}}
                }}).to_string();
                assert!(
                    matches!(
                        PolicyDocument::parse(&document),
                        Err(IamStsError::MalformedPolicyDocument(_))
                    ),
                    "{operator} {value}"
                );
                assert_eq!(apply_operator("NotIpAddress", value, "::1"), None);
            }
        }
        assert_eq!(
            apply_operator("IpAddress", "::/0", "bad-context-address"),
            None
        );
        assert_eq!(
            apply_operator("NotIpAddress", "::/0", "bad-context-address"),
            None
        );
    }

    #[test]
    fn numeric_operator() {
        assert_eq!(apply_operator("NumericLessThan", "100", "50"), Some(true));
        assert_eq!(apply_operator("NumericLessThan", "100", "150"), Some(false));
    }
}

#[cfg(test)]
mod set_operator_tests {
    use super::*;
    #[test]
    fn condition_sets_preserve_any_all_negation_absence_and_unknown_fail_closed() {
        let values = vec!["alias/finance".into()];
        let context = BTreeMap::from([(
            "kms:resourcealiases".into(),
            vec!["alias/finance".into(), "alias/other".into()],
        )]);
        for (operator, expected) in [
            ("ForAnyValue:StringEquals", true),
            ("ForAllValues:StringEquals", false),
            ("ForAnyValue:StringNotEquals", true),
            ("ForAllValues:StringNotEquals", false),
            ("ForAnyValue:StringLike", true),
        ] {
            assert_eq!(
                eval_condition(operator, "kms:resourcealiases", &values, &context),
                expected,
                "{operator}"
            );
        }
        for (operator, expected) in [
            ("ForAnyValue:StringEquals", false),
            ("ForAllValues:StringEquals", true),
            ("ForAnyValue:StringEqualsIfExists", false),
            ("UnsupportedIfExists", false),
            ("NumericUnsupportedIfExists", false),
            ("ForSomeValue:StringEquals", false),
        ] {
            assert_eq!(
                eval_condition(operator, "absent", &values, &BTreeMap::new()),
                expected,
                "{operator}"
            );
        }
        for effect in ["Allow", "Deny"] {
            let doc = serde_json::json!({"Statement":{"Effect":effect,"Action":"kms:Decrypt","Resource":"*","Condition":{"UnsupportedIfExists":{"absent":"value"}}}});
            assert!(
                PolicyDocument::parse(&doc.to_string()).is_err(),
                "unsupported conditional {effect} must not be silently ignored"
            );
        }
        let allow = PolicyDocument::parse(
            r#"{"Statement":{"Effect":"Allow","Action":"kms:Decrypt","Resource":"*"}}"#,
        )
        .unwrap();
        let deny = PolicyDocument::parse(r#"{"Statement":{"Effect":"Deny","Action":"kms:Decrypt","Resource":"*","Condition":{"ForAnyValue:StringEquals":{"kms:ResourceAliases":"alias/finance"}}}}"#).unwrap();
        let request = EvalRequest {
            action: "kms:Decrypt".into(),
            resource: "arn:aws:kms:us-east-1:000000000000:key/example".into(),
            context,
        };
        assert_eq!(
            evaluate(&[allow, deny], None, None, &request),
            Decision::ExplicitDeny
        );
    }
    #[test]
    fn date_conditions_normalize_offsets_epochs_and_fractional_instants() {
        for (expected, actual) in [
            ("2020-01-01T00:00:00Z", "2019-12-31T19:00:00-05:00"),
            ("0", "1970-01-01T01:00:00+01:00"),
            ("1.25", "1970-01-01T00:00:01.250Z"),
            ("-0.5", "1969-12-31T23:59:59.500Z"),
        ] {
            assert_eq!(apply_operator("DateEquals", expected, actual), Some(true));
            assert_eq!(
                apply_operator("DateNotEquals", expected, actual),
                Some(false)
            );
        }
        assert_eq!(
            apply_operator(
                "DateGreaterThan",
                "2020-01-01T00:00:00Z",
                "2019-12-31T23:30:00-01:00"
            ),
            Some(true)
        );
        assert_eq!(
            apply_operator(
                "DateLessThan",
                "2020-01-01T00:00:00Z",
                "2020-01-01T00:30:00+01:00"
            ),
            Some(true)
        );
        assert_eq!(apply_operator("DateNotEquals", "0", "invalid"), Some(false));
        for value in [
            "invalid",
            "2020-13-01T00:00:00Z",
            "NaN",
            "Infinity",
            "1.",
            "1.1234567890",
        ] {
            let policy = serde_json::json!({"Statement":{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"ForAnyValue:DateGreaterThanIfExists":{"aws:CurrentTime":value}}}});
            assert!(
                PolicyDocument::parse(&policy.to_string()).is_err(),
                "{value}"
            );
        }
        assert!(PolicyDocument::parse(r#"{"Statement":{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateGreaterThan":{"aws:CurrentTime":946684800}}}}"#).is_ok());
    }
}
