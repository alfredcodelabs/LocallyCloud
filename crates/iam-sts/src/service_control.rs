//! Service control policies restrict identity/resource grants; they never grant authority.
//! https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_syntax.html
use crate::policy::{evaluate, Decision, EvalRequest, PolicyDocument};
use locallycloud_core::integration::authorization::ResourcePolicyError;
use serde_json::Value;

pub(crate) fn parse(document: &str) -> Result<PolicyDocument, ResourcePolicyError> {
    let malformed = |message: &str| ResourcePolicyError::Malformed(message.into());
    let value: Value = serde_json::from_str(document).map_err(|_| malformed("invalid JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| malformed("policy must be an object"))?;
    for field in object.keys() {
        if !matches!(field.as_str(), "Version" | "Statement") {
            return Err(ResourcePolicyError::Unsupported(format!(
                "policy member {field}"
            )));
        }
    }
    if object
        .get("Version")
        .is_some_and(|version| version.as_str() != Some("2012-10-17"))
    {
        return Err(malformed("unsupported policy Version"));
    }
    if has_variables(&value) {
        return Err(ResourcePolicyError::Unsupported("policy variables".into()));
    }
    let statements = match object.get("Statement") {
        Some(Value::Array(items)) if !items.is_empty() => items.iter().collect::<Vec<_>>(),
        Some(statement @ Value::Object(_)) => vec![statement],
        _ => return Err(malformed("Statement must be a nonempty object or array")),
    };
    for statement in statements {
        let statement = statement
            .as_object()
            .ok_or_else(|| malformed("statement must be an object"))?;
        for field in statement.keys() {
            match field.as_str() {
                "Sid" | "Effect" | "Action" | "NotAction" | "Resource" | "NotResource"
                | "Condition" => {}
                "Principal" | "NotPrincipal" => {
                    return Err(malformed(
                        "SCP statements do not accept Principal or NotPrincipal",
                    ))
                }
                _ => {
                    return Err(ResourcePolicyError::Unsupported(format!(
                        "statement member {field}"
                    )))
                }
            }
        }
        if statement.get("Sid").is_some_and(|sid| !sid.is_string()) {
            return Err(malformed("Sid must be a string"));
        }
        if let Some(condition) = statement.get("Condition").and_then(Value::as_object) {
            for operator in condition.keys() {
                if !crate::policy::supports_condition_operator(operator) {
                    return Err(ResourcePolicyError::Unsupported(
                        "condition operator".into(),
                    ));
                }
            }
        }
    }
    let parsed =
        PolicyDocument::parse(document).map_err(|_| malformed("invalid service control policy"))?;
    for statement in &parsed.statements {
        for (operator, keys) in &statement.conditions {
            for (key, values) in keys {
                if !supported_condition_key(key) {
                    return Err(ResourcePolicyError::Unsupported(format!(
                        "condition key {key}"
                    )));
                }
                if matches!(
                    crate::policy::condition_operator_base(operator),
                    Some("Bool" | "Null")
                ) && values
                    .iter()
                    .any(|value| !matches!(value.as_str(), "true" | "false"))
                {
                    return Err(malformed("Bool and Null require true or false"));
                }
                if crate::policy::condition_operator_base(operator)
                    .is_some_and(|base| base.starts_with("Numeric"))
                    && values
                        .iter()
                        .any(|value| !value.parse::<f64>().is_ok_and(f64::is_finite))
                {
                    return Err(malformed("numeric conditions require finite numbers"));
                }
            }
        }
    }
    Ok(parsed)
}

/// Each hierarchy level is a union; every level must allow and any explicit deny wins.
pub(crate) fn allows(levels: &[Vec<PolicyDocument>], request: &EvalRequest) -> bool {
    levels
        .iter()
        .all(|policies| evaluate(policies, None, None, request) == Decision::Allowed)
}

fn has_variables(value: &Value) -> bool {
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::String(value) if value.contains("${") => return true,
            Value::Array(values) => pending.extend(values),
            Value::Object(values) => pending.extend(values.values()),
            _ => {}
        }
    }
    false
}

fn supported_condition_key(key: &str) -> bool {
    matches!(
        key,
        "aws:principalarn"
            | "aws:principalaccount"
            | "aws:principaltype"
            | "aws:userid"
            | "aws:principalisawsservice"
            | "aws:principalorgid"
            | "aws:sourceidentity"
            | "aws:requestedregion"
            | "aws:securetransport"
            | "aws:sourceip"
            | "aws:sourcevpc"
            | "aws:sourcevpce"
            | "aws:vpcsourceip"
            | "aws:sourcearn"
            | "aws:sourceaccount"
            | "aws:currenttime"
            | "aws:epochtime"
            | "aws:multifactorauthpresent"
            | "aws:tagkeys"
            | "sts:externalid"
            | "sts:rolesessionname"
            | "sts:sourceidentity"
            | "sts:transitivetagkeys"
            | "iam:passedtoservice"
            | "iam:awsservicename"
            | "iam:policyarn"
            | "organizations:serviceprincipal"
            | "events:source"
            | "events:detail-type"
            | "events:eventbusinvocation"
            | "s3:prefix"
            | "s3:delimiter"
            | "s3:max-keys"
            | "s3:if-none-match"
            | "s3:if-match"
            | "s3:x-amz-acl"
            | "s3:objectcreationoperation"
    ) || ["aws:principaltag/", "aws:requesttag/", "aws:resourcetag/"]
        .iter()
        .any(|prefix| {
            key.strip_prefix(prefix)
                .is_some_and(|suffix| !suffix.is_empty())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn unsupported_or_malformed_scp_fields_and_conditions_are_rejected_before_evaluation() {
        for field in ["Principal", "NotPrincipal", "IgnoredField"] {
            let mut statement = json!({"Effect":"Deny","Action":"*","Resource":"*"});
            statement[field] = json!("*");
            assert!(
                parse(&json!({"Statement":statement}).to_string()).is_err(),
                "{field}"
            );
        }
        for key in [
            "aws:ResourceAccount",
            "aws:ResourceOrgID",
            "aws:PrincipalOrgPaths",
            "aws:ViaAWSService",
            "aws:CalledVia",
        ] {
            let policy = json!({"Statement":{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringEquals":{key:"value"}}}});
            assert!(
                matches!(
                    parse(&policy.to_string()),
                    Err(ResourcePolicyError::Unsupported(_))
                ),
                "{key}"
            );
        }
        for operator in ["Bool", "Null"] {
            let policy = json!({"Statement":{"Effect":"Deny","Action":"*","Resource":"*","Condition":{operator:{"aws:SecureTransport":"invalid"}}}});
            assert!(
                matches!(
                    parse(&policy.to_string()),
                    Err(ResourcePolicyError::Malformed(_))
                ),
                "{operator}"
            );
        }
        assert!(parse(
            r#"{"Statement":{"Effect":"Deny","Action":"*","Resource":"${aws:username}"}}"#
        )
        .is_err());
        assert!(parse(
            r#"{"Statement":{"Effect":"Deny","Action":"*","Resource":"\u0024{aws:username}"}}"#
        )
        .is_err());
        assert!(parse(r#"{"Statement":{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"UnknownIfExists":{"aws:RequestedRegion":"us-east-1"}}}}"#).is_err());
    }
    #[test]
    fn scp_negated_action_resource_and_verified_condition_relationships() {
        let allow =
            parse(r#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#).unwrap();
        let deny=parse(r#"{"Statement":{"Effect":"Deny","NotAction":"iam:*","NotResource":"arn:aws:s3:::safe/*","Condition":{"StringNotEquals":{"aws:RequestedRegion":"us-east-1"}}}}"#).unwrap();
        let levels = vec![vec![allow, deny]];
        let mut request = EvalRequest {
            action: "s3:GetObject".into(),
            resource: "arn:aws:s3:::other/Key".into(),
            context: std::collections::BTreeMap::from([(
                "aws:requestedregion".into(),
                vec!["us-east-1".into()],
            )]),
        };
        assert!(allows(&levels, &request));
        request
            .context
            .insert("aws:requestedregion".into(), vec!["us-west-2".into()]);
        assert!(!allows(&levels, &request));
        request.resource = "arn:aws:s3:::safe/Key".into();
        assert!(allows(&levels, &request));
        request.resource = "arn:aws:s3:::other/Key".into();
        request.action = "iam:GetRole".into();
        assert!(allows(&levels, &request));
    }
}
