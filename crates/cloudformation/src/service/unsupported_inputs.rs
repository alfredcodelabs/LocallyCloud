//! Request members of dispatched operations that the SDK model defines but the native
//! stack model does not implement. They are rejected before admission or any effect,
//! instead of being silently ignored. Default values that match native behavior pass.

use crate::error::CfnError;
use crate::proto::Query;

/// How an unimplemented member is recognized as set to a non-default value.
#[derive(Clone, Copy)]
enum Member {
    /// A list or structure: set when a nested field has a value (empty encodes as `name=`).
    Nested(&'static str),
    /// A boolean whose `false` default matches native behavior.
    Flag(&'static str),
    /// A scalar; the listed value matches native behavior.
    Value(&'static str, Option<&'static str>),
}

const UPDATE_STACK: [Member; 6] = [
    Member::Nested("RollbackConfiguration"),
    Member::Nested("NotificationARNs"),
    Member::Nested("ResourceTypes"),
    Member::Nested("DeploymentConfig"),
    Member::Flag("DisableValidation"),
    Member::Flag("RetainExceptOnCreate"),
];

const CREATE_STACK: [Member; 7] = [
    Member::Nested("RollbackConfiguration"),
    Member::Nested("NotificationARNs"),
    Member::Nested("ResourceTypes"),
    Member::Nested("DeploymentConfig"),
    Member::Flag("DisableValidation"),
    Member::Flag("RetainExceptOnCreate"),
    Member::Value("TimeoutInMinutes", None),
];

const CREATE_CHANGE_SET: [Member; 11] = [
    Member::Nested("ResourceTypes"),
    Member::Nested("RollbackConfiguration"),
    Member::Nested("NotificationARNs"),
    Member::Value("ClientToken", None),
    Member::Nested("ResourcesToImport"),
    Member::Flag("IncludeNestedStacks"),
    Member::Value("OnStackFailure", Some("ROLLBACK")),
    Member::Flag("ImportExistingResources"),
    Member::Value("DeploymentMode", None),
    Member::Nested("DeploymentConfig"),
    Member::Flag("DisableValidation"),
];

fn unimplemented_members(operation: &str) -> &'static [Member] {
    match operation {
        "CreateStack" => &CREATE_STACK,
        "UpdateStack" => &UPDATE_STACK,
        "CreateChangeSet" => &CREATE_CHANGE_SET,
        "ExecuteChangeSet" => &[Member::Flag("RetainExceptOnCreate")],
        "DeleteStack" => &[
            Member::Value("DeletionMode", Some("STANDARD")),
            Member::Nested("DeploymentConfig"),
        ],
        "DescribeChangeSet" => &[Member::Flag("IncludePropertyValues")],
        "RollbackStack" => &[Member::Nested("DeploymentConfig")],
        "GetTemplateSummary" => &[
            Member::Value("StackSetName", None),
            Member::Value("CallAs", Some("SELF")),
            Member::Nested("TemplateSummaryConfig"),
        ],
        _ => &[],
    }
}

impl Member {
    fn name(self) -> &'static str {
        match self {
            Self::Nested(name) | Self::Flag(name) | Self::Value(name, _) => name,
        }
    }

    fn is_set(self, q: &Query) -> bool {
        match self {
            Self::Nested(name) => nested(q, name).next().is_some(),
            Self::Flag(name) => value(q, name).is_some_and(|value| value != "false"),
            Self::Value(name, default) => {
                value(q, name).is_some_and(|value| Some(value) != default)
            }
        }
    }
}

fn value<'a>(q: &'a Query, name: &str) -> Option<&'a str> {
    q.params
        .get(name)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

fn nested<'a>(q: &'a Query, name: &'a str) -> impl Iterator<Item = &'a String> + 'a {
    q.params
        .iter()
        .filter(move |(key, value)| {
            key.strip_prefix(name)
                .is_some_and(|rest| rest.starts_with('.'))
                && !value.is_empty()
        })
        .map(|(key, _)| key)
}

pub(super) fn reject(operation: &str, q: &Query) -> Result<(), CfnError> {
    match unimplemented_members(operation)
        .iter()
        .find(|member| member.is_set(q))
    {
        Some(member) => Err(CfnError::Unsupported(format!(
            "{} is not supported by the native CloudFormation stack model for {operation}",
            member.name()
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(body: &str) -> Query {
        Query::parse(body.as_bytes())
    }

    #[test]
    fn defaults_and_empty_collections_pass() {
        for (operation, body) in [
            ("CreateStack", "NotificationARNs=&ResourceTypes=&DisableValidation=false&RetainExceptOnCreate=false&RollbackConfiguration="),
            ("CreateChangeSet", "OnStackFailure=ROLLBACK&IncludeNestedStacks=false&NotificationARNs="),
            ("DeleteStack", "DeletionMode=STANDARD"),
            ("GetTemplateSummary", "CallAs=SELF"),
            ("DescribeStacks", "TimeoutInMinutes=5"),
        ] {
            assert!(reject(operation, &query(body)).is_ok(), "{operation} {body}");
        }
    }

    #[test]
    fn non_default_settings_are_rejected_by_name() {
        for (operation, body, member) in [
            ("CreateStack", "TimeoutInMinutes=5", "TimeoutInMinutes"),
            (
                "CreateStack",
                "NotificationARNs.member.1=arn:aws:sns:us-east-1:000000000000:t",
                "NotificationARNs",
            ),
            (
                "UpdateStack",
                "RollbackConfiguration.MonitoringTimeInMinutes=5",
                "RollbackConfiguration",
            ),
            (
                "UpdateStack",
                "RetainExceptOnCreate=true",
                "RetainExceptOnCreate",
            ),
            ("CreateChangeSet", "OnStackFailure=DELETE", "OnStackFailure"),
            (
                "CreateChangeSet",
                "ResourcesToImport.member.1.LogicalResourceId=Queue",
                "ResourcesToImport",
            ),
            (
                "ExecuteChangeSet",
                "RetainExceptOnCreate=true",
                "RetainExceptOnCreate",
            ),
            (
                "DeleteStack",
                "DeletionMode=FORCE_DELETE_STACK",
                "DeletionMode",
            ),
            (
                "DescribeChangeSet",
                "IncludePropertyValues=true",
                "IncludePropertyValues",
            ),
            (
                "GetTemplateSummary",
                "TemplateSummaryConfig.TreatUnrecognizedResourceTypesAsWarnings=true",
                "TemplateSummaryConfig",
            ),
        ] {
            let error = reject(operation, &query(body)).unwrap_err();
            assert_eq!(error.code(), "UnsupportedOperation");
            assert!(error.to_string().starts_with(member), "{error}");
        }
    }
}
