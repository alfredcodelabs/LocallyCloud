//! Service-owned roles used by native integrations.

use std::collections::BTreeMap;

use locallycloud_core::integration::dynamodb::{
    REPLICATION_ROLE_NAME, REPLICATION_SERVICE_PRINCIPAL,
};

use crate::error::IamStsError;
use crate::model::{now_iso8601, IamRole};
use crate::store::{Created, IamStore};
use crate::transaction::ResourceScope;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkedService {
    Athena,
    DynamoDbReplication,
    Ecs,
    Organizations,
    Ram,
}

impl LinkedService {
    const ALL: [Self; 5] = [
        Self::Athena,
        Self::DynamoDbReplication,
        Self::Ecs,
        Self::Organizations,
        Self::Ram,
    ];

    pub(crate) fn parse(service: &str) -> Result<Self, IamStsError> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.principal() == service)
            .ok_or_else(|| {
                crate::workload_identity::unsupported("CreateServiceLinkedRole.AWSServiceName")
            })
    }

    pub(crate) fn principal(self) -> &'static str {
        match self {
            Self::Athena => crate::workload_identity::ATHENA_SERVICE,
            Self::DynamoDbReplication => REPLICATION_SERVICE_PRINCIPAL,
            Self::Ecs => "ecs.amazonaws.com",
            Self::Organizations => "organizations.amazonaws.com",
            Self::Ram => "ram.amazonaws.com",
        }
    }

    pub(crate) fn role_name(self) -> &'static str {
        match self {
            Self::Athena => crate::workload_identity::ATHENA_ROLE,
            Self::DynamoDbReplication => REPLICATION_ROLE_NAME,
            Self::Ecs => "AWSServiceRoleForECS",
            Self::Organizations => "AWSServiceRoleForOrganizations",
            Self::Ram => "AWSServiceRoleForResourceAccessManager",
        }
    }

    pub(crate) fn policy_arn(self) -> Option<&'static str> {
        match self {
            Self::Athena => None,
            Self::DynamoDbReplication => Some("arn:aws:iam::aws:policy/aws-service-role/DynamoDBReplicationServiceRolePolicy"),
            Self::Ecs => Some("arn:aws:iam::aws:policy/aws-service-role/AmazonECSServiceRolePolicy"),
            Self::Organizations => Some("arn:aws:iam::aws:policy/aws-service-role/AWSOrganizationsServiceTrustPolicy"),
            Self::Ram => Some("arn:aws:iam::aws:policy/aws-service-role/AWSResourceAccessManagerServiceRolePolicy"),
        }
    }

    fn path(self) -> String {
        format!("/aws-service-role/{}/", self.principal())
    }

    pub(crate) fn arn(self, account: &str) -> String {
        if self == Self::Athena {
            return crate::workload_identity::slr_arn(account);
        }
        format!(
            "arn:aws:iam::{account}:role{}{}",
            self.path(),
            self.role_name()
        )
    }

    pub(crate) fn resource_scope(self, account: &str) -> ResourceScope {
        let mut scope = ResourceScope::default();
        scope
            .roles
            .insert((account.into(), self.role_name().into()));
        if let Some(policy) = self.policy_arn() {
            scope.policies.insert(("aws".into(), policy.into()));
            scope.policies.insert((account.into(), policy.into()));
        }
        scope
    }

    pub(crate) fn valid_role(self, role: &IamRole, account: &str) -> bool {
        role.arn == self.arn(account)
            && role.path == self.path()
            && self.canonical_trust(&role.assume_role_policy_document)
            && crate::policy::service_trust_allows(
                &role.assume_role_policy_document,
                self.principal(),
                &role.arn,
                &BTreeMap::new(),
            )
            && self.policy_arn().is_none_or(|policy| {
                role.attached_policies == [policy]
                    && role.inline_policies.is_empty()
                    && role.permission_boundary.is_none()
            })
    }

    fn canonical_trust(self, document: &str) -> bool {
        let Ok(document) = serde_json::from_str::<serde_json::Value>(document) else {
            return false;
        };
        let statement = match document.get("Statement") {
            Some(serde_json::Value::Object(_)) => document.get("Statement"),
            Some(serde_json::Value::Array(statements)) if statements.len() == 1 => {
                statements.first()
            }
            _ => None,
        };
        let Some(statement) = statement.and_then(serde_json::Value::as_object) else {
            return false;
        };
        if statement
            .keys()
            .any(|key| !matches!(key.as_str(), "Effect" | "Action" | "Principal" | "Sid"))
        {
            return false;
        }
        let singleton = |value: Option<&serde_json::Value>, expected: &str| match value {
            Some(serde_json::Value::String(value)) => value == expected,
            Some(serde_json::Value::Array(values)) => {
                matches!(values.as_slice(), [serde_json::Value::String(value)] if value == expected)
            }
            _ => false,
        };
        let principal = statement
            .get("Principal")
            .and_then(serde_json::Value::as_object);
        statement.get("Effect").and_then(serde_json::Value::as_str) == Some("Allow")
            && singleton(statement.get("Action"), "sts:AssumeRole")
            && principal.is_some_and(|principal| {
                principal.len() == 1 && singleton(principal.get("Service"), self.principal())
            })
    }

    pub(crate) fn create(
        self,
        store: &IamStore,
        account: &str,
        description: Option<String>,
    ) -> Result<IamRole, IamStsError> {
        // Require the seeded managed policy before reserving a role name.
        if let Some(policy) = self.policy_arn() {
            if store.get_policy("aws", policy).is_none() {
                return Err(crate::persistence::state_error(
                    "service-linked policy unavailable",
                ));
            }
        }
        let role = IamRole {
            role_name: self.role_name().into(),
            role_id: crate::ids::unique_id(crate::ids::ROLE),
            arn: self.arn(account),
            path: self.path(),
            create_date: now_iso8601(),
            assume_role_policy_document: serde_json::json!({
                "Version":"2012-10-17", "Statement":[{
                    "Effect":"Allow", "Principal":{"Service":self.principal()},
                    "Action":"sts:AssumeRole"
                }]
            })
            .to_string(),
            description,
            max_session_duration:
                locallycloud_core::integration::iam::DEFAULT_ROLE_MAX_SESSION_SECONDS,
            tags: BTreeMap::new(),
            attached_policies: self.policy_arn().into_iter().map(str::to_owned).collect(),
            inline_policies: BTreeMap::new(),
            permission_boundary: None,
        };
        match store.create_role(account, role) {
            Created::Inserted(role) => Ok(role),
            Created::AlreadyExists => Err(IamStsError::EntityAlreadyExists(
                "The service-linked role already exists".into(),
            )),
        }
    }
}

pub(crate) fn managed_policies() -> [(&'static str, &'static str, serde_json::Value); 4] {
    // AWS managed policy reference: AWSOrganizationsServiceTrustPolicy (v3) and
    // AWSResourceAccessManagerServiceRolePolicy (v1).
    [
        (
            "DynamoDBReplicationServiceRolePolicy",
            "v8",
            // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/DynamoDBReplicationServiceRolePolicy.html
            serde_json::json!({
                "Version":"2012-10-17", "Statement":[
                    {"Sid":"DynamoDBActionsNeededForSteadyStateReplication","Effect":"Allow","Resource":"*",
                     "Action":["dynamodb:GetItem","dynamodb:PutItem","dynamodb:UpdateItem","dynamodb:DeleteItem",
                         "dynamodb:DescribeTable","dynamodb:UpdateTable","dynamodb:Scan","dynamodb:DescribeStream",
                         "dynamodb:GetRecords","dynamodb:GetShardIterator","dynamodb:DescribeTimeToLive",
                         "dynamodb:UpdateTimeToLive","dynamodb:DescribeLimits","dynamodb:GetResourcePolicy",
                         "application-autoscaling:RegisterScalableTarget","application-autoscaling:DescribeScalableTargets",
                         "application-autoscaling:PutScalingPolicy","application-autoscaling:DescribeScalingPolicies",
                         "account:ListRegions"]},
                    {"Sid":"DynamoDBReplicationServiceRolePolicy","Effect":"Allow","Resource":"*",
                     "Action":["iam:CreateServiceLinkedRole"],
                     "Condition":{"StringEquals":{"iam:AWSServiceName":["dynamodb.application-autoscaling.amazonaws.com"]}}}
                ]
            }),
        ),
        (
            "AmazonECSServiceRolePolicy",
            "v24",
            // Permissions exercised by the native ECS and ALB integration.
            // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonECSServiceRolePolicy.html
            serde_json::json!({
                "Version":"2012-10-17",
                "Statement":[{
                    "Sid":"ECSTaskManagement",
                    "Effect":"Allow",
                    "Action":["ec2:DescribeSubnets", "elasticloadbalancing:DescribeTargetGroups",
                        "elasticloadbalancing:DescribeTargetHealth", "elasticloadbalancing:DescribeTargetGroupAttributes",
                        "elasticloadbalancing:RegisterTargets",
                        "elasticloadbalancing:DeregisterTargets"],
                    "Resource":"*"
                }]
            }),
        ),
        (
            "AWSOrganizationsServiceTrustPolicy",
            "v3",
            serde_json::json!({
                "Version":"2012-10-17", "Statement":[
                    {"Sid":"AllowDeletionOfServiceLinkedRoleForOrganizations", "Effect":"Allow",
                     "Action":["iam:DeleteRole"], "Resource":["arn:aws:iam::*:role/aws-service-role/organizations.amazonaws.com/*"]},
                    {"Sid":"AllowCreationOfServiceLinkedRoles", "Effect":"Allow",
                     "Action":["iam:CreateServiceLinkedRole"], "Resource":"*"},
                    {"Sid":"ListRolesSLR", "Effect":"Allow", "Action":"iam:ListRoles",
                     "Resource":"arn:aws:iam::*:role/aws-service-role/*"}
                ]
            }),
        ),
        (
            "AWSResourceAccessManagerServiceRolePolicy",
            "v1",
            serde_json::json!({
                "Version":"2012-10-17", "Statement":[
                    {"Effect":"Allow", "Action":["organizations:DescribeAccount",
                     "organizations:DescribeOrganization", "organizations:DescribeOrganizationalUnit",
                     "organizations:ListAccounts", "organizations:ListAccountsForParent",
                     "organizations:ListChildren", "organizations:ListOrganizationalUnitsForParent",
                     "organizations:ListParents", "organizations:ListRoots"], "Resource":"*"},
                    {"Sid":"AllowDeletionOfServiceLinkedRoleForResourceAccessManager", "Effect":"Allow",
                     "Action":["iam:DeleteRole"], "Resource":["arn:aws:iam::*:role/aws-service-role/ram.amazonaws.com/*"]}
                ]
            }),
        ),
    ]
}

pub(crate) fn service_policy_attachment_allowed(policy: &str, role: Option<&IamRole>) -> bool {
    if !policy.starts_with("arn:aws:iam::aws:policy/aws-service-role/") {
        return true;
    }
    LinkedService::ALL
        .into_iter()
        .find(|service| service.policy_arn() == Some(policy))
        .is_some_and(|service| {
            role.is_some_and(|role| {
                role.role_name == service.role_name() && role.path == service.path()
            })
        })
}

/// Service-link exemptions require the stored role's canonical identity and protected policy shape.
pub(crate) fn is_linked_role(role: &IamRole, account: &str) -> bool {
    LinkedService::ALL
        .into_iter()
        .any(|service| service.valid_role(role, account))
}

/// Ordinary role creation cannot manufacture a protected service-linked identity.
pub(crate) fn custom_role_path(path: &str) -> Result<String, IamStsError> {
    let path = crate::arn::normalize_path(path);
    if path.starts_with("/aws-service-role/") {
        return Err(IamStsError::AccessDenied(
            "Use CreateServiceLinkedRole for the reserved service-linked-role path".into(),
        ));
    }
    Ok(path)
}
