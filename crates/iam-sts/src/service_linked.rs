//! Service-owned roles needed by native Organizations and RAM integration.

use std::collections::BTreeMap;

use crate::error::IamStsError;
use crate::model::{now_iso8601, IamRole};
use crate::store::{Created, IamStore};
use crate::transaction::ResourceScope;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkedService {
    Athena,
    Organizations,
    Ram,
}

impl LinkedService {
    pub(crate) fn parse(service: &str) -> Result<Self, IamStsError> {
        match service {
            crate::workload_identity::ATHENA_SERVICE => Ok(Self::Athena),
            "organizations.amazonaws.com" => Ok(Self::Organizations),
            "ram.amazonaws.com" => Ok(Self::Ram),
            _ => Err(crate::workload_identity::unsupported(
                "CreateServiceLinkedRole.AWSServiceName",
            )),
        }
    }

    pub(crate) fn principal(self) -> &'static str {
        match self {
            Self::Athena => crate::workload_identity::ATHENA_SERVICE,
            Self::Organizations => "organizations.amazonaws.com",
            Self::Ram => "ram.amazonaws.com",
        }
    }

    pub(crate) fn role_name(self) -> &'static str {
        match self {
            Self::Athena => crate::workload_identity::ATHENA_ROLE,
            Self::Organizations => "AWSServiceRoleForOrganizations",
            Self::Ram => "AWSServiceRoleForResourceAccessManager",
        }
    }

    pub(crate) fn policy_arn(self) -> Option<&'static str> {
        match self {
            Self::Athena => None,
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

pub(crate) fn managed_policies() -> [(&'static str, &'static str, serde_json::Value); 2] {
    // AWS managed policy reference: AWSOrganizationsServiceTrustPolicy (v3) and
    // AWSResourceAccessManagerServiceRolePolicy (v1).
    [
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
    [LinkedService::Organizations, LinkedService::Ram]
        .into_iter()
        .find(|service| service.policy_arn() == Some(policy))
        .is_some_and(|service| {
            role.is_some_and(|role| {
                role.role_name == service.role_name() && role.path == service.path()
            })
        })
}
