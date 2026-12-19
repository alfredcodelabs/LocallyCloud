use crate::error::Error;
use serde::{Deserialize, Serialize};

pub(crate) const TARGET_PREFIX: &str = "AWSOrganizationsV20161128";
pub(crate) const CONTENT_TYPE: &str = "application/x-amz-json-1.1";
pub(crate) const MAX_REQUEST_BODY_BYTES: usize = 128 * 1024;

macro_rules! operations {
    ($($operation:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
        pub(crate) enum Operation { $($operation),+ }
        impl Operation {
            pub(crate) fn name(self) -> &'static str { match self { $(Self::$operation => stringify!($operation)),+ } }
        }
    };
}
operations! {
    CreateOrganization, DescribeOrganization, DeleteOrganization,
    InviteAccountToOrganization, AcceptHandshake, CancelHandshake, DeclineHandshake,
    DescribeHandshake, ListHandshakesForAccount, ListHandshakesForOrganization,
    ListAccounts, DescribeAccount, RemoveAccountFromOrganization, LeaveOrganization,
    ListRoots, ListAccountsForParent, EnableAWSServiceAccess, DisableAWSServiceAccess,
    ListAWSServiceAccessForOrganization,
    CreateAccount, CreateOrganizationalUnit, DeleteOrganizationalUnit, MoveAccount,
    DescribeOrganizationalUnit, ListOrganizationalUnitsForParent, UpdateOrganizationalUnit,
    CreatePolicy, UpdatePolicy, DeletePolicy, AttachPolicy, DetachPolicy, EnablePolicyType,
    DisablePolicyType, ListPolicies, ListPoliciesForTarget, ListTargetsForPolicy,
    DescribePolicy, DescribeEffectivePolicy, ListParents, EnableAllFeatures,
    RegisterDelegatedAdministrator, DeregisterDelegatedAdministrator,
}

pub(crate) fn operation(headers: &http::HeaderMap) -> Result<Operation, Error> {
    let target = headers
        .get("x-amz-target")
        .and_then(|header| header.to_str().ok())
        .ok_or(Error::UnknownOperation)?;
    let (prefix, action) = target.split_once('.').ok_or(Error::UnknownOperation)?;
    if prefix != TARGET_PREFIX || action.is_empty() || action.contains('.') {
        return Err(Error::UnknownOperation);
    }
    Operation::deserialize(
        serde::de::value::StrDeserializer::<serde::de::value::Error>::new(action),
    )
    .map_err(|_| Error::UnknownOperation)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct CreateOrganizationRequest {
    pub(crate) feature_set: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct Party {
    pub(crate) id: String,
    #[serde(rename = "Type")]
    pub(crate) kind: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct InviteRequest {
    pub(crate) target: Party,
    pub(crate) notes: Option<String>,
    pub(crate) tags: Option<Vec<serde_json::Value>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct HandshakeRequest {
    pub(crate) handshake_id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct AccountRequest {
    pub(crate) account_id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct ServiceRequest {
    pub(crate) service_principal: String,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct PageRequest {
    pub(crate) max_results: Option<usize>,
    pub(crate) next_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct ParentPageRequest {
    pub(crate) parent_id: String,
    pub(crate) max_results: Option<usize>,
    pub(crate) next_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct HandshakeFilter {
    pub(crate) action_type: Option<String>,
    pub(crate) parent_handshake_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct HandshakePageRequest {
    pub(crate) filter: Option<HandshakeFilter>,
    pub(crate) max_results: Option<usize>,
    pub(crate) next_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmptyRequest {}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cursor {
    pub(crate) operation: String,
    pub(crate) account: String,
    pub(crate) scope: String,
    pub(crate) after: String,
    pub(crate) max: usize,
}
