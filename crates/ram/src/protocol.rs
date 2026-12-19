use crate::error::RamError;
use serde::Deserialize;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Operation {
    EnableSharingWithAwsOrganization,
    CreateResourceShare,
    AssociateResourceShare,
    DisassociateResourceShare,
    UpdateResourceShare,
    DeleteResourceShare,
    GetResourceShares,
    GetResourceShareAssociations,
    ListResources,
    ListPrincipals,
    ListPermissions,
    ListResourceSharePermissions,
    GetPermission,
    ListResourceTypes,
    GetResourcePolicies,
    TagResource,
    UntagResource,
    AssociateResourceSharePermission,
    DisassociateResourceSharePermission,
    GetResourceShareInvitations,
}

#[derive(Clone, Copy)]
pub(crate) struct Route {
    pub operation: Operation,
    pub name: &'static str,
    pub method: &'static str,
    pub path: &'static str,
}

const ROUTES: &[Route] = &[
    Route {
        operation: Operation::EnableSharingWithAwsOrganization,
        name: "EnableSharingWithAwsOrganization",
        method: "POST",
        path: "/enablesharingwithawsorganization",
    },
    Route {
        operation: Operation::CreateResourceShare,
        name: "CreateResourceShare",
        method: "POST",
        path: "/createresourceshare",
    },
    Route {
        operation: Operation::AssociateResourceShare,
        name: "AssociateResourceShare",
        method: "POST",
        path: "/associateresourceshare",
    },
    Route {
        operation: Operation::DisassociateResourceShare,
        name: "DisassociateResourceShare",
        method: "POST",
        path: "/disassociateresourceshare",
    },
    Route {
        operation: Operation::UpdateResourceShare,
        name: "UpdateResourceShare",
        method: "POST",
        path: "/updateresourceshare",
    },
    Route {
        operation: Operation::DeleteResourceShare,
        name: "DeleteResourceShare",
        method: "DELETE",
        path: "/deleteresourceshare",
    },
    Route {
        operation: Operation::GetResourceShares,
        name: "GetResourceShares",
        method: "POST",
        path: "/getresourceshares",
    },
    Route {
        operation: Operation::GetResourceShareAssociations,
        name: "GetResourceShareAssociations",
        method: "POST",
        path: "/getresourceshareassociations",
    },
    Route {
        operation: Operation::ListResources,
        name: "ListResources",
        method: "POST",
        path: "/listresources",
    },
    Route {
        operation: Operation::ListPrincipals,
        name: "ListPrincipals",
        method: "POST",
        path: "/listprincipals",
    },
    Route {
        operation: Operation::ListPermissions,
        name: "ListPermissions",
        method: "POST",
        path: "/listpermissions",
    },
    Route {
        operation: Operation::ListResourceSharePermissions,
        name: "ListResourceSharePermissions",
        method: "POST",
        path: "/listresourcesharepermissions",
    },
    Route {
        operation: Operation::GetPermission,
        name: "GetPermission",
        method: "POST",
        path: "/getpermission",
    },
    Route {
        operation: Operation::ListResourceTypes,
        name: "ListResourceTypes",
        method: "POST",
        path: "/listresourcetypes",
    },
    Route {
        operation: Operation::GetResourcePolicies,
        name: "GetResourcePolicies",
        method: "POST",
        path: "/getresourcepolicies",
    },
    Route {
        operation: Operation::TagResource,
        name: "TagResource",
        method: "POST",
        path: "/tagresource",
    },
    Route {
        operation: Operation::UntagResource,
        name: "UntagResource",
        method: "POST",
        path: "/untagresource",
    },
    Route {
        operation: Operation::AssociateResourceSharePermission,
        name: "AssociateResourceSharePermission",
        method: "POST",
        path: "/associateresourcesharepermission",
    },
    Route {
        operation: Operation::DisassociateResourceSharePermission,
        name: "DisassociateResourceSharePermission",
        method: "POST",
        path: "/disassociateresourcesharepermission",
    },
    Route {
        operation: Operation::GetResourceShareInvitations,
        name: "GetResourceShareInvitations",
        method: "POST",
        path: "/getresourceshareinvitations",
    },
];

pub(crate) fn route(method: &http::Method, path: &str) -> Result<Route, RamError> {
    ROUTES
        .iter()
        .find(|route| route.method == method.as_str() && route.path == path)
        .copied()
        .ok_or(RamError::UnknownOperation)
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Tag {
    pub key: String,
    pub value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Configuration {
    #[serde(default)]
    pub retain_sharing_on_account_leave_organization: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Create {
    pub name: String,
    #[serde(default)]
    pub resource_arns: Vec<String>,
    #[serde(default)]
    pub principals: Vec<String>,
    #[serde(default)]
    pub tags: Vec<Tag>,
    pub allow_external_principals: Option<bool>,
    pub client_token: Option<String>,
    #[serde(default)]
    pub permission_arns: Vec<String>,
    #[serde(default)]
    pub sources: Vec<String>,
    pub resource_share_configuration: Option<Configuration>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Associate {
    pub resource_share_arn: String,
    #[serde(default)]
    pub resource_arns: Vec<String>,
    #[serde(default)]
    pub principals: Vec<String>,
    pub client_token: Option<String>,
    #[serde(default)]
    pub sources: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Update {
    pub resource_share_arn: String,
    pub name: Option<String>,
    pub allow_external_principals: Option<bool>,
    pub client_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ShareToken {
    pub resource_share_arn: String,
    pub client_token: Option<String>,
}

#[derive(Clone, Copy, Deserialize)]
pub(crate) enum ResourceOwner {
    #[serde(rename = "SELF")]
    Own,
    #[serde(rename = "OTHER-ACCOUNTS")]
    Other,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum ShareStatus {
    Pending,
    Active,
    Failed,
    Deleting,
    Deleted,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TagFilter {
    pub tag_key: String,
    #[serde(default)]
    pub tag_values: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct GetShares {
    pub resource_owner: ResourceOwner,
    #[serde(default)]
    pub resource_share_arns: Vec<String>,
    pub resource_share_status: Option<ShareStatus>,
    pub name: Option<String>,
    #[serde(default)]
    pub tag_filters: Vec<TagFilter>,
    pub next_token: Option<String>,
    pub max_results: Option<usize>,
    pub permission_arn: Option<String>,
    pub permission_version: Option<i32>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum AssociationType {
    Resource,
    Principal,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum AssociationStatus {
    Associating,
    Associated,
    Failed,
    Disassociating,
    Disassociated,
    Suspended,
    Suspending,
    Restoring,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum RegionScope {
    All,
    Global,
    Regional,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum PermissionFilter {
    Aws,
    Local,
    All,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Associations {
    pub association_type: AssociationType,
    #[serde(default)]
    pub resource_share_arns: Vec<String>,
    pub resource_arn: Option<String>,
    pub principal: Option<String>,
    pub association_status: Option<AssociationStatus>,
    pub next_token: Option<String>,
    pub max_results: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Resources {
    pub resource_owner: ResourceOwner,
    pub principal: Option<String>,
    pub resource_type: Option<String>,
    #[serde(default)]
    pub resource_arns: Vec<String>,
    #[serde(default)]
    pub resource_share_arns: Vec<String>,
    pub resource_region_scope: Option<RegionScope>,
    pub next_token: Option<String>,
    pub max_results: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Principals {
    pub resource_owner: ResourceOwner,
    pub resource_arn: Option<String>,
    pub resource_type: Option<String>,
    #[serde(default)]
    pub principals: Vec<String>,
    #[serde(default)]
    pub resource_share_arns: Vec<String>,
    pub next_token: Option<String>,
    pub max_results: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Permissions {
    pub resource_type: Option<String>,
    pub permission_type: Option<PermissionFilter>,
    pub next_token: Option<String>,
    pub max_results: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct GetPermission {
    pub permission_arn: String,
    pub permission_version: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SharePermissions {
    pub resource_share_arn: String,
    pub next_token: Option<String>,
    pub max_results: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PermissionAssociation {
    pub resource_share_arn: String,
    pub permission_arn: String,
    pub replace: Option<bool>,
    pub client_token: Option<String>,
    pub permission_version: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PermissionDisassociation {
    pub resource_share_arn: String,
    pub permission_arn: String,
    pub client_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ResourceTypes {
    pub resource_region_scope: Option<RegionScope>,
    pub permission_type: Option<PermissionFilter>,
    pub next_token: Option<String>,
    pub max_results: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Policies {
    pub resource_arns: Vec<String>,
    pub principal: Option<String>,
    pub next_token: Option<String>,
    pub max_results: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TagResource {
    pub resource_share_arn: Option<String>,
    pub resource_arn: Option<String>,
    pub tags: Vec<Tag>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UntagResource {
    pub resource_share_arn: Option<String>,
    pub resource_arn: Option<String>,
    pub tag_keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Invitations {
    #[serde(default)]
    pub resource_share_invitation_arns: Vec<String>,
    pub next_token: Option<String>,
    pub max_results: Option<usize>,
}
