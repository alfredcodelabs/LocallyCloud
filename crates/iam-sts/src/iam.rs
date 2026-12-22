//! IAM control-plane operations.
//!
//! Each operation returns the inner `<{Action}Result>` XML body (empty for metadata-only
//! responses); the service layer wraps it in the Query response envelope and returns HTTP
//! 200. Errors carry the AWS code/status via [`IamStsError`].

use std::collections::BTreeMap;

use crate::arn::{build_iam_arn, matches_prefix, normalize_path};
use crate::error::IamStsError;
use crate::ids;
use crate::model::{
    now_iso8601, tags_xml, urlencode_doc, AccessKey, IamGroup, IamPolicy, IamRole, IamUser,
    InstanceProfile, PolicyVersion,
};
use crate::policy::{evaluate, Decision, EvalRequest, PolicyDocument};
use crate::query::{text_el, xml_escape, QueryRequest};
use crate::store::{Created, IamStore};

/// The inner XML result body of a successful operation.
pub type OpResult = Result<String, IamStsError>;

/// Maximum versions per managed policy (AWS limit).
const MAX_POLICY_VERSIONS: usize = 5;
/// Maximum access keys per user (AWS limit).
const MAX_ACCESS_KEYS: usize = 2;
/// Default role max session duration (seconds).
use locallycloud_core::integration::iam::DEFAULT_ROLE_MAX_SESSION_SECONDS as DEFAULT_MAX_SESSION_DURATION;

fn no_such_entity(what: &str) -> IamStsError {
    IamStsError::NoSuchEntity(format!("{what} cannot be found"))
}

fn tags_map(pairs: Vec<(String, String)>) -> BTreeMap<String, String> {
    pairs.into_iter().collect()
}

/// `<member>...<member>` wrapper for a list of pre-serialized members.
fn members(items: impl IntoIterator<Item = String>) -> String {
    items.into_iter().collect()
}

pub fn get_account_summary(store: &IamStore, account: &str) -> OpResult {
    // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html
    const USERS_QUOTA: usize = 5_000;
    const GROUPS_QUOTA: usize = 300;
    const ROLES_QUOTA: usize = 1_000;
    const POLICIES_QUOTA: usize = 1_500;
    const INSTANCE_PROFILES_QUOTA: usize = 1_000;

    const ROOT_MFA_DISABLED: usize = 0;
    let usage = store.account_usage(account)?;
    let entries: String = [
        ("AccountMFAEnabled", ROOT_MFA_DISABLED),
        ("Users", usage.users),
        ("UsersQuota", USERS_QUOTA),
        ("Groups", usage.groups),
        ("GroupsQuota", GROUPS_QUOTA),
        ("Roles", usage.roles),
        ("RolesQuota", ROLES_QUOTA),
        ("Policies", usage.policies),
        ("PoliciesQuota", POLICIES_QUOTA),
        ("InstanceProfiles", usage.instance_profiles),
        ("InstanceProfilesQuota", INSTANCE_PROFILES_QUOTA),
        ("AccessKeysPerUserQuota", MAX_ACCESS_KEYS),
        ("VersionsPerPolicyQuota", MAX_POLICY_VERSIONS),
    ]
    .into_iter()
    .map(|(key, value)| format!("<entry><key>{key}</key><value>{value}</value></entry>"))
    .collect();
    Ok(format!("<SummaryMap>{entries}</SummaryMap>"))
}

// ============================ Users ============================================

pub fn create_user(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let boundary = q
        .get("PermissionsBoundary")
        .map(|arn| permissions_boundary_policy(store, account, arn))
        .transpose()?;
    let name = q.require("UserName")?;
    let path = normalize_path(q.get("Path").unwrap_or("/"));
    let user = IamUser {
        user_name: name.to_string(),
        user_id: ids::unique_id(ids::USER),
        arn: build_iam_arn(account, "user", &path, name),
        path,
        create_date: now_iso8601(),
        tags: tags_map(q.tags("Tags.member")),
        attached_policies: Vec::new(),
        inline_policies: BTreeMap::new(),
        groups: Vec::new(),
        permission_boundary: boundary,
        access_keys: Vec::new(),
    };
    match store.create_user(account, user) {
        Created::Inserted(u) => Ok(u.xml()),
        Created::AlreadyExists => Err(IamStsError::EntityAlreadyExists(format!(
            "user {name} already exists"
        ))),
    }
}

pub fn get_user(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    // GetUser with no UserName returns the caller; locallycloud has no caller user, so it
    // requires an explicit UserName.
    let name = q.require("UserName")?;
    let user = store
        .get_user(account, name)
        .ok_or_else(|| no_such_entity("user"))?;
    Ok(user.xml())
}

pub fn delete_user(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("UserName")?;
    let user = store
        .get_user(account, name)
        .ok_or_else(|| no_such_entity("user"))?;
    if !user.attached_policies.is_empty()
        || !user.groups.is_empty()
        || !user.inline_policies.is_empty()
    {
        return Err(IamStsError::DeleteConflict(format!(
            "user {name} has attached resources and cannot be deleted"
        )));
    }
    store.remove_user(account, name);
    Ok(String::new())
}

pub fn update_user(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("UserName")?;
    let new_name = q.get("NewUserName");
    let new_path = q.get("NewPath").map(normalize_path);
    if store.get_user(account, name).is_none() {
        return Err(no_such_entity("user"));
    }
    if let Some(new_name) = new_name {
        if new_name != name && store.get_user(account, new_name).is_some() {
            return Err(IamStsError::EntityAlreadyExists(format!(
                "user {new_name} already exists"
            )));
        }
        if new_name != name {
            let mut user = store
                .remove_user(account, name)
                .ok_or_else(|| no_such_entity("user"))?;
            user.user_name = new_name.to_string();
            if let Some(p) = &new_path {
                user.path = p.clone();
            }
            user.arn = build_iam_arn(account, "user", &user.path, new_name);
            store.create_user(account, user);
            return Ok(String::new());
        }
    }
    if let Some(p) = new_path {
        store.update_user(account, name, |u| {
            u.path = p.clone();
            u.arn = build_iam_arn(account, "user", &p, &u.user_name);
        });
    }
    Ok(String::new())
}

pub fn list_users(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let prefix = q.get("PathPrefix");
    let mut users: Vec<IamUser> = store
        .list_users(account)
        .into_iter()
        .filter(|u| matches_prefix(&u.path, prefix))
        .collect();
    users.sort_by(|a, b| a.user_name.cmp(&b.user_name));
    let body = members(users.iter().map(|u| u.member_xml()));
    Ok(format!(
        "<Users>{body}</Users><IsTruncated>false</IsTruncated>"
    ))
}

pub fn tag_user(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("UserName")?;
    let tags = tags_map(q.tags("Tags.member"));
    if !store.update_user(account, name, |u| u.tags.extend(tags.clone())) {
        return Err(no_such_entity("user"));
    }
    Ok(String::new())
}

pub fn untag_user(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("UserName")?;
    let keys = q.list("TagKeys.member");
    if !store.update_user(account, name, |u| u.tags.retain(|k, _| !keys.contains(k))) {
        return Err(no_such_entity("user"));
    }
    Ok(String::new())
}

pub fn list_user_tags(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    crate::tag_pagination::list(store, account, crate::tag_pagination::TagKind::User, q)
}

// ============================ Groups ===========================================

pub fn create_group(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("GroupName")?;
    let path = normalize_path(q.get("Path").unwrap_or("/"));
    let group = IamGroup {
        group_name: name.to_string(),
        group_id: ids::unique_id(ids::GROUP),
        arn: build_iam_arn(account, "group", &path, name),
        path,
        create_date: now_iso8601(),
        members: Vec::new(),
        attached_policies: Vec::new(),
        inline_policies: BTreeMap::new(),
    };
    match store.create_group(account, group) {
        Created::Inserted(g) => Ok(g.xml()),
        Created::AlreadyExists => Err(IamStsError::EntityAlreadyExists(format!(
            "group {name} already exists"
        ))),
    }
}

pub fn get_group(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("GroupName")?;
    let group = store
        .get_group(account, name)
        .ok_or_else(|| no_such_entity("group"))?;
    let member_users: Vec<IamUser> = group
        .members
        .iter()
        .filter_map(|m| store.get_user(account, m))
        .collect();
    let users_xml = members(member_users.iter().map(|u| u.member_xml()));
    Ok(format!(
        "{}<Users>{users_xml}</Users><IsTruncated>false</IsTruncated>",
        group.xml()
    ))
}

pub fn list_groups(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let prefix = q.get("PathPrefix");
    let mut groups: Vec<IamGroup> = store
        .list_groups(account)
        .into_iter()
        .filter(|g| matches_prefix(&g.path, prefix))
        .collect();
    groups.sort_by(|a, b| a.group_name.cmp(&b.group_name));
    let body = members(groups.iter().map(|g| g.member_xml()));
    Ok(format!(
        "<Groups>{body}</Groups><IsTruncated>false</IsTruncated>"
    ))
}

pub fn add_user_to_group(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let group_name = q.require("GroupName")?;
    let user_name = q.require("UserName")?;
    if store.get_group(account, group_name).is_none() {
        return Err(no_such_entity("group"));
    }
    if store.get_user(account, user_name).is_none() {
        return Err(no_such_entity("user"));
    }
    store.update_group(account, group_name, |g| {
        if !g.members.contains(&user_name.to_string()) {
            g.members.push(user_name.to_string());
        }
    });
    store.update_user(account, user_name, |u| {
        if !u.groups.contains(&group_name.to_string()) {
            u.groups.push(group_name.to_string());
        }
    });
    Ok(String::new())
}

pub fn remove_user_from_group(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let group_name = q.require("GroupName")?;
    let user_name = q.require("UserName")?;
    if store.get_group(account, group_name).is_none() {
        return Err(no_such_entity("group"));
    }
    if store.get_user(account, user_name).is_none() {
        return Err(no_such_entity("user"));
    }
    store.update_group(account, group_name, |g| {
        g.members.retain(|m| m != user_name)
    });
    store.update_user(account, user_name, |u| {
        u.groups.retain(|gname| gname != group_name)
    });
    Ok(String::new())
}

pub fn list_groups_for_user(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let user_name = q.require("UserName")?;
    let user = store
        .get_user(account, user_name)
        .ok_or_else(|| no_such_entity("user"))?;
    let groups: Vec<IamGroup> = user
        .groups
        .iter()
        .filter_map(|g| store.get_group(account, g))
        .collect();
    let body = members(groups.iter().map(|g| g.member_xml()));
    Ok(format!(
        "<Groups>{body}</Groups><IsTruncated>false</IsTruncated>"
    ))
}

pub fn delete_group(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("GroupName")?;
    let group = store
        .get_group(account, name)
        .ok_or_else(|| no_such_entity("group"))?;
    if !group.attached_policies.is_empty()
        || !group.inline_policies.is_empty()
        || !group.members.is_empty()
    {
        return Err(IamStsError::DeleteConflict(format!(
            "group {name} has attached resources and cannot be deleted"
        )));
    }
    store.remove_group(account, name);
    Ok(String::new())
}

// ============================ Roles ============================================

fn max_session_duration(q: &QueryRequest) -> Result<Option<u32>, IamStsError> {
    q.get("MaxSessionDuration")
        .map(|value| match value.parse::<u32>() {
            Ok(duration @ 3600..=43200) => Ok(duration),
            _ => Err(IamStsError::ValidationError(
                "MaxSessionDuration must be between 3600 and 43200".into(),
            )),
        })
        .transpose()
}

const MAX_ROLE_DESCRIPTION_CHARS: usize = 1000;

/// `Description` as sent: absent is `None`; an empty value clears it on update.
fn role_description(q: &QueryRequest) -> Result<Option<&str>, IamStsError> {
    match q.get_raw("Description") {
        Some(description) if description.chars().count() > MAX_ROLE_DESCRIPTION_CHARS => {
            Err(IamStsError::ValidationError(format!(
                "Description must contain at most {MAX_ROLE_DESCRIPTION_CHARS} characters"
            )))
        }
        description => Ok(description),
    }
}

pub fn create_role(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let boundary = q
        .get("PermissionsBoundary")
        .map(|arn| permissions_boundary_policy(store, account, arn))
        .transpose()?;
    let name = q.require("RoleName")?;
    let trust = q.require("AssumeRolePolicyDocument")?;
    PolicyDocument::parse_trust(trust)?;
    let path = crate::service_linked::custom_role_path(q.get("Path").unwrap_or("/"))?;
    let max_session = max_session_duration(q)?.unwrap_or(DEFAULT_MAX_SESSION_DURATION);
    let role = IamRole {
        role_name: name.to_string(),
        role_id: ids::unique_id(ids::ROLE),
        arn: build_iam_arn(account, "role", &path, name),
        path,
        create_date: now_iso8601(),
        assume_role_policy_document: trust.to_string(),
        description: role_description(q)?
            .filter(|description| !description.is_empty())
            .map(str::to_string),
        max_session_duration: max_session,
        tags: tags_map(q.tags("Tags.member")),
        attached_policies: Vec::new(),
        inline_policies: BTreeMap::new(),
        permission_boundary: boundary,
    };
    match store.create_role(account, role) {
        Created::Inserted(r) => Ok(r.xml()),
        Created::AlreadyExists => Err(IamStsError::EntityAlreadyExists(format!(
            "role {name} already exists"
        ))),
    }
}

pub fn get_role(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("RoleName")?;
    let role = store
        .get_role(account, name)
        .ok_or_else(|| no_such_entity("role"))?;
    Ok(role.xml())
}

pub fn list_roles(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let prefix = q.get("PathPrefix");
    let mut roles: Vec<IamRole> = store
        .list_roles(account)
        .into_iter()
        .filter(|r| matches_prefix(&r.path, prefix))
        .collect();
    roles.sort_by(|a, b| a.role_name.cmp(&b.role_name));
    let body = members(roles.iter().map(|r| r.member_xml()));
    Ok(format!(
        "<Roles>{body}</Roles><IsTruncated>false</IsTruncated>"
    ))
}

pub fn update_role(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("RoleName")?;
    // A present but empty Description clears it, as in IAM.
    let description = role_description(q)?
        .map(|description| (!description.is_empty()).then(|| description.to_string()));
    let max_session = max_session_duration(q)?;
    if !store.update_role(account, name, |r| {
        if let Some(description) = description {
            r.description = description;
        }
        if let Some(m) = max_session {
            r.max_session_duration = m;
        }
    }) {
        return Err(no_such_entity("role"));
    }
    Ok(String::new())
}

pub fn update_assume_role_policy(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("RoleName")?;
    let trust = q.require("PolicyDocument")?.to_string();
    if store.get_role(account, name).is_none() {
        return Err(no_such_entity("role"));
    }
    PolicyDocument::parse_trust(&trust)?;
    if !store.update_role(account, name, |role| {
        role.assume_role_policy_document = trust
    }) {
        return Err(no_such_entity("role"));
    }
    Ok(String::new())
}

pub fn tag_role(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("RoleName")?;
    let tags = tags_map(q.tags("Tags.member"));
    if !store.update_role(account, name, |r| r.tags.extend(tags.clone())) {
        return Err(no_such_entity("role"));
    }
    Ok(String::new())
}

pub fn untag_role(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("RoleName")?;
    let keys = q.list("TagKeys.member");
    if !store.update_role(account, name, |r| r.tags.retain(|k, _| !keys.contains(k))) {
        return Err(no_such_entity("role"));
    }
    Ok(String::new())
}

pub fn list_role_tags(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    crate::tag_pagination::list(store, account, crate::tag_pagination::TagKind::Role, q)
}

pub fn delete_role(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("RoleName")?;
    let role = store
        .get_role(account, name)
        .ok_or_else(|| no_such_entity("role"))?;
    if !role.attached_policies.is_empty() || !role.inline_policies.is_empty() {
        return Err(IamStsError::DeleteConflict(format!(
            "role {name} has attached policies and cannot be deleted"
        )));
    }
    store.remove_role(account, name);
    Ok(String::new())
}

// ============================ Managed policies =================================

fn reject_if_aws_managed(policy: &IamPolicy) -> Result<(), IamStsError> {
    if policy.is_aws_managed {
        Err(IamStsError::AccessDenied(
            "AWS-managed policies cannot be modified".into(),
        ))
    } else {
        Ok(())
    }
}

/// Short policy name from a policy ARN (`...:policy<path><name>` → `name`).
fn policy_name_from_arn(arn: &str) -> &str {
    arn.rsplit('/').next().unwrap_or(arn)
}

pub fn create_policy(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("PolicyName")?;
    let document = q.require("PolicyDocument")?.to_string();
    PolicyDocument::parse(&document)?;
    let path = normalize_path(q.get("Path").unwrap_or("/"));
    let arn = build_iam_arn(account, "policy", &path, name);
    let now = now_iso8601();
    let policy = IamPolicy {
        policy_name: name.to_string(),
        policy_id: ids::unique_id(ids::POLICY),
        arn: arn.clone(),
        path,
        create_date: now.clone(),
        update_date: Some(now.clone()),
        is_attachable: Some(true),
        default_version_id: "v1".to_string(),
        versions: vec![PolicyVersion {
            version_id: "v1".to_string(),
            document,
            is_default: true,
            create_date: now,
        }],
        attachment_count: 0,
        description: q.get("Description").map(str::to_string),
        tags: tags_map(q.tags("Tags.member")),
        is_aws_managed: false,
    };
    match store.insert_policy(account, policy) {
        Created::Inserted(p) => Ok(p.xml(0)),
        Created::AlreadyExists => Err(IamStsError::EntityAlreadyExists(format!(
            "policy {name} already exists"
        ))),
    }
}

pub fn get_policy(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let arn = q.require("PolicyArn")?;
    let policy = lookup_policy(store, account, arn)?;
    Ok(policy.xml(store.policy_boundary_usage_count(account, arn)))
}

pub fn list_policies(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let scope = q.get("Scope").unwrap_or("All");
    let want_aws = match scope {
        "All" => None,
        "AWS" => Some(true),
        "Local" => Some(false),
        other => {
            return Err(IamStsError::ValidationError(format!(
                "invalid Scope {other}"
            )))
        }
    };
    let prefix = q.get("PathPrefix");
    let mut policies = Vec::new();
    if want_aws != Some(true) {
        policies.extend(store.list_policies(account));
    }
    if want_aws != Some(false) {
        policies.extend(store.list_policies("aws"));
    }
    policies.retain(|p| matches_prefix(&p.path, prefix));
    policies.sort_by(|a, b| a.policy_name.cmp(&b.policy_name));
    let body = members(policies.iter().map(|p| p.member_xml()));
    Ok(format!(
        "<Policies>{body}</Policies><IsTruncated>false</IsTruncated>"
    ))
}

pub fn delete_policy(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let arn = q.require("PolicyArn")?;
    let policy = lookup_policy(store, account, arn)?;
    reject_if_aws_managed(&policy)?;
    if policy.attachment_count > 0 {
        return Err(IamStsError::DeleteConflict(format!(
            "policy {arn} is attached and cannot be deleted"
        )));
    }
    if store.policy_boundary_usage_count(account, arn) != 0 {
        return Err(IamStsError::DeleteConflict(
            "policy is in use as a permissions boundary and cannot be deleted".into(),
        ));
    }
    store.remove_policy(account, arn);
    Ok(String::new())
}

pub fn tag_policy(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let arn = q.require("PolicyArn")?;
    let tags = tags_map(q.tags("Tags.member"));
    lookup_policy(store, account, arn)?;
    store.update_policy(account, arn, |p| p.tags.extend(tags.clone()));
    Ok(String::new())
}

pub fn untag_policy(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let arn = q.require("PolicyArn")?;
    let keys = q.list("TagKeys.member");
    lookup_policy(store, account, arn)?;
    store.update_policy(account, arn, |p| p.tags.retain(|k, _| !keys.contains(k)));
    Ok(String::new())
}

pub fn list_policy_tags(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    crate::tag_pagination::list(store, account, crate::tag_pagination::TagKind::Policy, q)
}

fn lookup_policy(store: &IamStore, account: &str, arn: &str) -> Result<IamPolicy, IamStsError> {
    store
        .get_policy(account, arn)
        .or_else(|| store.get_policy("aws", arn))
        .ok_or_else(|| no_such_entity("policy"))
}

// ============================ Policy versions ==================================

pub fn create_policy_version(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let arn = q.require("PolicyArn")?;
    let document = q.require("PolicyDocument")?.to_string();
    let set_default = q.get("SetAsDefault").map(|v| v == "true").unwrap_or(false);
    let policy = lookup_policy(store, account, arn)?;
    reject_if_aws_managed(&policy)?;
    if policy.versions.len() >= MAX_POLICY_VERSIONS {
        return Err(IamStsError::LimitExceeded(format!(
            "policy {arn} already has the maximum of {MAX_POLICY_VERSIONS} versions"
        )));
    }
    PolicyDocument::parse(&document)?;
    let next = policy
        .versions
        .iter()
        .filter_map(|v| v.version_id.trim_start_matches('v').parse::<u32>().ok())
        .max()
        .unwrap_or(0)
        + 1;
    let version_id = format!("v{next}");
    let version = PolicyVersion {
        version_id,
        document,
        is_default: set_default,
        create_date: now_iso8601(),
    };
    let result = version.xml();
    if !store.update_policy(account, arn, |policy| {
        if set_default {
            for previous in &mut policy.versions {
                previous.is_default = false;
            }
            policy.default_version_id.clone_from(&version.version_id);
        }
        policy.update_date = Some(version.create_date.clone());
        policy.versions.push(version);
    }) {
        return Err(no_such_entity("policy"));
    }
    Ok(result)
}

pub fn get_policy_version(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let arn = q.require("PolicyArn")?;
    let version_id = q.require("VersionId")?;
    let policy = lookup_policy(store, account, arn)?;
    let version = policy
        .versions
        .iter()
        .find(|v| v.version_id == version_id)
        .ok_or_else(|| no_such_entity("policy version"))?;
    Ok(version.xml())
}

pub fn list_policy_versions(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let arn = q.require("PolicyArn")?;
    let policy = lookup_policy(store, account, arn)?;
    let body = members(policy.versions.iter().map(PolicyVersion::member_xml));
    Ok(format!(
        "<Versions>{body}</Versions><IsTruncated>false</IsTruncated>"
    ))
}

pub fn set_default_policy_version(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let arn = q.require("PolicyArn")?;
    let version_id = q.require("VersionId")?.to_string();
    let policy = lookup_policy(store, account, arn)?;
    reject_if_aws_managed(&policy)?;
    if !policy.versions.iter().any(|v| v.version_id == version_id) {
        return Err(no_such_entity("policy version"));
    }
    store.update_policy(account, arn, |p| {
        for v in &mut p.versions {
            v.is_default = v.version_id == version_id;
        }
        p.default_version_id = version_id.clone();
    });
    Ok(String::new())
}

pub fn delete_policy_version(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let arn = q.require("PolicyArn")?;
    let version_id = q.require("VersionId")?;
    let policy = lookup_policy(store, account, arn)?;
    reject_if_aws_managed(&policy)?;
    if policy.default_version_id == version_id {
        return Err(IamStsError::DeleteConflict(
            "the default policy version cannot be deleted".into(),
        ));
    }
    if !policy.versions.iter().any(|v| v.version_id == version_id) {
        return Err(no_such_entity("policy version"));
    }
    store.update_policy(account, arn, |p| {
        p.versions.retain(|v| v.version_id != version_id)
    });
    Ok(String::new())
}

/// Seed the read-only AWS-managed policy catalog under `arn:aws:iam::aws:policy` (account
/// key `aws`), idempotently. Includes the common Lambda execution-role policies and
/// `AWSXrayWriteOnlyAccess` (attached by SAM to traced functions).
pub fn seed_aws_managed_policies(store: &IamStore) {
    // A wildcard action here lets a basic Lambda role access unrelated services.
    const MANAGED: &[(&str, &str, &str)] = &[
        ("AmazonAPIGatewayPushToCloudWatchLogs", "v1", "logs:CreateLogGroup,logs:CreateLogStream,logs:DescribeLogGroups,logs:DescribeLogStreams,logs:PutLogEvents,logs:GetLogEvents,logs:FilterLogEvents"),
        // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonECSTaskExecutionRolePolicy.html
        ("AmazonECSTaskExecutionRolePolicy", "v1", "ecr:GetAuthorizationToken,ecr:BatchCheckLayerAvailability,ecr:GetDownloadUrlForLayer,ecr:BatchGetImage,logs:CreateLogStream,logs:PutLogEvents"),
        ("AWSLambdaBasicExecutionRole", "v1", "logs:CreateLogGroup,logs:CreateLogStream,logs:PutLogEvents"),
        ("AWSLambdaVPCAccessExecutionRole", "v3", "logs:CreateLogGroup,logs:CreateLogStream,logs:PutLogEvents,ec2:CreateNetworkInterface,ec2:DescribeNetworkInterfaces,ec2:DescribeSubnets,ec2:DeleteNetworkInterface,ec2:AssignPrivateIpAddresses,ec2:UnassignPrivateIpAddresses"),
        ("AWSLambdaSQSQueueExecutionRole", "v1", "sqs:ReceiveMessage,sqs:DeleteMessage,sqs:GetQueueAttributes,logs:CreateLogGroup,logs:CreateLogStream,logs:PutLogEvents"),
        ("AWSLambdaDynamoDBExecutionRole", "v1", "dynamodb:DescribeStream,dynamodb:GetRecords,dynamodb:GetShardIterator,dynamodb:ListStreams,logs:CreateLogGroup,logs:CreateLogStream,logs:PutLogEvents"),
        ("AWSLambdaKinesisExecutionRole", "v2", "kinesis:DescribeStream,kinesis:DescribeStreamSummary,kinesis:GetRecords,kinesis:GetShardIterator,kinesis:ListShards,kinesis:ListStreams,kinesis:SubscribeToShard,logs:CreateLogGroup,logs:CreateLogStream,logs:PutLogEvents"),
    ];
    // AWS managed policy reference default versions. Preserve statement-level restrictions.
    // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonEC2ContainerServiceforEC2Role.html
    // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMManagedInstanceCore.html
    let managed_instance_roles = [
        (
            "/service-role/",
            "AmazonEC2ContainerServiceforEC2Role",
            "v10",
            include_str!("managed_policies/AmazonEC2ContainerServiceforEC2Role-v10.json"),
        ),
        (
            "/",
            "AmazonSSMManagedInstanceCore",
            "v2",
            include_str!("managed_policies/AmazonSSMManagedInstanceCore-v2.json"),
        ),
    ];
    let now = now_iso8601();
    let service_role = MANAGED.iter().map(|(name, version, actions)| {
        let document = serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": actions.split(',').collect::<Vec<_>>(),
                "Resource": "*"
            }]
        });
        ("/service-role/", *name, *version, document.to_string())
    });
    // Document as published in the AWS managed policy reference (default version v2).
    let xray_write_only = (
        "/",
        "AWSXrayWriteOnlyAccess",
        "v2",
        serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": [
                    "xray:PutTraceSegments",
                    "xray:PutTelemetryRecords",
                    "xray:GetSamplingRules",
                    "xray:GetSamplingTargets",
                    "xray:GetSamplingStatisticSummaries"
                ],
                "Resource": ["*"]
            }]
        })
        .to_string(),
    );
    let linked =
        crate::service_linked::managed_policies()
            .into_iter()
            .map(|(name, version, document)| {
                ("/aws-service-role/", name, version, document.to_string())
            });
    for (path, name, version, document) in service_role
        .chain(std::iter::once(xray_write_only))
        .chain(linked)
        .chain(
            managed_instance_roles
                .into_iter()
                .map(|(path, name, version, document)| (path, name, version, document.to_owned())),
        )
    {
        let arn = format!("arn:aws:iam::aws:policy{path}{name}");
        store.seed_policy(
            "aws",
            IamPolicy {
                policy_name: name.to_string(),
                policy_id: ids::unique_id(ids::POLICY),
                arn: arn.clone(),
                path: path.to_string(),
                create_date: now.clone(),
                update_date: None,
                is_attachable: None,
                default_version_id: version.to_string(),
                versions: vec![PolicyVersion {
                    version_id: version.to_string(),
                    document,
                    is_default: true,
                    create_date: now.clone(),
                }],
                attachment_count: 0,
                description: Some(format!("AWS managed policy {name}")),
                tags: BTreeMap::new(),
                is_aws_managed: true,
            },
        );
    }
    // Snapshot from IAM GetPolicy and GetPolicyVersion, published at
    // https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ReadOnlyAccess.html.
    const VERSION: &str = "v193";
    const UPDATED_AT: &str = "2026-12-09T14:47:06Z";
    store.replace_aws_managed_snapshot(IamPolicy {
        policy_name: "ReadOnlyAccess".into(),
        policy_id: "ANPAILL3HVNFSB6DCOWYQ".into(),
        arn: "arn:aws:iam::aws:policy/ReadOnlyAccess".into(),
        path: "/".into(),
        create_date: "2015-02-06T18:39:48Z".into(),
        update_date: Some(UPDATED_AT.into()),
        is_attachable: Some(true),
        default_version_id: VERSION.into(),
        versions: vec![PolicyVersion {
            version_id: VERSION.into(),
            document: include_str!("managed_policies/ReadOnlyAccess-v193.json").into(),
            is_default: true,
            create_date: UPDATED_AT.into(),
        }],
        attachment_count: 0,
        description: Some("Provides read-only access to AWS services and resources.".into()),
        tags: BTreeMap::new(),
        is_aws_managed: true,
    });
}

// ============================ Attachments & inline =============================

/// IAM principal kind for the polymorphic attach/inline/boundary operations.
#[derive(Debug, Clone, Copy)]
pub enum Entity {
    User,
    Group,
    Role,
}

impl Entity {
    fn name_param(self) -> &'static str {
        match self {
            Entity::User => "UserName",
            Entity::Group => "GroupName",
            Entity::Role => "RoleName",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Entity::User => "user",
            Entity::Group => "group",
            Entity::Role => "role",
        }
    }
}

fn entity_exists(store: &IamStore, account: &str, kind: Entity, name: &str) -> bool {
    match kind {
        Entity::User => store.get_user(account, name).is_some(),
        Entity::Group => store.get_group(account, name).is_some(),
        Entity::Role => store.get_role(account, name).is_some(),
    }
}

fn mutate_attached(
    store: &IamStore,
    account: &str,
    kind: Entity,
    name: &str,
    f: impl FnOnce(&mut Vec<String>),
) -> bool {
    match kind {
        Entity::User => store.update_user(account, name, |u| f(&mut u.attached_policies)),
        Entity::Group => store.update_group(account, name, |g| f(&mut g.attached_policies)),
        Entity::Role => store.update_role(account, name, |r| f(&mut r.attached_policies)),
    }
}

fn read_attached(store: &IamStore, account: &str, kind: Entity, name: &str) -> Option<Vec<String>> {
    match kind {
        Entity::User => store.get_user(account, name).map(|u| u.attached_policies),
        Entity::Group => store.get_group(account, name).map(|g| g.attached_policies),
        Entity::Role => store.get_role(account, name).map(|r| r.attached_policies),
    }
}

fn mutate_inline(
    store: &IamStore,
    account: &str,
    kind: Entity,
    name: &str,
    f: impl FnOnce(&mut BTreeMap<String, String>),
) -> bool {
    match kind {
        Entity::User => store.update_user(account, name, |u| f(&mut u.inline_policies)),
        Entity::Group => store.update_group(account, name, |g| f(&mut g.inline_policies)),
        Entity::Role => store.update_role(account, name, |r| f(&mut r.inline_policies)),
    }
}

fn read_inline(
    store: &IamStore,
    account: &str,
    kind: Entity,
    name: &str,
) -> Option<BTreeMap<String, String>> {
    match kind {
        Entity::User => store.get_user(account, name).map(|u| u.inline_policies),
        Entity::Group => store.get_group(account, name).map(|g| g.inline_policies),
        Entity::Role => store.get_role(account, name).map(|r| r.inline_policies),
    }
}

pub fn attach_policy(store: &IamStore, account: &str, kind: Entity, q: &QueryRequest) -> OpResult {
    let name = q.require(kind.name_param())?;
    let policy_arn = q.require("PolicyArn")?;
    lookup_policy(store, account, policy_arn)?;
    if !entity_exists(store, account, kind, name) {
        return Err(no_such_entity(kind.label()));
    }
    let role = match kind {
        Entity::Role => store.get_role(account, name),
        Entity::User | Entity::Group => None,
    };
    if !crate::service_linked::service_policy_attachment_allowed(policy_arn, role.as_ref()) {
        return Err(IamStsError::PolicyNotAttachable(
            "AWS service role policies can only be attached to their service-linked role".into(),
        ));
    }
    let mut newly_attached = false;
    mutate_attached(store, account, kind, name, |list| {
        if !list.iter().any(|a| a == policy_arn) {
            list.push(policy_arn.to_string());
            newly_attached = true;
        }
    });
    if newly_attached && store.get_policy(account, policy_arn).is_some() {
        store.update_policy(account, policy_arn, |p| p.attachment_count += 1);
    }
    Ok(String::new())
}

pub fn detach_policy(store: &IamStore, account: &str, kind: Entity, q: &QueryRequest) -> OpResult {
    let name = q.require(kind.name_param())?;
    let policy_arn = q.require("PolicyArn")?;
    let attached =
        read_attached(store, account, kind, name).ok_or_else(|| no_such_entity(kind.label()))?;
    if !attached.iter().any(|a| a == policy_arn) {
        return Err(no_such_entity("attached policy"));
    }
    mutate_attached(store, account, kind, name, |list| {
        list.retain(|a| a != policy_arn)
    });
    if store.get_policy(account, policy_arn).is_some() {
        store.update_policy(account, policy_arn, |p| {
            p.attachment_count = p.attachment_count.saturating_sub(1)
        });
    }
    Ok(String::new())
}

pub fn list_attached_policies(
    store: &IamStore,
    account: &str,
    kind: Entity,
    q: &QueryRequest,
) -> OpResult {
    let name = q.require(kind.name_param())?;
    let attached =
        read_attached(store, account, kind, name).ok_or_else(|| no_such_entity(kind.label()))?;
    let body = members(attached.iter().map(|arn| {
        format!(
            "<member>{}{}</member>",
            text_el("PolicyName", policy_name_from_arn(arn)),
            text_el("PolicyArn", arn)
        )
    }));
    Ok(format!(
        "<AttachedPolicies>{body}</AttachedPolicies><IsTruncated>false</IsTruncated>"
    ))
}

pub fn put_inline_policy(
    store: &IamStore,
    account: &str,
    kind: Entity,
    q: &QueryRequest,
) -> OpResult {
    let name = q.require(kind.name_param())?;
    let policy_name = q.require("PolicyName")?.to_string();
    let document = q.require("PolicyDocument")?.to_string();
    if !entity_exists(store, account, kind, name) {
        return Err(no_such_entity(kind.label()));
    }
    PolicyDocument::parse(&document)?;
    if !mutate_inline(store, account, kind, name, |policies| {
        policies.insert(policy_name, document);
    }) {
        return Err(no_such_entity(kind.label()));
    }
    Ok(String::new())
}

pub fn get_inline_policy(
    store: &IamStore,
    account: &str,
    kind: Entity,
    q: &QueryRequest,
) -> OpResult {
    let name = q.require(kind.name_param())?;
    let policy_name = q.require("PolicyName")?;
    let inline =
        read_inline(store, account, kind, name).ok_or_else(|| no_such_entity(kind.label()))?;
    let document = inline
        .get(policy_name)
        .ok_or_else(|| no_such_entity("inline policy"))?;
    Ok(format!(
        "{}{}<PolicyDocument>{}</PolicyDocument>",
        text_el(entity_name_tag(kind), name),
        text_el("PolicyName", policy_name),
        xml_escape(&urlencode_doc(document)),
    ))
}

pub fn list_inline_policies(
    store: &IamStore,
    account: &str,
    kind: Entity,
    q: &QueryRequest,
) -> OpResult {
    let name = q.require(kind.name_param())?;
    let inline =
        read_inline(store, account, kind, name).ok_or_else(|| no_such_entity(kind.label()))?;
    let body = members(inline.keys().map(|n| text_el("member", n)));
    Ok(format!(
        "<PolicyNames>{body}</PolicyNames><IsTruncated>false</IsTruncated>"
    ))
}

pub fn delete_inline_policy(
    store: &IamStore,
    account: &str,
    kind: Entity,
    q: &QueryRequest,
) -> OpResult {
    let name = q.require(kind.name_param())?;
    let policy_name = q.require("PolicyName")?;
    let inline =
        read_inline(store, account, kind, name).ok_or_else(|| no_such_entity(kind.label()))?;
    if !inline.contains_key(policy_name) {
        return Err(no_such_entity("inline policy"));
    }
    mutate_inline(store, account, kind, name, |m| {
        m.remove(policy_name);
    });
    Ok(String::new())
}

fn entity_name_tag(kind: Entity) -> &'static str {
    match kind {
        Entity::User => "UserName",
        Entity::Group => "GroupName",
        Entity::Role => "RoleName",
    }
}

// ============================ Permission boundaries ============================

fn permissions_boundary_policy(
    store: &IamStore,
    account: &str,
    arn: &str,
) -> Result<String, IamStsError> {
    lookup_policy(store, account, arn)?;
    if !crate::service_linked::service_policy_attachment_allowed(arn, None) {
        return Err(IamStsError::PolicyNotAttachable(
            "AWS service role policies cannot be used as permissions boundaries".into(),
        ));
    }
    Ok(arn.to_owned())
}

pub fn put_permissions_boundary(
    store: &IamStore,
    account: &str,
    kind: Entity,
    q: &QueryRequest,
) -> OpResult {
    let name = q.require(kind.name_param())?;
    let boundary = permissions_boundary_policy(store, account, q.require("PermissionsBoundary")?)?;
    let updated = match kind {
        Entity::User => {
            store.update_user(account, name, |u| u.permission_boundary = Some(boundary))
        }
        Entity::Role => {
            store.update_role(account, name, |r| r.permission_boundary = Some(boundary))
        }
        Entity::Group => {
            return Err(IamStsError::ValidationError(
                "groups do not support permission boundaries".into(),
            ))
        }
    };
    if !updated {
        return Err(no_such_entity(kind.label()));
    }
    Ok(String::new())
}

pub fn delete_permissions_boundary(
    store: &IamStore,
    account: &str,
    kind: Entity,
    q: &QueryRequest,
) -> OpResult {
    let name = q.require(kind.name_param())?;
    let updated = match kind {
        Entity::User => store.update_user(account, name, |u| u.permission_boundary = None),
        Entity::Role => store.update_role(account, name, |r| r.permission_boundary = None),
        Entity::Group => {
            return Err(IamStsError::ValidationError(
                "groups do not support permission boundaries".into(),
            ))
        }
    };
    if !updated {
        return Err(no_such_entity(kind.label()));
    }
    Ok(String::new())
}

// ============================ Access keys ======================================

pub fn create_access_key(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let user_name = q.require("UserName")?;
    let user = store
        .get_user(account, user_name)
        .ok_or_else(|| no_such_entity("user"))?;
    if user.access_keys.len() >= MAX_ACCESS_KEYS {
        return Err(IamStsError::LimitExceeded(format!(
            "user {user_name} already has the maximum of {MAX_ACCESS_KEYS} access keys"
        )));
    }
    let key = AccessKey {
        access_key_id: ids::unique_id(ids::ACCESS_KEY),
        secret_access_key: ids::secret_access_key(),
        status: "Active".to_string(),
        create_date: now_iso8601(),
    };
    let result = format!(
        "<AccessKey>{}{}{}{}{}</AccessKey>",
        text_el("UserName", user_name),
        text_el("AccessKeyId", &key.access_key_id),
        text_el("Status", &key.status),
        text_el("SecretAccessKey", &key.secret_access_key),
        text_el("CreateDate", &key.create_date),
    );
    store.update_user(account, user_name, |u| u.access_keys.push(key));
    Ok(result)
}

pub fn list_access_keys(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let user_name = q.require("UserName")?;
    let user = store
        .get_user(account, user_name)
        .ok_or_else(|| no_such_entity("user"))?;
    let body = members(user.access_keys.iter().map(|k| {
        format!(
            "<member>{}{}{}{}</member>",
            text_el("UserName", user_name),
            text_el("AccessKeyId", &k.access_key_id),
            text_el("Status", &k.status),
            text_el("CreateDate", &k.create_date),
        )
    }));
    Ok(format!(
        "<AccessKeyMetadata>{body}</AccessKeyMetadata><IsTruncated>false</IsTruncated>"
    ))
}

pub fn update_access_key(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let user_name = q.require("UserName")?;
    let key_id = q.require("AccessKeyId")?;
    let status = q.require("Status")?;
    if status != "Active" && status != "Inactive" {
        return Err(IamStsError::ValidationError(format!(
            "invalid Status {status}"
        )));
    }
    let user = store
        .get_user(account, user_name)
        .ok_or_else(|| no_such_entity("user"))?;
    if !user.access_keys.iter().any(|k| k.access_key_id == key_id) {
        return Err(no_such_entity("access key"));
    }
    store.update_user(account, user_name, |u| {
        if let Some(k) = u.access_keys.iter_mut().find(|k| k.access_key_id == key_id) {
            k.status = status.to_string();
        }
    });
    Ok(String::new())
}

pub fn delete_access_key(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let user_name = q.require("UserName")?;
    let key_id = q.require("AccessKeyId")?;
    let user = store
        .get_user(account, user_name)
        .ok_or_else(|| no_such_entity("user"))?;
    if !user.access_keys.iter().any(|k| k.access_key_id == key_id) {
        return Err(no_such_entity("access key"));
    }
    store.update_user(account, user_name, |u| {
        u.access_keys.retain(|k| k.access_key_id != key_id)
    });
    Ok(String::new())
}

// ============================ Instance profiles ================================

fn instance_profile_fields(store: &IamStore, account: &str, profile: &InstanceProfile) -> String {
    // InstanceProfile.Roles is a list whose entries are wrapped in <member>.
    let roles = match &profile.role {
        Some(name) => store
            .get_role(account, name)
            .map(|r| r.member_xml())
            .unwrap_or_default(),
        None => String::new(),
    };
    format!(
        "{}{}{}{}{}<Roles>{}</Roles>",
        text_el("Path", &profile.path),
        text_el("InstanceProfileName", &profile.name),
        text_el("InstanceProfileId", &profile.id),
        text_el("Arn", &profile.arn),
        text_el("CreateDate", &profile.create_date),
        roles,
    )
}

fn instance_profile_xml(store: &IamStore, account: &str, profile: &InstanceProfile) -> String {
    format!(
        "<InstanceProfile>{}{}</InstanceProfile>",
        instance_profile_fields(store, account, profile),
        tags_xml(&profile.tags)
    )
}

fn instance_profile_member(store: &IamStore, account: &str, profile: &InstanceProfile) -> String {
    format!(
        "<member>{}</member>",
        instance_profile_fields(store, account, profile)
    )
}

pub fn create_instance_profile(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("InstanceProfileName")?;
    let path = normalize_path(q.get("Path").unwrap_or("/"));
    let profile = InstanceProfile {
        name: name.to_string(),
        id: ids::unique_id(ids::INSTANCE_PROFILE),
        arn: build_iam_arn(account, "instance-profile", &path, name),
        path,
        create_date: now_iso8601(),
        role: None,
        tags: tags_map(q.tags("Tags.member")),
    };
    match store.create_instance_profile(account, profile.clone()) {
        Created::Inserted(_) => Ok(instance_profile_xml(store, account, &profile)),
        Created::AlreadyExists => Err(IamStsError::EntityAlreadyExists(format!(
            "instance profile {name} already exists"
        ))),
    }
}

pub fn get_instance_profile(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("InstanceProfileName")?;
    let profile = store
        .get_instance_profile(account, name)
        .ok_or_else(|| no_such_entity("instance profile"))?;
    Ok(instance_profile_xml(store, account, &profile))
}

pub fn list_instance_profiles(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let prefix = q.get("PathPrefix");
    let mut profiles: Vec<InstanceProfile> = store
        .list_instance_profiles(account)
        .into_iter()
        .filter(|p| matches_prefix(&p.path, prefix))
        .collect();
    profiles.sort_by(|a, b| a.name.cmp(&b.name));
    let body = members(
        profiles
            .iter()
            .map(|p| instance_profile_member(store, account, p)),
    );
    Ok(format!(
        "<InstanceProfiles>{body}</InstanceProfiles><IsTruncated>false</IsTruncated>"
    ))
}

pub fn tag_instance_profile(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("InstanceProfileName")?;
    let tags = tags_map(q.tags("Tags.member"));
    if !store.update_instance_profile(account, name, |profile| profile.tags.extend(tags)) {
        return Err(no_such_entity("instance profile"));
    }
    Ok(String::new())
}

pub fn untag_instance_profile(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("InstanceProfileName")?;
    let keys = q.list("TagKeys.member");
    if !store.update_instance_profile(account, name, |profile| {
        profile.tags.retain(|key, _| !keys.contains(key))
    }) {
        return Err(no_such_entity("instance profile"));
    }
    Ok(String::new())
}

pub fn list_instance_profile_tags(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    crate::tag_pagination::list(
        store,
        account,
        crate::tag_pagination::TagKind::InstanceProfile,
        q,
    )
}

pub fn add_role_to_instance_profile(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("InstanceProfileName")?;
    let role_name = q.require("RoleName")?;
    let profile = store
        .get_instance_profile(account, name)
        .ok_or_else(|| no_such_entity("instance profile"))?;
    if store.get_role(account, role_name).is_none() {
        return Err(no_such_entity("role"));
    }
    if profile.role.is_some() {
        return Err(IamStsError::LimitExceeded(format!(
            "instance profile {name} already has a role"
        )));
    }
    store.update_instance_profile(account, name, |p| p.role = Some(role_name.to_string()));
    Ok(String::new())
}

pub fn remove_role_from_instance_profile(
    store: &IamStore,
    account: &str,
    q: &QueryRequest,
) -> OpResult {
    let name = q.require("InstanceProfileName")?;
    let role_name = q.require("RoleName")?;
    let profile = store
        .get_instance_profile(account, name)
        .ok_or_else(|| no_such_entity("instance profile"))?;
    if profile.role.as_deref() != Some(role_name) {
        return Err(no_such_entity("role in instance profile"));
    }
    store.update_instance_profile(account, name, |p| p.role = None);
    Ok(String::new())
}

pub fn list_instance_profiles_for_role(
    store: &IamStore,
    account: &str,
    q: &QueryRequest,
) -> OpResult {
    let role_name = q.require("RoleName")?;
    if store.get_role(account, role_name).is_none() {
        return Err(no_such_entity("role"));
    }
    let profiles: Vec<InstanceProfile> = store
        .list_instance_profiles(account)
        .into_iter()
        .filter(|p| p.role.as_deref() == Some(role_name))
        .collect();
    let body = members(
        profiles
            .iter()
            .map(|p| instance_profile_member(store, account, p)),
    );
    Ok(format!(
        "<InstanceProfiles>{body}</InstanceProfiles><IsTruncated>false</IsTruncated>"
    ))
}

pub fn delete_instance_profile(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let name = q.require("InstanceProfileName")?;
    let profile = store
        .get_instance_profile(account, name)
        .ok_or_else(|| no_such_entity("instance profile"))?;
    if profile.role.is_some() {
        return Err(IamStsError::DeleteConflict(format!(
            "instance profile {name} has an associated role"
        )));
    }
    store.remove_instance_profile(account, name);
    Ok(String::new())
}

// ============================ Simulate APIs ====================================

/// Parse `ContextEntries.member.N` into a lowercased condition context.
fn parse_context_entries(q: &QueryRequest) -> BTreeMap<String, Vec<String>> {
    let mut context = BTreeMap::new();
    let mut n = 1usize;
    loop {
        let key = q.get(&format!("ContextEntries.member.{n}.ContextKeyName"));
        match key {
            Some(k) => {
                let values = q.list(&format!(
                    "ContextEntries.member.{n}.ContextKeyValues.member"
                ));
                context.insert(k.to_ascii_lowercase(), values);
                n += 1;
            }
            None => break,
        }
    }
    context
}

fn eval_decision_str(d: Decision) -> &'static str {
    match d {
        Decision::Allowed => "allowed",
        Decision::ImplicitDeny => "implicitDeny",
        Decision::ExplicitDeny => "explicitDeny",
    }
}

fn simulate(documents: &[PolicyDocument], q: &QueryRequest) -> OpResult {
    let actions = q.list("ActionNames.member");
    if actions.is_empty() {
        return Err(IamStsError::ValidationError(
            "ActionNames is required".into(),
        ));
    }
    let mut resources = q.list("ResourceArns.member");
    if resources.is_empty() {
        resources.push("*".to_string());
    }
    let context = parse_context_entries(q);
    let mut results = String::new();
    for action in &actions {
        for resource in &resources {
            let req = EvalRequest {
                action: action.clone(),
                resource: resource.clone(),
                context: context.clone(),
            };
            let decision = evaluate(documents, None, None, &req);
            results.push_str(&format!(
                "<member>{}{}{}<MatchedStatements/><MissingContextValues/></member>",
                text_el("EvalActionName", action),
                text_el("EvalResourceName", resource),
                text_el("EvalDecision", eval_decision_str(decision)),
            ));
        }
    }
    Ok(format!(
        "<EvaluationResults>{results}</EvaluationResults><IsTruncated>false</IsTruncated>"
    ))
}

pub fn simulate_custom_policy(_store: &IamStore, _account: &str, q: &QueryRequest) -> OpResult {
    let inputs = q.list("PolicyInputList.member");
    let mut documents = Vec::with_capacity(inputs.len());
    for doc in &inputs {
        documents.push(PolicyDocument::parse(doc)?);
    }
    simulate(&documents, q)
}

pub fn simulate_principal_policy(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let source_arn = q.require("PolicySourceArn")?;
    let principal_name = source_arn.rsplit('/').next().unwrap_or(source_arn);
    let mut documents = principal_policy_documents(store, account, source_arn, principal_name)?;
    for doc in q.list("PolicyInputList.member") {
        documents.push(PolicyDocument::parse(&doc)?);
    }
    simulate(&documents, q)
}

/// Gather the inline and attached policy documents for the exact IAM source ARN.
fn principal_policy_documents(
    store: &IamStore,
    account: &str,
    source_arn: &str,
    name: &str,
) -> Result<Vec<PolicyDocument>, IamStsError> {
    let prefix = format!("arn:aws:iam::{account}:");
    let resource = source_arn.strip_prefix(&prefix).ok_or_else(|| {
        IamStsError::ValidationError(
            "PolicySourceArn must identify an IAM principal in this account".into(),
        )
    })?;
    let (arn, inline, attached) = match resource.split_once('/') {
        Some(("role", _)) => {
            let role = store
                .get_role(account, name)
                .ok_or_else(|| no_such_entity("role"))?;
            (role.arn, role.inline_policies, role.attached_policies)
        }
        Some(("user", _)) => {
            let user = store
                .get_user(account, name)
                .ok_or_else(|| no_such_entity("user"))?;
            (user.arn, user.inline_policies, user.attached_policies)
        }
        Some(("group", _)) => {
            let group = store
                .get_group(account, name)
                .ok_or_else(|| no_such_entity("group"))?;
            (group.arn, group.inline_policies, group.attached_policies)
        }
        _ => {
            return Err(IamStsError::ValidationError(
                "invalid PolicySourceArn resource type".into(),
            ))
        }
    };
    if arn != source_arn {
        return Err(no_such_entity("policy source"));
    }
    let mut documents = Vec::new();
    for doc in inline.values() {
        documents.push(PolicyDocument::parse(doc)?);
    }
    for arn in &attached {
        if let Some(policy) = store
            .get_policy(account, arn)
            .or_else(|| store.get_policy("aws", arn))
        {
            if let Some(version) = policy.default_version() {
                documents.push(PolicyDocument::parse(&version.document)?);
            }
        }
    }
    Ok(documents)
}

#[cfg(test)]
mod managed_policy_tests {
    use super::*;

    #[test]
    fn ecs_and_ssm_managed_policies_have_the_published_arns_and_grants() {
        const ACCOUNT: &str = "111122223333";
        let store = IamStore::new();
        seed_aws_managed_policies(&store);
        for (path, version, action) in [
            (
                "service-role/AmazonECSTaskExecutionRolePolicy",
                "v1",
                "ecr:BatchGetImage",
            ),
            (
                "service-role/AmazonEC2ContainerServiceforEC2Role",
                "v10",
                "ecs:RegisterContainerInstance",
            ),
            ("AmazonSSMManagedInstanceCore", "v2", "ssm:GetParameter"),
        ] {
            let arn = format!("arn:aws:iam::aws:policy/{path}");
            let request = QueryRequest::parse(format!("PolicyArn={arn}").as_bytes());
            assert!(get_policy(&store, ACCOUNT, &request)
                .unwrap()
                .contains(&format!("<DefaultVersionId>{version}</DefaultVersionId>")));
            let policy = store.get_policy("aws", &arn).unwrap();
            let document =
                PolicyDocument::parse(&policy.default_version().unwrap().document).unwrap();
            let check = |action: &str, resource: &str| {
                evaluate(
                    std::slice::from_ref(&document),
                    None,
                    None,
                    &EvalRequest {
                        action: action.into(),
                        resource: resource.into(),
                        context: BTreeMap::new(),
                    },
                )
            };
            assert_eq!(check(action, "*"), Decision::Allowed);
            assert_eq!(check("iam:CreateUser", "*"), Decision::ImplicitDeny);
            if version == "v10" {
                assert_eq!(check("ecs:TagResource", "*"), Decision::ImplicitDeny);
                assert_eq!(
                    check(
                        "ecs:ListTagsForResource",
                        "arn:aws:ecs:us-east-1:111122223333:cluster/web"
                    ),
                    Decision::ImplicitDeny
                );
                assert_eq!(
                    check(
                        "ecs:ListTagsForResource",
                        "arn:aws:ecs:us-east-1:111122223333:task/web/012345"
                    ),
                    Decision::Allowed
                );
            }
        }
    }

    #[test]
    fn aws_read_only_snapshot_is_listed_and_preserves_session_mode_conditions() {
        const ARN: &str = "arn:aws:iam::aws:policy/ReadOnlyAccess";
        const ACCOUNT: &str = "111122223333";
        let store = IamStore::new();
        seed_aws_managed_policies(&store);
        let encoded_arn = crate::model::urlencode_doc(ARN);
        let request = QueryRequest::parse(format!("PolicyArn={encoded_arn}").as_bytes());
        let metadata = get_policy(&store, ACCOUNT, &request).unwrap();
        assert!(metadata.contains("<DefaultVersionId>v193</DefaultVersionId>"));
        assert!(metadata.contains("<IsAttachable>true</IsAttachable>"));
        let listed = |scope| {
            list_policies(
                &store,
                ACCOUNT,
                &QueryRequest::parse(format!("Scope={scope}").as_bytes()),
            )
            .unwrap()
        };
        assert!(listed("AWS").contains(ARN));
        assert!(listed("All").contains(ARN));
        assert!(!listed("Local").contains(ARN));
        let versions = list_policy_versions(&store, ACCOUNT, &request).unwrap();
        assert!(versions.contains("<IsDefaultVersion>true</IsDefaultVersion>"));
        assert!(!versions.contains("<Document>"));
        let snapshot = store.get_policy("aws", ARN).unwrap();
        let document =
            PolicyDocument::parse(&snapshot.default_version().unwrap().document).unwrap();
        let decide = |action: &str, session_mode: Option<&str>| {
            let context = session_mode
                .map(|mode| BTreeMap::from([("s3express:sessionmode".into(), vec![mode.into()])]))
                .unwrap_or_default();
            evaluate(
                std::slice::from_ref(&document),
                None,
                None,
                &EvalRequest {
                    action: action.into(),
                    resource: "*".into(),
                    context,
                },
            )
        };
        assert_eq!(decide("sqs:ListQueues", None), Decision::Allowed);
        assert_eq!(decide("sqs:CreateQueue", None), Decision::ImplicitDeny);
        assert_eq!(
            decide("s3express:CreateSession", Some("ReadOnly")),
            Decision::Allowed
        );
        assert_eq!(
            decide("s3express:CreateSession", Some("ReadWrite")),
            Decision::ImplicitDeny
        );
        assert_eq!(
            decide("s3express:CreateSession", None),
            Decision::ImplicitDeny
        );
    }

    #[test]
    fn lambda_basic_role_grants_logs_but_not_dynamodb_writes() {
        let store = IamStore::new();
        seed_aws_managed_policies(&store);
        let policy = store
            .get_policy(
                "aws",
                "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
            )
            .unwrap();
        let document = PolicyDocument::parse(&policy.default_version().unwrap().document).unwrap();
        let request = |action: &str| EvalRequest {
            action: action.into(),
            resource: "*".into(),
            context: BTreeMap::new(),
        };
        assert_eq!(
            evaluate(
                std::slice::from_ref(&document),
                None,
                None,
                &request("logs:PutLogEvents")
            ),
            Decision::Allowed
        );
        assert_eq!(
            evaluate(&[document], None, None, &request("dynamodb:PutItem")),
            Decision::ImplicitDeny
        );
    }

    #[test]
    fn xray_write_only_policy_is_readable_and_attachable() {
        const ARN: &str = "arn:aws:iam::aws:policy/AWSXrayWriteOnlyAccess";
        let account = "000000000000";
        let store = IamStore::new();
        seed_aws_managed_policies(&store);
        let encoded_arn = crate::model::urlencode_doc(ARN);

        let policy = get_policy(
            &store,
            account,
            &QueryRequest::parse(format!("PolicyArn={encoded_arn}").as_bytes()),
        )
        .unwrap();
        assert!(policy.contains("<PolicyName>AWSXrayWriteOnlyAccess</PolicyName>"));
        assert!(policy.contains(&format!("<Arn>{ARN}</Arn>")));
        assert!(policy.contains("<Path>/</Path>"));
        assert!(policy.contains("<DefaultVersionId>v2</DefaultVersionId>"));

        let version = get_policy_version(
            &store,
            account,
            &QueryRequest::parse(format!("PolicyArn={encoded_arn}&VersionId=v2").as_bytes()),
        )
        .unwrap();
        let stored = store.get_policy("aws", ARN).unwrap();
        let document = &stored.default_version().unwrap().document;
        assert!(version.contains(&crate::model::urlencode_doc(document)));
        let parsed: serde_json::Value = serde_json::from_str(document).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": [
                        "xray:PutTraceSegments",
                        "xray:PutTelemetryRecords",
                        "xray:GetSamplingRules",
                        "xray:GetSamplingTargets",
                        "xray:GetSamplingStatisticSummaries"
                    ],
                    "Resource": ["*"]
                }]
            })
        );

        let trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"lambda.amazonaws.com"}}]}"#;
        create_role(
            &store,
            account,
            &QueryRequest::parse(
                format!(
                    "RoleName=traced&AssumeRolePolicyDocument={}",
                    crate::model::urlencode_doc(trust)
                )
                .as_bytes(),
            ),
        )
        .unwrap();
        attach_policy(
            &store,
            account,
            Entity::Role,
            &QueryRequest::parse(format!("RoleName=traced&PolicyArn={encoded_arn}").as_bytes()),
        )
        .unwrap();
        assert_eq!(
            store.get_role(account, "traced").unwrap().attached_policies,
            vec![ARN.to_string()]
        );
    }
}
