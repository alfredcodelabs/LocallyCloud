//! Hierarchy and SCP management. IAM owns parsing and permission evaluation.
//! https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_evaluation.html
use super::*;
use locallycloud_core::integration::authorization::ResourcePolicyError;
use locallycloud_core::integration::sharing::ServiceControlPolicySet;
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct CreateOu {
    parent_id: String,
    name: String,
    tags: Option<Vec<Value>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct OuId {
    organizational_unit_id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct UpdateOu {
    organizational_unit_id: String,
    name: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct MoveAccount {
    account_id: String,
    source_parent_id: String,
    destination_parent_id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct CreatePolicy {
    content: String,
    description: String,
    name: String,
    #[serde(rename = "Type")]
    kind: String,
    tags: Option<Vec<Value>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct UpdatePolicy {
    policy_id: String,
    content: Option<String>,
    description: Option<String>,
    name: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct PolicyId {
    policy_id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct AttachPolicy {
    policy_id: String,
    target_id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct PolicyType {
    root_id: String,
    policy_type: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct ListPolicies {
    filter: String,
    max_results: Option<usize>,
    next_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct ListTargetPolicies {
    filter: String,
    target_id: String,
    max_results: Option<usize>,
    next_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct ListPolicyTargets {
    policy_id: String,
    max_results: Option<usize>,
    next_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct ListParents {
    child_id: String,
    max_results: Option<usize>,
    next_token: Option<String>,
}

impl OrganizationsHandler {
    fn governance_update<T>(
        &self,
        request: &ServiceRequest,
        org: &Organization,
        propose: impl FnOnce(&State) -> Result<(T, Vec<Change>), Error>,
    ) -> Result<T, Error> {
        self.store.update(|state| {
            if state.managed_organization(&request.account_id)?.id != org.id {
                return Err(Error::NotInOrganization);
            }
            propose(state)
        })
    }
    fn validate_scp(&self, content: &str) -> Result<(), Error> {
        if content.is_empty() || content.chars().count() > MAX_SCP_CHARACTERS {
            return Err(Error::Constraint(
                "The service control policy exceeds its content size limit.",
            ));
        }
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .ok_or(Error::Internal)?;
        evaluator
            .validate_service_control_policy(content)
            .map_err(|error| match error {
                ResourcePolicyError::Malformed(_) => Error::MalformedPolicy,
                ResourcePolicyError::Unsupported(_) => {
                    Error::Unsupported("SCP syntax or condition")
                }
            })
    }
    pub(super) fn governance(
        &self,
        request: &ServiceRequest,
        operation: Operation,
    ) -> Result<Option<Value>, Error> {
        let org = self
            .store
            .state
            .read()
            .map_err(|_| Error::Internal)?
            .managed_organization(&request.account_id)?
            .clone();
        match operation {
            Operation::CreateOrganizationalUnit => {
                let input: CreateOu = decode(&request.body)?;
                validate_parent_id(&input.parent_id)?;
                validate_name(&input.name)?;
                reject_tags(input.tags.as_deref())?;
                let resource = self
                    .store
                    .state
                    .read()
                    .map_err(|_| Error::Internal)?
                    .parent_arn(&org, &input.parent_id)?;
                self.authorization(request, operation, &resource)?;
                self.governance_update(request, &org, |state| {
                    if state.parent_chain(&org, &input.parent_id)?.len() > MAX_OU_DEPTH {
                        return Err(Error::Constraint(
                            "The organizational unit depth limit was exceeded.",
                        ));
                    }
                    if state.ous_by_org.get(&org.id).map_or(0, BTreeSet::len)
                        >= MAX_OUS_PER_ORGANIZATION
                    {
                        return Err(Error::Constraint(
                            "The organizational unit limit was exceeded.",
                        ));
                    }
                    if state
                        .ous_by_parent
                        .get(&input.parent_id)
                        .into_iter()
                        .flatten()
                        .filter_map(|id| state.ous.get(id))
                        .any(|ou| ou.name == input.name)
                    {
                        return Err(Error::DuplicateOu);
                    }
                    let ou = OrganizationalUnit {
                        id: format!(
                            "ou-{}-{}",
                            org.root_id.strip_prefix("r-").ok_or(Error::Internal)?,
                            random_id("", OU_ID_RANDOM_LENGTH)
                        ),
                        organization_id: org.id.clone(),
                        parent_id: input.parent_id,
                        name: input.name,
                    };
                    Ok((
                        Some(json!({"OrganizationalUnit":ou.output(&org)})),
                        vec![Change::PutOu(ou)],
                    ))
                })
            }
            Operation::UpdateOrganizationalUnit => {
                let input: UpdateOu = decode(&request.body)?;
                validate_ou_id(&input.organizational_unit_id)?;
                if let Some(name) = &input.name {
                    validate_name(name)?;
                }
                let selected = self
                    .store
                    .state
                    .read()
                    .map_err(|_| Error::Internal)?
                    .ou(&org, &input.organizational_unit_id)?
                    .clone();
                self.authorization(request, operation, &selected.arn(&org))?;
                self.governance_update(request, &org, |state| {
                    let mut ou = state.ou(&org, &selected.id)?.clone();
                    let Some(name) = input.name else {
                        return Ok((
                            Some(json!({"OrganizationalUnit":ou.output(&org)})),
                            Vec::new(),
                        ));
                    };
                    if state
                        .ous_by_parent
                        .get(&ou.parent_id)
                        .into_iter()
                        .flatten()
                        .filter_map(|id| state.ous.get(id))
                        .any(|peer| peer.id != ou.id && peer.name == name)
                    {
                        return Err(Error::DuplicateOu);
                    }
                    ou.name = name;
                    Ok((
                        Some(json!({"OrganizationalUnit":ou.output(&org)})),
                        vec![Change::PutOu(ou)],
                    ))
                })
            }
            Operation::DescribeOrganizationalUnit | Operation::DeleteOrganizationalUnit => {
                let input: OuId = decode(&request.body)?;
                validate_ou_id(&input.organizational_unit_id)?;
                let ou = self
                    .store
                    .state
                    .read()
                    .map_err(|_| Error::Internal)?
                    .ou(&org, &input.organizational_unit_id)?
                    .clone();
                self.authorization(request, operation, &ou.arn(&org))?;
                if operation == Operation::DescribeOrganizationalUnit {
                    return Ok(Some(json!({"OrganizationalUnit":ou.output(&org)})));
                }
                self.governance_update(request, &org, |state| {
                    state.ou(&org, &ou.id)?;
                    if state
                        .ous_by_parent
                        .get(&ou.id)
                        .is_some_and(|ids| !ids.is_empty())
                        || state
                            .accounts_by_parent
                            .get(&ou.id)
                            .is_some_and(|ids| !ids.is_empty())
                    {
                        return Err(Error::OuNotEmpty);
                    }
                    Ok((
                        None,
                        vec![
                            Change::DeleteAttachments(ou.id.clone()),
                            Change::DeleteOu(ou.id),
                        ],
                    ))
                })
            }
            Operation::MoveAccount => {
                let input: MoveAccount = decode(&request.body)?;
                validate_account(&input.account_id)?;
                validate_parent_id(&input.source_parent_id)?;
                validate_parent_id(&input.destination_parent_id)?;
                if input.account_id == org.management_account {
                    return Err(Error::Constraint("The management account cannot be moved."));
                }
                for (parent, missing) in [
                    (&input.source_parent_id, Error::SourceParentNotFound),
                    (
                        &input.destination_parent_id,
                        Error::DestinationParentNotFound,
                    ),
                ] {
                    let resource = self
                        .store
                        .state
                        .read()
                        .map_err(|_| Error::Internal)?
                        .parent_arn(&org, parent)
                        .map_err(|_| missing)?;
                    self.authorization(request, operation, &resource)?;
                }
                self.authorization(request, operation, &org.account_arn(&input.account_id))?;
                self.governance_update(request, &org, |state| {
                    state
                        .validate_parent(&org, &input.destination_parent_id)
                        .map_err(|_| Error::DestinationParentNotFound)?;
                    let mut member = state.member(&org, &input.account_id)?.clone();
                    if member.parent(&org) != input.source_parent_id {
                        return Err(Error::SourceParentNotFound);
                    }
                    if input.source_parent_id == input.destination_parent_id {
                        return Err(Error::DuplicateAccount);
                    }
                    member.parent_id = input.destination_parent_id;
                    Ok((None, vec![Change::PutMember(member)]))
                })
            }
            Operation::CreatePolicy => {
                let input: CreatePolicy = decode(&request.body)?;
                validate_policy_type(&input.kind)?;
                validate_name(&input.name)?;
                validate_description(&input.description)?;
                reject_tags(input.tags.as_deref())?;
                self.authorization(request, operation, "*")?;
                self.validate_scp(&input.content)?;
                self.governance_update(request, &org, |state| {
                    if state
                        .policy_names
                        .contains_key(&(org.id.clone(), input.name.clone()))
                        || input.name == "FullAWSAccess"
                    {
                        return Err(Error::DuplicatePolicy);
                    }
                    let policy = Policy {
                        id: random_id("p-", ORG_ID_RANDOM_LENGTH),
                        organization_id: org.id.clone(),
                        name: input.name,
                        description: input.description,
                        content: input.content,
                    };
                    Ok((
                        Some(json!({"Policy":policy.output(&org)})),
                        vec![Change::PutPolicy(policy)],
                    ))
                })
            }
            Operation::UpdatePolicy => {
                let input: UpdatePolicy = decode(&request.body)?;
                validate_policy_id(&input.policy_id)?;
                if let Some(name) = &input.name {
                    validate_name(name)?;
                }
                if let Some(description) = &input.description {
                    validate_description(description)?;
                }
                let policy = self
                    .store
                    .state
                    .read()
                    .map_err(|_| Error::Internal)?
                    .policy(&org, &input.policy_id)?;
                self.authorization(request, operation, &policy.arn(&org))?;
                if input.policy_id == FULL_ACCESS_ID {
                    return Err(Error::AwsManagedPolicy);
                }
                if let Some(content) = &input.content {
                    self.validate_scp(content)?;
                }
                self.governance_update(request, &org, |state| {
                    let mut policy = state.policy(&org, &input.policy_id)?;
                    if let Some(name) = input.name {
                        if name == "FullAWSAccess"
                            || state
                                .policy_names
                                .get(&(org.id.clone(), name.clone()))
                                .is_some_and(|id| *id != policy.id)
                        {
                            return Err(Error::DuplicatePolicy);
                        }
                        policy.name = name;
                    }
                    if let Some(description) = input.description {
                        policy.description = description;
                    }
                    if let Some(content) = input.content {
                        policy.content = content;
                    }
                    Ok((
                        Some(json!({"Policy":policy.output(&org)})),
                        vec![Change::PutPolicy(policy)],
                    ))
                })
            }
            Operation::DescribePolicy | Operation::DeletePolicy => {
                let input: PolicyId = decode(&request.body)?;
                validate_policy_id(&input.policy_id)?;
                let policy = self
                    .store
                    .state
                    .read()
                    .map_err(|_| Error::Internal)?
                    .policy(&org, &input.policy_id)?;
                self.authorization(request, operation, &policy.arn(&org))?;
                if operation == Operation::DescribePolicy {
                    return Ok(Some(json!({"Policy":policy.output(&org)})));
                }
                if input.policy_id == FULL_ACCESS_ID {
                    return Err(Error::AwsManagedPolicy);
                }
                self.governance_update(request, &org, |state| {
                    state.policy(&org, &input.policy_id)?;
                    if state.attachments.values().any(|set| {
                        set.organization_id == org.id && set.policies.contains(&input.policy_id)
                    }) {
                        return Err(Error::PolicyInUse);
                    }
                    Ok((None, vec![Change::DeletePolicy(input.policy_id)]))
                })
            }
            Operation::AttachPolicy | Operation::DetachPolicy => {
                let input: AttachPolicy = decode(&request.body)?;
                validate_policy_id(&input.policy_id)?;
                validate_target_id(&input.target_id)?;
                {
                    let state = self.store.state.read().map_err(|_| Error::Internal)?;
                    let policy = state.policy(&org, &input.policy_id)?;
                    let target = state
                        .target_arn(&org, &input.target_id)
                        .map_err(|_| Error::TargetNotFound)?;
                    drop(state);
                    self.authorization(request, operation, &policy.arn(&org))?;
                    self.authorization(request, operation, &target)?;
                }
                self.governance_update(request,&org,|state| {
                    state.policy(&org,&input.policy_id)?;state.target_arn(&org,&input.target_id).map_err(|_|Error::TargetNotFound)?;
                    let current=state.organizations.get(&org.id).ok_or(Error::NotInOrganization)?;
                    if !current.scp_enabled {return Err(Error::PolicyTypeNotEnabled);}
                    let mut set=Attachments{organization_id:org.id.clone(),target_id:input.target_id.clone(),policies:state.attached_policies(current,&input.target_id)};
                    if operation==Operation::AttachPolicy {
                        if set.policies.contains(&input.policy_id) {return Err(Error::PolicyAlreadyAttached);}
                        if set.policies.len()>=MAX_ATTACHED_SCPS {return Err(Error::Constraint("The maximum number of attached service control policies was reached."));}
                        set.policies.insert(input.policy_id);
                    } else {
                        if !set.policies.contains(&input.policy_id) {return Err(Error::PolicyNotAttached);}
                        if set.policies.len()==1 {return Err(Error::Constraint("The last service control policy cannot be detached."));}
                        set.policies.remove(&input.policy_id);
                    }
                    Ok((None,vec![Change::PutAttachments(set)]))
                })
            }
            Operation::EnablePolicyType | Operation::DisablePolicyType => {
                let input: PolicyType = decode(&request.body)?;
                validate_root(&input.root_id)?;
                validate_policy_type(&input.policy_type)?;
                if input.root_id != org.root_id {
                    return Err(Error::RootNotFound);
                }
                self.authorization(request, operation, &org.root_arn())?;
                self.governance_update(request, &org, |state| {
                    let mut current = state
                        .organizations
                        .get(&org.id)
                        .ok_or(Error::NotInOrganization)?
                        .clone();
                    let enabled = operation == Operation::EnablePolicyType;
                    if current.scp_enabled == enabled {
                        return Err(if enabled {
                            Error::PolicyTypeAlreadyEnabled
                        } else {
                            Error::PolicyTypeNotEnabled
                        });
                    }
                    current.scp_enabled = enabled;
                    let output = current.root_output();
                    let mut changes = vec![Change::PutOrganization(current)];
                    changes.extend(
                        state
                            .attachments
                            .values()
                            .filter(|set| set.organization_id == org.id)
                            .map(|set| Change::DeleteAttachments(set.target_id.clone())),
                    );
                    Ok((Some(json!({"Root":output})), changes))
                })
            }
            Operation::ListOrganizationalUnitsForParent => {
                let input: protocol::ParentPageRequest = decode(&request.body)?;
                validate_parent_id(&input.parent_id)?;
                let page_input = protocol::PageRequest {
                    max_results: input.max_results,
                    next_token: input.next_token,
                };
                validate_page(&page_input)?;
                let resource = self
                    .store
                    .state
                    .read()
                    .map_err(|_| Error::Internal)?
                    .parent_arn(&org, &input.parent_id)?;
                self.authorization(request, operation, &resource)?;
                let page = self.page_input(request, operation, &input.parent_id, page_input)?;
                let state = self.store.state.read().map_err(|_| Error::Internal)?;
                state.validate_parent(&org, &input.parent_id)?;
                let values = page_keys(
                    state.ous_by_parent.get(&input.parent_id),
                    page.after.as_deref(),
                    page.max,
                )
                .into_iter()
                .filter_map(|id| state.ous.get(&id).map(|ou| (id, ou.output(&org))))
                .collect();
                self.page_output(
                    request,
                    operation,
                    &input.parent_id,
                    "OrganizationalUnits",
                    page,
                    values,
                )
                .map(Some)
            }
            Operation::ListParents => {
                let input: ListParents = decode(&request.body)?;
                validate_child_id(&input.child_id)?;
                let page_input = protocol::PageRequest {
                    max_results: input.max_results,
                    next_token: input.next_token,
                };
                validate_page(&page_input)?;
                let resource = self
                    .store
                    .state
                    .read()
                    .map_err(|_| Error::Internal)?
                    .target_arn(&org, &input.child_id)
                    .map_err(|_| Error::ChildNotFound)?;
                self.authorization(request, operation, &resource)?;
                let cursor_scope = format!("{}:{}", org.id, input.child_id);
                let page = self.page_input(request, operation, &cursor_scope, page_input)?;
                let state = self.store.state.read().map_err(|_| Error::Internal)?;
                let parent = if input.child_id.starts_with("ou-") {
                    state.ou(&org, &input.child_id)?.parent_id.as_str()
                } else {
                    state.member(&org, &input.child_id)?.parent(&org)
                };
                let values = if page.after.as_deref().is_none_or(|after| parent > after) {
                    vec![(
                        parent.to_owned(),
                        json!({"Id":parent,"Type":if parent==org.root_id {"ROOT"}else{"ORGANIZATIONAL_UNIT"}}),
                    )]
                } else {
                    vec![]
                };
                self.page_output(request, operation, &cursor_scope, "Parents", page, values)
                    .map(Some)
            }
            Operation::ListPolicies
            | Operation::ListPoliciesForTarget
            | Operation::ListTargetsForPolicy => {
                let (input, scope) = match operation {
                    Operation::ListPolicies => {
                        let input: ListPolicies = decode(&request.body)?;
                        validate_policy_type(&input.filter)?;
                        (
                            protocol::PageRequest {
                                max_results: input.max_results,
                                next_token: input.next_token,
                            },
                            org.id.clone(),
                        )
                    }
                    Operation::ListPoliciesForTarget => {
                        let input: ListTargetPolicies = decode(&request.body)?;
                        validate_policy_type(&input.filter)?;
                        validate_target_id(&input.target_id)?;
                        (
                            protocol::PageRequest {
                                max_results: input.max_results,
                                next_token: input.next_token,
                            },
                            input.target_id,
                        )
                    }
                    Operation::ListTargetsForPolicy => {
                        let input: ListPolicyTargets = decode(&request.body)?;
                        validate_policy_id(&input.policy_id)?;
                        (
                            protocol::PageRequest {
                                max_results: input.max_results,
                                next_token: input.next_token,
                            },
                            input.policy_id,
                        )
                    }
                    _ => return Err(Error::Internal),
                };
                validate_page(&input)?;
                let resource = {
                    let state = self.store.state.read().map_err(|_| Error::Internal)?;
                    match operation {
                        Operation::ListPolicies => "*".into(),
                        Operation::ListPoliciesForTarget => state
                            .target_arn(&org, &scope)
                            .map_err(|_| Error::TargetNotFound)?,
                        Operation::ListTargetsForPolicy => state.policy(&org, &scope)?.arn(&org),
                        _ => return Err(Error::Internal),
                    }
                };
                self.authorization(request, operation, &resource)?;
                let cursor_scope = format!("{}:{scope}", org.id);
                let page = self.page_input(request, operation, &cursor_scope, input)?;
                let state = self.store.state.read().map_err(|_| Error::Internal)?;
                let org = state
                    .organizations
                    .get(&org.id)
                    .ok_or(Error::NotInOrganization)?;
                let after = page.after.as_deref();
                let mut values = Vec::new();
                let field = match operation {
                    Operation::ListPolicies => {
                        use std::ops::Bound::{Excluded, Unbounded};
                        let start = after.map_or(Unbounded, Excluded);
                        values.extend(
                            state
                                .policies_by_org
                                .get(&org.id)
                                .into_iter()
                                .flat_map(|ids| ids.range::<str, _>((start, Unbounded)))
                                .take(page.max + 1)
                                .filter_map(|id| {
                                    state
                                        .policies
                                        .get(id)
                                        .map(|policy| (id.clone(), policy.summary(org)))
                                }),
                        );
                        if after.is_none_or(|after| FULL_ACCESS_ID > after) {
                            let policy = Policy::full_access(org);
                            values.push((policy.id.clone(), policy.summary(org)));
                        }
                        values.sort_by(|(a, _), (b, _)| a.cmp(b));
                        values.truncate(page.max + 1);
                        "Policies"
                    }
                    Operation::ListPoliciesForTarget => {
                        state
                            .target_arn(org, &scope)
                            .map_err(|_| Error::TargetNotFound)?;
                        values.extend(
                            state
                                .attached_policies(org, &scope)
                                .into_iter()
                                .filter(|id| after.is_none_or(|after| id.as_str() > after))
                                .take(page.max + 1)
                                .map(|id| {
                                    state
                                        .policy(org, &id)
                                        .map(|policy| (id, policy.summary(org)))
                                })
                                .collect::<Result<Vec<_>, _>>()?,
                        );
                        "Policies"
                    }
                    Operation::ListTargetsForPolicy => {
                        state.policy(org, &scope)?;
                        use std::ops::Bound::{Excluded, Unbounded};
                        let start = after.map_or(Unbounded, Excluded);
                        let mut targets = Vec::new();
                        for index in [
                            state.ous_by_org.get(&org.id),
                            state.accounts_by_org.get(&org.id),
                        ] {
                            targets.extend(
                                index
                                    .into_iter()
                                    .flat_map(|ids| ids.range::<str, _>((start, Unbounded)))
                                    .filter(|id| state.attached_policies(org, id).contains(&scope))
                                    .take(page.max + 1)
                                    .cloned(),
                            );
                        }
                        if after.is_none_or(|after| org.root_id.as_str() > after)
                            && state.attached_policies(org, &org.root_id).contains(&scope)
                        {
                            targets.push(org.root_id.clone());
                        }
                        targets.sort();
                        for id in targets.into_iter().take(page.max + 1) {
                            let kind = if id == org.root_id {
                                "ROOT"
                            } else if id.starts_with("ou-") {
                                "ORGANIZATIONAL_UNIT"
                            } else {
                                "ACCOUNT"
                            };
                            let name = if id == org.root_id {
                                "Root".into()
                            } else if let Some(ou) = state.ous.get(&id) {
                                ou.name.clone()
                            } else {
                                id.clone()
                            };
                            values.push((id.clone(),json!({"TargetId":id,"Arn":state.target_arn(org,&id)?,"Name":name,"Type":kind})));
                        }
                        "Targets"
                    }
                    _ => return Err(Error::Internal),
                };
                self.page_output(request, operation, &cursor_scope, field, page, values)
                    .map(Some)
            }
            _ => Err(Error::Internal),
        }
    }
}

impl State {
    pub(crate) fn ou(&self, org: &Organization, id: &str) -> Result<&OrganizationalUnit, Error> {
        self.ous
            .get(id)
            .filter(|ou| ou.organization_id == org.id)
            .ok_or(Error::OuNotFound)
    }
    pub(crate) fn member(&self, org: &Organization, id: &str) -> Result<&Member, Error> {
        self.members
            .get(id)
            .filter(|member| member.organization_id == org.id)
            .ok_or(Error::AccountNotFound)
    }
    pub(crate) fn policy(&self, org: &Organization, id: &str) -> Result<Policy, Error> {
        if id == FULL_ACCESS_ID {
            return Ok(Policy::full_access(org));
        }
        self.policies
            .get(id)
            .filter(|policy| policy.organization_id == org.id)
            .cloned()
            .ok_or(Error::PolicyNotFound)
    }
    pub(crate) fn validate_parent(&self, org: &Organization, id: &str) -> Result<(), Error> {
        if id == org.root_id {
            return Ok(());
        }
        self.ou(org, id)
            .map(|_| ())
            .map_err(|_| Error::ParentNotFound)
    }
    fn parent_arn(&self, org: &Organization, id: &str) -> Result<String, Error> {
        self.validate_parent(org, id)?;
        self.target_arn(org, id)
    }
    pub(crate) fn target_arn(&self, org: &Organization, id: &str) -> Result<String, Error> {
        if id == org.root_id {
            return Ok(org.root_arn());
        }
        if id.starts_with("r-") {
            return Err(Error::ParentNotFound);
        }
        if id.starts_with("ou-") {
            return Ok(self.ou(org, id)?.arn(org));
        }
        Ok(org.account_arn(&self.member(org, id)?.account_id))
    }
    pub(crate) fn parent_chain(
        &self,
        org: &Organization,
        parent: &str,
    ) -> Result<Vec<String>, Error> {
        let mut chain = Vec::new();
        let mut current = parent;
        for _ in 0..=MAX_OU_DEPTH {
            chain.push(current.to_owned());
            if current == org.root_id {
                chain.reverse();
                return Ok(chain);
            }
            current = &self
                .ou(org, current)
                .map_err(|_| Error::ParentNotFound)?
                .parent_id;
        }
        Err(Error::Internal)
    }
    pub(crate) fn attached_policies(&self, org: &Organization, target: &str) -> BTreeSet<String> {
        if !org.scp_enabled {
            return BTreeSet::new();
        }
        self.attachments
            .get(target)
            .map(|set| set.policies.clone())
            .unwrap_or_else(|| BTreeSet::from([FULL_ACCESS_ID.into()]))
    }
    pub(crate) fn validate_governance(&self) -> Result<(), Error> {
        for ou in self.ous.values() {
            let org = self
                .organizations
                .get(&ou.organization_id)
                .ok_or(Error::Internal)?;
            if self.parent_chain(org, &ou.id)?.len() > MAX_OU_DEPTH + 1 {
                return Err(Error::Internal);
            }
        }
        for set in self.attachments.values() {
            let org = self
                .organizations
                .get(&set.organization_id)
                .ok_or(Error::Internal)?;
            self.target_arn(org, &set.target_id)?;
            if !org.scp_enabled || set.policies.is_empty() || set.policies.len() > MAX_ATTACHED_SCPS
            {
                return Err(Error::Internal);
            }
            for id in &set.policies {
                self.policy(org, id)?;
            }
        }
        for policy in self.policies.values() {
            if !self.organizations.contains_key(&policy.organization_id)
                || policy.id == FULL_ACCESS_ID
            {
                return Err(Error::Internal);
            }
        }
        Ok(())
    }
    pub(crate) fn service_control_policies(
        &self,
        account: &str,
    ) -> Result<Option<ServiceControlPolicySet>, Error> {
        let Some(org) = self.organization_for(account) else {
            return Ok(None);
        };
        if account == org.management_account || !org.scp_enabled {
            return Ok(Some(ServiceControlPolicySet {
                organization_id: org.id.clone(),
                levels: None,
            }));
        }
        let member = self.member(org, account)?;
        let mut chain = self.parent_chain(org, member.parent(org))?;
        chain.push(account.to_owned());
        let levels = chain
            .into_iter()
            .map(|target| {
                self.attached_policies(org, &target)
                    .into_iter()
                    .map(|id| self.policy(org, &id).map(|policy| policy.content))
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(ServiceControlPolicySet {
            organization_id: org.id.clone(),
            levels: Some(levels),
        }))
    }
}
fn validate_name(name: &str) -> Result<(), Error> {
    if name.is_empty() || name.chars().count() > MAX_ENTITY_NAME_LENGTH {
        return Err(Error::InvalidInput("Name"));
    }
    Ok(())
}
fn validate_description(description: &str) -> Result<(), Error> {
    if description.chars().count() > MAX_POLICY_DESCRIPTION_LENGTH {
        return Err(Error::InvalidInput("Description"));
    }
    Ok(())
}
fn reject_tags(tags: Option<&[Value]>) -> Result<(), Error> {
    if tags.is_some_and(|tags| !tags.is_empty()) {
        return Err(Error::Unsupported("Tags"));
    }
    Ok(())
}
fn validate_policy_type(kind: &str) -> Result<(), Error> {
    if kind != SCP_TYPE {
        return Err(Error::Unsupported(
            "policy type other than SERVICE_CONTROL_POLICY",
        ));
    }
    Ok(())
}
fn ascii_id(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}
fn validate_ou_id(id: &str) -> Result<(), Error> {
    if !id
        .strip_prefix("ou-")
        .and_then(|tail| tail.split_once('-'))
        .is_some_and(|(root, tail)| ascii_id(root, 4, 32) && ascii_id(tail, 8, 32))
    {
        return Err(Error::InvalidInput("OrganizationalUnitId"));
    }
    Ok(())
}
pub(super) fn validate_parent_id(id: &str) -> Result<(), Error> {
    if id.starts_with("ou-") {
        validate_ou_id(id)
    } else {
        validate_root(id)
    }
}
fn validate_child_id(id: &str) -> Result<(), Error> {
    if id.starts_with("ou-") {
        validate_ou_id(id)
    } else {
        validate_account(id)
    }
}
fn validate_target_id(id: &str) -> Result<(), Error> {
    if id.starts_with("r-") {
        validate_root(id)
    } else {
        validate_child_id(id)
    }
}
fn validate_policy_id(id: &str) -> Result<(), Error> {
    if !id.strip_prefix("p-").is_some_and(|tail| {
        (8..=128).contains(&tail.len())
            && tail
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }) {
        return Err(Error::InvalidInput("PolicyId"));
    }
    Ok(())
}
