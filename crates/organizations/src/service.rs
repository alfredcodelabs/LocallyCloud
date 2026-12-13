mod governance;
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::{body::Body, response::Response};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::{HeaderValue, Method};
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::{verified_caller, AuthorizationRequest};
use locallycloud_core::integration::sharing::{
    OrganizationFeatureSet, OrganizationMembership, OrganizationsApi, SharingError,
};
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::Error;
use crate::model::*;
use crate::protocol::{self, Operation};
use crate::store::{Change, State, Store};

const ORGANIZATIONS_SERVICE: &str = "organizations.amazonaws.com";
const CURSOR_DOMAIN: &str = "organizations-page-v1";

#[derive(Clone)]
pub struct OrganizationsHandler {
    registry: Weak<ServiceRegistry>,
    store: Arc<Store>,
}

impl OrganizationsHandler {
    pub(crate) fn new(registry: &Arc<ServiceRegistry>, store: Store) -> Self {
        Self {
            registry: Arc::downgrade(registry),
            store: Arc::new(store),
        }
    }
    fn authorization(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        resource: &str,
    ) -> Result<AuthorizationRequest, Error> {
        self.authorization_with_context(request, operation, resource, BTreeMap::new())
    }
    fn authorization_with_context(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        resource: &str,
        mut context: BTreeMap<String, Vec<String>>,
    ) -> Result<AuthorizationRequest, Error> {
        let registry = self.registry.upgrade().ok_or(Error::Internal)?;
        let evaluator = registry.authorization_evaluator(&ServiceName::new("iam"));
        let (identity, delegated) = match evaluator.as_ref() {
            Some(evaluator) if evaluator.strict_sigv4_required() => {
                verified_caller(evaluator.as_ref(), request).map_err(|_| Error::AccessDenied)?
            }
            Some(_) | None => (
                RequestIdentity {
                    account_id: request.account_id.clone(),
                    access_key_id: request
                        .headers
                        .get(http::header::AUTHORIZATION)
                        .and_then(|h| h.to_str().ok())
                        .and_then(RequestIdentity::access_key_from_authorization),
                    arn: None,
                },
                None,
            ),
        };
        context.extend(
            locallycloud_core::integration::request_context::verified_request_context(request),
        );
        let auth = AuthorizationRequest {
            request_identity: identity,
            delegated_identity: delegated,
            source_service: "organizations".into(),
            action: format!("organizations:{}", operation.name()),
            resource: resource.into(),
            context,
        };
        if let Some(evaluator) = evaluator {
            evaluator
                .authorize(auth.clone())
                .map_err(|_| Error::AccessDenied)?;
        }
        Ok(auth)
    }
    fn ensure_role(&self, caller: AuthorizationRequest) -> Result<(), Error> {
        self.registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .ok_or(Error::Internal)?
            .ensure_service_linked_role(caller, ORGANIZATIONS_SERVICE)
            .map_err(|_| Error::DependencyDenied)
    }
    fn process(
        &self,
        request: &ServiceRequest,
        operation: Operation,
    ) -> Result<Option<Value>, Error> {
        let now = now()?;
        if matches!(
            operation,
            Operation::InviteAccountToOrganization
                | Operation::AcceptHandshake
                | Operation::CancelHandshake
                | Operation::DeclineHandshake
                | Operation::DescribeHandshake
                | Operation::ListHandshakesForAccount
                | Operation::ListHandshakesForOrganization
        ) {
            self.store.prune_handshakes(now)?;
        }
        match operation {
            Operation::CreateOrganization => {
                let input: protocol::CreateOrganizationRequest = decode(&request.body)?;
                match input.feature_set.as_deref() {
                    None | Some("ALL") => {}
                    Some("CONSOLIDATED_BILLING") => {
                        return Err(Error::Unsupported("FeatureSet=CONSOLIDATED_BILLING"))
                    }
                    Some(_) => return Err(Error::InvalidInput("FeatureSet")),
                }
                let caller = self.authorization(request, operation, "*")?;
                {
                    let state = self.store.state.read().map_err(|_| Error::Internal)?;
                    if state.members.contains_key(&request.account_id) {
                        return Err(Error::AlreadyInOrganization);
                    }
                }
                self.ensure_role(caller)?;
                self.store.update(|state| {
                    if state.members.contains_key(&request.account_id) {
                        return Err(Error::AlreadyInOrganization);
                    }
                    let org = Organization {
                        id: random_id("o-", ORG_ID_RANDOM_LENGTH),
                        management_account: request.account_id.clone(),
                        root_id: random_id("r-", ROOT_ID_RANDOM_LENGTH),
                        created_at: now,
                        scp_enabled: true,
                        trusted_services: BTreeMap::new(),
                    };
                    let member = Member {
                        account_id: request.account_id.clone(),
                        organization_id: org.id.clone(),
                        joined_method: JoinedMethod::Created,
                        joined_at: now,
                        parent_id: String::new(),
                    };
                    Ok((
                        Some(json!({"Organization":org.output()})),
                        vec![Change::PutOrganization(org), Change::PutMember(member)],
                    ))
                })
            }
            Operation::DescribeOrganization => {
                empty(request)?;
                self.authorization(request, operation, "*")?;
                let state = self.store.state.read().map_err(|_| Error::Internal)?;
                let org = state
                    .organization_for(&request.account_id)
                    .ok_or(Error::NotInOrganization)?;
                Ok(Some(json!({"Organization":org.output()})))
            }
            Operation::InviteAccountToOrganization => self.invite(request, now),
            Operation::AcceptHandshake
            | Operation::CancelHandshake
            | Operation::DeclineHandshake => self.transition(request, operation, now),
            Operation::DescribeHandshake => self.describe_handshake(request, now),
            Operation::DeleteOrganization => self.delete_organization(request, now),
            Operation::LeaveOrganization | Operation::RemoveAccountFromOrganization => {
                self.remove_member(request, operation)
            }
            Operation::EnableAWSServiceAccess | Operation::DisableAWSServiceAccess => {
                let input: protocol::ServiceRequest = decode(&request.body)?;
                validate_service(&input.service_principal)?;
                self.authorization_with_context(
                    request,
                    operation,
                    "*",
                    BTreeMap::from([(
                        "organizations:serviceprincipal".into(),
                        vec![input.service_principal.clone()],
                    )]),
                )?;
                self.set_service_access(
                    &request.account_id,
                    &input.service_principal,
                    operation == Operation::EnableAWSServiceAccess,
                    now,
                )?;
                Ok(None)
            }
            Operation::ListAccounts
            | Operation::ListAccountsForParent
            | Operation::ListRoots
            | Operation::DescribeAccount
            | Operation::ListAWSServiceAccessForOrganization
            | Operation::ListHandshakesForAccount
            | Operation::ListHandshakesForOrganization => self.read(request, operation, now),
            Operation::CreateOrganizationalUnit
            | Operation::DeleteOrganizationalUnit
            | Operation::MoveAccount
            | Operation::DescribeOrganizationalUnit
            | Operation::ListOrganizationalUnitsForParent
            | Operation::UpdateOrganizationalUnit
            | Operation::CreatePolicy
            | Operation::UpdatePolicy
            | Operation::DeletePolicy
            | Operation::AttachPolicy
            | Operation::DetachPolicy
            | Operation::EnablePolicyType
            | Operation::DisablePolicyType
            | Operation::ListPolicies
            | Operation::ListPoliciesForTarget
            | Operation::ListTargetsForPolicy
            | Operation::DescribePolicy
            | Operation::ListParents => self.governance(request, operation),
            Operation::CreateAccount
            | Operation::DescribeEffectivePolicy
            | Operation::EnableAllFeatures
            | Operation::RegisterDelegatedAdministrator
            | Operation::DeregisterDelegatedAdministrator => {
                let _: serde_json::Map<String, Value> = decode(&request.body)?;
                self.authorization(request, operation, "*")?;
                Err(Error::Unsupported(operation.name()))
            }
        }
    }
    fn invite(&self, request: &ServiceRequest, now: f64) -> Result<Option<Value>, Error> {
        let input: protocol::InviteRequest = decode(&request.body)?;
        match input.target.kind.as_str() {
            "ACCOUNT" => validate_account(&input.target.id)?,
            "EMAIL" => return Err(Error::Unsupported("Target.Type=EMAIL")),
            _ => return Err(Error::InvalidInput("Target.Type")),
        }
        if input
            .notes
            .as_ref()
            .is_some_and(|notes| notes.chars().count() > MAX_NOTES_LENGTH)
        {
            return Err(Error::InvalidInput("Notes"));
        }
        if input.tags.as_ref().is_some_and(|tags| !tags.is_empty()) {
            return Err(Error::Unsupported("Tags"));
        }
        let org = {
            self.store
                .state
                .read()
                .map_err(|_| Error::Internal)?
                .managed_organization(&request.account_id)?
                .clone()
        };
        self.authorization(
            request,
            Operation::InviteAccountToOrganization,
            &org.account_arn(&input.target.id),
        )?;
        self.store.update(|state| {
            let org = state.managed_organization(&request.account_id)?;
            if state.members.contains_key(&input.target.id) {
                return Err(Error::HandshakeAccountAlreadyInOrganization);
            }
            if state
                .handshakes_by_account
                .get(&input.target.id)
                .into_iter()
                .flatten()
                .filter_map(|id| state.handshakes.get(id))
                .any(|hs| {
                    hs.organization_id == org.id && hs.current_state(now) == HandshakeState::Open
                })
            {
                return Err(Error::DuplicateHandshake);
            }
            let handshake = Handshake {
                id: format!("h-{}", Uuid::new_v4().simple()),
                organization_id: org.id.clone(),
                management_account: request.account_id.clone(),
                invited_account: input.target.id,
                state: HandshakeState::Open,
                requested_at: now,
                expires_at: now + INVITATION_LIFETIME_SECONDS as f64,
                completed_at: None,
                notes: input.notes,
            };
            Ok((
                Some(json!({"Handshake":handshake.output(now)})),
                vec![Change::PutHandshake(handshake)],
            ))
        })
    }
    fn handshake(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        id: &str,
        now: f64,
    ) -> Result<Handshake, Error> {
        validate_handshake(id)?;
        let handshake = {
            self.store
                .state
                .read()
                .map_err(|_| Error::Internal)?
                .handshakes
                .get(id)
                .cloned()
        };
        let Some(handshake) = handshake else {
            self.authorization(request, operation, "*")?;
            return Err(Error::HandshakeNotFound);
        };
        self.authorization(request, operation, &handshake_arn(&handshake))?;
        if !handshake.visible(now) {
            return Err(Error::HandshakeNotFound);
        }
        Ok(handshake)
    }
    fn transition(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        now: f64,
    ) -> Result<Option<Value>, Error> {
        let input: protocol::HandshakeRequest = decode(&request.body)?;
        let selected = self.handshake(request, operation, &input.handshake_id, now)?;
        let next = match operation {
            Operation::AcceptHandshake => HandshakeState::Accepted,
            Operation::CancelHandshake => HandshakeState::Canceled,
            Operation::DeclineHandshake => HandshakeState::Declined,
            _ => return Err(Error::Internal),
        };
        validate_transition(&selected, &request.account_id, next, now)?;
        if next == HandshakeState::Accepted {
            {
                let state = self.store.state.read().map_err(|_| Error::Internal)?;
                if state.members.contains_key(&request.account_id) {
                    return Err(Error::HandshakeAccountAlreadyInOrganization);
                }
                if !state.organizations.contains_key(&selected.organization_id) {
                    return Err(Error::HandshakeNotFound);
                }
            }
            self.ensure_role(self.authorization(request, operation, &handshake_arn(&selected))?)?;
        }
        self.store.update(|state| {
            let mut handshake = state
                .handshakes
                .get(&input.handshake_id)
                .cloned()
                .ok_or(Error::HandshakeNotFound)?;
            validate_transition(&handshake, &request.account_id, next, now)?;
            let mut changes = Vec::new();
            if next == HandshakeState::Accepted {
                if state.members.contains_key(&request.account_id) {
                    return Err(Error::HandshakeAccountAlreadyInOrganization);
                }
                if !state.organizations.contains_key(&handshake.organization_id) {
                    return Err(Error::HandshakeNotFound);
                }
                changes.push(Change::PutMember(Member {
                    account_id: request.account_id.clone(),
                    organization_id: handshake.organization_id.clone(),
                    joined_method: JoinedMethod::Invited,
                    joined_at: now,
                    parent_id: String::new(),
                }));
            }
            handshake.state = next;
            handshake.completed_at = Some(now);
            let output = handshake.output(now);
            changes.push(Change::PutHandshake(handshake));
            Ok((Some(json!({"Handshake":output})), changes))
        })
    }
    fn describe_handshake(
        &self,
        request: &ServiceRequest,
        now: f64,
    ) -> Result<Option<Value>, Error> {
        let input: protocol::HandshakeRequest = decode(&request.body)?;
        let handshake = self.handshake(
            request,
            Operation::DescribeHandshake,
            &input.handshake_id,
            now,
        )?;
        let state = self.store.state.read().map_err(|_| Error::Internal)?;
        if !handshake_reader(&state, &handshake, &request.account_id) {
            return Err(Error::AccessDenied);
        }
        if !handshake.visible(now) {
            return Err(Error::HandshakeNotFound);
        }
        Ok(Some(json!({"Handshake":handshake.output(now)})))
    }
    fn delete_organization(
        &self,
        request: &ServiceRequest,
        now: f64,
    ) -> Result<Option<Value>, Error> {
        empty(request)?;
        self.authorization(request, Operation::DeleteOrganization, "*")?;
        self.store.update(|state| {
            let org = state.managed_organization(&request.account_id)?;
            if state
                .accounts_by_org
                .get(&org.id)
                .is_some_and(|accounts| accounts.len() > 1)
            {
                return Err(Error::OrganizationNotEmpty);
            }
            if state
                .ous_by_org
                .get(&org.id)
                .is_some_and(|ous| !ous.is_empty())
            {
                return Err(Error::OrganizationNotEmpty);
            }
            let mut changes: Vec<_> = state
                .policies_by_org
                .get(&org.id)
                .into_iter()
                .flatten()
                .cloned()
                .map(Change::DeletePolicy)
                .collect();
            changes.extend(
                state
                    .attachments
                    .values()
                    .filter(|set| set.organization_id == org.id)
                    .map(|set| Change::DeleteAttachments(set.target_id.clone())),
            );
            changes.extend([
                Change::DeleteMember(request.account_id.clone()),
                Change::DeleteOrganization(org.id.clone()),
            ]);
            for id in state.handshakes_by_org.get(&org.id).into_iter().flatten() {
                if let Some(handshake) = state
                    .handshakes
                    .get(id)
                    .filter(|hs| hs.current_state(now) == HandshakeState::Open)
                {
                    let mut hs = handshake.clone();
                    hs.state = HandshakeState::Canceled;
                    hs.completed_at = Some(now);
                    changes.push(Change::PutHandshake(hs));
                }
            }
            Ok((None, changes))
        })
    }
    fn remove_member(
        &self,
        request: &ServiceRequest,
        operation: Operation,
    ) -> Result<Option<Value>, Error> {
        let account = if operation == Operation::LeaveOrganization {
            empty(request)?;
            request.account_id.clone()
        } else {
            let input: protocol::AccountRequest = decode(&request.body)?;
            validate_account(&input.account_id)?;
            input.account_id
        };
        let org = {
            let state = self.store.state.read().map_err(|_| Error::Internal)?;
            state
                .organization_for(&request.account_id)
                .ok_or(Error::NotInOrganization)?
                .clone()
        };
        let resource = if operation == Operation::LeaveOrganization {
            "*".to_owned()
        } else {
            org.account_arn(&account)
        };
        self.authorization(request, operation, &resource)?;
        self.store.update(|state| {
            let org = if operation == Operation::LeaveOrganization {
                state
                    .organization_for(&account)
                    .ok_or(Error::NotInOrganization)?
            } else {
                state.managed_organization(&request.account_id)?
            };
            if account == org.management_account {
                return Err(Error::ManagementAccountCannotLeave);
            }
            let member = state
                .members
                .get(&account)
                .filter(|member| member.organization_id == org.id)
                .ok_or(Error::AccountNotFound)?;
            Ok((
                None,
                vec![
                    Change::DeleteMember(member.account_id.clone()),
                    Change::DeleteAttachments(member.account_id.clone()),
                ],
            ))
        })
    }
    fn set_service_access(
        &self,
        account: &str,
        service: &str,
        enabled: bool,
        now: f64,
    ) -> Result<(), Error> {
        self.store.update(|state| {
            let mut org = state.managed_organization(account)?.clone();
            if enabled {
                org.trusted_services
                    .entry(service.to_owned())
                    .or_insert(now);
            } else {
                org.trusted_services.remove(service);
            }
            Ok(((), vec![Change::PutOrganization(org)]))
        })
    }
    fn read(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        now: f64,
    ) -> Result<Option<Value>, Error> {
        if matches!(
            operation,
            Operation::ListHandshakesForAccount | Operation::ListHandshakesForOrganization
        ) {
            return self.list_handshakes(request, operation, now);
        }
        if operation == Operation::DescribeAccount {
            let input: protocol::AccountRequest = decode(&request.body)?;
            validate_account(&input.account_id)?;
            let org = {
                self.store
                    .state
                    .read()
                    .map_err(|_| Error::Internal)?
                    .managed_organization(&request.account_id)?
                    .clone()
            };
            self.authorization(request, operation, &org.account_arn(&input.account_id))?;
            let state = self.store.state.read().map_err(|_| Error::Internal)?;
            let member = state
                .members
                .get(&input.account_id)
                .filter(|member| member.organization_id == org.id)
                .ok_or(Error::AccountNotFound)?;
            return Ok(Some(json!({"Account":member.output(&org)})));
        }
        let (input, parent) = if operation == Operation::ListAccountsForParent {
            let input: protocol::ParentPageRequest = decode(&request.body)?;
            governance::validate_parent_id(&input.parent_id)?;
            (
                protocol::PageRequest {
                    max_results: input.max_results,
                    next_token: input.next_token,
                },
                Some(input.parent_id),
            )
        } else {
            (decode::<protocol::PageRequest>(&request.body)?, None)
        };
        validate_page(&input)?;
        let org = {
            self.store
                .state
                .read()
                .map_err(|_| Error::Internal)?
                .managed_organization(&request.account_id)?
                .clone()
        };
        let resource = if operation == Operation::ListAccountsForParent {
            let state = self.store.state.read().map_err(|_| Error::Internal)?;
            let parent = parent.as_deref().ok_or(Error::Internal)?;
            state.validate_parent(&org, parent)?;
            state.target_arn(&org, parent)?
        } else {
            "*".into()
        };
        self.authorization(request, operation, &resource)?;
        let scope = parent.as_deref().unwrap_or(&org.id);
        let page = self.page_input(request, operation, scope, input)?;
        let state = self.store.state.read().map_err(|_| Error::Internal)?;
        let (field, values) = match operation {
            Operation::ListAccounts | Operation::ListAccountsForParent => {
                let keys = page_keys(
                    if let Some(parent) = parent.as_deref() {
                        state.accounts_by_parent.get(parent)
                    } else {
                        state.accounts_by_org.get(&org.id)
                    },
                    page.after.as_deref(),
                    page.max,
                );
                (
                    "Accounts",
                    keys.into_iter()
                        .filter_map(|id| {
                            state
                                .members
                                .get(&id)
                                .map(|member| (id, member.output(&org)))
                        })
                        .collect(),
                )
            }
            Operation::ListRoots => {
                let values = if page.after.as_ref().is_none_or(|after| org.root_id > *after) {
                    vec![(org.root_id.clone(), org.root_output())]
                } else {
                    Vec::new()
                };
                ("Roots", values)
            }
            Operation::ListAWSServiceAccessForOrganization => {
                use std::ops::Bound::{Excluded, Unbounded};
                let start = page.after.as_deref().map_or(Unbounded, Excluded);
                let values = org
                    .trusted_services
                    .range::<str, _>((start, Unbounded))
                    .take(page.max + 1)
                    .map(|(service, enabled)| {
                        (
                            service.clone(),
                            json!({"ServicePrincipal":service,"DateEnabled":enabled}),
                        )
                    })
                    .collect();
                ("EnabledServicePrincipals", values)
            }
            _ => return Err(Error::Internal),
        };
        self.page_output(request, operation, scope, field, page, values)
            .map(Some)
    }
    fn list_handshakes(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        now: f64,
    ) -> Result<Option<Value>, Error> {
        let input: protocol::HandshakePageRequest = decode(&request.body)?;
        if let Some(filter) = &input.filter {
            if filter.parent_handshake_id.is_some() {
                return Err(Error::Unsupported("Filter.ParentHandshakeId"));
            }
            if filter
                .action_type
                .as_deref()
                .is_some_and(|action| action != "INVITE")
            {
                return Err(Error::Unsupported("Filter.ActionType other than INVITE"));
            }
        }
        let input = protocol::PageRequest {
            max_results: input.max_results,
            next_token: input.next_token,
        };
        validate_page(&input)?;
        self.authorization(request, operation, "*")?;
        let organization_listing = operation == Operation::ListHandshakesForOrganization;
        let scope = if organization_listing {
            self.store
                .state
                .read()
                .map_err(|_| Error::Internal)?
                .managed_organization(&request.account_id)?
                .id
                .clone()
        } else {
            request.account_id.clone()
        };
        let page = self.page_input(request, operation, &scope, input)?;
        let state = self.store.state.read().map_err(|_| Error::Internal)?;
        let index = if organization_listing {
            state.handshakes_by_org.get(&scope)
        } else {
            state.handshakes_by_account.get(&scope)
        };
        use std::ops::Bound::{Excluded, Unbounded};
        let start = page.after.as_deref().map_or(Unbounded, Excluded);
        let values = index
            .into_iter()
            .flat_map(|ids| ids.range::<str, _>((start, Unbounded)))
            .filter_map(|id| {
                state
                    .handshakes
                    .get(id)
                    .filter(|hs| hs.visible(now))
                    .map(|hs| (id.clone(), hs.output(now)))
            })
            .take(page.max + 1)
            .collect();
        drop(state);
        self.page_output(request, operation, &scope, "Handshakes", page, values)
            .map(Some)
    }
    fn page_input(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        scope: &str,
        input: protocol::PageRequest,
    ) -> Result<Page, Error> {
        let max = input.max_results.unwrap_or(LIST_MAX_RESULTS);
        let after = match input.next_token {
            Some(token) => {
                let bytes = URL_SAFE_NO_PAD
                    .decode(token)
                    .map_err(|_| Error::InvalidInput("NextToken"))?;
                let plain = self
                    .store
                    .cipher
                    .open(
                        &[CURSOR_DOMAIN, &request.account_id, operation.name(), scope],
                        &bytes,
                    )
                    .map_err(|_| Error::InvalidInput("NextToken"))?;
                let cursor: protocol::Cursor =
                    serde_json::from_slice(&plain).map_err(|_| Error::InvalidInput("NextToken"))?;
                if cursor.operation != operation.name()
                    || cursor.account != request.account_id
                    || cursor.scope != scope
                    || cursor.max != max
                {
                    return Err(Error::InvalidInput("NextToken"));
                }
                Some(cursor.after)
            }
            None => None,
        };
        Ok(Page { max, after })
    }
    fn page_output(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        scope: &str,
        field: &str,
        page: Page,
        mut values: Vec<(String, Value)>,
    ) -> Result<Value, Error> {
        let more = values.len() > page.max;
        values.truncate(page.max);
        let mut response = serde_json::Map::new();
        if more {
            let after = values
                .last()
                .map(|(id, _)| id.clone())
                .ok_or(Error::Internal)?;
            let cursor = protocol::Cursor {
                operation: operation.name().into(),
                account: request.account_id.clone(),
                scope: scope.into(),
                after,
                max: page.max,
            };
            let plain = serde_json::to_vec(&cursor).map_err(|_| Error::Internal)?;
            let token = self
                .store
                .cipher
                .seal(
                    &[CURSOR_DOMAIN, &request.account_id, operation.name(), scope],
                    &plain,
                )
                .map_err(|_| Error::Internal)?;
            response.insert("NextToken".into(), URL_SAFE_NO_PAD.encode(token).into());
        }
        response.insert(
            field.into(),
            Value::Array(values.into_iter().map(|(_, value)| value).collect()),
        );
        Ok(Value::Object(response))
    }
}

struct Page {
    max: usize,
    after: Option<String>,
}
#[async_trait]
impl NativeHandler for OrganizationsHandler {
    async fn handle(&self, request: ServiceRequest) -> Response {
        let operation = match validate_envelope(&request) {
            Ok(operation) => operation,
            Err(error) => return error.response(&request.request_id),
        };
        let handler = self.clone();
        let request_id = request.request_id.clone();
        let result =
            tokio::task::spawn_blocking(move || handler.process(&request, operation)).await;
        match result {
            Ok(Ok(value)) => {
                let bytes = match value {
                    Some(value) => match serde_json::to_vec(&value) {
                        Ok(bytes) => bytes,
                        Err(_) => return Error::Internal.response(&request_id),
                    },
                    None => Vec::new(),
                };
                let mut response = Response::new(Body::from(bytes));
                response.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static(protocol::CONTENT_TYPE),
                );
                if let Ok(value) = HeaderValue::from_str(&request_id) {
                    response.headers_mut().insert("x-amzn-requestid", value);
                }
                response
            }
            Ok(Err(error)) => error.response(&request_id),
            Err(_) => Error::Internal.response(&request_id),
        }
    }
}

impl OrganizationsApi for OrganizationsHandler {
    fn service_control_policies(
        &self,
        account: &str,
    ) -> Result<
        Option<locallycloud_core::integration::sharing::ServiceControlPolicySet>,
        SharingError,
    > {
        validate_account(account).map_err(|_| SharingError::InvalidRequest)?;
        self.store
            .state
            .read()
            .map_err(|_| SharingError::Unavailable)?
            .service_control_policies(account)
            .map_err(|_| SharingError::Unavailable)
    }
    fn organization_for_account(
        &self,
        account: &str,
    ) -> Result<Option<OrganizationMembership>, SharingError> {
        validate_account(account).map_err(|_| SharingError::InvalidRequest)?;
        let state = self
            .store
            .state
            .read()
            .map_err(|_| SharingError::Unavailable)?;
        Ok(state
            .organization_for(account)
            .map(|org| OrganizationMembership {
                organization_id: org.id.clone(),
                organization_arn: org.arn(),
                management_account_id: org.management_account.clone(),
                feature_set: OrganizationFeatureSet::All,
            }))
    }
    fn service_access_enabled(
        &self,
        organization_id: &str,
        service_principal: &str,
    ) -> Result<bool, SharingError> {
        let state = self
            .store
            .state
            .read()
            .map_err(|_| SharingError::Unavailable)?;
        Ok(state
            .organizations
            .get(organization_id)
            .is_some_and(|org| org.trusted_services.contains_key(service_principal)))
    }
    fn enable_service_access(
        &self,
        mut caller: AuthorizationRequest,
        service_principal: &str,
    ) -> Result<(), SharingError> {
        validate_service(service_principal).map_err(|_| SharingError::InvalidRequest)?;
        let account = caller.request_identity.account_id.clone();
        validate_account(&account).map_err(|_| SharingError::InvalidRequest)?;
        caller.action = "organizations:EnableAWSServiceAccess".into();
        caller.source_service = "organizations".into();
        caller.resource = "*".into();
        caller.context.insert(
            "organizations:serviceprincipal".into(),
            vec![service_principal.into()],
        );
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .ok_or(SharingError::Unavailable)?;
        evaluator
            .authorize(caller)
            .map_err(|_| SharingError::Denied)?;
        self.set_service_access(
            &account,
            service_principal,
            true,
            now().map_err(|_| SharingError::Unavailable)?,
        )
        .map_err(|error| match error {
            Error::AccessDenied | Error::NotInOrganization => SharingError::Denied,
            _ => SharingError::Unavailable,
        })
    }
}

fn validate_envelope(request: &ServiceRequest) -> Result<Operation, Error> {
    if request.method != Method::POST || request.uri.path() != "/" || request.uri.query().is_some()
    {
        return Err(Error::UnknownOperation);
    }
    let content_type = request
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim);
    if !content_type.is_some_and(|kind| kind.eq_ignore_ascii_case(protocol::CONTENT_TYPE)) {
        return Err(Error::Serialization);
    }
    if request.body.len() > protocol::MAX_REQUEST_BODY_BYTES {
        return Err(Error::NativeCapacity);
    }
    validate_account(&request.account_id)?;
    protocol::operation(&request.headers)
}
fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(bytes).map_err(|_| Error::Serialization)
}
fn empty(request: &ServiceRequest) -> Result<(), Error> {
    let _: protocol::EmptyRequest = decode(&request.body)?;
    Ok(())
}
fn now() -> Result<f64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs_f64())
        .map_err(|_| Error::Internal)
}
fn random_id(prefix: &str, length: usize) -> String {
    format!(
        "{prefix}{}",
        Uuid::new_v4()
            .simple()
            .to_string()
            .chars()
            .take(length)
            .collect::<String>()
    )
}
fn validate_account(account: &str) -> Result<(), Error> {
    if account.len() != MAX_ACCOUNT_ID_LENGTH || !account.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(Error::InvalidInput("AccountId"));
    }
    Ok(())
}
fn validate_handshake(id: &str) -> Result<(), Error> {
    validate_prefixed_id(id, "h-", 8..=32, "HandshakeId")
}
fn validate_root(id: &str) -> Result<(), Error> {
    validate_prefixed_id(id, "r-", 4..=32, "ParentId")
}
fn validate_prefixed_id(
    id: &str,
    prefix: &str,
    length: std::ops::RangeInclusive<usize>,
    field: &'static str,
) -> Result<(), Error> {
    id.strip_prefix(prefix)
        .filter(|tail| length.contains(&tail.len()))
        .filter(|tail| {
            tail.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
        .map(|_| ())
        .ok_or(Error::InvalidInput(field))
}
fn validate_service(service: &str) -> Result<(), Error> {
    if service.is_empty()
        || service.len() > MAX_SERVICE_PRINCIPAL_LENGTH
        || !service
            .chars()
            .all(|ch| ch.is_alphanumeric() || "_+=,.@-".contains(ch))
    {
        return Err(Error::InvalidInput("ServicePrincipal"));
    }
    Ok(())
}
fn validate_page(input: &protocol::PageRequest) -> Result<(), Error> {
    if input
        .max_results
        .is_some_and(|max| !(1..=LIST_MAX_RESULTS).contains(&max))
    {
        return Err(Error::InvalidInput("MaxResults"));
    }
    if input
        .next_token
        .as_ref()
        .is_some_and(|token| token.is_empty() || token.len() > MAX_PAGE_TOKEN_LENGTH)
    {
        return Err(Error::InvalidInput("NextToken"));
    }
    Ok(())
}
fn handshake_arn(handshake: &Handshake) -> String {
    format!(
        "arn:aws:organizations::{}:handshake/{}/invite/{}",
        handshake.management_account, handshake.organization_id, handshake.id
    )
}
fn handshake_reader(state: &State, handshake: &Handshake, account: &str) -> bool {
    account == handshake.invited_account
        || account == handshake.management_account
        || state
            .organization_for(account)
            .is_some_and(|org| org.id == handshake.organization_id)
}
fn validate_transition(
    handshake: &Handshake,
    account: &str,
    next: HandshakeState,
    now: f64,
) -> Result<(), Error> {
    let expected_actor = match next {
        HandshakeState::Accepted | HandshakeState::Declined => &handshake.invited_account,
        HandshakeState::Canceled => &handshake.management_account,
        HandshakeState::Open | HandshakeState::Expired => return Err(Error::Internal),
    };
    if account != expected_actor {
        return Err(Error::AccessDenied);
    }
    let current = handshake.current_state(now);
    if current == next {
        return Err(Error::HandshakeAlreadyCompleted);
    }
    if current != HandshakeState::Open {
        return Err(Error::InvalidHandshakeTransition);
    }
    Ok(())
}
fn page_keys(
    index: Option<&std::collections::BTreeSet<String>>,
    after: Option<&str>,
    max: usize,
) -> Vec<String> {
    use std::ops::Bound::{Excluded, Unbounded};
    let start = after.map_or(Unbounded, Excluded);
    index
        .into_iter()
        .flat_map(|ids| ids.range::<str, _>((start, Unbounded)))
        .take(max + 1)
        .cloned()
        .collect()
}
