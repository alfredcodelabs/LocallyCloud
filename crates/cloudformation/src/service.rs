//! CloudFormation service handler: Query-protocol dispatch, stack lifecycle orchestration,
//! and XML responses. Registered `Native` in the Core registry.

mod change_sets;
#[cfg(test)]
mod contract_tests;
mod cross_stack;
mod documents;
mod outputs;
mod pagination;
mod protection;
mod rollback;
mod summary;
use summary::render_template_summary;
mod tokens;
mod unsupported_inputs;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::Method;
use serde_json::Value;

use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};

use crate::error::CfnError;
use crate::model::{
    Output, PendingRollback, ReconcileAction, Stack, StackEvent, StackResource, StackStatus,
};
use crate::proto::Query;
use crate::provision::{same_physical_resource, Provisioner, Replacement};
use crate::store::{CfnStore, ChangeSet, ChangeSetChange};
use crate::template::{resolve, ResolveCtx, ResolvedResource, ResourcePolicy, Template};
use crate::xml::{query_envelope, text_el, xml_escape};

const STACK_TYPE: &str = "AWS::CloudFormation::Stack";

#[derive(Clone, Copy, PartialEq, Eq)]
enum FailureAction {
    Rollback,
    DoNothing,
    Delete,
}

fn failure_action(q: &Query, creating: bool) -> Result<FailureAction, CfnError> {
    let disabled = match q.params.get("DisableRollback").map(String::as_str) {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => {
            return Err(CfnError::Validation(
                "DisableRollback must be true or false".into(),
            ))
        }
    };
    if creating && q.params.contains_key("DisableRollback") && q.params.contains_key("OnFailure") {
        return Err(CfnError::Validation(
            "DisableRollback and OnFailure cannot be specified together".into(),
        ));
    }
    if creating {
        if let Some(action) = q.params.get("OnFailure") {
            return match action.as_str() {
                "ROLLBACK" => Ok(FailureAction::Rollback),
                "DO_NOTHING" => Ok(FailureAction::DoNothing),
                "DELETE" => Ok(FailureAction::Delete),
                _ => Err(CfnError::Validation(
                    "OnFailure must be DO_NOTHING, ROLLBACK, or DELETE".into(),
                )),
            };
        }
    }
    Ok(if disabled {
        FailureAction::DoNothing
    } else {
        FailureAction::Rollback
    })
}

#[derive(Clone)]
pub struct CfnHandler {
    store: Arc<CfnStore>,
    registry: Weak<ServiceRegistry>,
    caller_access_key: Option<String>,
    response_endpoint: String,
    permissive_s3_sources: Arc<locallycloud_s3::S3CredentialSources>,
    execution_role: Option<String>,
    source_stack_arn: Option<String>,
    caller_context: BTreeMap<String, Vec<String>>,
    delegated_caller: Option<locallycloud_core::integration::identity::CallerIdentity>,
}

impl CfnHandler {
    fn new(registry: Weak<ServiceRegistry>) -> Self {
        CfnHandler {
            store: CfnStore::new(),
            registry,
            caller_access_key: None,
            execution_role: None,
            source_stack_arn: None,
            caller_context: BTreeMap::new(),
            delegated_caller: None,
            permissive_s3_sources: Default::default(),
            response_endpoint: crate::config::DEFAULT_RESPONSE_ENDPOINT.into(),
        }
    }

    fn provisioner(&self, region: &str, account: &str) -> Provisioner {
        Provisioner::new(
            self.registry.clone(),
            region.to_string(),
            account.to_string(),
        )
        .with_config(self.store.config)
        .with_caller_access_key(self.caller_access_key.clone())
        .with_s3_sources(self.permissive_s3_sources.clone())
        .with_execution_role(self.execution_role.clone(), self.source_stack_arn.clone())
    }

    fn stack_execution(
        &self,
        q: &Query,
        region: &str,
        account: &str,
        stack_arn: &str,
        current_role: Option<&str>,
    ) -> Result<Self, CfnError> {
        use locallycloud_core::integration::authorization::ServiceRoleAuthorizationRequest;
        use locallycloud_core::integration::RequestIdentity;
        let requested = q.params.get("RoleARN");
        let role = requested.map(String::as_str).or(current_role);
        let mut execution = self.clone();
        execution.execution_role = role.map(str::to_owned);
        execution.source_stack_arn = Some(stack_arn.into());
        let Some(role) = role else {
            return Ok(execution);
        };
        let arn = locallycloud_core::integration::arn::Arn::parse(role).map_err(|_| {
            CfnError::Validation("RoleARN must be an IAM role in this account".into())
        })?;
        if arn.service != "iam"
            || !arn.region.is_empty()
            || arn.account_id != account
            || !arn.resource.starts_with("role/")
            || arn.resource.len() <= 5
            || arn.resource.contains('*')
            || arn.resource.contains('?')
            || arn.partition != "aws"
            || role.len() > 2048
            || role
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(CfnError::Validation(
                "RoleARN must be an IAM role in this account".into(),
            ));
        }
        let registry = self.registry.upgrade().ok_or(CfnError::Internal)?;
        let evaluator = registry
            .authorization_evaluator(&ServiceName::new("iam"))
            .ok_or_else(|| {
                CfnError::ResourceFailed(
                    "IAM is required to use a CloudFormation execution role".into(),
                )
            })?;
        let authorization = ServiceRoleAuthorizationRequest {
            execution_region: Some(region.into()),
            delegated_caller: self.delegated_caller.clone(),
            caller_context: self.caller_context.clone(),
            source_arn: Some(stack_arn.into()),
            caller: RequestIdentity {
                account_id: account.into(),
                access_key_id: self.caller_access_key.clone(),
                arn: None,
            },
            role_arn: role.into(),
            service_principal: "cloudformation.amazonaws.com".into(),
            action: "iam:PassRole".into(),
            resource: role.into(),
        };
        if requested.is_some() && current_role != Some(role) {
            evaluator.authorize_service_role_assignment(authorization)
                .map_err(|_| CfnError::AccessDenied("Not authorized to pass the CloudFormation execution role, or the role cannot be assumed".into()))?;
        } else {
            evaluator
                .authorize_service_role_trust(authorization)
                .map_err(|_| {
                    CfnError::Validation(
                        "The CloudFormation execution role does not exist or cannot be assumed"
                            .into(),
                    )
                })?;
        }
        if !stack_arn.starts_with(&format!("arn:aws:cloudformation:{region}:{account}:stack/")) {
            return Err(CfnError::Validation("Invalid stack execution scope".into()));
        }
        Ok(execution)
    }

    async fn dispatch(
        &self,
        op: &str,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let scoped;
        let handler = if matches!(
            op,
            "CreateStack"
                | "UpdateStack"
                | "DeleteStack"
                | "ContinueUpdateRollback"
                | "RollbackStack"
        ) {
            let name = q
                .get("StackName")
                .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
            let existing = self.store.find(account, region, &name);
            let stack_arn = existing
                .as_ref()
                .map(|stack| stack.stack_id.clone())
                .unwrap_or_else(|| make_stack_id(region, account, &name));
            scoped = self.stack_execution(
                q,
                region,
                account,
                &stack_arn,
                existing
                    .as_ref()
                    .and_then(|stack| stack.role_arn.as_deref()),
            )?;
            &scoped
        } else {
            self
        };
        match op {
            "GetStackPolicy" => self.get_stack_policy(q, region, account).await,
            "SetStackPolicy" => {
                self.clone()
                    .set_stack_control(q, region, account, protection::StackControl::Policy)
                    .await
            }
            "UpdateTerminationProtection" => {
                self.clone()
                    .set_stack_control(
                        q,
                        region,
                        account,
                        protection::StackControl::TerminationProtection,
                    )
                    .await
            }
            "CreateStack" => handler.create_stack(q, region, account, None).await,
            "CreateChangeSet" => self.create_change_set(q, region, account).await,
            "DescribeChangeSet" => self.describe_change_set(q, region, account),
            "ListChangeSets" => self.list_change_sets(q, region, account),
            "DeleteChangeSet" => self.delete_change_set(q, region, account).await,
            "UpdateStack" => handler.update_stack(q, region, account).await,
            "ContinueUpdateRollback" => handler.continue_update_rollback(q, region, account).await,
            "RollbackStack" => handler.rollback_stack(q, region, account).await,
            "CancelUpdateStack" => self.cancel_update_stack(q, region, account),
            "DeleteStack" => handler.delete_stack(q, region, account).await,
            "DescribeStacks" => self.describe_stacks(q, region, account),
            "DescribeStackEvents" => self.describe_stack_events(q, region, account),
            "DescribeStackResources" => self.describe_stack_resources(q, region, account),
            "DescribeStackResource" => self.describe_stack_resource(q, region, account),
            "ListStackResources" => self.list_stack_resources(q, region, account),
            "GetTemplate" => self.get_template(q, region, account),
            "ValidateTemplate" => self.validate_template(q, region, account).await,
            "GetTemplateSummary" => self.get_template_summary(q, region, account).await,
            "ListStacks" => self.list_stacks(q, region, account),
            "ListExports" => self.list_exports(q, region, account),
            "ListImports" => self.list_imports(q, region, account),
            other => Err(CfnError::Unsupported(format!(
                "operation {other} is not supported"
            ))),
        }
    }

    /// Public lifecycle requests acknowledge durable admission, not backend completion.
    async fn admit_public(
        mut self,
        op: &str,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let token = tokens::token(q)?;
        let fingerprint = tokens::fingerprint(q)?;
        let change = if op == "ExecuteChangeSet" {
            Some(self.lookup_change_set(q, region, account)?)
        } else {
            None
        };
        let operation = match change.as_ref() {
            Some(cs) if cs.change_type == "CREATE" => "CreateStack",
            Some(_) => "UpdateStack",
            None => op,
        };
        let mut request = change
            .as_ref()
            .map(|cs| cs.request.clone())
            .unwrap_or_else(|| q.clone());
        if op == "ExecuteChangeSet" {
            if q.params.contains_key("RoleARN") {
                return Err(CfnError::Validation("ExecuteChangeSet does not accept RoleARN; specify it when creating the change set".into()));
            }
            request.params.remove("ClientRequestToken");
            if let Some(value) = &token {
                request
                    .params
                    .insert("ClientRequestToken".into(), value.clone());
            }
            if let Some(value) = q.params.get("DisableRollback") {
                request
                    .params
                    .insert("DisableRollback".into(), value.clone());
            }
        }
        let failure_action = if matches!(operation, "DeleteStack" | "RollbackStack") {
            FailureAction::Rollback
        } else {
            failure_action(&request, operation == "CreateStack")?
        };
        let requested_name = request
            .get("StackName")
            .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
        let existing = self.store.find(account, region, &requested_name);
        if let Some(response) =
            tokens::replay(existing.as_ref(), token.as_deref(), op, &fingerprint)?
        {
            return Ok(response);
        }
        if operation == "DeleteStack"
            && existing
                .as_ref()
                .is_none_or(|s| s.status == StackStatus::DeleteComplete)
        {
            if let Some(change) = self
                .store
                .review_change_set(account, region, &requested_name)
            {
                if !request.members("RetainResources")?.is_empty() {
                    return Err(CfnError::Validation(
                        "RetainResources can only be specified for a stack in DELETE_FAILED".into(),
                    ));
                }
                let _permit = self.store.operation(account, region, &change.stack_name)?;
                let mut stack = review_stack(&change);
                stack.status = StackStatus::DeleteComplete;
                stack.events.push(event(
                    &stack.stack_name,
                    STACK_TYPE,
                    stack.status.as_str(),
                    None,
                ));
                self.store
                    .delete_review_stack(account, region, stack)
                    .await?;
            }
            return Ok(String::new());
        }
        let name = existing
            .as_ref()
            .map(|s| s.stack_name.clone())
            .unwrap_or(requested_name);
        request.params.insert("StackName".into(), name.clone());
        if operation == "ContinueUpdateRollback" {
            rollback::validate_request(&request)?;
            if existing.as_ref().is_some_and(|stack| {
                stack.request_tokens.is_empty()
                    && stack.rollback_token.is_some()
                    && stack.rollback_token.as_ref() == request.params.get("ClientRequestToken")
            }) {
                return Ok(String::new());
            }
        }
        let permit = self.store.operation(account, region, &name)?;
        // Re-read after taking ownership: a previous operation may have completed
        // between the initial ARN/name lookup and this permit acquisition.
        let existing = self.store.get(account, region, &name);
        if let Some(response) =
            tokens::replay(existing.as_ref(), token.as_deref(), op, &fingerprint)?
        {
            return Ok(response);
        }
        if operation == "DeleteStack" && existing.is_none() {
            return Ok(String::new());
        }
        if existing.as_ref().is_some_and(|s| s.status.is_in_progress()) {
            return Err(CfnError::Validation(format!(
                "Stack [{name}] has an operation in progress"
            )));
        }
        if operation == "CreateStack" && existing.is_some() {
            return Err(CfnError::AlreadyExists(format!(
                "Stack [{name}] already exists"
            )));
        }
        if operation != "CreateStack"
            && existing
                .as_ref()
                .is_none_or(|s| s.status == StackStatus::DeleteComplete)
        {
            return Err(CfnError::Validation(format!(
                "Stack [{name}] does not exist"
            )));
        }
        if let Some(stack) = existing
            .as_ref()
            .filter(|stack| operation == "UpdateStack" && !stack.status.can_update())
        {
            return Err(CfnError::Validation(format!(
                "Stack [{name}] is in {} state and cannot be updated",
                stack.status.as_str()
            )));
        }
        if operation == "UpdateStack"
            && existing.as_ref().is_some_and(|stack| {
                stack.disable_rollback
                    && matches!(
                        stack.status,
                        StackStatus::CreateFailed | StackStatus::UpdateFailed
                    )
            })
            && failure_action != FailureAction::DoNothing
        {
            return Err(CfnError::Validation(
                "A preserved failed stack must be retried with DisableRollback=true".into(),
            ));
        }
        if operation == "ContinueUpdateRollback"
            && existing
                .as_ref()
                .is_none_or(|stack| stack.status != StackStatus::UpdateRollbackFailed)
        {
            return Err(CfnError::Validation(
                "ContinueUpdateRollback requires UPDATE_ROLLBACK_FAILED".into(),
            ));
        }
        if let Some(stack) = existing
            .as_ref()
            .filter(|_| operation == "ContinueUpdateRollback")
        {
            rollback::validate_skips(&request, stack)?;
        }
        if let Some(stack) = existing.as_ref().filter(|stack| {
            operation == "RollbackStack"
                && !matches!(
                    stack.status,
                    StackStatus::CreateFailed | StackStatus::UpdateFailed
                )
        }) {
            return Err(CfnError::Validation(format!(
                "Stack [{name}] is in {} state and can not be rolled back",
                stack.status.as_str()
            )));
        }
        if operation == "DeleteStack"
            && existing
                .as_ref()
                .is_some_and(|stack| stack.termination_protection)
        {
            return Err(CfnError::Validation(format!(
                "Stack [{name}] cannot be deleted while termination protection is enabled"
            )));
        }
        if operation == "DeleteStack" {
            let retained = request.members("RetainResources")?;
            if !retained.is_empty()
                && existing
                    .as_ref()
                    .is_none_or(|stack| stack.status != StackStatus::DeleteFailed)
            {
                return Err(CfnError::Validation(
                    "RetainResources can only be specified for a stack in DELETE_FAILED".into(),
                ));
            }
            if retained.iter().any(|id| {
                existing
                    .as_ref()
                    .is_none_or(|stack| stack.resource(id).is_none())
            }) {
                return Err(CfnError::Validation(
                    "RetainResources contains an unknown logical resource ID".into(),
                ));
            }
        }
        let mut stack = if operation == "CreateStack" {
            Stack {
                revision: 0,
                last_stable: None,
                termination_protection: false,
                stack_policy: None,
                links: Default::default(),
                request_tokens: Default::default(),
                current_token: None,
                rollback_token: None,
                role_arn: None,
                stack_id: change
                    .as_ref()
                    .map(|cs| cs.stack_id.clone())
                    .unwrap_or_else(|| make_stack_id(region, account, &name)),
                stack_name: name.clone(),
                status: StackStatus::CreateInProgress,
                template_body: String::new(),
                parameters: Default::default(),
                ssm_keys: Default::default(),
                resources: Vec::new(),
                outputs: Vec::new(),
                events: Vec::new(),
                tags: request.tags(),
                creation_time: now_iso(),
                last_updated_time: None,
                disable_rollback: false,
            }
        } else {
            existing.clone().unwrap()
        };
        let current_role = change
            .as_ref()
            .and_then(|change| {
                change
                    .validated_role_arn
                    .as_ref()
                    .filter(|role| change.request.params.get("RoleARN") == Some(*role))
                    .cloned()
            })
            .or_else(|| existing.as_ref().and_then(|stack| stack.role_arn.clone()));
        self = self.stack_execution(
            &request,
            region,
            account,
            &stack.stack_id,
            current_role.as_deref(),
        )?;
        stack.role_arn = self.execution_role.clone();
        let desired_policy = self
            .policy_document(&request, region, account, documents::PolicySlot::Permanent)
            .await?;
        let temporary_policy = self
            .policy_document(
                &request,
                region,
                account,
                documents::PolicySlot::DuringUpdate,
            )
            .await?;
        for (key, value) in [
            ("StackPolicyBody", desired_policy.as_ref()),
            ("StackPolicyDuringUpdateBody", temporary_policy.as_ref()),
        ] {
            if let Some(value) = value {
                request.documents.insert(key.into(), value.to_string());
            }
        }
        if operation == "CreateStack" {
            stack.termination_protection =
                documents::boolean(&request, "EnableTerminationProtection", false)?;
            stack.stack_policy = desired_policy.clone();
        }
        if !matches!(
            operation,
            "DeleteStack" | "ContinueUpdateRollback" | "RollbackStack"
        ) {
            let body = self
                .resolve_template_body(&request, region, account)
                .await?;
            let template = Template::parse(&body)?;
            check_capabilities(&request, &template)?;
            let StackParameters {
                inputs,
                values: parameters,
                ssm_keys,
            } = self
                .resolve_parameters(&request, &template, existing.as_ref(), region, account)
                .await?;
            let conditions = template.evaluate_conditions(region, account, &parameters)?;
            let active = template.active_resources(&conditions)?;
            template.active_outputs(&conditions, &active)?;
            stack.links = cross_stack::links(&template, &parameters, region, account, &name)?;
            if operation == "UpdateStack"
                && !matches!(
                    stack.status,
                    StackStatus::CreateFailed | StackStatus::UpdateFailed
                )
                && existing
                    .as_ref()
                    .is_some_and(|old| old.role_arn == stack.role_arn)
                && stack.template_body == body
                && stack.parameters == parameters
                && stack.ssm_keys == ssm_keys
                && (!request.tags_specified() || stack.tags == request.tags())
                && desired_policy
                    .as_ref()
                    .is_none_or(|policy| stack.stack_policy.as_ref() == Some(policy))
            {
                return Err(CfnError::Validation(
                    "No updates are to be performed.".into(),
                ));
            }
            // Snapshot TemplateURL once. The worker must not fetch a different template later.
            request.params.remove("TemplateURL");
            request.params.remove("TemplateBody");
            request
                .documents
                .insert("TemplateBody".into(), body.clone());
            snapshot_parameters(&mut request, &inputs, &parameters, &ssm_keys);
            if operation == "CreateStack" {
                stack.template_body = body;
                stack.parameters = parameters;
                stack.ssm_keys = ssm_keys;
            }
        } else {
            Template::parse(&stack.template_body)?;
        }
        stack.status = match (operation, stack.status) {
            ("CreateStack", _) => StackStatus::CreateInProgress,
            ("UpdateStack", _) => StackStatus::UpdateInProgress,
            ("ContinueUpdateRollback", _) | ("RollbackStack", StackStatus::UpdateFailed) => {
                StackStatus::UpdateRollbackInProgress
            }
            ("RollbackStack", _) => StackStatus::RollbackInProgress,
            _ => StackStatus::DeleteInProgress,
        };
        if operation == "ContinueUpdateRollback" {
            stack.rollback_token = request.params.get("ClientRequestToken").cloned();
        }
        if let Some(stable) = stack
            .last_stable
            .take()
            .filter(|_| stack.status == StackStatus::UpdateRollbackInProgress)
        {
            stack.template_body = stable.template_body;
            stack.parameters = stable.parameters;
            stack.ssm_keys = stable.ssm_keys;
        }
        if !matches!(
            operation,
            "DeleteStack" | "ContinueUpdateRollback" | "RollbackStack"
        ) {
            stack.disable_rollback = failure_action == FailureAction::DoNothing;
        }
        if operation == "UpdateStack" {
            stack.last_updated_time = Some(now_iso());
        }
        stack
            .events
            .push(event(&name, STACK_TYPE, stack.status.as_str(), None));
        let stack_id = stack.stack_id.clone();
        let response = if matches!(op, "CreateStack" | "UpdateStack" | "RollbackStack") {
            text_el("StackId", &stack_id)
        } else {
            String::new()
        };
        stack.current_token = token.clone();
        if let Some(token) = token {
            let start_event_id = stack
                .events
                .last()
                .map(|event| event.event_id.clone())
                .ok_or(CfnError::Internal)?;
            stack.request_tokens.insert(
                token,
                crate::model::RequestReceipt {
                    operation: op.into(),
                    fingerprint,
                    response: response.clone(),
                    start_event_id,
                },
            );
        }
        self.store
            .admit_operation(account, region, stack, change.clone())
            .await?;
        let operation = operation.to_owned();
        let region = region.to_owned();
        let account = account.to_owned();
        tokio::spawn(async move {
            let _permit = permit;
            let result = match operation.as_str() {
                "CreateStack" => {
                    self.create_stack(&request, &region, &account, Some(&stack_id))
                        .await
                }
                "UpdateStack" => self.update_stack(&request, &region, &account).await,
                "ContinueUpdateRollback" => {
                    self.continue_update_rollback(&request, &region, &account)
                        .await
                }
                "RollbackStack" => self.rollback_stack(&request, &region, &account).await,
                _ => self.delete_stack(&request, &region, &account).await,
            };
            if let Err(error) = result {
                if let Some(mut stack) = self.store.get(&account, &region, &name) {
                    stack.status = stack.status.interrupted_failure().unwrap_or({
                        match operation.as_str() {
                            "CreateStack" => StackStatus::CreateFailed,
                            "UpdateStack" => StackStatus::UpdateFailed,
                            "ContinueUpdateRollback" => StackStatus::UpdateRollbackFailed,
                            _ => StackStatus::DeleteFailed,
                        }
                    });
                    stack.events.push(event(
                        &name,
                        STACK_TYPE,
                        stack.status.as_str(),
                        Some(error.to_string()),
                    ));
                    if self.store.save(&account, &region, stack).await.is_err() {
                        tracing::error!(
                            service = "cloudformation",
                            cause_code = "background_failure_persistence_failed",
                            "failed to persist CloudFormation background operation failure"
                        );
                    }
                }
            }
        });
        Ok(response)
    }

    async fn create_change_set(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let name = q
            .get("ChangeSetName")
            .ok_or_else(|| CfnError::Validation("ChangeSetName is required".into()))?;
        let stack = q
            .get("StackName")
            .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
        if name.len() > 128
            || !name
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic())
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(CfnError::Validation("ChangeSetName must start with a letter and contain up to 128 letters, digits or hyphens".into()));
        }
        if q.get("Description")
            .is_some_and(|description| description.chars().take(1025).count() > 1024)
        {
            return Err(CfnError::Validation(
                "Description must contain at most 1024 characters".into(),
            ));
        }
        let change_type = q.get("ChangeSetType").unwrap_or_else(|| "UPDATE".into());
        if !matches!(change_type.as_str(), "CREATE" | "UPDATE") {
            return Err(CfnError::Validation(
                "ChangeSetType must be CREATE or UPDATE".into(),
            ));
        }
        if self
            .store
            .find_change_set(account, region, &stack, &name)
            .is_some()
        {
            return Err(CfnError::AlreadyExists(format!(
                "ChangeSet [{name}] already exists"
            )));
        }
        let existing = self.store.find(account, region, &stack);
        let review = self.store.review_change_set(account, region, &stack);
        let stack = existing
            .as_ref()
            .map(|existing| existing.stack_name.clone())
            .or_else(|| review.as_ref().map(|change| change.stack_name.clone()))
            .unwrap_or(stack);
        // Initial change sets for the same stack must share the same review ID.
        let review_permit = if change_type == "CREATE" {
            Some(self.store.operation(account, region, &stack)?)
        } else {
            None
        };
        let existing = if review_permit.is_some() {
            self.store.get(account, region, &stack).or(existing)
        } else {
            existing
        };
        if existing.is_none()
            && (stack.len() > 128
                || !stack
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphabetic())
                || !stack
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
        {
            return Err(CfnError::Validation("StackName must start with a letter and contain up to 128 letters, digits or hyphens".into()));
        }
        if (change_type == "CREATE") == existing.is_some() {
            return Err(CfnError::Validation(format!(
                "ChangeSetType {change_type} is invalid for stack {stack}"
            )));
        }
        if existing
            .as_ref()
            .is_some_and(|stack| !stack.status.can_update())
        {
            return Err(CfnError::Validation(
                "Stack state does not permit a change set".into(),
            ));
        }
        let stack_id = existing
            .as_ref()
            .map(|old| old.stack_id.clone())
            .or_else(|| {
                self.store
                    .review_change_set(account, region, &stack)
                    .map(|change| change.stack_id)
            })
            .unwrap_or_else(|| make_stack_id(region, account, &stack));
        let execution = self.stack_execution(
            q,
            region,
            account,
            &stack_id,
            existing
                .as_ref()
                .and_then(|stack| stack.role_arn.as_deref()),
        )?;
        let body = execution.resolve_template_body(q, region, account).await?;
        let template = Template::parse(&body)?;
        check_capabilities(q, &template)?;
        let StackParameters {
            inputs,
            values: params,
            ssm_keys,
        } = execution
            .resolve_parameters(q, &template, existing.as_ref(), region, account)
            .await?;
        let conditions = template.evaluate_conditions(region, account, &params)?;
        let active = template.active_resources(&conditions)?;
        let changes = change_set_changes(existing.as_ref(), &active, region, account, &params)?;
        let unchanged = existing.as_ref().is_some_and(|old| {
            old.template_body == body
                && old.parameters == params
                && old.ssm_keys == ssm_keys
                && old.role_arn == execution.execution_role
                && (!q.tags_specified() || old.tags == q.tags())
        });
        let id = format!(
            "arn:aws:cloudformation:{region}:{account}:changeSet/{name}/{}",
            uuid::Uuid::new_v4()
        );
        let mut request = q.clone();
        if let Some(role) = &execution.execution_role {
            request.params.insert("RoleARN".into(), role.clone());
        }
        request.params.insert("StackName".into(), stack.clone());
        request
            .documents
            .insert("TemplateBody".into(), body.clone());
        request.params.remove("TemplateBody");
        for slot in [
            documents::PolicySlot::Permanent,
            documents::PolicySlot::DuringUpdate,
        ] {
            if let Some(policy) = execution.policy_document(q, region, account, slot).await? {
                let key = slot.fields().0;
                request.documents.insert(key.into(), policy.to_string());
            }
        }
        request.params.remove("TemplateURL");
        snapshot_parameters(&mut request, &inputs, &params, &ssm_keys);
        let inserted = self
            .store
            .insert_change(
                account,
                region,
                ChangeSet {
                    validated_role_arn: execution.execution_role.clone(),
                    id: id.clone(),
                    name: name.clone(),
                    stack_name: stack,
                    stack_id: stack_id.clone(),
                    change_type,
                    status: if unchanged {
                        "FAILED"
                    } else {
                        "CREATE_COMPLETE"
                    }
                    .into(),
                    reason: unchanged
                        .then(|| "The submitted information didn't contain changes.".into()),
                    executed: false,
                    creation_time: Some(now_iso()),
                    request,
                    changes,
                    execution: crate::store::ExecutionRecord {
                        base_revision: existing.as_ref().map(|stack| stack.revision),
                        ..Default::default()
                    },
                },
            )
            .await?;
        if !inserted {
            return Err(CfnError::AlreadyExists(format!(
                "ChangeSet [{name}] already exists"
            )));
        }
        Ok(format!(
            "{}{}",
            text_el("Id", &id),
            text_el("StackId", &stack_id)
        ))
    }

    fn lookup_change_set(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<ChangeSet, CfnError> {
        let name = q
            .get("ChangeSetName")
            .ok_or_else(|| CfnError::Validation("ChangeSetName is required".into()))?;
        let stack = q.get("StackName").unwrap_or_default();
        self.store
            .find_change_set(account, region, &stack, &name)
            .ok_or_else(|| {
                CfnError::ChangeSetNotFound(format!("ChangeSet [{name}] does not exist"))
            })
    }

    fn describe_change_set(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let cs = self.lookup_change_set(q, region, account)?;
        let reason = cs
            .reason
            .as_deref()
            .map(|s| text_el("StatusReason", s))
            .unwrap_or_default();
        let entries = cs.changes.iter().map(|change| {
            let physical = change.physical_id.as_deref()
                .map(|id| text_el("PhysicalResourceId", id)).unwrap_or_default();
            (change.logical_id.clone(),format!("<member><Type>Resource</Type><ResourceChange>{}{}{}{}</ResourceChange></member>",
                text_el("LogicalResourceId", &change.logical_id),
                text_el("ResourceType", &change.resource_type), physical, text_el("Action", &change.action)))
        });
        let changes = pagination::page(
            q,
            account,
            region,
            "DescribeChangeSet",
            &cs.id,
            entries,
            "Changes",
        )?;
        let parameters = cs
            .request
            .documents
            .get("TemplateBody")
            .and_then(|body| Template::parse(body).ok())
            .map(|template| {
                render_parameters(
                    &cs.request.parameters(),
                    &cs.request.resolved_ssm,
                    Some(&template.parameter_declarations().into_iter().collect()),
                )
            })
            .unwrap_or_default();
        Ok(format!(
            "{}{}{}{}{}{}{}{}{}<Parameters>{parameters}</Parameters>{changes}",
            text_el("ChangeSetId", &cs.id),
            text_el("ChangeSetName", &cs.name),
            text_el("StackId", &cs.stack_id),
            text_el("StackName", &cs.stack_name),
            text_el("Status", &cs.status),
            text_el(
                "ExecutionStatus",
                self.change_set_execution_status(&cs, region, account)
            ),
            text_el("ChangeSetType", &cs.change_type),
            reason,
            cs.creation_time
                .as_deref()
                .map(|time| text_el("CreationTime", time))
                .unwrap_or_default()
        ))
    }

    async fn delete_change_set(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let cs = self.lookup_change_set(q, region, account)?;
        self.store.delete_change(account, region, cs).await?;
        Ok(String::new())
    }

    async fn create_stack(
        &self,
        q: &Query,
        region: &str,
        account: &str,
        change_set_stack_id: Option<&str>,
    ) -> Result<String, CfnError> {
        let action = failure_action(q, true)?;
        let name = q
            .get("StackName")
            .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
        let admission = self.store.get(account, region, &name);
        if admission.as_ref().is_some_and(|stack| {
            !(stack.status == StackStatus::CreateInProgress
                && change_set_stack_id == Some(stack.stack_id.as_str()))
        }) {
            return Err(CfnError::AlreadyExists(format!(
                "Stack [{name}] already exists"
            )));
        }
        let body = self.resolve_template_body(q, region, account).await?;
        let template = Template::parse(&body)?;
        check_capabilities(q, &template)?;
        let StackParameters {
            values: parameters,
            ssm_keys,
            ..
        } = self
            .resolve_parameters(q, &template, None, region, account)
            .await?;
        let conditions = template.evaluate_conditions(region, account, &parameters)?;
        let active = template.active_resources(&conditions)?;
        let outputs = template.active_outputs(&conditions, &active)?;
        let stack_id = change_set_stack_id
            .map(str::to_string)
            .or_else(|| self.source_stack_arn.clone())
            .unwrap_or_else(|| make_stack_id(region, account, &name));

        let now = admission
            .as_ref()
            .map(|stack| stack.creation_time.clone())
            .unwrap_or_else(now_iso);

        let (status, resources, outputs, mut events) = self
            .provision(
                &name,
                &stack_id,
                &template,
                &parameters,
                region,
                account,
                true,
                action == FailureAction::Rollback,
                &[],
                None,
                &conditions,
                &active,
                &outputs,
                None,
            )
            .await?;

        if let Some(admission) = &admission {
            events.retain(|event| {
                !(event.logical_id == name
                    && event.resource_type == STACK_TYPE
                    && event.status == "CREATE_IN_PROGRESS")
            });
            let mut recorded = admission.events.clone();
            recorded.append(&mut events);
            events = recorded;
        }
        let stack = Stack {
            revision: 0,
            last_stable: None,
            termination_protection: documents::boolean(q, "EnableTerminationProtection", false)?,
            stack_policy: self
                .policy_document(q, region, account, documents::PolicySlot::Permanent)
                .await?,
            links: cross_stack::links(&template, &parameters, region, account, &name)?,
            request_tokens: admission
                .as_ref()
                .map(|stack| stack.request_tokens.clone())
                .unwrap_or_default(),
            current_token: admission
                .as_ref()
                .and_then(|stack| stack.current_token.clone()),
            rollback_token: None,
            role_arn: self.execution_role.clone(),
            stack_id: stack_id.clone(),
            stack_name: name.clone(),
            status,
            template_body: body,
            parameters,
            ssm_keys,
            resources,
            outputs,
            events,
            tags: q.tags(),
            creation_time: now,
            last_updated_time: None,
            disable_rollback: action == FailureAction::DoNothing,
        };
        self.store.save(account, region, stack).await?;
        if action == FailureAction::Delete && status == StackStatus::CreateFailed {
            self.delete_stack(q, region, account).await?;
        }
        Ok(format!("<StackId>{}</StackId>", xml_escape(&stack_id)))
    }

    async fn update_stack(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let action = failure_action(q, false)?;
        let name = q
            .get("StackName")
            .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
        let mut existing = self
            .store
            .find(account, region, &name)
            .ok_or_else(|| CfnError::Validation(format!("Stack [{name}] does not exist")))?;
        let body = self.resolve_template_body(q, region, account).await?;
        let template = Template::parse(&body)?;
        check_capabilities(q, &template)?;
        let previous_template = Template::parse(&existing.template_body)?;
        let StackParameters {
            values: parameters,
            ssm_keys,
            ..
        } = self
            .resolve_parameters(q, &template, Some(&existing), region, account)
            .await?;
        let conditions = template.evaluate_conditions(region, account, &parameters)?;
        let active = template.active_resources(&conditions)?;
        let output_exprs = template.active_outputs(&conditions, &active)?;
        let desired_policy = self
            .policy_document(q, region, account, documents::PolicySlot::Permanent)
            .await?;
        let effective_policy = self
            .policy_document(q, region, account, documents::PolicySlot::DuringUpdate)
            .await?
            .or_else(|| existing.stack_policy.clone());
        let policy = effective_policy
            .as_ref()
            .map(protection::Policy::parse)
            .transpose()?;
        if let Some(policy) = &policy {
            for resource in &existing.resources {
                match active
                    .iter()
                    .find(|decl| decl.logical_id == resource.logical_id)
                {
                    None => policy.authorize(
                        &resource.logical_id,
                        &resource.resource_type,
                        protection::UpdateKind::Delete,
                    )?,
                    Some(decl) if decl.resource_type != resource.resource_type => policy
                        .authorize(
                            &resource.logical_id,
                            &resource.resource_type,
                            protection::UpdateKind::Replace,
                        )?,
                    _ => {}
                }
            }
        }

        if existing
            .resources
            .iter()
            .any(|resource| !resource.pending_cleanup.is_empty())
        {
            let failed = cleanup_network_replacements(
                &self
                    .provisioner(region, account)
                    .with_stack(&existing.stack_id, &self.response_endpoint),
                &mut existing.resources,
                &mut existing.events,
                Some((&self.store, account, region, &existing.stack_name)),
            )
            .await?;
            self.store.save(account, region, existing.clone()).await?;
            if failed {
                return Err(CfnError::Validation(
                    "Previous network replacement cleanup is still pending; inspect stack events"
                        .into(),
                ));
            }
        }

        let (status, resources, outputs, mut events) = self
            .provision(
                &name,
                &existing.stack_id,
                &template,
                &parameters,
                region,
                account,
                false,
                action == FailureAction::Rollback,
                &existing.resources,
                Some((&previous_template, &existing.parameters)),
                &conditions,
                &active,
                &output_exprs,
                policy.as_ref(),
            )
            .await?;

        if existing
            .events
            .iter()
            .rev()
            .find(|event| event.resource_type == STACK_TYPE)
            .is_some_and(|event| {
                event.resource_type == STACK_TYPE && event.status == "UPDATE_IN_PROGRESS"
            })
        {
            events.retain(|event| {
                !(event.logical_id == name
                    && event.resource_type == STACK_TYPE
                    && event.status == "UPDATE_IN_PROGRESS")
            });
        }
        // Preserve prior events, newest first is produced by describe.
        let mut all_events = existing.events.clone();
        all_events.append(&mut events);

        let update_failed = action == FailureAction::Rollback
            && matches!(
                status,
                StackStatus::UpdateFailed
                    | StackStatus::UpdateRollbackComplete
                    | StackStatus::UpdateRollbackFailed
            );
        let last_stable = (status == StackStatus::UpdateFailed
            && action == FailureAction::DoNothing)
            .then(|| {
                existing
                    .last_stable
                    .clone()
                    .unwrap_or_else(|| crate::model::StableTemplate {
                        template_body: existing.template_body.clone(),
                        parameters: existing.parameters.clone(),
                        ssm_keys: existing.ssm_keys.clone(),
                    })
            });
        let stack = Stack {
            revision: 0,
            last_stable,
            termination_protection: existing.termination_protection,
            stack_policy: if update_failed {
                existing.stack_policy.clone()
            } else {
                desired_policy.or_else(|| existing.stack_policy.clone())
            },
            links: if update_failed {
                cross_stack::links(
                    &previous_template,
                    &existing.parameters,
                    region,
                    account,
                    &name,
                )?
            } else {
                cross_stack::links(&template, &parameters, region, account, &name)?
            },
            request_tokens: existing.request_tokens.clone(),
            current_token: existing.current_token.clone(),
            rollback_token: None,
            role_arn: self.execution_role.clone(),
            stack_id: existing.stack_id.clone(),
            stack_name: name.clone(),
            status,
            template_body: if update_failed {
                existing.template_body.clone()
            } else {
                body
            },
            parameters: if update_failed {
                existing.parameters.clone()
            } else {
                parameters
            },
            ssm_keys: if update_failed {
                existing.ssm_keys.clone()
            } else {
                ssm_keys
            },
            resources,
            outputs: if update_failed {
                existing.outputs.clone()
            } else {
                outputs
            },
            events: all_events,
            tags: if update_failed || !q.tags_specified() {
                existing.tags.clone()
            } else {
                q.tags()
            },
            creation_time: existing.creation_time.clone(),
            last_updated_time: Some(now_iso()),
            disable_rollback: action == FailureAction::DoNothing,
        };
        let stack_id = stack.stack_id.clone();
        self.store.save(account, region, stack).await?;
        Ok(format!("<StackId>{}</StackId>", xml_escape(&stack_id)))
    }

    async fn delete_stack(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let name = q
            .get("StackName")
            .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
        let retained: BTreeSet<_> = q.members("RetainResources")?.into_iter().collect();
        if let Some(mut stack) = self.store.find(account, region, &name) {
            if stack.status == StackStatus::DeleteComplete {
                return Ok(String::new());
            }
            if stack.termination_protection {
                return Err(CfnError::Validation(
                    "Stack cannot be deleted while termination protection is enabled".into(),
                ));
            }
            let provisioner = self
                .provisioner(region, account)
                .with_stack(&stack.stack_id, &self.response_endpoint);
            let template = Template::parse(&stack.template_body)?;
            let declarations: BTreeMap<_, _> = template
                .resources()
                .into_iter()
                .map(|decl| (decl.logical_id.clone(), decl))
                .collect();
            let resolved: BTreeMap<_, _> = stack
                .resources
                .iter()
                .map(|resource| {
                    (
                        resource.logical_id.clone(),
                        ResolvedResource {
                            ref_value: resource.physical_id.clone(),
                            attributes: resource.attributes.clone(),
                        },
                    )
                })
                .collect();
            let exports = self.store.export_values(account, region);
            let conditions = template.evaluate_conditions(region, account, &stack.parameters)?;
            let ctx = ResolveCtx {
                template: Some(&template),
                exports: Some(&exports),
                region,
                account,
                stack_name: &stack.stack_name,
                partition: "aws",
                resources: &resolved,
                parameters: &stack.parameters,
                conditions: &conditions,
            };
            if !stack.events.last().is_some_and(|event| {
                event.resource_type == STACK_TYPE && event.status == "DELETE_IN_PROGRESS"
            }) {
                let started = event(&stack.stack_name, STACK_TYPE, "DELETE_IN_PROGRESS", None);
                self.store
                    .record_progress(
                        account,
                        region,
                        &stack.stack_name,
                        "",
                        None,
                        std::slice::from_ref(&started),
                    )
                    .await?;
                stack.events.push(started);
            }
            // Retired targets are kept in the stack until cleanup really succeeds.
            let mut replacement_events = Vec::new();
            cleanup_network_replacements(
                &provisioner,
                &mut stack.resources,
                &mut replacement_events,
                Some((&self.store, account, region, &stack.stack_name)),
            )
            .await?;
            stack.events.extend(replacement_events);
            let mut remaining = stack.resources.clone();
            let mut failures = Vec::new();

            let deletion_order = deletion_order(&stack.resources, &declarations)?;
            let checkpoint_name = stack.stack_name.clone();
            let mut recorded_events = stack.events.len();
            let mut checkpoint = async |resource: &StackResource, events: &[StackEvent]| {
                self.store
                    .record_progress(
                        account,
                        region,
                        &checkpoint_name,
                        &resource.logical_id,
                        Some(resource),
                        &events[recorded_events..],
                    )
                    .await?;
                recorded_events = events.len();
                Ok::<(), CfnError>(())
            };
            // Continue after failures so independent resources still get a cleanup attempt.
            for resource in deletion_order {
                if resource.physical_id.is_empty() {
                    continue;
                }
                if matches!(
                    resource.status.as_str(),
                    "DELETE_COMPLETE" | "DELETE_SKIPPED"
                ) {
                    continue;
                }
                // A failed custom-resource deletion must keep its provider and that
                // provider's dependencies available for a subsequent DeleteStack retry.
                let blocked = !retained.contains(&resource.logical_id)
                    && has_failed_dependent(&resource.logical_id, &remaining, &declarations);
                if blocked {
                    if let Some(candidate) = remaining
                        .iter_mut()
                        .find(|r| r.logical_id == resource.logical_id)
                    {
                        candidate.status = "DELETE_FAILED".into();
                    }
                    let reason = "Dependency retained because a dependent resource failed deletion";
                    stack.events.push(event(
                        &resource.logical_id,
                        &resource.resource_type,
                        "DELETE_FAILED",
                        Some(reason.into()),
                    ));
                    failures.push(format!("{}: {reason}", resource.logical_id));
                    checkpoint(
                        remaining
                            .iter()
                            .find(|candidate| candidate.logical_id == resource.logical_id)
                            .ok_or(CfnError::Internal)?,
                        &stack.events,
                    )
                    .await?;
                    continue;
                }
                if !resource.pending_cleanup.is_empty() && !retained.contains(&resource.logical_id)
                {
                    failures.push(format!(
                        "{}: retired replacement cleanup is pending",
                        resource.logical_id
                    ));
                    checkpoint(
                        remaining
                            .iter()
                            .find(|candidate| candidate.logical_id == resource.logical_id)
                            .ok_or(CfnError::Internal)?,
                        &stack.events,
                    )
                    .await?;
                    continue;
                }
                if retained.contains(&resource.logical_id)
                    || resource.lifecycle.as_ref().map_or_else(
                        || {
                            declarations
                                .get(&resource.logical_id)
                                .is_some_and(|decl| decl.deletion_policy.retains_on_delete())
                        },
                        |lifecycle| lifecycle.retain_on_delete,
                    )
                {
                    if let Some(candidate) = remaining
                        .iter_mut()
                        .find(|candidate| candidate.logical_id == resource.logical_id)
                    {
                        candidate.status = "DELETE_SKIPPED".into();
                    }
                    stack.events.push(event(
                        &resource.logical_id,
                        &resource.resource_type,
                        "DELETE_SKIPPED",
                        Some(
                            if retained.contains(&resource.logical_id) {
                                "retained by RetainResources"
                            } else {
                                "retained by DeletionPolicy"
                            }
                            .into(),
                        ),
                    ));
                    checkpoint(
                        remaining
                            .iter()
                            .find(|candidate| candidate.logical_id == resource.logical_id)
                            .ok_or(CfnError::Internal)?,
                        &stack.events,
                    )
                    .await?;
                    continue;
                }
                if resource.resource_type == "AWS::Logs::LogGroup"
                    && remaining.iter().any(|candidate| {
                        matches!(
                            candidate.resource_type.as_str(),
                            "AWS::Lambda::Function" | "AWS::StepFunctions::StateMachine"
                        ) && candidate.status == "DELETE_FAILED"
                    })
                {
                    let reason =
                        "Log group cleanup deferred because a stack log producer failed deletion"
                            .to_owned();
                    if let Some(candidate) = remaining
                        .iter_mut()
                        .find(|candidate| candidate.logical_id == resource.logical_id)
                    {
                        candidate.status = "DELETE_FAILED".into();
                    }
                    stack.events.push(event(
                        &resource.logical_id,
                        &resource.resource_type,
                        "DELETE_FAILED",
                        Some(reason.clone()),
                    ));
                    failures.push(format!("{}: {reason}", resource.logical_id));
                    checkpoint(
                        remaining
                            .iter()
                            .find(|candidate| candidate.logical_id == resource.logical_id)
                            .ok_or(CfnError::Internal)?,
                        &stack.events,
                    )
                    .await?;
                    continue;
                }
                let properties = match &resource.lifecycle {
                    Some(lifecycle) => Ok(lifecycle.properties.clone()),
                    None => declarations
                        .get(&resource.logical_id)
                        .map(|decl| resolve(&decl.properties, &ctx))
                        .transpose()
                        .map(|properties| properties.unwrap_or(Value::Null)),
                };
                stack.events.push(event(
                    &resource.logical_id,
                    &resource.resource_type,
                    "DELETE_IN_PROGRESS",
                    None,
                ));
                let candidate = remaining
                    .iter_mut()
                    .find(|candidate| candidate.logical_id == resource.logical_id)
                    .ok_or(CfnError::Internal)?;
                candidate.status = "DELETE_IN_PROGRESS".into();
                checkpoint(candidate, &stack.events).await?;
                let log_notice = if resource.resource_type == "AWS::Lambda::Function" {
                    let group = format!("/aws/lambda/{}", resource.physical_id);
                    if stack.resources.iter().any(|candidate| {
                        candidate.resource_type == "AWS::Logs::LogGroup"
                            && candidate.physical_id == group
                    }) {
                        None
                    } else {
                        match provisioner.associated_lambda_log_group(&resource.physical_id).await {
                            Ok(Some(group)) if stack.resources.iter().any(|candidate| candidate.resource_type == "AWS::Logs::LogGroup" && candidate.physical_id == group) => None,
                            Ok(Some(group)) => Some(format!("Associated log group {group} is not managed by this stack and remains after Lambda deletion")),
                            Ok(None) => None,
                            Err(error) => Some(format!("Could not verify associated log group {group}: {error}")),
                        }
                    }
                } else {
                    None
                };
                let deletion = match properties {
                    Ok(properties) => {
                        provisioner
                            .deprovision_named(
                                &resource.logical_id,
                                &resource.resource_type,
                                &resource.physical_id,
                                &properties,
                            )
                            .await
                    }
                    Err(error) => Err(error),
                };
                match deletion {
                    Ok(()) => {
                        if let Some(candidate) = remaining
                            .iter_mut()
                            .find(|candidate| candidate.logical_id == resource.logical_id)
                        {
                            candidate.status = "DELETE_COMPLETE".into();
                        }
                        stack.events.push(event(
                            &resource.logical_id,
                            &resource.resource_type,
                            "DELETE_COMPLETE",
                            log_notice,
                        ));
                    }
                    Err(error) => {
                        let reason = error.to_string();
                        if let Some(candidate) = remaining
                            .iter_mut()
                            .find(|candidate| candidate.logical_id == resource.logical_id)
                        {
                            candidate.status = "DELETE_FAILED".into();
                        }
                        stack.events.push(event(
                            &resource.logical_id,
                            &resource.resource_type,
                            "DELETE_FAILED",
                            Some(reason.clone()),
                        ));
                        failures.push(format!("{}: {reason}", resource.logical_id));
                    }
                }
                checkpoint(
                    remaining
                        .iter()
                        .find(|candidate| candidate.logical_id == resource.logical_id)
                        .ok_or(CfnError::Internal)?,
                    &stack.events,
                )
                .await?;
            }

            if failures.is_empty() {
                stack.status = StackStatus::DeleteComplete;
                stack.resources = remaining;
                stack.last_updated_time = Some(now_iso());
                stack.events.push(event(
                    &stack.stack_name,
                    STACK_TYPE,
                    "DELETE_COMPLETE",
                    None,
                ));
                self.store.archive_stack(account, region, stack).await?;
            } else {
                let reason = failures.join("; ");
                stack.status = StackStatus::DeleteFailed;
                stack.resources = remaining;
                stack.events.push(event(
                    &stack.stack_name,
                    STACK_TYPE,
                    "DELETE_FAILED",
                    Some(reason),
                ));
                self.store.save(account, region, stack).await?;
            }
        }
        // Deleting a non-existent stack is a no-op success in AWS.
        Ok(String::new())
    }

    #[allow(clippy::too_many_arguments)]
    async fn provision(
        &self,
        stack_name: &str,
        stack_id: &str,
        _template: &Template,
        parameters: &BTreeMap<String, String>,
        region: &str,
        account: &str,
        creating: bool,
        rollback_on_failure: bool,
        existing: &[StackResource],
        previous: Option<(&Template, &BTreeMap<String, String>)>,
        conditions: &BTreeMap<String, bool>,
        active: &[crate::template::ResourceDecl],
        output_exprs: &[(String, Value, Option<Value>)],
        policy: Option<&protection::Policy>,
    ) -> Result<
        (
            StackStatus,
            Vec<StackResource>,
            Vec<Output>,
            Vec<StackEvent>,
        ),
        CfnError,
    > {
        let provisioner = self
            .provisioner(region, account)
            .with_stack(stack_id, &self.response_endpoint);
        let exports = self.store.export_values(account, region);
        let previous_resolved: BTreeMap<String, ResolvedResource> = existing
            .iter()
            .map(|resource| {
                (
                    resource.logical_id.clone(),
                    ResolvedResource {
                        ref_value: resource.physical_id.clone(),
                        attributes: resource.attributes.clone(),
                    },
                )
            })
            .collect();
        let previous_declarations: BTreeMap<_, _> = previous
            .map(|(template, _)| template.resources())
            .unwrap_or_default()
            .into_iter()
            .map(|decl| (decl.logical_id.clone(), decl))
            .collect();
        let declarations: BTreeMap<_, _> = active
            .iter()
            .cloned()
            .map(|decl| (decl.logical_id.clone(), decl))
            .collect();
        let previous_conditions = previous
            .and_then(|(template, previous_parameters)| {
                template
                    .evaluate_conditions(region, account, previous_parameters)
                    .ok()
            })
            .unwrap_or_default();
        let previous_ctx = previous.map(|(template, previous_parameters)| ResolveCtx {
            template: Some(template),
            exports: Some(&exports),
            region,
            account,
            stack_name,
            partition: "aws",
            resources: &previous_resolved,
            parameters: previous_parameters,
            conditions: &previous_conditions,
        });

        // Resolve prior resource properties before any destructive reconciliation. A missing
        // attribute must preserve the old graph, not become an empty lifecycle argument.
        let prior_properties = existing
            .iter()
            .map(|resource| {
                if let Some(lifecycle) = &resource.lifecycle {
                    return Ok((resource.logical_id.clone(), lifecycle.properties.clone()));
                }
                let properties = previous_declarations
                    .get(&resource.logical_id)
                    .zip(previous_ctx.as_ref())
                    .ok_or_else(|| {
                        CfnError::Validation(format!(
                            "previous declaration for {} is unavailable",
                            resource.logical_id
                        ))
                    })?;
                Ok((
                    resource.logical_id.clone(),
                    resolve(&properties.0.properties, properties.1)?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>, CfnError>>();
        let prior_properties = match prior_properties {
            Ok(properties) => properties,
            Err(error) => {
                return Ok((
                    StackStatus::UpdateFailed,
                    existing.to_vec(),
                    Vec::new(),
                    vec![event(
                        stack_name,
                        STACK_TYPE,
                        "UPDATE_FAILED",
                        Some(error.to_string()),
                    )],
                ))
            }
        };

        let admitted = self.store.get(account, region, stack_name).is_some();
        let mut recorded_events = 1; // Admission already recorded the stack start event.
        let mut record =
            async |logical_id: &str, resource: Option<&StackResource>, events: &[StackEvent]| {
                if admitted {
                    self.store
                        .record_progress(
                            account,
                            region,
                            stack_name,
                            logical_id,
                            resource,
                            events.get(recorded_events..).unwrap_or_default(),
                        )
                        .await?;
                }
                recorded_events = events.len();
                Ok::<(), CfnError>(())
            };
        // A type change reuses a logical ID, so its old resource is removed first.
        // Pure removals stay in physical inventory until dependents have been updated.
        let mut removal_failures = BTreeMap::new();
        let mut destructive_removals = Vec::new();
        let mut retained_previous = Vec::new();
        for resource in existing.iter().rev().filter(|resource| {
            declarations
                .get(&resource.logical_id)
                .is_some_and(|decl| decl.resource_type != resource.resource_type)
        }) {
            if previous_declarations
                .get(&resource.logical_id)
                .is_some_and(|decl| decl.deletion_policy.retains_on_delete())
            {
                retained_previous.push(resource.clone());
                continue;
            }
            let properties = prior_properties
                .get(&resource.logical_id)
                .cloned()
                .unwrap_or(Value::Null);
            if let Err(error) = provisioner
                .deprovision_named(
                    &resource.logical_id,
                    &resource.resource_type,
                    &resource.physical_id,
                    &properties,
                )
                .await
            {
                removal_failures.insert(resource.logical_id.clone(), error.to_string());
            } else {
                destructive_removals.push(resource.logical_id.clone());
                if admitted {
                    self.store
                        .record_progress(
                            account,
                            region,
                            stack_name,
                            &resource.logical_id,
                            None,
                            &[],
                        )
                        .await?;
                }
            }
        }

        let mut resources: Vec<StackResource> = existing
            .iter()
            .filter(|resource| {
                removal_failures.contains_key(&resource.logical_id)
                    || declarations
                        .get(&resource.logical_id)
                        .is_none_or(|decl| decl.resource_type == resource.resource_type)
            })
            .cloned()
            .collect();
        // Previous dependency order also covers dependencies introduced by prior updates.
        let previous_order: BTreeMap<_, _> = previous
            .and_then(|(template, _)| template.active_resources(&previous_conditions).ok())
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(index, declaration)| (declaration.logical_id, index))
            .collect();
        resources.sort_by_key(|resource| {
            previous_order
                .get(&resource.logical_id)
                .copied()
                .unwrap_or(usize::MAX)
        });
        let mut resolved: BTreeMap<String, ResolvedResource> = resources
            .iter()
            .filter(|resource| {
                declarations
                    .get(&resource.logical_id)
                    .is_some_and(|decl| decl.resource_type == resource.resource_type)
            })
            .map(|resource| {
                (
                    resource.logical_id.clone(),
                    ResolvedResource {
                        ref_value: resource.physical_id.clone(),
                        attributes: resource.attributes.clone(),
                    },
                )
            })
            .collect();
        let mut events: Vec<StackEvent> = Vec::new();
        let mut failure_reason = None;
        let mut reconciliation_actions = Vec::new();
        let mut metadata_changes = Vec::new();

        let (in_progress, failed_status) = if creating {
            ("CREATE_IN_PROGRESS", "CREATE_FAILED")
        } else {
            ("UPDATE_IN_PROGRESS", "UPDATE_FAILED")
        };

        // Stack-level start event (deployment tools monitor these to detect completion).
        events.push(event(stack_name, STACK_TYPE, in_progress, None));

        if !removal_failures.is_empty() {
            resources.extend(retained_previous);
            for resource in &mut resources {
                if let Some(reason) = removal_failures.get(&resource.logical_id) {
                    resource.status = failed_status.to_string();
                    events.push(event(
                        &resource.logical_id,
                        &resource.resource_type,
                        failed_status,
                        Some(reason.clone()),
                    ));
                }
            }
            let status = if rollback_on_failure {
                events.push(event(
                    stack_name,
                    STACK_TYPE,
                    "UPDATE_ROLLBACK_IN_PROGRESS",
                    Some("resource teardown failed".into()),
                ));
                record("", None, &events).await?;
                StackStatus::UpdateRollbackFailed
            } else {
                StackStatus::UpdateFailed
            };
            events.push(event(
                stack_name,
                STACK_TYPE,
                status.as_str(),
                Some(
                    "resource teardown failed; previous resource state could not be restored"
                        .into(),
                ),
            ));
            return Ok((status, resources, Vec::new(), events));
        }

        let mut cancelled = false;
        for decl in active {
            if !creating && self.store.cancel_requested(account, region, stack_name) {
                cancelled = true;
                failure_reason = Some("Stack update cancelled".into());
                break;
            }
            let (resource_in_progress, resource_complete, resource_failed) =
                if resolved.contains_key(&decl.logical_id) {
                    ("UPDATE_IN_PROGRESS", "UPDATE_COMPLETE", "UPDATE_FAILED")
                } else {
                    ("CREATE_IN_PROGRESS", "CREATE_COMPLETE", "CREATE_FAILED")
                };
            let ctx = ResolveCtx {
                template: Some(_template),
                exports: Some(&exports),
                region,
                account,
                stack_name,
                partition: "aws",
                resources: &resolved,
                parameters,
                conditions,
            };
            let props = match resolve(&decl.properties, &ctx) {
                Ok(properties) => properties,
                Err(error) => {
                    events.push(event(
                        &decl.logical_id,
                        &decl.resource_type,
                        resource_failed,
                        Some(error.to_string()),
                    ));
                    failure_reason = Some(error.to_string());
                    break;
                }
            };
            let lifecycle = crate::model::ResourceLifecycle {
                properties: props.clone(),
                depends_on: decl
                    .depends_on
                    .iter()
                    .cloned()
                    .chain(crate::template::referenced_ids(&decl.properties))
                    .collect(),
                retain_on_delete: decl.deletion_policy.retains_on_delete(),
            };
            if let Some(current) = resolved.get(&decl.logical_id).cloned() {
                let previous_properties = prior_properties
                    .get(&decl.logical_id)
                    .cloned()
                    .unwrap_or(Value::Null);
                if previous_properties == props {
                    if let Some(resource) = resources.iter_mut().find(|r| {
                        r.logical_id == decl.logical_id && r.lifecycle.as_ref() != Some(&lifecycle)
                    }) {
                        metadata_changes
                            .push((resource.logical_id.clone(), resource.lifecycle.clone()));
                        resource.lifecycle = Some(lifecycle);
                        record(&decl.logical_id, Some(resource), &events).await?;
                    }
                    continue;
                }
                if let Some(error) = policy.and_then(|policy| {
                    policy
                        .authorize(
                            &decl.logical_id,
                            &decl.resource_type,
                            protection::update_kind(
                                &decl.resource_type,
                                &previous_properties,
                                &props,
                            ),
                        )
                        .err()
                }) {
                    events.push(event(
                        &decl.logical_id,
                        &decl.resource_type,
                        resource_failed,
                        Some(error.to_string()),
                    ));
                    failure_reason = Some(error.to_string());
                    break;
                }
                if let Err(error) = crate::provision::validate_resource_update(
                    &decl.logical_id,
                    &decl.resource_type,
                    &previous_properties,
                    &props,
                ) {
                    events.push(event(
                        &decl.logical_id,
                        &decl.resource_type,
                        resource_failed,
                        Some(error.to_string()),
                    ));
                    failure_reason = Some(error.to_string());
                    break;
                }
                events.push(event(
                    &decl.logical_id,
                    &decl.resource_type,
                    resource_in_progress,
                    None,
                ));
                record("", None, &events).await?;
                reconciliation_actions.push(ReconcileAction::Updated {
                    logical_id: decl.logical_id.clone(),
                    resource_type: decl.resource_type.clone(),
                    applied_properties: props.clone(),
                    previous_properties: previous_properties.clone(),
                    previous_lifecycle: existing
                        .iter()
                        .find(|r| r.logical_id == decl.logical_id)
                        .and_then(|r| r.lifecycle.clone())
                        .map(Box::new),
                    deferred_previous: None,
                });
                if let Some(resource) = resources
                    .iter_mut()
                    .find(|r| r.logical_id == decl.logical_id)
                {
                    resource.rollback = Some(PendingRollback {
                        sequence: reconciliation_actions.len() - 1,
                        action: reconciliation_actions
                            .last()
                            .ok_or(CfnError::Internal)?
                            .clone(),
                    });
                    record(&decl.logical_id, Some(resource), &events).await?;
                }
                match provisioner
                    .update(
                        &decl.logical_id,
                        &decl.resource_type,
                        &current,
                        &previous_properties,
                        &props,
                        Replacement::Update(decl.update_replace_policy),
                    )
                    .await
                {
                    Ok(updated) => {
                        let replaced = !same_physical_resource(
                            &decl.resource_type,
                            &current.ref_value,
                            Some(&previous_properties),
                            &updated.ref_value,
                            Some(&props),
                        );
                        let replacement_failure = if replaced {
                            policy
                                .and_then(|policy| {
                                    policy
                                        .authorize(
                                            &decl.logical_id,
                                            &decl.resource_type,
                                            protection::UpdateKind::Replace,
                                        )
                                        .err()
                                })
                                .map(|error| error.to_string())
                        } else {
                            None
                        };
                        let deferred =
                            replaced && crate::provision::defers_replacement(&decl.resource_type);
                        if let Some(resource) = resources
                            .iter_mut()
                            .find(|resource| resource.logical_id == decl.logical_id)
                        {
                            resource.physical_id = updated.ref_value.clone();
                            resource.attributes = updated.attributes.clone();
                            resource.status = if replacement_failure.is_some() {
                                resource_failed
                            } else {
                                resource_complete
                            }
                            .to_string();
                            resource.lifecycle = Some(lifecycle);
                            if deferred && decl.update_replace_policy != ResourcePolicy::Retain {
                                resource
                                    .pending_cleanup
                                    .push(crate::model::ReplacementCleanup {
                                        physical_id: current.ref_value.clone(),
                                        properties: previous_properties.clone(),
                                    });
                            }
                        }
                        if let Some(ReconcileAction::Updated {
                            deferred_previous, ..
                        }) = reconciliation_actions.last_mut()
                        {
                            *deferred_previous = deferred.then_some(current);
                        }
                        if let Some(resource) = resources
                            .iter_mut()
                            .find(|r| r.logical_id == decl.logical_id)
                        {
                            resource.rollback = Some(PendingRollback {
                                sequence: reconciliation_actions.len() - 1,
                                action: reconciliation_actions
                                    .last()
                                    .ok_or(CfnError::Internal)?
                                    .clone(),
                            });
                        }
                        resolved.insert(decl.logical_id.clone(), updated);
                        events.push(event(
                            &decl.logical_id,
                            &decl.resource_type,
                            if replacement_failure.is_some() {
                                resource_failed
                            } else {
                                resource_complete
                            },
                            replacement_failure.clone(),
                        ));
                        record(
                            &decl.logical_id,
                            resources.iter().find(|r| r.logical_id == decl.logical_id),
                            &events,
                        )
                        .await?;
                        if let Some(reason) = replacement_failure {
                            failure_reason = Some(reason);
                            break;
                        }
                    }
                    Err(error) => {
                        let mut reason = error.to_string();
                        if let Some(resource) = resources
                            .iter_mut()
                            .find(|r| r.logical_id == decl.logical_id)
                        {
                            resource.status = resource_failed.into();
                        }
                        events.push(event(
                            &decl.logical_id,
                            &decl.resource_type,
                            resource_failed,
                            Some(reason.clone()),
                        ));
                        record(
                            &decl.logical_id,
                            resources.iter().find(|r| r.logical_id == decl.logical_id),
                            &events,
                        )
                        .await?;
                        if !rollback_on_failure {
                            // Preserve successful actions, but restore a partially changed failed resource.
                            events.push(event(
                                &decl.logical_id,
                                &decl.resource_type,
                                "UPDATE_ROLLBACK_IN_PROGRESS",
                                None,
                            ));
                            record("", None, &events).await?;
                            let restoration = provisioner
                                .update(
                                    &decl.logical_id,
                                    &decl.resource_type,
                                    &current,
                                    &props,
                                    &previous_properties,
                                    Replacement::Rollback,
                                )
                                .await;
                            let status = match restoration {
                                Ok(restored) => {
                                    if let Some(resource) = resources
                                        .iter_mut()
                                        .find(|r| r.logical_id == decl.logical_id)
                                    {
                                        resource.rollback = None;
                                        resource.physical_id = restored.ref_value.clone();
                                        resource.attributes = restored.attributes.clone();
                                        resource.lifecycle = Some(existing.iter()
                                            .find(|r| r.logical_id == decl.logical_id)
                                            .and_then(|r| r.lifecycle.clone())
                                            .unwrap_or_else(|| {
                                                let previous = previous_declarations.get(&decl.logical_id);
                                                crate::model::ResourceLifecycle {
                                                    properties: previous_properties.clone(),
                                                    depends_on: previous.map(|decl| decl.depends_on.iter().cloned().chain(crate::template::referenced_ids(&decl.properties)).collect()).unwrap_or_default(),
                                                    retain_on_delete: previous.is_some_and(|decl| decl.deletion_policy.retains_on_delete()),
                                                }
                                            }));
                                    }
                                    resolved.insert(decl.logical_id.clone(), restored);
                                    "UPDATE_ROLLBACK_COMPLETE"
                                }
                                Err(error) => {
                                    reason.push_str(&format!(
                                        "; failed resource could not be restored: {error}"
                                    ));
                                    "UPDATE_ROLLBACK_FAILED"
                                }
                            };
                            if let Some(resource) = resources
                                .iter_mut()
                                .find(|r| r.logical_id == decl.logical_id)
                            {
                                resource.status = status.into();
                            }
                            events.push(event(
                                &decl.logical_id,
                                &decl.resource_type,
                                status,
                                Some(reason.clone()),
                            ));
                            record(
                                &decl.logical_id,
                                resources.iter().find(|r| r.logical_id == decl.logical_id),
                                &events,
                            )
                            .await?;
                        }
                        failure_reason = Some(reason);
                        break;
                    }
                }
                continue;
            }
            events.push(event(
                &decl.logical_id,
                &decl.resource_type,
                resource_in_progress,
                None,
            ));
            record("", None, &events).await?;
            match provisioner
                .provision(&decl.logical_id, stack_name, &decl.resource_type, &props)
                .await
            {
                Ok(rr) => {
                    resources.push(StackResource {
                        rollback: None,
                        logical_id: decl.logical_id.clone(),
                        physical_id: rr.ref_value.clone(),
                        resource_type: decl.resource_type.clone(),
                        status: resource_complete.to_string(),
                        attributes: rr.attributes.clone(),
                        pending_cleanup: Vec::new(),
                        lifecycle: Some(lifecycle),
                    });
                    events.push(event(
                        &decl.logical_id,
                        &decl.resource_type,
                        resource_complete,
                        None,
                    ));
                    reconciliation_actions.push(ReconcileAction::Created {
                        logical_id: decl.logical_id.clone(),
                        resource_type: decl.resource_type.clone(),
                        properties: props.clone(),
                        retain: decl.deletion_policy.retains_on_rollback(),
                    });
                    if let Some(resource) = resources.last_mut() {
                        resource.rollback = Some(PendingRollback {
                            sequence: reconciliation_actions.len() - 1,
                            action: reconciliation_actions
                                .last()
                                .ok_or(CfnError::Internal)?
                                .clone(),
                        });
                        record(&decl.logical_id, Some(resource), &events).await?;
                    }
                    resolved.insert(decl.logical_id.clone(), rr);
                }
                Err(error) => {
                    let reason = error.to_string();
                    events.push(event(
                        &decl.logical_id,
                        &decl.resource_type,
                        resource_failed,
                        Some(reason.clone()),
                    ));
                    failure_reason = Some(reason);
                    break;
                }
            }
        }

        // Resolve outputs before retiring old dependencies, so failures use the same rollback.
        let ctx = ResolveCtx {
            template: Some(_template),
            exports: Some(&exports),
            region,
            account,
            stack_name,
            partition: "aws",
            resources: &resolved,
            parameters,
            conditions,
        };
        let outputs = output_exprs
            .iter()
            .map(|(key, value, export)| {
                Ok(Output {
                    key: key.clone(),
                    value: outputs::resolve_value(value, &ctx, &self.response_endpoint)?,
                    export_name: export
                        .as_ref()
                        .map(|value| crate::template::resolve_to_string(value, &ctx))
                        .transpose()?,
                })
            })
            .collect::<Result<Vec<_>, CfnError>>()
            .and_then(|outputs| {
                self.store
                    .validate_exports(account, region, stack_id, &outputs)?;
                Ok(outputs)
            });
        let outputs = match outputs {
            Ok(outputs) => outputs,
            Err(error) => {
                failure_reason.get_or_insert_with(|| error.to_string());
                Vec::new()
            }
        };

        record("", None, &events).await?;
        if let Some(provisioning_failure) = failure_reason {
            let mut stack_reason = if cancelled {
                provisioning_failure
            } else {
                format!("resource provisioning failed: {provisioning_failure}")
            };
            if !rollback_on_failure && !cancelled {
                let status = if creating {
                    StackStatus::CreateFailed
                } else {
                    StackStatus::UpdateFailed
                };
                events.push(event(
                    stack_name,
                    STACK_TYPE,
                    status.as_str(),
                    Some(stack_reason),
                ));
                return Ok((status, resources, outputs, events));
            }
            let rollback_started = if creating {
                StackStatus::RollbackInProgress
            } else {
                StackStatus::UpdateRollbackInProgress
            };
            events.push(event(
                stack_name,
                STACK_TYPE,
                rollback_started.as_str(),
                Some(stack_reason.clone()),
            ));
            record("", None, &events).await?;
            for (logical_id, lifecycle) in metadata_changes {
                if let Some(resource) = resources.iter_mut().find(|r| r.logical_id == logical_id) {
                    resource.lifecycle = lifecycle;
                    record(&logical_id, Some(resource), &events).await?;
                }
            }
            let mut cleanup_failures: Vec<String> = destructive_removals.into_iter()
                .map(|id| format!("{id}: previous resource was removed for a type change and cannot be restored automatically"))
                .collect();
            for action in reconciliation_actions.iter().rev() {
                match action {
                    ReconcileAction::Created {
                        logical_id,
                        resource_type,
                        properties,
                        ..
                    } => {
                        let Some(resource) = resources
                            .iter()
                            .find(|resource| resource.logical_id == *logical_id)
                            .cloned()
                        else {
                            continue;
                        };
                        if declarations
                            .get(logical_id)
                            .is_some_and(|decl| decl.deletion_policy.retains_on_rollback())
                        {
                            resources.retain(|candidate| candidate.logical_id != *logical_id);
                            resolved.remove(logical_id);
                            events.push(event(
                                logical_id,
                                resource_type,
                                "DELETE_SKIPPED",
                                Some("retained by DeletionPolicy".into()),
                            ));
                            record(logical_id, None, &events).await?;
                            continue;
                        }
                        if has_failed_dependent(logical_id, &resources, &declarations) {
                            if let Some(candidate) =
                                resources.iter_mut().find(|r| r.logical_id == *logical_id)
                            {
                                candidate.status = "DELETE_FAILED".into();
                            }
                            let reason =
                                "Dependency retained because a dependent resource failed deletion";
                            events.push(event(
                                logical_id,
                                resource_type,
                                "DELETE_FAILED",
                                Some(reason.into()),
                            ));
                            cleanup_failures.push(format!("{logical_id}: {reason}"));
                            continue;
                        }
                        events.push(event(logical_id, resource_type, "DELETE_IN_PROGRESS", None));
                        record("", None, &events).await?;
                        match provisioner
                            .deprovision_named(
                                logical_id,
                                resource_type,
                                &resource.physical_id,
                                properties,
                            )
                            .await
                        {
                            Ok(()) => {
                                resources.retain(|candidate| candidate.logical_id != *logical_id);
                                resolved.remove(logical_id);
                                events.push(event(
                                    logical_id,
                                    resource_type,
                                    "DELETE_COMPLETE",
                                    None,
                                ));
                            }
                            Err(error) => {
                                let reason = error.to_string();
                                if let Some(candidate) = resources
                                    .iter_mut()
                                    .find(|candidate| candidate.logical_id == *logical_id)
                                {
                                    candidate.status = "DELETE_FAILED".into();
                                }
                                events.push(event(
                                    logical_id,
                                    resource_type,
                                    "DELETE_FAILED",
                                    Some(reason.clone()),
                                ));
                                cleanup_failures.push(format!("{logical_id}: {reason}"));
                            }
                        }
                        record(
                            logical_id,
                            resources.iter().find(|r| r.logical_id == *logical_id),
                            &events,
                        )
                        .await?;
                    }
                    ReconcileAction::Updated {
                        logical_id,
                        resource_type,
                        previous_properties,
                        ..
                    } => {
                        events.push(event(
                            logical_id,
                            resource_type,
                            "UPDATE_ROLLBACK_IN_PROGRESS",
                            None,
                        ));
                        record("", None, &events).await?;
                        let Some(current) = resolved.get(logical_id).cloned() else {
                            let reason = "updated resource resolution is unavailable".to_string();
                            events.push(event(
                                logical_id,
                                resource_type,
                                "UPDATE_ROLLBACK_FAILED",
                                Some(reason.clone()),
                            ));
                            cleanup_failures.push(format!("{logical_id}: {reason}"));
                            continue;
                        };
                        let restore =
                            rollback::restore_updated(&provisioner, action, &current).await;
                        match restore {
                            Ok(restored) => {
                                if let Some(resource) = resources
                                    .iter_mut()
                                    .find(|resource| resource.logical_id == *logical_id)
                                {
                                    resource.physical_id = restored.ref_value.clone();
                                    resource.attributes = restored.attributes.clone();
                                    resource.status = "UPDATE_ROLLBACK_COMPLETE".into();
                                    resource.rollback = None;
                                    resource.pending_cleanup.retain(|retired| {
                                        !same_physical_resource(
                                            resource_type,
                                            &retired.physical_id,
                                            Some(&retired.properties),
                                            &restored.ref_value,
                                            Some(previous_properties),
                                        )
                                    });
                                    resource.lifecycle = existing
                                        .iter()
                                        .find(|r| r.logical_id == *logical_id)
                                        .and_then(|r| r.lifecycle.clone());
                                }
                                resolved.insert(logical_id.clone(), restored);
                                events.push(event(
                                    logical_id,
                                    resource_type,
                                    "UPDATE_ROLLBACK_COMPLETE",
                                    None,
                                ));
                            }
                            Err(error) => {
                                let reason = error.to_string();
                                if let Some(resource) = resources
                                    .iter_mut()
                                    .find(|resource| resource.logical_id == *logical_id)
                                {
                                    resource.status = "UPDATE_ROLLBACK_FAILED".into();
                                }
                                events.push(event(
                                    logical_id,
                                    resource_type,
                                    "UPDATE_ROLLBACK_FAILED",
                                    Some(reason.clone()),
                                ));
                                cleanup_failures.push(format!("{logical_id}: {reason}"));
                            }
                        }
                        record(
                            logical_id,
                            resources.iter().find(|r| r.logical_id == *logical_id),
                            &events,
                        )
                        .await?;
                    }
                }
            }
            for mut resource in retained_previous {
                if resources
                    .iter()
                    .any(|owned| owned.logical_id == resource.logical_id)
                {
                    cleanup_failures.push(format!("{}: replacement cleanup must finish before restoring previous retained ownership", resource.logical_id));
                    continue;
                }
                resource.status = "UPDATE_ROLLBACK_COMPLETE".into();
                events.push(event(
                    &resource.logical_id,
                    &resource.resource_type,
                    "UPDATE_ROLLBACK_COMPLETE",
                    Some("Previous retained resource remains unchanged".into()),
                ));
                record(&resource.logical_id, Some(&resource), &events).await?;
                resources.push(resource);
            }
            if !cleanup_failures.is_empty() {
                stack_reason.push_str("; rollback failed: ");
                stack_reason.push_str(&cleanup_failures.join("; "));
            }

            let status = match (creating, cleanup_failures.is_empty()) {
                (true, true) => StackStatus::RollbackComplete,
                (true, false) => StackStatus::RollbackFailed,
                (false, true) => StackStatus::UpdateRollbackComplete,
                (false, false) => StackStatus::UpdateRollbackFailed,
            };
            events.push(event(
                stack_name,
                STACK_TYPE,
                status.as_str(),
                Some(stack_reason),
            ));
            return Ok((status, resources, Vec::new(), events));
        }

        // Cleanup is last: failed reconciliation can restore the still-live old dependencies.
        for resource in &mut resources {
            if !declarations.contains_key(&resource.logical_id) {
                if previous_declarations
                    .get(&resource.logical_id)
                    .is_some_and(|decl| decl.deletion_policy.retains_on_delete())
                {
                    continue;
                }
                let properties = prior_properties
                    .get(&resource.logical_id)
                    .cloned()
                    .unwrap_or(Value::Null);
                resource
                    .pending_cleanup
                    .push(crate::model::ReplacementCleanup {
                        physical_id: resource.physical_id.clone(),
                        properties,
                    });
            }
        }
        resources.retain(|resource| {
            declarations.contains_key(&resource.logical_id) || !resource.pending_cleanup.is_empty()
        });
        // Persist cleanup intent before the first destructive request.
        for resource in &resources {
            if !resource.pending_cleanup.is_empty() {
                record(&resource.logical_id, Some(resource), &events).await?;
            }
        }
        let cleanup_failed = cleanup_network_replacements(
            &provisioner,
            &mut resources,
            &mut events,
            admitted.then_some((&self.store, account, region, stack_name)),
        )
        .await?;

        let status = if creating {
            StackStatus::CreateComplete
        } else if cleanup_failed {
            StackStatus::UpdateCompleteCleanupInProgress
        } else {
            StackStatus::UpdateComplete
        };
        for resource in &mut resources {
            resource.rollback = None;
        }
        events.push(event(stack_name, STACK_TYPE, status.as_str(), None));
        Ok((status, resources, outputs, events))
    }

    fn describe_stacks(&self, q: &Query, region: &str, account: &str) -> Result<String, CfnError> {
        let entries = if let Some(name) = q.get("StackName") {
            let stack = self
                .store
                .find(account, region, &name)
                .or_else(|| {
                    self.store
                        .review_change_set(account, region, &name)
                        .map(|cs| review_stack(&cs))
                })
                .ok_or_else(|| {
                    CfnError::Validation(format!("Stack with id {name} does not exist"))
                })?;
            vec![(stack.stack_id.clone(), render_stack(&stack))]
        } else {
            self.store
                .list(account, region)
                .iter()
                .map(|stack| (stack.stack_id.clone(), render_stack(stack)))
                .collect::<Vec<_>>()
        };
        pagination::page(
            q,
            account,
            region,
            "DescribeStacks",
            q.get("StackName").as_deref().unwrap_or(""),
            entries,
            "Stacks",
        )
    }

    fn describe_stack_events(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let name = q
            .get("StackName")
            .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
        let stack = self
            .store
            .find(account, region, &name)
            .or_else(|| {
                self.store
                    .review_change_set(account, region, &name)
                    .map(|cs| review_stack(&cs))
            })
            .ok_or_else(|| CfnError::Validation(format!("Stack with id {name} does not exist")))?;
        let entries = stack
            .events
            .iter()
            .map(|event| {
                let timestamp = time::OffsetDateTime::parse(
                    &event.timestamp,
                    &time::format_description::well_known::Rfc3339,
                )
                .map_err(|_| CfnError::Internal)?
                .unix_timestamp_nanos();
                Ok((
                    format!("{:039}:{}", i128::MAX - timestamp, event.event_id),
                    render_event(&stack, event),
                ))
            })
            .collect::<Result<Vec<_>, CfnError>>()?;
        pagination::page(
            q,
            account,
            region,
            "DescribeStackEvents",
            &stack.stack_id,
            entries,
            "StackEvents",
        )
    }

    fn stack_resources_target(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<Stack, CfnError> {
        match (q.get("StackName"), q.get("PhysicalResourceId")) {
            (Some(name), None) => self.store.find(account, region, &name),
            (None, Some(physical)) => self.store.find_by_physical_id(account, region, &physical),
            _ => {
                return Err(CfnError::Validation(
                    "Specify either StackName or PhysicalResourceId, but not both".into(),
                ))
            }
        }
        .ok_or_else(|| CfnError::Validation("Stack or physical resource does not exist".into()))
    }

    fn describe_stack_resources(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        const MAX_DESCRIBED_RESOURCES: usize = 100;
        let stack = resource_view(self.stack_resources_target(q, region, account)?);
        let logical = q.get("LogicalResourceId");
        let members: String = stack
            .resources
            .iter()
            .filter(|resource| logical.as_ref().is_none_or(|id| id == &resource.logical_id))
            .take(MAX_DESCRIBED_RESOURCES)
            .map(|resource| render_resource_detail(&stack, resource))
            .collect();
        Ok(format!("<StackResources>{members}</StackResources>"))
    }

    fn describe_stack_resource(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let name = q
            .get("StackName")
            .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
        let logical = q
            .get("LogicalResourceId")
            .ok_or_else(|| CfnError::Validation("LogicalResourceId is required".into()))?;
        let stack = self
            .store
            .find(account, region, &name)
            .ok_or_else(|| CfnError::Validation(format!("Stack with id {name} does not exist")))?;
        let stack = resource_view(stack);
        let resource = stack.resource(&logical).ok_or_else(|| {
            CfnError::Validation(format!(
                "Resource {logical} does not exist for stack {name}"
            ))
        })?;
        Ok(format!(
            "<StackResourceDetail>{}</StackResourceDetail>",
            resource_detail_inner(&stack, resource)
        ))
    }

    fn list_stack_resources(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let name = q
            .get("StackName")
            .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
        let stack = self
            .store
            .find(account, region, &name)
            .ok_or_else(|| CfnError::Validation(format!("Stack with id {name} does not exist")))?;
        let stack = resource_view(stack);
        let entries = stack.resources.iter().map(|r| {
            let (reason, timestamp) = resource_status_fields(&stack, r);
            (
                r.logical_id.clone(),
                format!(
                    "<member>{}{}{}{}{reason}{}</member>",
                    text_el("LogicalResourceId", &r.logical_id),
                    physical_resource_id(r),
                    text_el("ResourceType", &r.resource_type),
                    text_el("ResourceStatus", &r.status),
                    text_el("LastUpdatedTimestamp", timestamp),
                ),
            )
        });
        pagination::page(
            q,
            account,
            region,
            "ListStackResources",
            &stack.stack_id,
            entries,
            "StackResourceSummaries",
        )
    }

    fn get_template(&self, q: &Query, region: &str, account: &str) -> Result<String, CfnError> {
        let body = if q.get("ChangeSetName").is_some() {
            let change = self.lookup_change_set(q, region, account)?;
            change
                .request
                .documents
                .get("TemplateBody")
                .cloned()
                .or_else(|| change.request.get("TemplateBody"))
                .ok_or(CfnError::Internal)?
        } else {
            let name = q.get("StackName").ok_or_else(|| {
                CfnError::Validation("StackName or ChangeSetName is required".into())
            })?;
            self.store
                .find(account, region, &name)
                .ok_or_else(|| {
                    CfnError::Validation(format!("Stack with id {name} does not exist"))
                })?
                .template_body
        };
        let body = match q.get("TemplateStage").as_deref() {
            Some("Original") => body,
            None | Some("Processed") => Template::parse(&body)?.processed_body()?,
            Some(other) => {
                return Err(CfnError::Validation(format!(
                    "Invalid TemplateStage {other}"
                )))
            }
        };
        Ok(format!("{}<StagesAvailable><member>Original</member><member>Processed</member></StagesAvailable>", text_el("TemplateBody", &body)))
    }

    async fn validate_template(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let body = self.resolve_template_body(q, region, account).await?;
        let template = Template::parse(&body)?;
        Ok(render_template_summary(&template, false))
    }

    async fn get_template_summary(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let body = if let Some(name) = q.get("StackName") {
            self.store
                .find(account, region, &name)
                .ok_or_else(|| {
                    CfnError::Validation(format!("Stack with id {name} does not exist"))
                })?
                .template_body
        } else {
            self.resolve_template_body(q, region, account).await?
        };
        let template = Template::parse(&body)?;
        Ok(render_template_summary(&template, true))
    }

    fn list_stacks(&self, q: &Query, region: &str, account: &str) -> Result<String, CfnError> {
        let filters = q.members("StackStatusFilter")?;
        let stacks = self.store.list_with_deleted(account, region);
        let entries = stacks
            .iter()
            .filter(|stack| {
                filters.is_empty() || filters.iter().any(|status| status == stack.status.as_str())
            })
            .map(|stack| {
                (
                    stack.stack_id.clone(),
                    format!(
                        "<member>{}{}{}<CreationTime>{}</CreationTime></member>",
                        text_el("StackId", &stack.stack_id),
                        text_el("StackName", &stack.stack_name),
                        text_el("StackStatus", stack.status.as_str()),
                        xml_escape(&stack.creation_time)
                    ),
                )
            });
        pagination::page(
            q,
            account,
            region,
            "ListStacks",
            &filters.join(","),
            entries,
            "StackSummaries",
        )
    }
}

#[async_trait]
impl NativeHandler for CfnHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        self.store.resource_regions(account)
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let q = Query::parse(&request.body);
        let op = match q.action() {
            Some(op) => op,
            None => {
                return CfnError::Validation("missing Action".into())
                    .into_response(&request.request_id, None)
            }
        };
        if matches!(
            op.as_str(),
            "GetStackPolicy"
                | "SetStackPolicy"
                | "UpdateTerminationProtection"
                | "CreateStack"
                | "UpdateStack"
                | "ContinueUpdateRollback"
                | "RollbackStack"
                | "CancelUpdateStack"
                | "DeleteStack"
                | "CreateChangeSet"
                | "ExecuteChangeSet"
                | "DeleteChangeSet"
                | "ValidateTemplate"
                | "ListExports"
                | "ListImports"
                | "ListStacks"
                | "DescribeStacks"
                | "DescribeStackEvents"
                | "DescribeStackResources"
                | "DescribeStackResource"
                | "ListStackResources"
                | "GetTemplate"
                | "GetTemplateSummary"
                | "DescribeChangeSet"
                | "ListChangeSets"
        ) {
            let stack_name = q.get("StackName");
            let resource = match op.as_str() {
                "ListStacks" | "ListExports" | "ListImports" | "ValidateTemplate" => None,
                "DescribeChangeSet" | "ExecuteChangeSet" | "DeleteChangeSet" => self
                    .lookup_change_set(&q, &request.region, &request.account_id)
                    .ok()
                    .map(|change| change.stack_id),
                "GetTemplate" if q.get("ChangeSetName").is_some() => self
                    .lookup_change_set(&q, &request.region, &request.account_id)
                    .ok()
                    .map(|change| change.stack_id),
                "DescribeStackResources" => self
                    .stack_resources_target(&q, &request.region, &request.account_id)
                    .ok()
                    .map(|stack| stack.stack_id),
                _ => stack_name
                    .as_deref()
                    .and_then(|name| {
                        self.store
                            .find(&request.account_id, &request.region, name)
                            .or_else(|| {
                                self.store
                                    .review_change_set(&request.account_id, &request.region, name)
                                    .map(|change| review_stack(&change))
                            })
                    })
                    .map(|stack| stack.stack_id),
            }
            .or_else(|| {
                stack_name
                    .as_ref()
                    .filter(|_| matches!(op.as_str(), "CreateStack" | "CreateChangeSet"))
                    .map(|name| {
                        format!(
                            "arn:aws:cloudformation:{}:{}:stack/{name}/*",
                            request.region, request.account_id
                        )
                    })
            })
            .unwrap_or_else(|| "*".into());
            let read = |action: &str, resource: &str| {
                locallycloud_core::integration::authorization::authorize_native_read_explained(
                    &self.registry,
                    &request,
                    "cloudformation",
                    action,
                    resource,
                )
                .err()
            };
            let refusal = read(&format!("cloudformation:{op}"), &resource).or_else(|| {
                (op == "DescribeStacks" && stack_name.is_none())
                    .then(|| read("cloudformation:ListStacks", "*"))
                    .flatten()
            });
            if let Some(refusal) = refusal {
                return crate::error::access_denied(&refusal, &request.request_id);
            }
        }
        let execution = Self {
            store: self.store.clone(),
            registry: self.registry.clone(),
            permissive_s3_sources: self.permissive_s3_sources.clone(),
            response_endpoint: self.response_endpoint.clone(),
            execution_role: None,
            source_stack_arn: None,
            caller_context:
                locallycloud_core::integration::request_context::verified_request_context(&request),
            delegated_caller: locallycloud_core::integration::identity::trusted_role(&request),
            caller_access_key: request
                .headers
                .get(http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(
                    locallycloud_core::integration::RequestIdentity::access_key_from_authorization,
                ),
        };
        let result = if let Err(error) = unsupported_inputs::reject(&op, &q) {
            Err(error)
        } else if matches!(
            op.as_str(),
            "CreateStack"
                | "UpdateStack"
                | "DeleteStack"
                | "ExecuteChangeSet"
                | "ContinueUpdateRollback"
                | "RollbackStack"
        ) {
            execution
                .admit_public(&op, &q, &request.region, &request.account_id)
                .await
        } else {
            execution
                .dispatch(&op, &q, &request.region, &request.account_id)
                .await
        };
        match result {
            Ok(inner) => {
                let body = query_envelope(&op, &inner, &request.request_id);
                Response::builder()
                    .status(200)
                    .header("content-type", "text/xml")
                    .header("x-amzn-RequestId", &request.request_id)
                    .body(Body::from(body))
                    .expect("xml response is valid")
            }
            Err(err) => err.into_response(&request.request_id, Some(op.as_str())),
        }
    }
}

/// Register CloudFormation as a `Native` Query-protocol service.
pub fn register(registry: &Arc<ServiceRegistry>) {
    let handler: Arc<dyn NativeHandler> = Arc::new(CfnHandler::new(Arc::downgrade(registry)));
    registry.register_native(
        ServiceName::new("cloudformation"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        handler,
    );
}

/// Restore encrypted ownership metadata before exposing the service.
pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
) -> Result<(), String> {
    register_with_state_and_endpoint(registry, state, crate::config::DEFAULT_RESPONSE_ENDPOINT)
}

/// Register with the same endpoint advertised to compute guests.
pub fn register_with_state_and_endpoint(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
    response_endpoint: &str,
) -> Result<(), String> {
    register_with_state_and_endpoint_config(
        registry,
        state,
        response_endpoint,
        crate::CloudFormationConfig::default(),
    )
}

pub fn register_with_state_and_endpoint_config(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
    response_endpoint: &str,
    config: crate::CloudFormationConfig,
) -> Result<(), String> {
    let sources = Arc::new(locallycloud_s3::S3CredentialSources::default());
    register_with_state_endpoint_config_and_s3_sources(
        registry,
        state,
        response_endpoint,
        config,
        sources,
    )
}

pub fn register_with_state_endpoint_config_and_s3_sources(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
    response_endpoint: &str,
    config: crate::CloudFormationConfig,
    sources: Arc<locallycloud_s3::S3CredentialSources>,
) -> Result<(), String> {
    config.validate()?;
    let store = CfnStore::with_state_and_config(&state, config).map_err(|_| {
        "CloudFormation state could not be loaded; check the state database and master key"
            .to_owned()
    })?;
    registry.register_native(
        ServiceName::new("cloudformation"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        Arc::new(CfnHandler {
            store,
            registry: Arc::downgrade(registry),
            caller_access_key: None,
            execution_role: None,
            source_stack_arn: None,
            caller_context: BTreeMap::new(),
            delegated_caller: None,
            permissive_s3_sources: sources,
            response_endpoint: response_endpoint.into(),
        }),
    );
    Ok(())
}

fn check_capabilities(q: &Query, template: &Template) -> Result<(), CfnError> {
    let iam: Vec<_> = template
        .resources()
        .into_iter()
        .filter(|resource| resource.resource_type.starts_with("AWS::IAM::"))
        .collect();
    if iam.is_empty() {
        return Ok(());
    }
    let named = iam.iter().any(has_named_iam_resource);
    let capabilities: Vec<_> = (1..)
        .map(|index| q.get(&format!("Capabilities.member.{index}")))
        .take_while(Option::is_some)
        .flatten()
        .collect();
    let acknowledged = if named {
        capabilities
            .iter()
            .any(|value| value == "CAPABILITY_NAMED_IAM")
    } else {
        capabilities
            .iter()
            .any(|value| value == "CAPABILITY_IAM" || value == "CAPABILITY_NAMED_IAM")
    };
    if acknowledged {
        Ok(())
    } else {
        let required = if named {
            "CAPABILITY_NAMED_IAM"
        } else {
            "CAPABILITY_IAM"
        };
        Err(CfnError::InsufficientCapabilities(format!(
            "Requires capabilities : [{required}]"
        )))
    }
}

fn has_named_iam_resource(resource: &crate::template::ResourceDecl) -> bool {
    if resource.resource_type == crate::provision::iam_policy::RESOURCE_TYPE {
        return false;
    }
    [
        "RoleName",
        "PolicyName",
        "ManagedPolicyName",
        "UserName",
        "GroupName",
        "InstanceProfileName",
    ]
    .iter()
    .any(|key| resource.properties.get(*key).is_some())
}

fn parameter_no_echo(definition: &Value) -> bool {
    definition
        .get("NoEcho")
        .is_some_and(|value| value == true || value.as_str() == Some("true"))
}

fn input_parameters(
    q: &Query,
    template: &Template,
    previous: Option<&Stack>,
) -> Result<BTreeMap<String, String>, CfnError> {
    let declarations: BTreeMap<_, _> = template.parameter_declarations().into_iter().collect();
    let previous = previous
        .map(|stack| {
            Template::parse(&stack.template_body).map(|template| {
                let mut values = template.effective_parameters(&stack.parameters);
                values.extend(stack.ssm_keys.clone());
                values
            })
        })
        .transpose()?;
    let mut supplied = BTreeMap::new();
    let mut index = 1;
    while let Some(name) = q
        .params
        .get(&format!("Parameters.member.{index}.ParameterKey"))
    {
        if !declarations.contains_key(name) || supplied.contains_key(name) {
            return Err(CfnError::Validation(format!(
                "Unknown or duplicate parameter {name}"
            )));
        }
        let value = q
            .params
            .get(&format!("Parameters.member.{index}.ParameterValue"));
        let use_previous = match q
            .params
            .get(&format!("Parameters.member.{index}.UsePreviousValue"))
            .map(String::as_str)
        {
            None | Some("false") => false,
            Some("true") => true,
            _ => {
                return Err(CfnError::Validation(
                    "UsePreviousValue must be true or false".into(),
                ))
            }
        };
        let resolved = if use_previous {
            if value.is_some() {
                return Err(CfnError::Validation(format!(
                    "Parameter {name} cannot specify both ParameterValue and UsePreviousValue"
                )));
            }
            previous
                .as_ref()
                .and_then(|values| values.get(name))
                .cloned()
                .ok_or_else(|| {
                    CfnError::Validation(format!("Parameter {name} has no previous value"))
                })?
        } else if let Some(value) = value {
            value.clone()
        } else if let Some(value) = declarations[name].get("Default") {
            value_to_text(value)
        } else {
            return Err(CfnError::Validation(format!(
                "Parameter {name} requires a value"
            )));
        };
        supplied.insert(name.clone(), resolved);
        index += 1;
    }
    let parameters = template.effective_parameters(&supplied);
    for name in declarations.keys() {
        if !parameters.contains_key(name) {
            return Err(CfnError::Validation(format!(
                "Parameter {name} requires a value"
            )));
        }
    }
    template.validate_parameters(&parameters)?;
    Ok(parameters)
}

struct StackParameters {
    inputs: BTreeMap<String, String>,
    values: BTreeMap<String, String>,
    ssm_keys: BTreeMap<String, String>,
}

impl CfnHandler {
    async fn resolve_parameters(
        &self,
        q: &Query,
        template: &Template,
        previous: Option<&Stack>,
        region: &str,
        account: &str,
    ) -> Result<StackParameters, CfnError> {
        let inputs = input_parameters(q, template, previous)?;
        let mut values = inputs.clone();
        let mut ssm_keys = BTreeMap::new();
        let mut fetched: BTreeMap<&String, String> = BTreeMap::new();
        let provisioner = self
            .provisioner(region, account)
            .with_delegated_caller(self.delegated_caller.clone());
        for name in template.ssm_parameter_names() {
            let key = inputs.get(&name).ok_or(CfnError::Internal)?;
            let value = match (q.resolved_ssm.get(&name), fetched.entry(key)) {
                (Some(value), _) => value.clone(),
                (None, std::collections::btree_map::Entry::Occupied(entry)) => entry.get().clone(),
                (None, std::collections::btree_map::Entry::Vacant(entry)) => entry
                    .insert(provisioner.resolve_ssm_string(key).await?)
                    .clone(),
            };
            values.insert(name.clone(), value);
            ssm_keys.insert(name, key.clone());
        }
        Ok(StackParameters {
            inputs,
            values,
            ssm_keys,
        })
    }
}

fn snapshot_parameters(
    q: &mut Query,
    inputs: &BTreeMap<String, String>,
    values: &BTreeMap<String, String>,
    ssm_keys: &BTreeMap<String, String>,
) {
    q.params
        .retain(|key, _| !key.starts_with("Parameters.member."));
    for (index, (name, value)) in inputs.iter().enumerate() {
        q.params.insert(
            format!("Parameters.member.{}.ParameterKey", index + 1),
            name.clone(),
        );
        q.params.insert(
            format!("Parameters.member.{}.ParameterValue", index + 1),
            value.clone(),
        );
    }
    q.resolved_ssm = values
        .iter()
        .filter(|(name, _)| ssm_keys.contains_key(*name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
}

fn value_to_text(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| value.to_string())
}

fn change_set_changes(
    existing: Option<&Stack>,
    next: &[crate::template::ResourceDecl],
    region: &str,
    account: &str,
    params: &BTreeMap<String, String>,
) -> Result<Vec<ChangeSetChange>, CfnError> {
    let previous = if let Some(stack) = existing {
        let template = Template::parse(&stack.template_body)?;
        let conditions = template.evaluate_conditions(region, account, &stack.parameters)?;
        template.active_resources(&conditions)?
    } else {
        Vec::new()
    };
    let old = previous
        .iter()
        .map(|r| (r.logical_id.as_str(), r))
        .collect::<BTreeMap<_, _>>();
    let next_ids: BTreeSet<_> = next
        .iter()
        .map(|resource| resource.logical_id.as_str())
        .collect();
    let params_changed = existing.is_some_and(|stack| stack.parameters != *params);
    let mut changes = Vec::new();
    for resource in next {
        let action = match old.get(resource.logical_id.as_str()) {
            None => Some("Add"),
            Some(previous)
                if params_changed
                    || previous.resource_type != resource.resource_type
                    || previous.properties != resource.properties
                    || previous.depends_on != resource.depends_on
                    || previous.deletion_policy != resource.deletion_policy
                    || previous.update_replace_policy != resource.update_replace_policy =>
            {
                Some("Modify")
            }
            _ => None,
        };
        if let Some(action) = action {
            changes.push(ChangeSetChange {
                logical_id: resource.logical_id.clone(),
                resource_type: resource.resource_type.clone(),
                action: action.into(),
                physical_id: existing
                    .and_then(|stack| stack.resource(&resource.logical_id))
                    .map(|resource| resource.physical_id.clone()),
            });
        }
    }
    for resource in previous {
        if !next_ids.contains(resource.logical_id.as_str()) {
            changes.push(ChangeSetChange {
                logical_id: resource.logical_id.clone(),
                resource_type: resource.resource_type,
                action: "Remove".into(),
                physical_id: existing
                    .and_then(|stack| stack.resource(&resource.logical_id))
                    .map(|resource| resource.physical_id.clone()),
            });
        }
    }
    Ok(changes)
}

fn review_stack(cs: &ChangeSet) -> Stack {
    Stack {
        revision: 0,
        last_stable: None,
        termination_protection: false,
        stack_policy: None,
        links: Default::default(),
        request_tokens: Default::default(),
        current_token: None,
        rollback_token: None,
        role_arn: cs.request.get("RoleARN"),
        stack_id: cs.stack_id.clone(),
        stack_name: cs.stack_name.clone(),
        status: StackStatus::ReviewInProgress,
        template_body: String::new(),
        parameters: Default::default(),
        ssm_keys: Default::default(),
        resources: Vec::new(),
        outputs: Vec::new(),
        events: vec![event(
            &cs.stack_name,
            STACK_TYPE,
            "REVIEW_IN_PROGRESS",
            None,
        )],
        tags: Vec::new(),
        creation_time: now_iso(),
        last_updated_time: None,
        disable_rollback: false,
    }
}

fn render_parameters(
    inputs: &BTreeMap<String, String>,
    resolved_ssm: &BTreeMap<String, String>,
    declarations: Option<&BTreeMap<String, Value>>,
) -> String {
    inputs
        .iter()
        .map(|(key, value)| {
            // Corrupt stored templates must not reveal values when masking metadata is unavailable.
            let hidden = declarations
                .is_none_or(|declarations| declarations.get(key).is_some_and(parameter_no_echo));
            let resolved = resolved_ssm
                .get(key)
                .map(|value| text_el("ResolvedValue", if hidden { "*****" } else { value }))
                .unwrap_or_default();
            format!(
                "<member>{}{}{resolved}</member>",
                text_el("ParameterKey", key),
                text_el("ParameterValue", if hidden { "*****" } else { value })
            )
        })
        .collect()
}

fn render_stack(stack: &Stack) -> String {
    let outputs: String = stack
        .outputs
        .iter()
        .map(|o| {
            let export = o
                .export_name
                .as_ref()
                .map(|e| text_el("ExportName", e))
                .unwrap_or_default();
            format!(
                "<member>{}{}{}</member>",
                text_el("OutputKey", &o.key),
                text_el("OutputValue", &o.value),
                export
            )
        })
        .collect();
    // Report effective defaults without mutating the stored values used by Ref/provisioning.
    let template = Template::parse(&stack.template_body).ok();
    let declarations = template
        .as_ref()
        .map(|template| template.parameter_declarations().into_iter().collect());
    let mut inputs = template
        .as_ref()
        .map(|template| template.effective_parameters(&stack.parameters))
        .unwrap_or_else(|| stack.parameters.clone());
    inputs.extend(stack.ssm_keys.clone());
    let resolved_ssm = stack
        .parameters
        .iter()
        .filter(|(name, _)| stack.ssm_keys.contains_key(*name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let params = render_parameters(&inputs, &resolved_ssm, declarations.as_ref());
    let tags: String = stack
        .tags
        .iter()
        .map(|(k, v)| {
            format!(
                "<member>{}{}</member>",
                text_el("Key", k),
                text_el("Value", v)
            )
        })
        .collect();
    let status_reason = stack
        .events
        .iter()
        .rev()
        .find(|event| event.resource_type == STACK_TYPE && event.status == stack.status.as_str())
        .and_then(|event| event.reason.as_deref())
        .map(|reason| text_el("StackStatusReason", reason))
        .unwrap_or_default();
    let last_updated = stack
        .last_updated_time
        .as_ref()
        .map(|t| text_el("LastUpdatedTime", t))
        .unwrap_or_default();
    let role = stack
        .role_arn
        .as_deref()
        .map(|role| text_el("RoleARN", role))
        .unwrap_or_default();
    format!(
        "<member>{}{}{}<CreationTime>{}</CreationTime>{}{}{role}<Outputs>{}</Outputs><Parameters>{}</Parameters><Tags>{}</Tags><DisableRollback>{}</DisableRollback><EnableTerminationProtection>{}</EnableTerminationProtection></member>",
        text_el("StackId", &stack.stack_id),
        text_el("StackName", &stack.stack_name),
        text_el("StackStatus", stack.status.as_str()),
        xml_escape(&stack.creation_time),
        last_updated,
        status_reason,
        outputs,
        params,
        tags,
        stack.disable_rollback,
        stack.termination_protection,
    )
}

fn render_event(stack: &Stack, e: &StackEvent) -> String {
    let reason = e
        .reason
        .as_ref()
        .map(|r| text_el("ResourceStatusReason", r))
        .unwrap_or_default();
    let physical_id = if e.resource_type == STACK_TYPE {
        Some(stack.stack_id.as_str())
    } else {
        stack
            .resource(&e.logical_id)
            .map(|r| r.physical_id.as_str())
    };
    format!(
        "<member>{}{}{}{}{}{}{}<Timestamp>{}</Timestamp>{}{}</member>",
        text_el("StackId", &stack.stack_id),
        text_el("StackName", &stack.stack_name),
        text_el("EventId", &e.event_id),
        text_el("LogicalResourceId", &e.logical_id),
        physical_id
            .map(|id| text_el("PhysicalResourceId", id))
            .unwrap_or_default(),
        text_el("ResourceType", &e.resource_type),
        text_el("ResourceStatus", &e.status),
        xml_escape(&e.timestamp),
        reason,
        e.client_request_token
            .as_ref()
            .map(|token| text_el("ClientRequestToken", token))
            .unwrap_or_default(),
    )
}

fn resource_view(mut stack: Stack) -> Stack {
    let start = stack
        .events
        .iter()
        .rposition(|event| {
            event.resource_type == STACK_TYPE
                && event.logical_id == stack.stack_name
                && matches!(
                    event.status.as_str(),
                    "CREATE_IN_PROGRESS" | "UPDATE_IN_PROGRESS" | "DELETE_IN_PROGRESS"
                )
        })
        .unwrap_or(0);
    let active = stack.status.is_in_progress();
    let latest: BTreeMap<_, _> = stack.events[start..]
        .iter()
        .rev()
        .filter(|event| event.resource_type != STACK_TYPE)
        .fold(BTreeMap::new(), |mut latest, event| {
            latest.entry(event.logical_id.as_str()).or_insert(event);
            latest
        });
    let mut known: BTreeSet<String> = stack
        .resources
        .iter()
        .map(|r| r.logical_id.clone())
        .collect();
    if active {
        for resource in &mut stack.resources {
            if let Some(event) = latest.get(resource.logical_id.as_str()).filter(|event| {
                event.resource_type == resource.resource_type
                    && matches!(
                        event.status.as_str(),
                        "CREATE_IN_PROGRESS"
                            | "UPDATE_IN_PROGRESS"
                            | "UPDATE_ROLLBACK_IN_PROGRESS"
                            | "DELETE_IN_PROGRESS"
                    )
            }) {
                resource.status = event.status.clone();
            }
        }
    }
    let pending = stack.events[start..]
        .iter()
        .filter(|event| {
            let latest_event = latest
                .get(event.logical_id.as_str())
                .is_some_and(|last| last.event_id == event.event_id);
            latest_event
                && (matches!(event.status.as_str(), "CREATE_FAILED" | "UPDATE_FAILED")
                    || active
                        && matches!(
                            event.status.as_str(),
                            "CREATE_IN_PROGRESS" | "UPDATE_IN_PROGRESS"
                        ))
        })
        .filter(|event| event.resource_type != STACK_TYPE && known.insert(event.logical_id.clone()))
        .map(|event| StackResource {
            rollback: None,
            logical_id: event.logical_id.clone(),
            physical_id: String::new(),
            resource_type: event.resource_type.clone(),
            status: event.status.clone(),
            attributes: BTreeMap::new(),
            pending_cleanup: Vec::new(),
            lifecycle: None,
        })
        .collect::<Vec<_>>();
    stack.resources.extend(pending);
    stack
}

fn physical_resource_id(resource: &StackResource) -> String {
    if resource.physical_id.is_empty() {
        String::new()
    } else {
        text_el("PhysicalResourceId", &resource.physical_id)
    }
}

fn render_resource_detail(stack: &Stack, r: &StackResource) -> String {
    format!("<member>{}</member>", resource_detail_inner(stack, r))
}

fn resource_status_fields<'a>(stack: &'a Stack, r: &StackResource) -> (String, &'a str) {
    let event = stack.events.iter().rev().find(|event| {
        event.logical_id == r.logical_id
            && event.resource_type == r.resource_type
            && event.status == r.status
    });
    let reason = event
        .and_then(|event| event.reason.as_deref())
        .map(|reason| text_el("ResourceStatusReason", reason))
        .unwrap_or_default();
    let timestamp = event.map_or(stack.creation_time.as_str(), |event| &event.timestamp);
    (reason, timestamp)
}

fn resource_detail_inner(stack: &Stack, r: &StackResource) -> String {
    let (reason, timestamp) = resource_status_fields(stack, r);
    format!(
        "{}{}{}{}{}{}{reason}{}{}",
        text_el("StackId", &stack.stack_id),
        text_el("StackName", &stack.stack_name),
        text_el("LogicalResourceId", &r.logical_id),
        physical_resource_id(r),
        text_el("ResourceType", &r.resource_type),
        text_el("ResourceStatus", &r.status),
        text_el("Timestamp", timestamp),
        text_el("LastUpdatedTimestamp", timestamp),
    )
}

fn event(
    logical_id: &str,
    resource_type: &str,
    status: &str,
    reason: Option<String>,
) -> StackEvent {
    StackEvent {
        client_request_token: None,
        event_id: uuid::Uuid::new_v4().to_string(),
        logical_id: logical_id.to_string(),
        resource_type: resource_type.to_string(),
        status: status.to_string(),
        reason,
        timestamp: now_iso(),
    }
}

fn make_stack_id(region: &str, account: &str, name: &str) -> String {
    format!(
        "arn:aws:cloudformation:{region}:{account}:stack/{name}/{}",
        uuid::Uuid::new_v4()
    )
}

fn now_iso() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Parse `(bucket, key)` from an S3 object URL in path-style or virtual-hosted form.
fn parse_s3_url(url: &str) -> Option<(String, String)> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let (authority, path) = rest.split_once('/')?;
    let host = authority.split(':').next().unwrap_or(authority);
    // Virtual-hosted: <bucket>.s3... → bucket in host, key is the whole path.
    if let Some(idx) = host.find(".s3.").or_else(|| host.find(".s3-")) {
        let bucket = &host[..idx];
        if !bucket.is_empty() {
            return Some((bucket.to_string(), path.to_string()));
        }
    }
    // Path-style: /<bucket>/<key...>
    let (bucket, key) = path.split_once('/')?;
    if bucket.is_empty() || key.is_empty() {
        return None;
    }
    Some((bucket.to_string(), key.to_string()))
}

fn resource_dependencies(
    resource: &StackResource,
    declarations: &BTreeMap<String, crate::template::ResourceDecl>,
) -> BTreeSet<String> {
    if let Some(lifecycle) = &resource.lifecycle {
        return lifecycle.depends_on.iter().cloned().collect();
    }
    declarations
        .get(&resource.logical_id)
        .map_or_else(BTreeSet::new, |decl| {
            decl.depends_on
                .iter()
                .cloned()
                .chain(crate::template::referenced_ids(&decl.properties))
                .collect()
        })
}

fn deletion_order<'a>(
    resources: &'a [StackResource],
    declarations: &BTreeMap<String, crate::template::ResourceDecl>,
) -> Result<Vec<&'a StackResource>, CfnError> {
    let by_id: BTreeMap<_, _> = resources
        .iter()
        .enumerate()
        .map(|(index, resource)| (resource.logical_id.as_str(), index))
        .collect();
    let dependencies: Vec<Vec<usize>> = resources
        .iter()
        .map(|resource| {
            resource_dependencies(resource, declarations)
                .into_iter()
                .filter_map(|id| by_id.get(id.as_str()).copied())
                .collect()
        })
        .collect();
    let mut dependents = vec![0; resources.len()];
    for dependency in dependencies.iter().flatten() {
        dependents[*dependency] += 1;
    }
    let priority = |index: usize| {
        (
            resources[index].resource_type == "AWS::Logs::LogGroup",
            std::cmp::Reverse(index),
        )
    };
    let mut ready: BTreeSet<_> = dependents
        .iter()
        .enumerate()
        .filter(|(_, count)| **count == 0)
        .map(|(index, _)| priority(index))
        .collect();
    let mut ordered = Vec::with_capacity(resources.len());
    while let Some((_, std::cmp::Reverse(index))) = ready.pop_first() {
        ordered.push(&resources[index]);
        for dependency in &dependencies[index] {
            dependents[*dependency] -= 1;
            if dependents[*dependency] == 0 {
                ready.insert(priority(*dependency));
            }
        }
    }
    if ordered.len() != resources.len() {
        return Err(CfnError::Validation(
            "Circular recorded resource dependency prevents safe deletion".into(),
        ));
    }
    Ok(ordered)
}

fn has_failed_dependent(
    logical_id: &str,
    resources: &[StackResource],
    declarations: &BTreeMap<String, crate::template::ResourceDecl>,
) -> bool {
    resources.iter().any(|dependent| {
        dependent.status == "DELETE_FAILED"
            && resource_dependencies(dependent, declarations).contains(logical_id)
    })
}

/// Cleanup is deferred until new dependents have switched, and failed physical IDs remain
/// attached to their stack resource for the next update/delete attempt.
async fn cleanup_network_replacements(
    provisioner: &Provisioner,
    resources: &mut Vec<StackResource>,
    events: &mut Vec<StackEvent>,
    progress: Option<(&Arc<CfnStore>, &str, &str, &str)>,
) -> Result<bool, CfnError> {
    let mut failed = false;
    let mut removed = BTreeSet::new();
    for resource in resources.iter_mut().rev() {
        let mut remaining = Vec::new();
        while let Some(retired) = resource.pending_cleanup.pop() {
            let event_start = events.len();
            let retires_active = same_physical_resource(
                &resource.resource_type,
                &retired.physical_id,
                Some(&retired.properties),
                &resource.physical_id,
                resource
                    .lifecycle
                    .as_ref()
                    .map(|lifecycle| &lifecycle.properties),
            );
            match provisioner
                .deprovision_named(
                    &resource.logical_id,
                    &resource.resource_type,
                    &retired.physical_id,
                    &retired.properties,
                )
                .await
            {
                Ok(()) => {
                    if retires_active {
                        removed.insert(resource.logical_id.clone());
                        resource.status = "DELETE_COMPLETE".into();
                    }
                    events.push(event(
                        &resource.logical_id,
                        &resource.resource_type,
                        "DELETE_COMPLETE",
                        Some(format!("Retired resource {}", retired.physical_id)),
                    ));
                }
                Err(error) => {
                    if retires_active {
                        resource.status = "DELETE_FAILED".into();
                    }
                    events.push(event(
                        &resource.logical_id,
                        &resource.resource_type,
                        "DELETE_FAILED",
                        Some(format!(
                            "Replacement cleanup failed for {}: {error}",
                            retired.physical_id
                        )),
                    ));
                    remaining.push(retired);
                    failed = true;
                }
            }
            if let Some((store, account, region, name)) = progress {
                // Retain earlier failed retirements while persisting only this resource.
                let mut checkpoint = resource.clone();
                checkpoint
                    .pending_cleanup
                    .extend(remaining.iter().rev().cloned());
                store
                    .record_progress(
                        account,
                        region,
                        name,
                        &resource.logical_id,
                        Some(&checkpoint),
                        &events[event_start..],
                    )
                    .await?;
            }
        }
        remaining.reverse();
        resource.pending_cleanup = remaining;
    }
    resources.retain(|resource| {
        !removed.contains(&resource.logical_id) || !resource.pending_cleanup.is_empty()
    });
    if let Some((store, account, region, name)) = progress {
        for logical_id in removed {
            if !resources.iter().any(|r| r.logical_id == logical_id) {
                store
                    .record_progress(account, region, name, &logical_id, None, &[])
                    .await?;
            }
        }
    }
    Ok(failed)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn pending_resources_are_read_views_without_physical_ownership_or_stale_epochs() {
        let mut stack = Stack {
            revision: 0,
            last_stable: None,
            termination_protection: false,
            stack_policy: None,
            links: Default::default(),
            request_tokens: Default::default(),
            current_token: None,
            rollback_token: None,
            role_arn: None,
            stack_id: "arn:stack:view".into(),
            stack_name: "view".into(),
            status: StackStatus::CreateInProgress,
            template_body: String::new(),
            parameters: BTreeMap::new(),
            ssm_keys: Default::default(),
            resources: Vec::new(),
            outputs: Vec::new(),
            events: vec![
                event("view", STACK_TYPE, "CREATE_IN_PROGRESS", None),
                event("Custom", "Custom::Probe", "CREATE_IN_PROGRESS", None),
            ],
            tags: Vec::new(),
            creation_time: now_iso(),
            last_updated_time: None,
            disable_rollback: false,
        };
        stack.events[1].timestamp = "2026-01-02T03:04:05Z".into();
        let view = resource_view(stack.clone());
        let pending = view.resource("Custom").unwrap();
        assert_eq!(pending.status, "CREATE_IN_PROGRESS");
        assert!(pending.physical_id.is_empty());
        let detail = resource_detail_inner(&view, pending);
        assert!(!detail.contains("<PhysicalResourceId>"));
        assert!(
            detail.contains("<LastUpdatedTimestamp>2026-01-02T03:04:05Z</LastUpdatedTimestamp>")
        );
        assert!(
            stack.resources.is_empty(),
            "reading must not create provider ownership"
        );
        stack.status = StackStatus::CreateFailed;
        assert!(
            resource_view(stack.clone()).resources.is_empty(),
            "restart must not resurrect a running provider"
        );
        stack.events.push(event(
            "Custom",
            "Custom::Probe",
            "CREATE_FAILED",
            Some("provider failed".into()),
        ));
        assert_eq!(
            resource_view(stack.clone())
                .resource("Custom")
                .unwrap()
                .status,
            "CREATE_FAILED"
        );
        stack.status = StackStatus::UpdateInProgress;
        stack
            .events
            .push(event("view", STACK_TYPE, "UPDATE_IN_PROGRESS", None));
        assert!(
            resource_view(stack.clone()).resources.is_empty(),
            "old operation events are not current resources"
        );
        stack.resources.push(StackResource {
            rollback: None,
            logical_id: "Function".into(),
            physical_id: "real-function".into(),
            resource_type: "AWS::Lambda::Function".into(),
            status: "UPDATE_COMPLETE".into(),
            attributes: BTreeMap::new(),
            pending_cleanup: Vec::new(),
            lifecycle: None,
        });
        stack.events.push(event(
            "Function",
            "AWS::Lambda::Function",
            "UPDATE_IN_PROGRESS",
            None,
        ));
        let view = resource_view(stack.clone());
        assert_eq!(
            view.resource("Function").unwrap().status,
            "UPDATE_IN_PROGRESS"
        );
        assert_eq!(
            stack.resource("Function").unwrap().status,
            "UPDATE_COMPLETE"
        );
        stack.events.push(event(
            "Function",
            "AWS::Lambda::Function",
            "DELETE_COMPLETE",
            Some("Retired resource old-function".into()),
        ));
        assert_eq!(
            resource_view(stack).resource("Function").unwrap().status,
            "UPDATE_COMPLETE",
            "retired replacement events do not delete the live resource view"
        );
    }

    #[test]
    fn recorded_dependencies_order_cleanup_after_interrupted_update() {
        let old = Template::parse(r#"{"Resources":{"Provider":{"Type":"AWS::Lambda::Function"}}}"#)
            .unwrap();
        let declarations = old
            .resources()
            .into_iter()
            .map(|decl| (decl.logical_id.clone(), decl))
            .collect();
        let mut resources: Vec<_> = [
            ("Provider", "AWS::Lambda::Function"),
            ("Added", "Custom::Review"),
            ("Logs", "AWS::Logs::LogGroup"),
        ]
        .into_iter()
        .map(|(id, kind)| StackResource {
            rollback: None,
            logical_id: id.into(),
            physical_id: id.into(),
            resource_type: kind.into(),
            status: "CREATE_COMPLETE".into(),
            attributes: BTreeMap::new(),
            pending_cleanup: Vec::new(),
            lifecycle: None,
        })
        .collect();
        resources[1].lifecycle = Some(crate::model::ResourceLifecycle {
            properties: serde_json::json!({"ServiceToken":"provider-arn"}),
            depends_on: vec!["Provider".into(), "Provider".into()],
            retain_on_delete: false,
        });
        let ordered: Vec<_> = deletion_order(&resources, &declarations)
            .unwrap()
            .into_iter()
            .map(|resource| resource.logical_id.as_str())
            .collect();
        assert_eq!(ordered, ["Added", "Provider", "Logs"]);
        resources[1].status = "DELETE_FAILED".into();
        assert!(has_failed_dependent("Provider", &resources, &declarations));
        resources[0].lifecycle = Some(crate::model::ResourceLifecycle {
            properties: Value::Null,
            depends_on: vec!["Added".into()],
            retain_on_delete: false,
        });
        assert!(deletion_order(&resources, &declarations).is_err());
    }

    async fn wait_stack_terminal(store: &CfnStore, name: &str) -> Stack {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Some(stack) = store.find("000000000000", "us-east-1", name) {
                    if !stack.status.is_in_progress() {
                        return stack;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("background stack completes")
    }

    #[tokio::test]
    async fn public_lifecycle_admission_is_bounded_nonblocking_and_reports_real_progress() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct BarrierS3 {
            inner: Arc<dyn NativeHandler>,
            blocked: AtomicBool,
            release: tokio::sync::Semaphore,
            started: AtomicUsize,
        }
        #[async_trait]
        impl NativeHandler for BarrierS3 {
            async fn handle(&self, request: ServiceRequest) -> Response {
                if self.blocked.load(Ordering::SeqCst)
                    && matches!(request.method, Method::PUT | Method::DELETE)
                {
                    self.started.fetch_add(1, Ordering::SeqCst);
                    self.release.acquire().await.unwrap().forget();
                }
                self.inner.handle(request).await
            }
        }
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_s3::register(&registry);
        let backend = Arc::new(BarrierS3 {
            inner: registry.native_handler(&ServiceName::new("s3")).unwrap(),
            blocked: AtomicBool::new(true),
            release: tokio::sync::Semaphore::new(0),
            started: AtomicUsize::new(0),
        });
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            backend.clone(),
        );
        let handler = CfnHandler::new(Arc::downgrade(&registry));
        async fn started(backend: &BarrierS3, expected: usize) {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while backend.started.load(Ordering::SeqCst) < expected {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        }
        async fn call(handler: &CfnHandler, action: &str, query: &Query) -> (u16, String) {
            let mut params = query.params.clone();
            params.insert("Action".into(), action.into());
            let body = params
                .into_iter()
                .map(|(key, value)| {
                    format!(
                        "{key}={}",
                        value
                            .bytes()
                            .map(|byte| format!("%{byte:02X}"))
                            .collect::<String>()
                    )
                })
                .collect::<Vec<_>>()
                .join("&");
            let response = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                handler.handle(ServiceRequest {
                    method: Method::POST,
                    uri: "/".parse().unwrap(),
                    headers: Default::default(),
                    body: Bytes::from(body),
                    region: "us-east-1".into(),
                    account_id: "000000000000".into(),
                    request_id: "async-gate".into(),
                }),
            )
            .await
            .expect("public response must not wait for blocked backend");
            (
                response.status().as_u16(),
                String::from_utf8(
                    axum::body::to_bytes(response.into_body(), 1024 * 1024)
                        .await
                        .unwrap()
                        .to_vec(),
                )
                .unwrap(),
            )
        }
        let template = |name: &str, enabled: bool| {
            serde_json::json!({"Resources":{"Bucket":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":format!("async-{name}"),"VersioningConfiguration":{"Status":if enabled {"Enabled"} else {"Suspended"}}}}}}).to_string()
        };
        let query = |name: &str, enabled: bool| Query {
            documents: Default::default(),
            resolved_ssm: Default::default(),
            params: [
                ("StackName".into(), name.into()),
                ("TemplateBody".into(), template(name, enabled)),
            ]
            .into(),
        };
        let mut creation_times = BTreeMap::new();
        for name in ["first", "second", "third", "fourth"] {
            let (status, body) = call(&handler, "CreateStack", &query(name, false)).await;
            assert_eq!(status, 200);
            assert!(body.contains("<StackId>"));
            assert_eq!(
                handler
                    .store
                    .get("000000000000", "us-east-1", name)
                    .unwrap()
                    .status,
                StackStatus::CreateInProgress
            );
            creation_times.insert(
                name,
                handler
                    .store
                    .get("000000000000", "us-east-1", name)
                    .unwrap()
                    .creation_time,
            );
        }
        let (status, body) = call(&handler, "CreateStack", &query("fifth", false)).await;
        assert_eq!(status, 400);
        assert!(body.contains("LimitExceededException"));
        assert!(handler
            .store
            .get("000000000000", "us-east-1", "fifth")
            .is_none());
        assert_eq!(
            call(&handler, "UpdateStack", &query("first", true)).await.0,
            400
        );
        assert!(
            call(&handler, "DescribeStackEvents", &query("first", false))
                .await
                .1
                .contains("CREATE_IN_PROGRESS")
        );
        started(&backend, 4).await;
        backend.blocked.store(false, Ordering::Release);
        backend.release.add_permits(4);
        for name in ["first", "second", "third", "fourth"] {
            let completed = wait_stack_terminal(&handler.store, name).await;
            assert_eq!(completed.status, StackStatus::CreateComplete);
            assert_eq!(
                completed.creation_time, creation_times[name],
                "CreationTime must be stable across admission/completion"
            );
        }
        // Validation errors never leave an in-progress placeholder or occupy a slot.
        let mut invalid = query("invalid", false);
        invalid
            .params
            .insert("TemplateBody".into(), "not a template".into());
        assert_eq!(call(&handler, "CreateStack", &invalid).await.0, 400);
        assert!(handler
            .store
            .get("000000000000", "us-east-1", "invalid")
            .is_none());
        assert_eq!(
            call(&handler, "UpdateStack", &query("first", false))
                .await
                .0,
            400
        );
        backend.blocked.store(true, Ordering::SeqCst);
        assert_eq!(
            call(&handler, "UpdateStack", &query("first", true)).await.0,
            200
        );
        assert_eq!(
            handler
                .store
                .get("000000000000", "us-east-1", "first")
                .unwrap()
                .status,
            StackStatus::UpdateInProgress
        );
        started(&backend, 5).await;
        backend.blocked.store(false, Ordering::Release);
        backend.release.add_permits(1);
        assert_eq!(
            wait_stack_terminal(&handler.store, "first").await.status,
            StackStatus::UpdateComplete
        );
        let mut change = query("first", false);
        change
            .params
            .insert("ChangeSetName".into(), "disable-versioning".into());
        change
            .params
            .insert("ChangeSetType".into(), "UPDATE".into());
        assert_eq!(call(&handler, "CreateChangeSet", &change).await.0, 200);
        backend.blocked.store(true, Ordering::SeqCst);
        assert_eq!(call(&handler, "ExecuteChangeSet", &change).await.0, 200);
        assert!(call(&handler, "DescribeChangeSet", &change)
            .await
            .1
            .contains("EXECUTE_IN_PROGRESS"));
        assert_eq!(call(&handler, "ExecuteChangeSet", &change).await.0, 400);
        started(&backend, 6).await;
        backend.blocked.store(false, Ordering::Release);
        backend.release.add_permits(1);
        assert_eq!(
            wait_stack_terminal(&handler.store, "first").await.status,
            StackStatus::UpdateComplete
        );
        assert!(call(&handler, "DescribeChangeSet", &change)
            .await
            .1
            .contains("EXECUTE_COMPLETE"));
        backend.blocked.store(true, Ordering::SeqCst);
        let stack_id = handler
            .store
            .get("000000000000", "us-east-1", "first")
            .unwrap()
            .stack_id;
        assert_eq!(
            call(&handler, "DeleteStack", &query("first", false))
                .await
                .0,
            200
        );
        assert_eq!(
            handler
                .store
                .get("000000000000", "us-east-1", "first")
                .unwrap()
                .status,
            StackStatus::DeleteInProgress
        );
        started(&backend, 7).await;
        backend.blocked.store(false, Ordering::Release);
        backend.release.add_permits(1);
        assert_eq!(
            wait_stack_terminal(&handler.store, &stack_id).await.status,
            StackStatus::DeleteComplete
        );
        assert_eq!(
            call(&handler, "DeleteStack", &query("first", false))
                .await
                .0,
            200
        );
        for name in ["second", "third", "fourth"] {
            let id = handler
                .store
                .get("000000000000", "us-east-1", name)
                .unwrap()
                .stack_id;
            assert_eq!(
                call(&handler, "DeleteStack", &query(name, false)).await.0,
                200
            );
            assert_eq!(
                wait_stack_terminal(&handler.store, &id).await.status,
                StackStatus::DeleteComplete
            );
        }
    }

    // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-table.html
    #[tokio::test]
    async fn dynamodb_deletion_protection_blocks_stack_deletion_and_updates_in_place() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_dynamodb::register(&registry);
        let handler = CfnHandler {
            store: CfnStore::new(),
            registry: Arc::downgrade(&registry),
            caller_access_key: None,
            execution_role: None,
            source_stack_arn: None,
            caller_context: BTreeMap::new(),
            delegated_caller: None,
            permissive_s3_sources: Default::default(),
            response_endpoint: "http://127.0.0.1:4566".into(),
        };
        let region = "us-east-1";
        let account = "000000000000";
        let mut template = serde_json::json!({"Resources":{"DataTable":{"Type":"AWS::DynamoDB::Table","Properties":{
            "TableName":"protected-stack-table","BillingMode":"PAY_PER_REQUEST",
            "AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],
            "KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],"DeletionProtectionEnabled":true}}}});
        let mut query = Query::parse(b"StackName=protected-stack");
        query
            .params
            .insert("TemplateBody".into(), template.to_string());
        handler
            .dispatch("CreateStack", &query, region, account)
            .await
            .unwrap();
        let initial = handler
            .store
            .get(account, region, "protected-stack")
            .unwrap();
        assert_eq!(initial.status, StackStatus::CreateComplete);
        let stack_id = initial.stack_id.clone();
        let physical_id = initial.resources[0].physical_id.clone();
        let provisioner = handler.provisioner(region, account);
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-amz-target",
            "DynamoDB_20120810.DescribeTable".parse().unwrap(),
        );
        headers.insert(
            "content-type",
            "application/x-amz-json-1.0".parse().unwrap(),
        );
        let describe_body = Bytes::from(serde_json::json!({"TableName":physical_id}).to_string());
        // Both an explicit false and removing the property disable protection without replacement.
        for remove in [false, true] {
            template["Resources"]["DataTable"]["Properties"]["DeletionProtectionEnabled"] =
                serde_json::json!(true);
            if remove {
                query
                    .params
                    .insert("TemplateBody".into(), template.to_string());
                handler
                    .dispatch("UpdateStack", &query, region, account)
                    .await
                    .unwrap();
            }
            if remove {
                template["Resources"]["DataTable"]["Properties"]
                    .as_object_mut()
                    .unwrap()
                    .remove("DeletionProtectionEnabled");
            } else {
                template["Resources"]["DataTable"]["Properties"]["DeletionProtectionEnabled"] =
                    serde_json::json!(false);
            }
            query
                .params
                .insert("TemplateBody".into(), template.to_string());
            handler
                .dispatch("UpdateStack", &query, region, account)
                .await
                .unwrap();
            let stack = handler
                .store
                .get(account, region, "protected-stack")
                .unwrap();
            assert_eq!(stack.status, StackStatus::UpdateComplete);
            assert_eq!(stack.resources[0].physical_id, physical_id);
            let (status, body) = provisioner
                .call(
                    "dynamodb",
                    Method::POST,
                    "/",
                    headers.clone(),
                    describe_body.clone(),
                )
                .await
                .unwrap();
            assert_eq!(status, 200);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["Table"]
                    ["DeletionProtectionEnabled"],
                false
            );
        }
        template["Resources"]["DataTable"]["Properties"]["DeletionProtectionEnabled"] =
            serde_json::json!(true);
        query
            .params
            .insert("TemplateBody".into(), template.to_string());
        handler
            .dispatch("UpdateStack", &query, region, account)
            .await
            .unwrap();
        handler
            .dispatch("DeleteStack", &query, region, account)
            .await
            .unwrap();
        let failed = handler
            .store
            .get(account, region, "protected-stack")
            .unwrap();
        assert_eq!(failed.status, StackStatus::DeleteFailed);
        assert_eq!(failed.resources[0].status, "DELETE_FAILED");
        assert!(failed
            .events
            .iter()
            .any(|event| event.status == "DELETE_FAILED"
                && event
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("protected against deletion"))));
        let (status, body) = provisioner
            .call(
                "dynamodb",
                Method::POST,
                "/",
                headers.clone(),
                describe_body.clone(),
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["Table"]["DeletionProtectionEnabled"],
            true
        );
        headers.insert(
            "x-amz-target",
            "DynamoDB_20120810.UpdateTable".parse().unwrap(),
        );
        let (status, _) = provisioner
            .call(
                "dynamodb",
                Method::POST,
                "/",
                headers.clone(),
                Bytes::from(
                    serde_json::json!({"TableName":physical_id,"DeletionProtectionEnabled":false})
                        .to_string(),
                ),
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
        handler
            .dispatch("DeleteStack", &query, region, account)
            .await
            .unwrap();
        assert_eq!(
            handler
                .store
                .find(account, region, &stack_id)
                .unwrap()
                .status,
            StackStatus::DeleteComplete
        );
        assert!(handler
            .store
            .get(account, region, "protected-stack")
            .is_none());
        headers.insert(
            "x-amz-target",
            "DynamoDB_20120810.DescribeTable".parse().unwrap(),
        );
        let (status, _) = provisioner
            .call("dynamodb", Method::POST, "/", headers, describe_body)
            .await
            .unwrap();
        assert_eq!(status, 400);
    }

    #[tokio::test]
    async fn durable_completed_stack_restart_updates_and_deletes_actual_queue() {
        use locallycloud_state::{StateCipher, StateDb};
        let root = std::env::temp_dir().join(format!(
            "locallycloud-cfn-durable-tests-{}",
            uuid::Uuid::new_v4()
        ));
        let db = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let make_handler = || {
            let registry = Arc::new(ServiceRegistry::new());
            locallycloud_sqs::register_with_state(&registry, db.clone()).unwrap();
            let handler = CfnHandler {
                store: CfnStore::with_cipher(&db, StateCipher::with_key(&[31; 32])).unwrap(),
                registry: Arc::downgrade(&registry),
                caller_access_key: None,
                execution_role: None,
                source_stack_arn: None,
                caller_context: BTreeMap::new(),
                delegated_caller: None,
                permissive_s3_sources: Default::default(),
                response_endpoint: "http://127.0.0.1:4566".into(),
            };
            (registry, handler)
        };
        let account = "000000000000";
        let region = "us-east-1";
        let template = serde_json::json!({
            "Parameters":{"Password":{"Type":"String","NoEcho":true}},
            "Resources":{"Queue":{"Type":"AWS::SQS::Queue","Properties":{"QueueName":"durable-orders","VisibilityTimeout":30}}},
            "Outputs":{"QueueUrl":{"Value":{"Ref":"Queue"},"Export":{"Name":"DurableOrdersQueue"}}}
        });
        let mut query = Query {
            documents: Default::default(),
            resolved_ssm: Default::default(),
            params: [
                ("StackName".into(), "orders".into()),
                ("TemplateBody".into(), template.to_string()),
                ("Parameters.member.1.ParameterKey".into(), "Password".into()),
                (
                    "Parameters.member.1.ParameterValue".into(),
                    "do-not-display".into(),
                ),
            ]
            .into(),
        };
        let (registry, handler) = make_handler();
        handler
            .dispatch("CreateStack", &query, region, account)
            .await
            .unwrap();
        let initial = handler.store.get(account, region, "orders").unwrap();
        assert_eq!(initial.status, StackStatus::CreateComplete);
        assert!(initial.resources[0].physical_id.contains("durable-orders"));
        drop(handler);
        drop(registry);
        let (registry, handler) = make_handler();
        let description = handler
            .dispatch("DescribeStacks", &query, region, account)
            .await
            .unwrap();
        assert!(description.contains("DurableOrdersQueue"));
        assert!(description.contains("*****"));
        assert!(!description.contains("do-not-display"));
        assert!(handler
            .dispatch("DescribeStackEvents", &query, region, account)
            .await
            .unwrap()
            .contains("CREATE_COMPLETE"));
        let mut next = template.clone();
        next["Resources"]["Queue"]["Properties"]["VisibilityTimeout"] = serde_json::json!(45);
        query.params.insert("TemplateBody".into(), next.to_string());
        handler
            .dispatch("UpdateStack", &query, region, account)
            .await
            .unwrap();
        assert_eq!(
            handler.store.get(account, region, "orders").unwrap().status,
            StackStatus::UpdateComplete
        );
        drop(handler);
        drop(registry);
        let (registry, handler) = make_handler();
        let provisioner = handler.provisioner(region, account);
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-amz-target",
            "AmazonSQS.GetQueueAttributes".parse().unwrap(),
        );
        headers.insert(
            "content-type",
            "application/x-amz-json-1.0".parse().unwrap(),
        );
        let body = serde_json::json!({"QueueUrl":initial.resources[0].physical_id,"AttributeNames":["VisibilityTimeout"]});
        let (status, response) = provisioner
            .call(
                "sqs",
                Method::POST,
                "/",
                headers.clone(),
                Bytes::from(body.to_string()),
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&response).unwrap()["Attributes"]["VisibilityTimeout"],
            "45"
        );
        handler
            .dispatch("DeleteStack", &query, region, account)
            .await
            .unwrap();
        assert_eq!(
            provisioner
                .call(
                    "sqs",
                    Method::POST,
                    "/",
                    headers,
                    Bytes::from(body.to_string())
                )
                .await
                .unwrap()
                .0,
            400
        );
        drop(provisioner);
        drop(handler);
        drop(registry);
        let (registry, handler) = make_handler();
        assert!(handler.store.get(account, region, "orders").is_none());
        assert_eq!(
            handler
                .store
                .find(account, region, &initial.stack_id)
                .unwrap()
                .status,
            StackStatus::DeleteComplete
        );
        drop(handler);
        drop(registry);
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn strict_update_stack_preserves_operator_and_sqs_denial_prevents_creation() {
        use locallycloud_core::integration::authorization::{
            AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
        };
        use locallycloud_core::integration::{InternalDispatcher, RequestIdentity};
        use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
        use std::{
            sync::atomic::{AtomicBool, Ordering},
            time::Duration,
        };
        struct OperatorAuthorization {
            deny_create: AtomicBool,
            seen: Mutex<Vec<AuthorizationRequest>>,
        }
        impl AuthorizationEvaluator for OperatorAuthorization {
            fn strict_sigv4_required(&self) -> bool {
                true
            }
            fn authorize_resource_policy(
                &self,
                request: AuthorizationRequest,
                document: Option<&str>,
                owner: &str,
            ) -> Result<(), AuthorizationError> {
                if document.is_some() || owner != request.request_identity.account_id {
                    return Err(AuthorizationError::Denied);
                }
                self.authorize(request)
            }
            fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
                assert_eq!(request.request_identity.account_id, "000000000000");
                assert_eq!(
                    request.request_identity.access_key_id.as_deref(),
                    Some("OPERATOR")
                );
                assert!(request.delegated_identity.is_none());
                let deny =
                    request.action == "sqs:CreateQueue" && self.deny_create.load(Ordering::Relaxed);
                self.seen.lock().unwrap().push(request);
                if deny {
                    Err(AuthorizationError::Denied)
                } else {
                    Ok(())
                }
            }
            fn resolve_caller_arn(
                &self,
                identity: &RequestIdentity,
            ) -> Result<Option<String>, AuthorizationError> {
                Ok((identity.access_key_id.as_deref() == Some("OPERATOR")
                    && identity.account_id == "000000000000")
                    .then(|| "arn:aws:iam::000000000000:user/operator".into()))
            }
        }
        #[async_trait]
        impl NativeHandler for OperatorAuthorization {
            async fn handle(&self, _: ServiceRequest) -> Response {
                http::Response::builder()
                    .status(501)
                    .body(Body::empty())
                    .unwrap()
            }
        }
        let registry = Arc::new(ServiceRegistry::new());
        let evaluator = Arc::new(OperatorAuthorization {
            deny_create: AtomicBool::new(false),
            seen: Mutex::new(vec![]),
        });
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            evaluator.clone(),
            evaluator.clone(),
        );
        locallycloud_s3::register(&registry);
        locallycloud_sqs::register(&registry);
        let dispatcher = Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        ));
        registry.set_internal_dispatcher(dispatcher.clone());
        let handler = CfnHandler::new(Arc::downgrade(&registry));
        for denied in [false, true] {
            let name = if denied { "denied" } else { "allowed" };
            let mut template = serde_json::json!({"Resources":{"Artifacts":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":format!("{name}-artifacts")}}}});
            for operation in ["CreateStack", "UpdateStack"] {
                if operation == "UpdateStack" {
                    template["Resources"]["Queue"] = serde_json::json!({"Type":"AWS::SQS::Queue","Properties":{"QueueName":format!("{name}-queue")}});
                    evaluator.deny_create.store(denied, Ordering::Relaxed);
                }
                let encoded: String = template
                    .to_string()
                    .bytes()
                    .map(|b| format!("%{b:02X}"))
                    .collect();
                let mut headers = http::HeaderMap::new();
                headers.insert(http::header::AUTHORIZATION,"AWS4-HMAC-SHA256 Credential=OPERATOR/20261006/us-east-1/cloudformation/aws4_request".parse().unwrap());
                headers.insert(
                    "x-locallycloud-verified-external-sigv4",
                    "1".parse().unwrap(),
                );
                let response = handler
                    .handle(ServiceRequest {
                        method: Method::POST,
                        uri: "/".parse().unwrap(),
                        headers,
                        body: Bytes::from(format!(
                            "Action={operation}&StackName={name}&TemplateBody={encoded}"
                        )),
                        region: "us-east-1".into(),
                        account_id: "000000000000".into(),
                        request_id: "operator-stack".into(),
                    })
                    .await;
                assert_eq!(response.status(), 200);
                wait_stack_terminal(&handler.store, name).await;
                if operation == "CreateStack" {
                    let created = handler
                        .store
                        .find("000000000000", "us-east-1", name)
                        .unwrap();
                    assert_eq!(
                        created.status,
                        StackStatus::CreateComplete,
                        "stack events: {:?}",
                        created.events
                    );
                }
            }
            let stack = handler
                .store
                .find("000000000000", "us-east-1", name)
                .unwrap();
            assert_eq!(
                stack.status,
                if denied {
                    StackStatus::UpdateRollbackComplete
                } else {
                    StackStatus::UpdateComplete
                }
            );
            let p = handler
                .provisioner("us-east-1", "000000000000")
                .with_caller_access_key(Some("OPERATOR".into()));
            let queue = p
                .call(
                    "sqs",
                    Method::POST,
                    "/",
                    {
                        let mut h = http::HeaderMap::new();
                        h.insert("x-amz-target", "AmazonSQS.GetQueueUrl".parse().unwrap());
                        h.insert(
                            "content-type",
                            "application/x-amz-json-1.0".parse().unwrap(),
                        );
                        h
                    },
                    Bytes::from(
                        serde_json::json!({"QueueName":format!("{name}-queue")}).to_string(),
                    ),
                )
                .await
                .unwrap();
            assert_eq!(queue.0, if denied { 400 } else { 200 });
        }
        {
            let seen = evaluator.seen.lock().unwrap();
            assert_eq!(
                seen.iter()
                    .filter(|r| r.action == "sqs:CreateQueue")
                    .count(),
                2
            );
            assert!(seen
                .iter()
                .filter(|r| r.action == "sqs:CreateQueue")
                .all(|r| r
                    .resource
                    .starts_with("arn:aws:sqs:us-east-1:000000000000:")));
        }
        let missing = handler
            .provisioner("us-east-1", "000000000000")
            .with_caller_access_key(Some("UNKNOWN".into()));
        assert!(missing
            .provision(
                "Missing",
                "stack",
                "AWS::SQS::Queue",
                &serde_json::json!({"QueueName":"unknown-caller"})
            )
            .await
            .is_err());
        // Even Core-attested scope cannot substitute a different principal for the operator.
        let mut headers = http::HeaderMap::new();
        headers.insert("x-amz-target", "AmazonSQS.CreateQueue".parse().unwrap());
        headers.insert(
            "content-type",
            "application/x-amz-json-1.0".parse().unwrap(),
        );
        headers.insert(
            http::header::AUTHORIZATION,
            "AWS4-HMAC-SHA256 Credential=OPERATOR/20261006/us-east-1/sqs/aws4_request"
                .parse()
                .unwrap(),
        );
        headers.insert(
            locallycloud_core::integration::identity::PRINCIPAL_HEADER,
            "arn:aws:iam::000000000000:user/other".parse().unwrap(),
        );
        let response = dispatcher
            .dispatch_scoped(
                &Method::POST,
                &"/".parse().unwrap(),
                &headers,
                Bytes::from(r#"{"QueueName":"mismatched-principal"}"#),
                "mismatch",
                "000000000000",
                "us-east-1",
            )
            .await;
        assert_eq!(response.status(), 403);
    }

    struct TestS3 {
        failed_put: Option<&'static str>,
        /// A PUT to this path answers 409 (bucket name already taken).
        existing: Option<&'static str>,
        fail_delete: bool,
        requests: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl NativeHandler for TestS3 {
        async fn handle(&self, request: ServiceRequest) -> Response {
            let path = request.uri.path().to_string();
            self.requests
                .lock()
                .expect("test S3 request lock")
                .push(format!("{} {path}", request.method));
            let taken = request.method == Method::PUT && self.existing == Some(path.as_str());
            let should_fail = (request.method == Method::PUT
                && self.failed_put == Some(path.as_str()))
                || (request.method == Method::DELETE && self.fail_delete);
            let status = if taken {
                409
            } else if should_fail {
                500
            } else {
                200
            };
            Response::builder()
                .status(status)
                .body(Body::empty())
                .expect("test S3 response")
        }
    }

    fn handler_with_s3(s3: Arc<TestS3>) -> (Arc<ServiceRegistry>, CfnHandler) {
        let registry = Arc::new(ServiceRegistry::new());
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            s3,
        );
        let handler = CfnHandler::new(Arc::downgrade(&registry));
        (registry, handler)
    }

    fn failing_create_template() -> Template {
        Template::parse(
            &serde_json::json!({
                "Resources": {
                    "First": {
                        "Type": "AWS::S3::Bucket",
                        "Properties": { "BucketName": "first" }
                    },
                    "Second": {
                        "Type": "AWS::S3::Bucket",
                        "DependsOn": "First",
                        "Properties": { "BucketName": "second" }
                    }
                }
            })
            .to_string(),
        )
        .expect("valid test template")
    }

    #[tokio::test]
    async fn describe_stack_masks_noecho_effective_parameters_but_preserves_outputs() {
        let (_registry, handler) = handler_with_s3(Arc::new(TestS3 {
            failed_put: None,
            existing: None,
            fail_delete: false,
            requests: Mutex::new(Vec::new()),
        }));
        let raw = serde_json::json!({
            "Parameters": {
                "Secret":{"Type":"String","NoEcho":true,"Default":"default-marker"},
                "LegacySecret":{"Type":"String","NoEcho":"true","Default":"legacy-marker"},
                "Visible":{"Type":"String","Default":"visible-default"},
                "Count":{"Type":"Number","Default":7}
            },
            "Resources":{"Bucket":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"noecho-gate"}}},
            "Outputs":{"DeliberateExposure":{"Value":{"Ref":"Secret"}},
                "DefaultExposure":{"Value":{"Ref":"LegacySecret"}},
                "NumberDefault":{"Value":{"Ref":"Count"}}}
        });
        let query = Query {
            documents: Default::default(),
            resolved_ssm: Default::default(),
            params: BTreeMap::from([
                ("StackName".into(), "noecho-stack".into()),
                ("TemplateBody".into(), raw.to_string()),
                ("Parameters.member.1.ParameterKey".into(), "Secret".into()),
                (
                    "Parameters.member.1.ParameterValue".into(),
                    "effective-marker".into(),
                ),
            ]),
        };
        handler
            .create_stack(&query, "us-east-1", "000000000000", None)
            .await
            .unwrap();
        let stack = handler
            .store
            .find("000000000000", "us-east-1", "noecho-stack")
            .unwrap();
        assert_eq!(stack.status, StackStatus::CreateComplete);
        assert_eq!(stack.parameters["Secret"], "effective-marker");
        let xml = handler
            .describe_stacks(&query, "us-east-1", "000000000000")
            .unwrap();
        let parameters = xml
            .split("<Parameters>")
            .nth(1)
            .unwrap()
            .split("</Parameters>")
            .next()
            .unwrap();
        assert!(parameters
            .contains("<ParameterKey>Secret</ParameterKey><ParameterValue>*****</ParameterValue>"));
        assert!(parameters.contains(
            "<ParameterKey>LegacySecret</ParameterKey><ParameterValue>*****</ParameterValue>"
        ));
        assert!(parameters.contains(
            "<ParameterKey>Visible</ParameterKey><ParameterValue>visible-default</ParameterValue>"
        ));
        assert!(!parameters.contains("effective-marker") && !parameters.contains("legacy-marker"));
        assert!(xml.contains("<OutputValue>effective-marker</OutputValue>"));
        assert!(xml.contains("<OutputValue>legacy-marker</OutputValue>"));
        assert!(xml.contains("<OutputValue>7</OutputValue>"));
        let mut update = query.clone();
        update.params.remove("Parameters.member.1.ParameterValue");
        update
            .params
            .insert("Parameters.member.1.UsePreviousValue".into(), "true".into());
        let mut updated_template = raw.clone();
        updated_template["Parameters"]["Secret"]["Default"] = serde_json::json!("changed-default");
        updated_template["Parameters"]["Count"]["Default"] = serde_json::json!(8);
        update
            .params
            .insert("TemplateBody".into(), updated_template.to_string());
        handler
            .update_stack(&update, "us-east-1", "000000000000")
            .await
            .unwrap();
        let updated = handler
            .store
            .find("000000000000", "us-east-1", "noecho-stack")
            .unwrap();
        assert_eq!(updated.status, StackStatus::UpdateComplete);
        assert_eq!(updated.parameters["Secret"], "effective-marker");
        assert_eq!(updated.parameters["Count"], "8");
        let updated_xml = handler
            .describe_stacks(&query, "us-east-1", "000000000000")
            .unwrap();
        assert!(updated_xml.contains("<OutputValue>effective-marker</OutputValue>"));
        assert!(updated_xml.contains("<OutputValue>8</OutputValue>"));
        // Invalid previous-value requests fail before provisioning or changing state.
        update.params.insert(
            "Parameters.member.1.ParameterValue".into(),
            "conflict".into(),
        );
        assert!(handler
            .update_stack(&update, "us-east-1", "000000000000")
            .await
            .is_err());
        assert_eq!(
            handler
                .store
                .find("000000000000", "us-east-1", "noecho-stack")
                .unwrap()
                .parameters,
            updated.parameters
        );
        let summary = render_template_summary(&Template::parse(&raw.to_string()).unwrap(), true);
        assert!(
            summary.contains("<DefaultValue>default-marker</DefaultValue><NoEcho>true</NoEcho>")
        );
        // The documented AWS string Boolean form is metadata too, not a masking bypass.
        assert!(summary.contains("<DefaultValue>legacy-marker</DefaultValue><NoEcho>true</NoEcho>"));
    }

    #[test]
    fn parse_path_style_and_virtual_hosted_urls() {
        assert_eq!(
            parse_s3_url("http://localhost:4599/my-bucket/templates/a.json"),
            Some(("my-bucket".to_string(), "templates/a.json".to_string()))
        );
        assert_eq!(
            parse_s3_url("https://my-bucket.s3.us-east-1.amazonaws.com/templates/a.json"),
            Some(("my-bucket".to_string(), "templates/a.json".to_string()))
        );
    }

    #[test]
    fn failure_options_validate_without_inheriting_previous_stack_flags() {
        let q = |pairs: &[(&str, &str)]| Query {
            documents: Default::default(),
            resolved_ssm: Default::default(),
            params: pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        assert!(failure_action(&q(&[]), true).unwrap() == FailureAction::Rollback);
        assert!(
            failure_action(&q(&[("DisableRollback", "true")]), false).unwrap()
                == FailureAction::DoNothing
        );
        for pairs in [
            vec![("DisableRollback", "false"), ("OnFailure", "ROLLBACK")],
            vec![("DisableRollback", "invalid")],
            vec![("OnFailure", "invalid")],
        ] {
            assert!(failure_action(&q(&pairs), true).is_err());
        }
        assert!(!StackStatus::RollbackComplete.can_update());
        assert!(!StackStatus::UpdateRollbackFailed.can_update());
        assert!(StackStatus::UpdateRollbackComplete.can_update());
    }

    #[tokio::test]
    async fn create_failure_options_execute_real_cleanup_and_report_final_stack_state() {
        for (option, fail_delete, expected) in [
            (None, false, StackStatus::RollbackComplete),
            (None, true, StackStatus::RollbackFailed),
            (
                Some(("DisableRollback", "true")),
                false,
                StackStatus::CreateFailed,
            ),
            (
                Some(("OnFailure", "DO_NOTHING")),
                false,
                StackStatus::CreateFailed,
            ),
            (
                Some(("OnFailure", "DELETE")),
                false,
                StackStatus::DeleteComplete,
            ),
        ] {
            let s3 = Arc::new(TestS3 {
                failed_put: Some("/second"),
                existing: None,
                fail_delete,
                requests: Mutex::new(Vec::new()),
            });
            let (_registry, handler) = handler_with_s3(s3.clone());
            let mut query = Query { documents: Default::default(), resolved_ssm: Default::default(), params: [
                ("StackName".into(), "stack".into()),
                ("TemplateBody".into(), r#"{"Resources":{"First":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"first"}},"Second":{"Type":"AWS::S3::Bucket","DependsOn":"First","Properties":{"BucketName":"second"}}}}"#.into()),
            ].into() };
            if let Some((key, value)) = option {
                query.params.insert(key.into(), value.into());
            }
            let response = handler
                .create_stack(&query, "us-east-1", "000000000000", None)
                .await
                .unwrap();
            let id = response
                .strip_prefix("<StackId>")
                .unwrap()
                .strip_suffix("</StackId>")
                .unwrap();
            let stack = handler.store.find("000000000000", "us-east-1", id).unwrap();
            assert_eq!(stack.status, expected);
            assert_eq!(stack.events.last().unwrap().status, expected.as_str());
            let preserved = expected == StackStatus::CreateFailed;
            assert_eq!(stack.disable_rollback, preserved);
            assert_eq!(
                stack.resources.iter().any(|r| r.logical_id == "First"),
                preserved || fail_delete || expected == StackStatus::DeleteComplete
            );
            assert_eq!(
                s3.requests
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|request| request == "DELETE /first"),
                !preserved
            );
            assert_eq!(
                stack
                    .events
                    .iter()
                    .any(|event| event.resource_type == STACK_TYPE
                        && event.status == "ROLLBACK_IN_PROGRESS"),
                option.is_none()
            );
            assert!(render_stack(&stack)
                .contains(&format!("<DisableRollback>{preserved}</DisableRollback>")));
        }
    }

    #[tokio::test]
    async fn update_failure_restores_prior_metadata_unless_rollback_is_disabled_for_this_request() {
        for disabled in [false, true] {
            let s3 = Arc::new(TestS3 {
                failed_put: Some("/second"),
                existing: None,
                fail_delete: false,
                requests: Mutex::new(Vec::new()),
            });
            let (_registry, handler) = handler_with_s3(s3);
            let initial = serde_json::json!({"Parameters":{"Marker":{"Type":"String","Default":"old"}},"Resources":{"First":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"first"}}},"Outputs":{"Marker":{"Value":{"Ref":"Marker"}}}});
            let mut query = Query {
                documents: Default::default(),
                resolved_ssm: Default::default(),
                params: [
                    ("StackName".into(), "stack".into()),
                    ("TemplateBody".into(), initial.to_string()),
                    ("DisableRollback".into(), "true".into()),
                ]
                .into(),
            };
            handler
                .create_stack(&query, "us-east-1", "000000000000", None)
                .await
                .unwrap();
            let mut desired = initial.clone();
            desired["Resources"]["Second"] = serde_json::json!({"Type":"AWS::S3::Bucket","DependsOn":"First","Properties":{"BucketName":"second"}});
            query
                .params
                .insert("TemplateBody".into(), desired.to_string());
            query.params.remove("DisableRollback");
            if disabled {
                query.params.insert("DisableRollback".into(), "true".into());
            }
            query
                .params
                .insert("Parameters.member.1.ParameterKey".into(), "Marker".into());
            query
                .params
                .insert("Parameters.member.1.ParameterValue".into(), "new".into());
            handler
                .update_stack(&query, "us-east-1", "000000000000")
                .await
                .unwrap();
            let stack = handler
                .store
                .get("000000000000", "us-east-1", "stack")
                .unwrap();
            assert_eq!(
                stack.status,
                if disabled {
                    StackStatus::UpdateFailed
                } else {
                    StackStatus::UpdateRollbackComplete
                }
            );
            assert_eq!(stack.disable_rollback, disabled);
            assert_eq!(
                stack.template_body,
                if disabled {
                    desired.to_string()
                } else {
                    initial.to_string()
                }
            );
            assert_eq!(
                stack.parameters["Marker"],
                if disabled { "new" } else { "old" }
            );
            assert_eq!(stack.outputs[0].value, if disabled { "new" } else { "old" });
            assert_eq!(
                stack
                    .events
                    .iter()
                    .any(|event| event.status == "UPDATE_ROLLBACK_IN_PROGRESS"),
                !disabled
            );
            assert!(stack.resource("First").is_some());
        }
    }

    #[tokio::test]
    async fn failed_create_removes_resources_cleaned_up_successfully() {
        let s3 = Arc::new(TestS3 {
            failed_put: Some("/second"),
            existing: None,
            fail_delete: false,
            requests: Mutex::new(Vec::new()),
        });
        let (_registry, handler) = handler_with_s3(s3.clone());
        let template = failing_create_template();
        let conditions = template
            .evaluate_conditions("us-east-1", "000000000000", &BTreeMap::new())
            .unwrap();
        let active = template.active_resources(&conditions).unwrap();
        let output_exprs = template.active_outputs(&conditions, &active).unwrap();
        let (status, resources, _, events) = handler
            .provision(
                "stack",
                "stack-id",
                &template,
                &BTreeMap::new(),
                "us-east-1",
                "000000000000",
                true,
                true,
                &[],
                None,
                &conditions,
                &active,
                &output_exprs,
                None,
            )
            .await
            .unwrap();

        assert_eq!(status, StackStatus::RollbackComplete);
        assert!(resources.is_empty());
        assert!(events
            .iter()
            .any(|event| { event.logical_id == "First" && event.status == "DELETE_COMPLETE" }));
        assert_eq!(
            *s3.requests.lock().expect("test S3 request lock"),
            ["PUT /first", "PUT /second", "DELETE /first"]
        );
    }

    #[tokio::test]
    async fn failed_create_retains_cleanup_failure_diagnostic() {
        let s3 = Arc::new(TestS3 {
            failed_put: Some("/second"),
            existing: None,
            fail_delete: true,
            requests: Mutex::new(Vec::new()),
        });
        let (_registry, handler) = handler_with_s3(s3);
        let template = failing_create_template();
        let conditions = template
            .evaluate_conditions("us-east-1", "000000000000", &BTreeMap::new())
            .unwrap();
        let active = template.active_resources(&conditions).unwrap();
        let output_exprs = template.active_outputs(&conditions, &active).unwrap();
        let (status, resources, _, events) = handler
            .provision(
                "stack",
                "stack-id",
                &template,
                &BTreeMap::new(),
                "us-east-1",
                "000000000000",
                true,
                true,
                &[],
                None,
                &conditions,
                &active,
                &output_exprs,
                None,
            )
            .await
            .unwrap();

        assert_eq!(status, StackStatus::RollbackFailed);
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].status, "DELETE_FAILED");
        assert!(events.iter().any(|event| {
            event.logical_id == "stack"
                && event
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("rollback failed: First"))
        }));
    }

    #[tokio::test]
    async fn failed_delete_retains_stack_resource_and_events() {
        let s3 = Arc::new(TestS3 {
            failed_put: None,
            existing: None,
            fail_delete: true,
            requests: Mutex::new(Vec::new()),
        });
        let (registry, handler) = handler_with_s3(s3);
        let template_body = serde_json::json!({
            "Resources": {
                "Bucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": { "BucketName": "bucket" }
                }
            }
        })
        .to_string();
        handler
            .store
            .put(
                "000000000000",
                "us-east-1",
                Stack {
                    revision: 0,
                    last_stable: None,
                    termination_protection: false,
                    stack_policy: None,
                    links: Default::default(),
                    request_tokens: Default::default(),
                    current_token: None,
                    rollback_token: None,
                    role_arn: None,
                    stack_id: "stack-id".into(),
                    stack_name: "stack".into(),
                    status: StackStatus::CreateComplete,
                    template_body,
                    parameters: BTreeMap::new(),
                    ssm_keys: Default::default(),
                    resources: vec![StackResource {
                        rollback: None,
                        logical_id: "Bucket".into(),
                        physical_id: "bucket".into(),
                        resource_type: "AWS::S3::Bucket".into(),
                        status: "CREATE_COMPLETE".into(),
                        attributes: BTreeMap::new(),
                        pending_cleanup: Vec::new(),
                        lifecycle: None,
                    }],
                    outputs: Vec::new(),
                    events: Vec::new(),
                    tags: Vec::new(),
                    creation_time: now_iso(),
                    last_updated_time: None,
                    disable_rollback: false,
                },
            )
            .unwrap();

        handler
            .delete_stack(
                &Query::parse(b"StackName=stack"),
                "us-east-1",
                "000000000000",
            )
            .await
            .expect("DeleteStack response");

        let stack = handler
            .store
            .get("000000000000", "us-east-1", "stack")
            .expect("failed stack remains stored");
        assert_eq!(stack.status, StackStatus::DeleteFailed);
        assert_eq!(stack.resources[0].status, "DELETE_FAILED");
        assert!(stack
            .events
            .iter()
            .any(|event| { event.logical_id == "Bucket" && event.status == "DELETE_FAILED" }));
        assert!(stack
            .events
            .iter()
            .any(|event| { event.logical_id == "stack" && event.status == "DELETE_FAILED" }));
        let query = Query::parse(b"StackName=stack");
        assert!(handler
            .describe_stacks(&query, "us-east-1", "000000000000")
            .unwrap()
            .contains("<StackStatusReason>"));
        assert!(handler
            .describe_stack_resources(&query, "us-east-1", "000000000000")
            .unwrap()
            .contains("<ResourceStatusReason>"));
        let healthy = Arc::new(TestS3 {
            failed_put: None,
            existing: None,
            fail_delete: false,
            requests: Mutex::new(Vec::new()),
        });
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            healthy.clone(),
        );
        handler
            .delete_stack(&query, "us-east-1", "000000000000")
            .await
            .unwrap();
        let archived = handler
            .store
            .find("000000000000", "us-east-1", "stack-id")
            .unwrap();
        assert_eq!(archived.status, StackStatus::DeleteComplete);
        assert_eq!(archived.resources[0].status, "DELETE_COMPLETE");
        assert_eq!(*healthy.requests.lock().unwrap(), ["DELETE /bucket"]);
    }

    fn policy_template(bucket_name: &str, retain_on_replace: bool) -> Template {
        let mut bucket = serde_json::json!({
            "Type": "AWS::S3::Bucket",
            "Properties": { "BucketName": bucket_name }
        });
        if retain_on_replace {
            bucket["UpdateReplacePolicy"] = serde_json::json!("Retain");
        }
        Template::parse(&serde_json::json!({ "Resources": { "Bucket": bucket } }).to_string())
            .expect("valid policy template")
    }

    async fn run_provision(
        handler: &CfnHandler,
        template: &Template,
        creating: bool,
        existing: &[StackResource],
        previous: Option<&Template>,
    ) -> (
        StackStatus,
        Vec<StackResource>,
        Vec<Output>,
        Vec<StackEvent>,
    ) {
        let conditions = template
            .evaluate_conditions("us-east-1", "000000000000", &BTreeMap::new())
            .expect("conditions");
        let active = template
            .active_resources(&conditions)
            .expect("active resources");
        let output_exprs = template
            .active_outputs(&conditions, &active)
            .expect("outputs");
        let previous_parameters = BTreeMap::new();
        handler
            .provision(
                "stack",
                "stack-id",
                template,
                &BTreeMap::new(),
                "us-east-1",
                "000000000000",
                creating,
                true,
                existing,
                previous.map(|t| (t, &previous_parameters)),
                &conditions,
                &active,
                &output_exprs,
                None,
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn ecs_cluster_capacity_stack_rollback_restores_both_declaration_styles() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_ecs::register(&registry);
        let handler = CfnHandler::new(Arc::downgrade(&registry));
        let mut topology = serde_json::json!({"Resources": {
            "Embedded": {"Type":"AWS::ECS::Cluster","Properties":{
                "ClusterName":"embedded","CapacityProviders":["FARGATE"],
                "DefaultCapacityProviderStrategy":[{"CapacityProvider":"FARGATE","Weight":1}]
            }},
            "External": {"Type":"AWS::ECS::Cluster","Properties":{"ClusterName":"external"}},
            "Association": {"Type":"AWS::ECS::ClusterCapacityProviderAssociations","Properties":{
                "Cluster":{"Ref":"External"},"CapacityProviders":["FARGATE"],
                "DefaultCapacityProviderStrategy":[{"CapacityProvider":"FARGATE","Weight":1}]
            }}
        }});
        let initial = Template::parse(&topology.to_string()).unwrap();
        let (status, original, _, _) = run_provision(&handler, &initial, true, &[], None).await;
        assert_eq!(status, StackStatus::CreateComplete);
        topology["Resources"]["Embedded"]["Properties"]["DefaultCapacityProviderStrategy"][0]
            ["Weight"] = 2.into();
        topology["Resources"]["Association"]["Properties"]["DefaultCapacityProviderStrategy"][0]
            ["Weight"] = 3.into();
        topology["Resources"]["Association"]["Properties"]["Cluster"] =
            serde_json::json!({"Fn::GetAtt":["External","Arn"]});
        topology["Resources"]["ZFail"] = serde_json::json!({
            "Type":"AWS::ECS::Cluster","DependsOn":["Association","Embedded"],
            "Properties":{"ClusterName":"external"}
        });
        let update = Template::parse(&topology.to_string()).unwrap();
        let (status, restored, _, events) =
            run_provision(&handler, &update, false, &original, Some(&initial)).await;
        assert_eq!(status, StackStatus::UpdateRollbackComplete);
        assert_eq!(restored.len(), original.len());
        for id in ["Association", "Embedded"] {
            assert!(events
                .iter()
                .any(|event| event.logical_id == id && event.status == "UPDATE_COMPLETE"));
            assert!(events
                .iter()
                .any(|event| event.logical_id == id && event.status == "UPDATE_ROLLBACK_COMPLETE"));
        }

        topology["Resources"]
            .as_object_mut()
            .unwrap()
            .remove("ZFail");
        let update = Template::parse(&topology.to_string()).unwrap();
        let (status, updated, _, _) =
            run_provision(&handler, &update, false, &restored, Some(&initial)).await;
        assert_eq!(status, StackStatus::UpdateComplete);
        for (before, after) in original.iter().zip(&updated) {
            assert_eq!(before.physical_id, after.physical_id);
        }
    }

    #[tokio::test]
    async fn retained_type_change_restores_old_ownership_after_replacement_cleanup() {
        for policy in ["Retain", "RetainExceptOnCreate"] {
            let registry = Arc::new(ServiceRegistry::new());
            locallycloud_s3::register(&registry);
            locallycloud_sqs::register(&registry);
            let handler = CfnHandler::new(Arc::downgrade(&registry));
            handler
                .provisioner("us-east-1", "111111111111")
                .provision(
                    "Taken",
                    "other",
                    "AWS::S3::Bucket",
                    &serde_json::json!({"BucketName":"taken"}),
                )
                .await
                .unwrap();
            let initial = Template::parse(&serde_json::json!({"Resources":{"Shared":{
                "Type":"AWS::S3::Bucket", "DeletionPolicy":policy, "Properties":{"BucketName":"retained-original"}
            }}}).to_string()).unwrap();
            let (_, original, _, _) = run_provision(&handler, &initial, true, &[], None).await;
            let desired = Template::parse(&serde_json::json!({"Resources":{
                "Shared":{"Type":"AWS::SQS::Queue","Properties":{"QueueName":"replacement"}},
                "ZFail":{"Type":"AWS::S3::Bucket","DependsOn":"Shared","Properties":{"BucketName":"taken"}}
            }}).to_string()).unwrap();
            let (status, restored, _, events) =
                run_provision(&handler, &desired, false, &original, Some(&initial)).await;
            assert_eq!(status, StackStatus::UpdateRollbackComplete);
            assert_eq!(restored.len(), 1);
            assert_eq!(restored[0].resource_type, "AWS::S3::Bucket");
            assert_eq!(restored[0].physical_id, original[0].physical_id);
            assert_eq!(restored[0].lifecycle, original[0].lifecycle);
            assert!(events.iter().any(|event| event.logical_id == "Shared"
                && event.resource_type == "AWS::SQS::Queue"
                && event.status == "CREATE_COMPLETE"));
            assert!(events.iter().any(|event| event.logical_id == "Shared"
                && event.resource_type == "AWS::SQS::Queue"
                && event.status == "DELETE_COMPLETE"));
            let p = handler.provisioner("us-east-1", "000000000000");
            let mut headers = http::HeaderMap::new();
            headers.insert("host", "localhost:4566".parse().unwrap());
            assert_eq!(
                p.call(
                    "s3",
                    Method::HEAD,
                    "/retained-original",
                    headers.clone(),
                    Bytes::new()
                )
                .await
                .unwrap()
                .0,
                200
            );
            headers.insert("x-amz-target", "AmazonSQS.GetQueueUrl".parse().unwrap());
            headers.insert(
                "content-type",
                "application/x-amz-json-1.0".parse().unwrap(),
            );
            let (status, body) = p
                .call(
                    "sqs",
                    Method::POST,
                    "/",
                    headers,
                    Bytes::from_static(br#"{"QueueName":"replacement"}"#),
                )
                .await
                .unwrap();
            assert_eq!(status, 400);
            let error: Value = serde_json::from_slice(&body).unwrap();
            assert!(
                error["__type"]
                    .as_str()
                    .is_some_and(|code| code.ends_with("QueueDoesNotExist")
                        || code.ends_with("NonExistentQueue")),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn failed_update_restores_policy_only_lifecycle_changes() {
        let s3 = Arc::new(TestS3 {
            failed_put: Some("/second"),
            existing: None,
            fail_delete: false,
            requests: Mutex::new(Vec::new()),
        });
        let (_registry, handler) = handler_with_s3(s3);
        let initial = Template::parse(r#"{"Resources":{"First":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"first"}}}}"#).unwrap();
        let (_, existing, _, _) = run_provision(&handler, &initial, true, &[], None).await;
        let changed = Template::parse(r#"{"Resources":{
            "First":{"Type":"AWS::S3::Bucket","DeletionPolicy":"Retain","Properties":{"BucketName":"first"}},
            "Second":{"Type":"AWS::S3::Bucket","DependsOn":"First","Properties":{"BucketName":"second"}}
        }}"#).unwrap();
        let (status, resources, _, _) =
            run_provision(&handler, &changed, false, &existing, Some(&initial)).await;
        assert_eq!(status, StackStatus::UpdateRollbackComplete);
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].lifecycle, existing[0].lifecycle);
        assert!(!resources[0].lifecycle.as_ref().unwrap().retain_on_delete);
    }

    #[tokio::test]
    async fn unresolved_outputs_roll_back_created_resources_before_retiring_dependencies() {
        let s3 = Arc::new(TestS3 {
            failed_put: None,
            existing: None,
            fail_delete: false,
            requests: Mutex::new(Vec::new()),
        });
        let (_registry, handler) = handler_with_s3(s3.clone());
        let initial = Template::parse(
            &serde_json::json!({"Resources":{
                "Bucket":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"old"}},
                "Retired":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"retired"}}
            }})
            .to_string(),
        )
        .unwrap();
        let (_, existing, _, _) = run_provision(&handler, &initial, true, &[], None).await;
        s3.requests.lock().unwrap().clear();
        let next = Template::parse(
            &serde_json::json!({"Resources":{
            "Bucket":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"old"}},
            "Added":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"new"}}
        },"Outputs":{"Unavailable":{"Value":{"Fn::Sub":"${Bucket.Missing}"}}}})
            .to_string(),
        )
        .unwrap();
        let (status, resources, outputs, events) =
            run_provision(&handler, &next, false, &existing, Some(&initial)).await;
        assert_eq!(status, StackStatus::UpdateRollbackComplete);
        assert!(outputs.is_empty());
        assert_eq!(
            resources
                .iter()
                .map(|resource| resource.logical_id.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["Bucket", "Retired"])
        );
        assert_eq!(*s3.requests.lock().unwrap(), ["PUT /new", "DELETE /new"]);
        assert!(events.iter().any(|event| event
            .reason
            .as_ref()
            .is_some_and(|reason| reason.contains("Bucket.Missing"))));
        s3.requests.lock().unwrap().clear();
        let (status, resources, outputs, _) = run_provision(&handler, &next, true, &[], None).await;
        assert_eq!(status, StackStatus::RollbackComplete);
        assert!(resources.is_empty() && outputs.is_empty());
        assert_eq!(
            *s3.requests.lock().unwrap(),
            ["PUT /new", "PUT /old", "DELETE /old", "DELETE /new"]
        );
    }

    #[tokio::test]
    async fn update_replacement_applies_update_replace_policy() {
        let s3 = Arc::new(TestS3 {
            failed_put: None,
            existing: None,
            fail_delete: false,
            requests: Mutex::new(Vec::new()),
        });
        let (_registry, handler) = handler_with_s3(s3.clone());
        let initial = policy_template("old", true);
        let (status, resources, _, _) = run_provision(&handler, &initial, true, &[], None).await;
        assert_eq!(status, StackStatus::CreateComplete);

        let renamed = policy_template("new", true);
        let (status, resources, _, _) =
            run_provision(&handler, &renamed, false, &resources, Some(&initial)).await;
        assert_eq!(status, StackStatus::UpdateComplete);
        assert_eq!(resources[0].physical_id, "new");
        // `UpdateReplacePolicy: Retain` keeps the old physical bucket.
        assert_eq!(
            *s3.requests.lock().expect("test S3 request lock"),
            ["PUT /old", "PUT /new"]
        );

        let renamed_again = policy_template("third", false);
        let (status, resources, _, _) =
            run_provision(&handler, &renamed_again, false, &resources, Some(&renamed)).await;
        assert_eq!(status, StackStatus::UpdateComplete);
        assert_eq!(resources[0].physical_id, "third");
        // Without the policy the replaced bucket is deleted.
        assert_eq!(
            s3.requests
                .lock()
                .expect("test S3 request lock")
                .last()
                .map(String::as_str),
            Some("DELETE /new")
        );
    }

    #[tokio::test]
    async fn update_rollback_deletes_newly_created_retain_except_on_create() {
        let s3 = Arc::new(TestS3 {
            failed_put: Some("/c"),
            existing: None,
            fail_delete: false,
            requests: Mutex::new(Vec::new()),
        });
        let (_registry, handler) = handler_with_s3(s3.clone());
        let initial = Template::parse(
            &serde_json::json!({
                "Resources": {
                    "A": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "a"}},
                    "E": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "e"}}
                }
            })
            .to_string(),
        )
        .expect("valid template");
        let (_, resources, _, _) = run_provision(&handler, &initial, true, &[], None).await;

        let update = Template::parse(
            &serde_json::json!({
                "Resources": {
                    "A": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "a", "VersioningConfiguration": {"Status": "Enabled"}}},
                    "E": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "e"}},
                    "Mid": {"Type": "AWS::S3::Bucket", "DeletionPolicy": "RetainExceptOnCreate", "Properties": {"BucketName": "b"}},
                    "ZFail": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "c"}}
                }
            })
            .to_string(),
        )
        .expect("valid template");
        let (status, resources, _, events) =
            run_provision(&handler, &update, false, &resources, Some(&initial)).await;

        assert_eq!(status, StackStatus::UpdateRollbackComplete);
        // The rolled-back resource is out of stack scope again; A and E survive the rollback.
        assert_eq!(
            resources
                .iter()
                .map(|resource| resource.logical_id.as_str())
                .collect::<Vec<_>>(),
            ["A", "E"]
        );
        let requests = s3.requests.lock().expect("test S3 request lock").clone();
        // Rollback tears down the update's own creation even under RetainExceptOnCreate.
        assert!(requests.contains(&"DELETE /b".to_string()), "{requests:?}");
        assert!(!requests.contains(&"DELETE /a".to_string()), "{requests:?}");
        assert!(events.iter().any(|event| {
            event.logical_id == "stack" && event.status == "UPDATE_ROLLBACK_COMPLETE"
        }));
    }

    #[tokio::test]
    async fn create_stack_fails_when_bucket_name_is_taken() {
        let s3 = Arc::new(TestS3 {
            failed_put: None,
            existing: Some("/taken"),
            fail_delete: false,
            requests: Mutex::new(Vec::new()),
        });
        let (_registry, handler) = handler_with_s3(s3.clone());
        let template = Template::parse(
            &serde_json::json!({
                "Resources": {
                    "B": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "taken"}}
                }
            })
            .to_string(),
        )
        .expect("valid template");
        let (status, resources, _, events) =
            run_provision(&handler, &template, true, &[], None).await;

        assert_eq!(status, StackStatus::RollbackComplete);
        assert!(resources.is_empty());
        assert!(events.iter().any(|event| {
            event.logical_id == "B"
                && event.status == "CREATE_FAILED"
                && event
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("409"))
        }));
    }

    struct DrainingLambdaLogs {
        fail_lambda: std::sync::atomic::AtomicBool,
        groups: Mutex<BTreeSet<String>>,
        calls: Mutex<Vec<String>>,
    }
    #[async_trait]
    impl NativeHandler for DrainingLambdaLogs {
        async fn handle(&self, request: ServiceRequest) -> Response {
            if request.uri.path().starts_with("/2015-03-31/functions/") {
                self.calls.lock().unwrap().push("delete-lambda".into());
                if self.fail_lambda.load(std::sync::atomic::Ordering::SeqCst) {
                    return Response::builder().status(500).body(Body::empty()).unwrap();
                }
                // Model the final log publication of a draining in-flight invocation.
                self.groups
                    .lock()
                    .unwrap()
                    .insert("/aws/lambda/function".into());
            } else {
                assert_eq!(
                    request.headers["x-amz-target"],
                    "Logs_20140328.DeleteLogGroup"
                );
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                self.calls.lock().unwrap().push("delete-log-group".into());
                self.groups
                    .lock()
                    .unwrap()
                    .remove(body["logGroupName"].as_str().unwrap());
            }
            Response::builder()
                .status(200)
                .body(Body::from("{}"))
                .unwrap()
        }
    }
    #[tokio::test]
    async fn managed_log_cleanup_follows_producer_drain_and_retries_failed_producer() {
        let probe = Arc::new(DrainingLambdaLogs {
            fail_lambda: std::sync::atomic::AtomicBool::new(true),
            groups: Mutex::new(BTreeSet::from([
                "/aws/lambda/function".into(),
                "kept".into(),
            ])),
            calls: Mutex::new(Vec::new()),
        });
        let registry = Arc::new(ServiceRegistry::new());
        registry.register_native(
            ServiceName::new("lambda"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            probe.clone(),
        );
        registry.register_native(
            ServiceName::new("logs"),
            ServiceMetadata::new(AwsProtocol::Json11, None),
            probe.clone(),
        );
        let handler = CfnHandler::new(Arc::downgrade(&registry));
        let body = serde_json::json!({"Resources": {
            "Function":{"Type":"AWS::Lambda::Function","Properties":{"FunctionName":"function"}},
            "Logs":{"Type":"AWS::Logs::LogGroup","Properties":{"LogGroupName":{"Fn::Sub":"/aws/lambda/${Function}"}}},
            "Kept":{"Type":"AWS::Logs::LogGroup","DeletionPolicy":"Retain","Properties":{"LogGroupName":"kept"}}
        }}).to_string();
        let resources = [
            ("Function", "function", "AWS::Lambda::Function"),
            ("Logs", "/aws/lambda/function", "AWS::Logs::LogGroup"),
            ("Kept", "kept", "AWS::Logs::LogGroup"),
        ]
        .into_iter()
        .map(|(logical_id, physical_id, resource_type)| StackResource {
            rollback: None,
            logical_id: logical_id.into(),
            physical_id: physical_id.into(),
            resource_type: resource_type.into(),
            status: "CREATE_COMPLETE".into(),
            attributes: BTreeMap::new(),
            pending_cleanup: Vec::new(),
            lifecycle: None,
        })
        .collect();
        handler
            .store
            .put(
                "000000000000",
                "us-east-1",
                Stack {
                    revision: 0,
                    last_stable: None,
                    termination_protection: false,
                    stack_policy: None,
                    links: Default::default(),
                    request_tokens: Default::default(),
                    current_token: None,
                    rollback_token: None,
                    role_arn: None,
                    stack_id: "drain-stack-id".into(),
                    stack_name: "drain-stack".into(),
                    status: StackStatus::CreateComplete,
                    template_body: body,
                    parameters: BTreeMap::new(),
                    ssm_keys: Default::default(),
                    resources,
                    outputs: Vec::new(),
                    events: Vec::new(),
                    tags: Vec::new(),
                    creation_time: now_iso(),
                    last_updated_time: None,
                    disable_rollback: false,
                },
            )
            .unwrap();
        let query = Query::parse(b"StackName=drain-stack");
        handler
            .delete_stack(&query, "us-east-1", "000000000000")
            .await
            .unwrap();
        let failed = handler
            .store
            .find("000000000000", "us-east-1", "drain-stack")
            .unwrap();
        assert_eq!(failed.status, StackStatus::DeleteFailed);
        assert_eq!(failed.resource("Logs").unwrap().status, "DELETE_FAILED");
        assert_eq!(
            failed.resource("Logs").unwrap().physical_id,
            "/aws/lambda/function"
        );
        assert_eq!(failed.resource("Kept").unwrap().status, "DELETE_SKIPPED");
        assert_eq!(*probe.calls.lock().unwrap(), ["delete-lambda"]);
        assert!(probe
            .groups
            .lock()
            .unwrap()
            .contains("/aws/lambda/function"));
        probe
            .fail_lambda
            .store(false, std::sync::atomic::Ordering::SeqCst);
        handler
            .delete_stack(&query, "us-east-1", "000000000000")
            .await
            .unwrap();
        assert_eq!(
            *probe.calls.lock().unwrap(),
            ["delete-lambda", "delete-lambda", "delete-log-group"]
        );
        assert_eq!(
            *probe.groups.lock().unwrap(),
            BTreeSet::from(["kept".into()])
        );
        let deleted = handler
            .store
            .find("000000000000", "us-east-1", "drain-stack-id")
            .unwrap();
        assert_eq!(deleted.status, StackStatus::DeleteComplete);
        assert_eq!(deleted.resource("Logs").unwrap().status, "DELETE_COMPLETE");
        assert_eq!(deleted.resource("Kept").unwrap().status, "DELETE_SKIPPED");
    }

    #[tokio::test]
    async fn delete_stack_retains_retain_except_on_create_bucket() {
        let s3 = Arc::new(TestS3 {
            failed_put: None,
            existing: None,
            fail_delete: false,
            requests: Mutex::new(Vec::new()),
        });
        let (_registry, handler) = handler_with_s3(s3.clone());
        let template_body = serde_json::json!({
            "Resources": {
                "Kept": {"Type": "AWS::S3::Bucket", "DeletionPolicy": "RetainExceptOnCreate", "Properties": {"BucketName": "kept"}},
                "Eph": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "eph"}}
            }
        })
        .to_string();
        handler
            .store
            .put(
                "000000000000",
                "us-east-1",
                Stack {
                    revision: 0,
                    last_stable: None,
                    termination_protection: false,
                    stack_policy: None,
                    links: Default::default(),
                    request_tokens: Default::default(),
                    current_token: None,
                    rollback_token: None,
                    role_arn: None,
                    stack_id: "stack-id".into(),
                    stack_name: "stack".into(),
                    status: StackStatus::CreateComplete,
                    template_body,
                    parameters: BTreeMap::new(),
                    ssm_keys: Default::default(),
                    resources: vec![
                        StackResource {
                            rollback: None,
                            logical_id: "Kept".into(),
                            physical_id: "kept".into(),
                            resource_type: "AWS::S3::Bucket".into(),
                            status: "CREATE_COMPLETE".into(),
                            attributes: BTreeMap::new(),
                            pending_cleanup: Vec::new(),
                            lifecycle: None,
                        },
                        StackResource {
                            rollback: None,
                            logical_id: "Eph".into(),
                            physical_id: "eph".into(),
                            resource_type: "AWS::S3::Bucket".into(),
                            status: "CREATE_COMPLETE".into(),
                            attributes: BTreeMap::new(),
                            pending_cleanup: Vec::new(),
                            lifecycle: None,
                        },
                    ],
                    outputs: Vec::new(),
                    events: Vec::new(),
                    tags: Vec::new(),
                    creation_time: now_iso(),
                    last_updated_time: None,
                    disable_rollback: false,
                },
            )
            .unwrap();

        handler
            .delete_stack(
                &Query::parse(b"StackName=stack"),
                "us-east-1",
                "000000000000",
            )
            .await
            .expect("DeleteStack response");

        assert!(
            handler
                .store
                .get("000000000000", "us-east-1", "stack")
                .is_none(),
            "stack deletes fully while retained resources stay behind"
        );
        assert_eq!(
            *s3.requests.lock().expect("test S3 request lock"),
            ["DELETE /eph"]
        );
        let archived = handler
            .store
            .find("000000000000", "us-east-1", "stack-id")
            .unwrap();
        assert_eq!(archived.status, StackStatus::DeleteComplete);
        assert_eq!(archived.resource("Kept").unwrap().status, "DELETE_SKIPPED");
        assert_eq!(archived.resource("Eph").unwrap().status, "DELETE_COMPLETE");
        let query = Query::parse(b"StackName=stack-id");
        let resources = handler
            .describe_stack_resources(&query, "us-east-1", "000000000000")
            .unwrap();
        assert!(resources.contains("<PhysicalResourceId>kept</PhysicalResourceId>"));
        assert!(resources
            .contains("<ResourceStatusReason>retained by DeletionPolicy</ResourceStatusReason>"));
        assert!(handler
            .describe_stack_events(&query, "us-east-1", "000000000000")
            .unwrap()
            .contains("<PhysicalResourceId>eph</PhysicalResourceId>"));
        assert!(handler
            .describe_stacks(
                &Query::parse(b"StackName=stack"),
                "us-east-1",
                "000000000000"
            )
            .is_err());
        assert!(!handler
            .describe_stacks(&Query::parse(b""), "us-east-1", "000000000000")
            .unwrap()
            .contains("stack-id"));
        assert!(handler
            .list_stacks(
                &Query::parse(b"StackStatusFilter.member.1=DELETE_COMPLETE"),
                "us-east-1",
                "000000000000"
            )
            .unwrap()
            .contains("stack-id"));
        assert!(!handler
            .list_stacks(
                &Query::parse(b"StackStatusFilter.member.1=CREATE_COMPLETE"),
                "us-east-1",
                "000000000000"
            )
            .unwrap()
            .contains("stack-id"));
        // Repeated deletion by archived ID cannot delete retained physical resources.
        handler
            .delete_stack(&query, "us-east-1", "000000000000")
            .await
            .unwrap();
        assert_eq!(s3.requests.lock().unwrap().len(), 1);
    }
    #[tokio::test]
    async fn removed_resource_cleanup_failure_keeps_inventory_until_retry() {
        let failing = Arc::new(TestS3 {
            failed_put: None,
            existing: None,
            fail_delete: true,
            requests: Mutex::new(Vec::new()),
        });
        let (registry, handler) = handler_with_s3(failing);
        let initial = policy_template("old", false);
        let (_, original, _, _) = run_provision(&handler, &initial, true, &[], None).await;
        let empty = Template::parse(r#"{"Conditions":{"Never":{"Fn::Equals":["yes","no"]}},"Resources":{"Inactive":{"Type":"AWS::S3::Bucket","Condition":"Never"}}}"#).unwrap();
        let (status, mut pending, _, _) =
            run_provision(&handler, &empty, false, &original, Some(&initial)).await;
        assert_eq!(status, StackStatus::UpdateCompleteCleanupInProgress);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].physical_id, "old");
        assert_eq!(pending[0].status, "DELETE_FAILED");
        assert_eq!(pending[0].pending_cleanup[0].physical_id, "old");
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            Arc::new(TestS3 {
                failed_put: None,
                existing: None,
                fail_delete: false,
                requests: Mutex::new(Vec::new()),
            }),
        );
        assert!(!cleanup_network_replacements(
            &handler.provisioner("us-east-1", "000000000000"),
            &mut pending,
            &mut Vec::new(),
            None,
        )
        .await
        .unwrap());
        assert!(pending.is_empty());
    }

    #[tokio::test]
    async fn removed_security_group_survives_rollback_until_lambda_switches() {
        let registry = Arc::new(ServiceRegistry::new());
        let ec2 = locallycloud_ec2::register(&registry);
        locallycloud_lambda::register(&registry).attach_ec2(ec2.clone());
        let handler = CfnHandler::new(Arc::downgrade(&registry));
        let topology = serde_json::json!({"Resources": {
            "Vpc":{"Type":"AWS::EC2::VPC","Properties":{"CidrBlock":"10.55.0.0/16"}},
            "Subnet":{"Type":"AWS::EC2::Subnet","Properties":{"VpcId":{"Ref":"Vpc"},"CidrBlock":"10.55.1.0/24"}},
            "Preferred":{"Type":"AWS::EC2::SecurityGroup","Properties":{"VpcId":{"Ref":"Vpc"},"GroupDescription":"preferred"}},
            "Retired":{"Type":"AWS::EC2::SecurityGroup","Properties":{"VpcId":{"Ref":"Vpc"},"GroupDescription":"retired"}},
            "Function":{"Type":"AWS::Lambda::Function","Properties":{"FunctionName":"cfn-sg-switch","Runtime":"nodejs22.x","Handler":"index.handler","Role":"arn:aws:iam::000000000000:role/test","Code":{"ZipFile":"exports.handler=async()=>({})"},"VpcConfig":{"SubnetIds":[{"Ref":"Subnet"}],"SecurityGroupIds":[{"Ref":"Retired"}]}}}
        }});
        let initial = Template::parse(&topology.to_string()).unwrap();
        let (status, original, _, events) =
            run_provision(&handler, &initial, true, &[], None).await;
        assert_eq!(status, StackStatus::CreateComplete, "{events:?}");
        let retired = original
            .iter()
            .find(|resource| resource.logical_id == "Retired")
            .unwrap()
            .physical_id
            .clone();
        let mut changed = topology.clone();
        changed["Resources"]
            .as_object_mut()
            .unwrap()
            .remove("Retired");
        changed["Resources"]["Function"]["Properties"]["VpcConfig"]["SecurityGroupIds"] =
            serde_json::json!([{"Ref":"Preferred"}]);
        let mut failed = changed.clone();
        failed["Resources"]["Failure"] = serde_json::json!({"Type":"AWS::EC2::Subnet","DependsOn":"Function","Properties":{"VpcId":"vpc-missing","CidrBlock":"10.56.1.0/24"}});
        let failed = Template::parse(&failed.to_string()).unwrap();
        let (status, restored, _, events) =
            run_provision(&handler, &failed, false, &original, Some(&initial)).await;
        assert_eq!(status, StackStatus::UpdateRollbackComplete);
        assert!(restored
            .iter()
            .any(|resource| resource.physical_id == retired));
        assert!(!events
            .iter()
            .any(|event| event.status == "UPDATE_ROLLBACK_FAILED"));
        async fn groups(ec2: &locallycloud_ec2::Ec2Handler) -> String {
            let response = ec2
                .handle(ServiceRequest {
                    method: Method::POST,
                    uri: "/".parse().unwrap(),
                    headers: http::HeaderMap::new(),
                    body: Bytes::from_static(b"Action=DescribeSecurityGroups&Version=2016-11-15"),
                    region: "us-east-1".into(),
                    account_id: "000000000000".into(),
                    request_id: "gate".into(),
                })
                .await;
            assert!(response.status().is_success());
            String::from_utf8(
                axum::body::to_bytes(response.into_body(), 1024 * 1024)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap()
        }
        assert!(groups(&ec2).await.contains(&retired));
        let changed = Template::parse(&changed.to_string()).unwrap();
        let (status, updated, _, _) =
            run_provision(&handler, &changed, false, &restored, Some(&initial)).await;
        assert_eq!(status, StackStatus::UpdateComplete);
        assert!(!updated
            .iter()
            .any(|resource| resource.physical_id == retired));
        assert!(!groups(&ec2).await.contains(&retired));
        let empty = Template::parse(r#"{"Conditions":{"Never":{"Fn::Equals":["yes","no"]}},"Resources":{"Inactive":{"Type":"AWS::S3::Bucket","Condition":"Never"}}}"#).unwrap();
        let (status, remaining, _, _) =
            run_provision(&handler, &empty, false, &updated, Some(&changed)).await;
        assert_eq!(status, StackStatus::UpdateComplete);
        assert!(remaining.is_empty());
    }

    #[tokio::test]
    async fn sam_tracing_removal_updates_generated_role_and_function_in_place() {
        use base64::Engine;
        const XRAY: &str = "arn:aws:iam::aws:policy/AWSXrayWriteOnlyAccess";
        const BASIC: &str = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole";
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_s3::register(&registry);
        locallycloud_iam_sts::register(&registry);
        locallycloud_lambda::register(&registry);
        let handler = CfnHandler::new(Arc::downgrade(&registry));
        let (region, account) = ("us-east-1", "000000000000");
        let provisioner = handler.provisioner(region, account);
        let call = |service: &'static str, method: Method, path: String, body: Bytes| {
            let provisioner = &provisioner;
            async move {
                let mut headers = http::HeaderMap::new();
                headers.insert("host", "localhost:4566".parse().unwrap());
                headers.insert(
                    "content-type",
                    "application/x-www-form-urlencoded".parse().unwrap(),
                );
                let (status, body) = provisioner
                    .call(service, method, &path, headers, body)
                    .await
                    .unwrap();
                assert!((200..300).contains(&status), "{service} {path}: {status}");
                String::from_utf8(body.to_vec()).unwrap()
            }
        };
        let zip = base64::engine::general_purpose::STANDARD
            .decode("UEsDBBQAAAAAAMeaQ100F2L+HQAAAB0AAAAIAAAAaW5kZXguanNleHBvcnRzLmhhbmRsZXI9YXN5bmMoKT0+KHt9KVBLAQIUAxQAAAAAAMeaQ100F2L+HQAAAB0AAAAIAAAAAAAAAAAAAACAAQAAAABpbmRleC5qc1BLBQYAAAAAAQABADYAAABDAAAAAAA=")
            .unwrap();
        call("s3", Method::PUT, "/sam-artifacts".into(), Bytes::new()).await;
        call(
            "s3",
            Method::PUT,
            "/sam-artifacts/worker.zip".into(),
            Bytes::from(zip),
        )
        .await;

        let mut template = serde_json::json!({
            "Transform": "AWS::Serverless-2016-10-31",
            "Resources": {"Worker": {"Type": "AWS::Serverless::Function", "Properties": {
                "CodeUri": "s3://sam-artifacts/worker.zip", "Handler": "index.handler",
                "Runtime": "nodejs22.x", "Tracing": "Active"
            }}}
        });
        let mut query = Query {
            documents: Default::default(),
            resolved_ssm: Default::default(),
            params: [
                ("StackName".into(), "traced".into()),
                ("TemplateBody".into(), template.to_string()),
                ("Capabilities.member.1".into(), "CAPABILITY_IAM".into()),
                (
                    "Capabilities.member.2".into(),
                    "CAPABILITY_AUTO_EXPAND".into(),
                ),
            ]
            .into(),
        };
        handler
            .dispatch("CreateStack", &query, region, account)
            .await
            .unwrap();
        let stack = handler.store.get(account, region, "traced").unwrap();
        assert_eq!(
            stack.status,
            StackStatus::CreateComplete,
            "{:?}",
            stack.events
        );
        let physical = |stack: &Stack, logical: &str| {
            stack
                .resources
                .iter()
                .find(|resource| resource.logical_id == logical)
                .unwrap()
                .physical_id
                .clone()
        };
        let role = physical(&stack, "WorkerRole");
        let function = physical(&stack, "Worker");
        let attached = || {
            call(
                "iam",
                Method::POST,
                "/".into(),
                Bytes::from(format!(
                    "Action=ListAttachedRolePolicies&Version=2010-05-08&RoleName={role}"
                )),
            )
        };
        let mode = || async {
            let configuration = call(
                "lambda",
                Method::GET,
                format!("/2015-03-31/functions/{function}/configuration"),
                Bytes::new(),
            )
            .await;
            serde_json::from_str::<Value>(&configuration).unwrap()["TracingConfig"]["Mode"].clone()
        };
        assert!(attached().await.contains(XRAY));
        assert_eq!(mode().await, "Active");

        template["Resources"]["Worker"]["Properties"]
            .as_object_mut()
            .unwrap()
            .remove("Tracing");
        query
            .params
            .insert("TemplateBody".into(), template.to_string());
        handler
            .dispatch("UpdateStack", &query, region, account)
            .await
            .unwrap();
        let stack = handler.store.get(account, region, "traced").unwrap();
        assert_eq!(
            stack.status,
            StackStatus::UpdateComplete,
            "{:?}",
            stack.events
        );
        assert_eq!(physical(&stack, "WorkerRole"), role);
        let attached = attached().await;
        assert!(!attached.contains(XRAY), "{attached}");
        assert!(attached.contains(BASIC), "{attached}");
        assert_eq!(mode().await, "PassThrough");
    }

    #[tokio::test]
    async fn nat_replacement_defers_cleanup_and_rollback_preserves_original_target() {
        let registry = Arc::new(ServiceRegistry::new());
        let ec2 = locallycloud_ec2::register(&registry);
        struct FaultEc2 {
            native: Arc<locallycloud_ec2::Ec2Handler>,
            fail_cleanup: std::sync::atomic::AtomicBool,
        }
        #[async_trait]
        impl NativeHandler for FaultEc2 {
            async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
                if request.body.starts_with(b"Action=DeleteNatGateway&")
                    && self
                        .fail_cleanup
                        .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    return http::Response::builder()
                        .status(503)
                        .body(Body::from("injected cleanup failure"))
                        .unwrap();
                }
                self.native.handle(request).await
            }
        }
        let fault = Arc::new(FaultEc2 {
            native: ec2.clone(),
            fail_cleanup: std::sync::atomic::AtomicBool::new(false),
        });
        registry.register_native(
            ServiceName::new("ec2"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            fault.clone(),
        );
        let handler = CfnHandler::new(Arc::downgrade(&registry));
        let topology = serde_json::json!({"Resources": {
            "Vpc": {"Type":"AWS::EC2::VPC","Properties":{"CidrBlock":"10.54.0.0/16"}},
            "Subnet": {"Type":"AWS::EC2::Subnet","Properties":{"VpcId":{"Ref":"Vpc"},"CidrBlock":"10.54.1.0/24"}},
            "Gateway": {"Type":"AWS::EC2::InternetGateway"},
            "Attachment": {"Type":"AWS::EC2::VPCGatewayAttachment","Properties":{"VpcId":{"Ref":"Vpc"},"InternetGatewayId":{"Ref":"Gateway"}}},
            "Address": {"Type":"AWS::EC2::EIP","DependsOn":"Attachment","Properties":{"Domain":"vpc"}},
            "Nat": {"Type":"AWS::EC2::NatGateway","Properties":{"SubnetId":{"Ref":"Subnet"},"AllocationId":{"Fn::GetAtt":["Address","AllocationId"]}}},
            "Table": {"Type":"AWS::EC2::RouteTable","Properties":{"VpcId":{"Ref":"Vpc"}}},
            "Route": {"Type":"AWS::EC2::Route","Properties":{"RouteTableId":{"Ref":"Table"},"DestinationCidrBlock":"0.0.0.0/0","NatGatewayId":{"Ref":"Nat"}}}
        }});
        let initial = Template::parse(&topology.to_string()).unwrap();
        let (status, original, _, _) = run_provision(&handler, &initial, true, &[], None).await;
        assert_eq!(status, StackStatus::CreateComplete);
        let original_nat = original
            .iter()
            .find(|resource| resource.logical_id == "Nat")
            .unwrap()
            .physical_id
            .clone();
        let mut changed = topology.clone();
        changed["Resources"]["NewAddress"] =
            serde_json::json!({"Type":"AWS::EC2::EIP","Properties":{"Domain":"vpc"}});
        changed["Resources"]["Nat"]["Properties"]["AllocationId"] =
            serde_json::json!({"Fn::GetAtt":["NewAddress","AllocationId"]});
        let mut failed = changed.clone();
        failed["Resources"]["Failure"] = serde_json::json!({"Type":"AWS::EC2::NatGateway","DependsOn":"Route","Properties":{"SubnetId":"subnet-missing","AllocationId":{"Fn::GetAtt":["NewAddress","AllocationId"]}}});
        let failed = Template::parse(&failed.to_string()).unwrap();
        let (status, restored, _, events) =
            run_provision(&handler, &failed, false, &original, Some(&initial)).await;
        assert_eq!(status, StackStatus::UpdateRollbackComplete);
        assert!(!events
            .iter()
            .any(|event| event.status == "UPDATE_ROLLBACK_FAILED"));
        assert_eq!(
            restored
                .iter()
                .find(|resource| resource.logical_id == "Nat")
                .unwrap()
                .physical_id,
            original_nat
        );
        async fn describe(handler: &locallycloud_ec2::Ec2Handler, action: &str) -> String {
            let response = handler
                .handle(ServiceRequest {
                    method: Method::POST,
                    uri: "/".parse().unwrap(),
                    headers: http::HeaderMap::new(),
                    body: Bytes::from(format!("Action={action}&Version=2016-11-15")),
                    region: "us-east-1".into(),
                    account_id: "000000000000".into(),
                    request_id: "gate".into(),
                })
                .await;
            assert!(response.status().is_success());
            String::from_utf8(
                axum::body::to_bytes(response.into_body(), 1024 * 1024)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap()
        }
        assert_eq!(
            describe(&ec2, "DescribeNatGateways")
                .await
                .matches("<natGatewayId>")
                .count(),
            1
        );
        assert_eq!(
            describe(&ec2, "DescribeAddresses")
                .await
                .matches("<allocationId>")
                .count(),
            1
        );
        assert!(describe(&ec2, "DescribeRouteTables")
            .await
            .contains(&format!("<natGatewayId>{original_nat}</natGatewayId>")));
        let changed_body = changed.to_string();
        let changed = Template::parse(&changed_body).unwrap();
        fault
            .fail_cleanup
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (status, mut updated, _, mut events) =
            run_provision(&handler, &changed, false, &restored, Some(&initial)).await;
        assert_eq!(status, StackStatus::UpdateCompleteCleanupInProgress);
        let cleanup = &updated
            .iter()
            .find(|resource| resource.logical_id == "Nat")
            .unwrap()
            .pending_cleanup;
        assert_eq!(cleanup.len(), 1);
        assert_eq!(cleanup[0].physical_id, original_nat);
        assert!(!cleanup_network_replacements(
            &handler.provisioner("us-east-1", "000000000000"),
            &mut updated,
            &mut events,
            None,
        )
        .await
        .unwrap());
        let updated_nat = &updated
            .iter()
            .find(|resource| resource.logical_id == "Nat")
            .unwrap()
            .physical_id;
        assert_ne!(updated_nat, &original_nat);
        assert_eq!(
            describe(&ec2, "DescribeNatGateways")
                .await
                .matches("<natGatewayId>")
                .count(),
            1
        );
        assert!(describe(&ec2, "DescribeRouteTables")
            .await
            .contains(&format!("<natGatewayId>{updated_nat}</natGatewayId>")));
        assert!(updated
            .iter()
            .all(|resource| resource.pending_cleanup.is_empty()));
        handler
            .store
            .put(
                "000000000000",
                "us-east-1",
                Stack {
                    revision: 0,
                    last_stable: None,
                    termination_protection: false,
                    stack_policy: None,
                    links: Default::default(),
                    request_tokens: Default::default(),
                    current_token: None,
                    rollback_token: None,
                    role_arn: None,
                    stack_id:
                        "arn:aws:cloudformation:us-east-1:000000000000:stack/replacement-stack/id"
                            .into(),
                    stack_name: "replacement-stack".into(),
                    status: StackStatus::UpdateComplete,
                    template_body: changed_body,
                    parameters: BTreeMap::new(),
                    ssm_keys: Default::default(),
                    resources: updated,
                    outputs: Vec::new(),
                    events,
                    tags: Vec::new(),
                    creation_time: now_iso(),
                    last_updated_time: None,
                    disable_rollback: false,
                },
            )
            .unwrap();
        handler
            .delete_stack(
                &Query::parse(b"StackName=replacement-stack"),
                "us-east-1",
                "000000000000",
            )
            .await
            .unwrap();
        assert!(handler
            .store
            .find("000000000000", "us-east-1", "replacement-stack")
            .is_none());
        assert_eq!(
            describe(&ec2, "DescribeNatGateways")
                .await
                .matches("<natGatewayId>")
                .count(),
            0
        );
        assert_eq!(
            describe(&ec2, "DescribeAddresses")
                .await
                .matches("<allocationId>")
                .count(),
            0
        );
    }
}

#[cfg(test)]
#[path = "custom_resource_tests.rs"]
mod custom_resource_tests;

#[cfg(test)]
mod interrupted_progress_tests {
    use super::*;
    use locallycloud_state::{StateCipher, StateDb};

    struct BlockOneBucket {
        inner: Arc<dyn NativeHandler>,
        path: String,
        entered: tokio::sync::Notify,
        release: tokio::sync::Semaphore,
    }

    #[async_trait]
    impl NativeHandler for BlockOneBucket {
        async fn handle(&self, request: ServiceRequest) -> Response {
            if request.method == Method::PUT && request.uri.path() == self.path {
                self.entered.notify_one();
                self.release.acquire().await.unwrap().forget();
            }
            self.inner.handle(request).await
        }
    }

    fn handler(registry: &Arc<ServiceRegistry>, store: Arc<CfnStore>) -> CfnHandler {
        CfnHandler {
            store,
            registry: Arc::downgrade(registry),
            caller_access_key: None,
            execution_role: None,
            source_stack_arn: None,
            caller_context: BTreeMap::new(),
            delegated_caller: None,
            permissive_s3_sources: Default::default(),
            response_endpoint: "http://127.0.0.1:4566".into(),
        }
    }

    async fn public_query(handler: &CfnHandler, action: &str, name: &str, logical: &str) -> String {
        let response = handler
            .handle(ServiceRequest {
                method: Method::POST,
                uri: "/".parse().unwrap(),
                headers: Default::default(),
                body: Bytes::from(format!(
                    "Action={action}&StackName={name}&LogicalResourceId={logical}"
                )),
                region: "us-east-1".into(),
                account_id: "000000000000".into(),
                request_id: "progress-regression".into(),
            })
            .await;
        assert_eq!(response.status(), 200);
        String::from_utf8(
            axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    }

    async fn bucket_status(backend: &dyn NativeHandler, name: &str) -> u16 {
        backend
            .handle(ServiceRequest {
                method: Method::HEAD,
                uri: format!("/{name}").parse().unwrap(),
                headers: Default::default(),
                body: Bytes::new(),
                region: "us-east-1".into(),
                account_id: "000000000000".into(),
                request_id: "progress-bucket".into(),
            })
            .await
            .status()
            .as_u16()
    }

    #[tokio::test]
    async fn interrupted_create_and_update_expose_and_recover_owned_resources() {
        for updating in [false, true] {
            let root = std::env::temp_dir().join(format!(
                "locallycloud-cfn-progress-recovery-{}",
                uuid::Uuid::new_v4()
            ));
            let db = StateDb::open(root.join("state.sqlite3")).unwrap();
            let reopen = || CfnStore::with_cipher(&db, StateCipher::with_key(&[47; 32])).unwrap();
            let registry = Arc::new(ServiceRegistry::new());
            locallycloud_s3::register(&registry);
            let native = registry.native_handler(&ServiceName::new("s3")).unwrap();
            let prefix = format!("lc-cfn-{}", uuid::Uuid::new_v4().simple());
            let first_name = format!("{prefix}-first");
            let held_name = format!("{prefix}-held");
            let baseline_name = format!("{prefix}-base");
            let backend = Arc::new(BlockOneBucket {
                inner: native.clone(),
                path: format!("/{held_name}"),
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Semaphore::new(0),
            });
            registry.register_native(
                ServiceName::new("s3"),
                ServiceMetadata::new(AwsProtocol::RestXml, None),
                backend.clone(),
            );
            let store = reopen();
            let observer = handler(&registry, store.clone());
            let name = "progress-stack";
            let mut desired = serde_json::json!({"Resources": {
                "Added":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":first_name}},
                "Held":{"Type":"AWS::S3::Bucket","DependsOn":"Added","Properties":{"BucketName":held_name}}
            }});
            if updating {
                let baseline = serde_json::json!({"Resources":{
                    "Existing":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":baseline_name}}
                }});
                observer
                    .create_stack(
                        &Query {
                            documents: Default::default(),
                            resolved_ssm: Default::default(),
                            params: [
                                ("StackName".into(), name.into()),
                                ("TemplateBody".into(), baseline.to_string()),
                            ]
                            .into(),
                        },
                        "us-east-1",
                        "000000000000",
                        None,
                    )
                    .await
                    .unwrap();
                desired["Resources"]["Existing"] = baseline["Resources"]["Existing"].clone();
                desired["Resources"]["Added"]["DependsOn"] = serde_json::json!("Existing");
            }
            let query = Query {
                documents: Default::default(),
                resolved_ssm: Default::default(),
                params: [
                    ("StackName".into(), name.into()),
                    ("TemplateBody".into(), desired.to_string()),
                ]
                .into(),
            };
            let mut admission = store
                .get("000000000000", "us-east-1", name)
                .unwrap_or_else(|| Stack {
                    revision: 0,
                    last_stable: None,
                    termination_protection: false,
                    stack_policy: None,
                    links: Default::default(),
                    request_tokens: Default::default(),
                    current_token: None,
                    rollback_token: None,
                    role_arn: None,
                    stack_id: make_stack_id("us-east-1", "000000000000", name),
                    stack_name: name.into(),
                    status: StackStatus::CreateInProgress,
                    template_body: desired.to_string(),
                    parameters: BTreeMap::new(),
                    ssm_keys: Default::default(),
                    resources: Vec::new(),
                    outputs: Vec::new(),
                    events: Vec::new(),
                    tags: Vec::new(),
                    creation_time: now_iso(),
                    last_updated_time: None,
                    disable_rollback: false,
                });
            admission.status = if updating {
                StackStatus::UpdateInProgress
            } else {
                StackStatus::CreateInProgress
            };
            admission
                .events
                .push(event(name, STACK_TYPE, admission.status.as_str(), None));
            let id = admission.stack_id.clone();
            store
                .admit("000000000000", "us-east-1", admission, None)
                .unwrap();
            let worker = handler(&registry, store.clone());
            let task = tokio::spawn(async move {
                if updating {
                    worker
                        .update_stack(&query, "us-east-1", "000000000000")
                        .await
                } else {
                    worker
                        .create_stack(&query, "us-east-1", "000000000000", Some(&id))
                        .await
                }
            });
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                backend.entered.notified(),
            )
            .await
            .unwrap();
            assert_eq!(bucket_status(native.as_ref(), &first_name).await, 200);
            assert_eq!(bucket_status(native.as_ref(), &held_name).await, 404);
            for action in [
                "ListStackResources",
                "DescribeStackResources",
                "DescribeStackResource",
                "DescribeStackEvents",
            ] {
                let response = public_query(&observer, action, name, "Added").await;
                assert!(
                    response.contains("<LogicalResourceId>Added</LogicalResourceId>"),
                    "{action}: {response}"
                );
                if action != "DescribeStackEvents" {
                    assert!(response.contains(&first_name), "{action}: {response}");
                }
            }
            let events = public_query(&observer, "DescribeStackEvents", name, "Held").await;
            assert!(events.contains("<LogicalResourceId>Held</LogicalResourceId>"));
            assert!(events.contains("IN_PROGRESS"));
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            drop(observer);
            drop(store);
            let restored = reopen();
            let stack = restored.get("000000000000", "us-east-1", name).unwrap();
            assert_eq!(
                stack.status,
                if updating {
                    StackStatus::UpdateFailed
                } else {
                    StackStatus::CreateFailed
                }
            );
            assert_eq!(stack.resource("Added").unwrap().physical_id, first_name);
            assert!(stack.resource("Added").unwrap().lifecycle.is_some());
            let recovered = handler(&registry, restored);
            recovered
                .delete_stack(
                    &Query::parse(b"StackName=progress-stack"),
                    "us-east-1",
                    "000000000000",
                )
                .await
                .unwrap();
            assert_eq!(bucket_status(native.as_ref(), &first_name).await, 404);
            if updating {
                assert_eq!(bucket_status(native.as_ref(), &baseline_name).await, 404);
            }
            assert!(recovered
                .store
                .get("000000000000", "us-east-1", name)
                .is_none());
            drop(recovered);
            drop(db);
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}
