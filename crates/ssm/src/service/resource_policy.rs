//! Direct resource-policy sharing. RAM invitations and shared discovery are separate APIs.
use super::*;
use crate::model::{ParameterSnapshot, ResourcePolicy, RESOURCE_POLICY_BYTES};
use crate::protocol::{
    DeleteResourcePolicyRequest, GetResourcePoliciesRequest, PutResourcePolicyRequest,
};
use locallycloud_core::integration::authorization::{
    verified_caller, AuthorizationRequest, ResourcePolicyError,
};
use locallycloud_core::registry::ServiceName;

const RESOURCE_POLICY_PAGE_MAX: u32 = 50;
const RESOURCE_POLICY_PAGE_CONTEXT: &str = "ssm-resource-policies-v1";

impl SsmHandler {
    fn policy_resource(
        &self,
        resource: &str,
        caller: &Scope,
        request: &ServiceRequest,
        action: &str,
    ) -> Result<(Scope, String), SsmError> {
        if !resource.starts_with("arn:") {
            return Err(SsmError::ResourcePolicyInvalidParameter);
        }
        let (owner, name, selector) = batch::query_name(resource, caller)
            .map_err(|_| SsmError::ResourcePolicyInvalidParameter)?;
        if selector.is_some() {
            return Err(SsmError::ResourcePolicyInvalidParameter);
        }
        if owner != *caller {
            return Err(SsmError::AccessDenied);
        }
        self.authorize(request, action, &owner.parameter_arn(&name))?;
        let name = self
            .store
            .canonical_name(&owner, &name)
            .ok_or(SsmError::ResourceNotFound)?;
        Ok((owner, name))
    }

    pub(super) async fn put_resource_policy(
        &self,
        input: PutResourcePolicyRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        if input.policy.len() > RESOURCE_POLICY_BYTES {
            return Err(SsmError::ResourcePolicyLimitExceeded);
        }
        if input.policy_id.as_deref().is_some_and(str::is_empty)
            || input.policy_hash.as_deref().is_some_and(str::is_empty)
            || input.policy_id.is_some() != input.policy_hash.is_some()
        {
            return Err(SsmError::ResourcePolicyInvalidParameter);
        }
        let (owner, name) =
            self.policy_resource(&input.resource_arn, scope, request, "ssm:PutResourcePolicy")?;
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .ok_or(SsmError::UnsupportedOperation(
                "Resource policy validation without IAM",
            ))?;
        evaluator
            .validate_resource_policy(&input.policy)
            .map_err(|error| match error {
                ResourcePolicyError::Malformed(_) => SsmError::MalformedResourcePolicyDocument,
                ResourcePolicyError::Unsupported(_) => {
                    SsmError::UnsupportedOperation("Resource policy document member")
                }
            })?;
        let store = self.store.clone();
        let policy = tokio::task::spawn_blocking(move || {
            store.put_resource_policy(
                &owner,
                &name,
                input.policy,
                input.policy_id.as_deref(),
                input.policy_hash.as_deref(),
            )
        })
        .await
        .map_err(|_| SsmError::Internal)??;
        Ok(json!({"PolicyId": policy.policy_id, "PolicyHash": policy.policy_hash}))
    }

    pub(super) fn get_resource_policies(
        &self,
        input: GetResourcePoliciesRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        let (owner, name) = self.policy_resource(
            &input.resource_arn,
            scope,
            request,
            "ssm:GetResourcePolicies",
        )?;
        let resource = owner.parameter_arn(&name);
        let limit = input.max_results.unwrap_or(RESOURCE_POLICY_PAGE_MAX);
        if !(1..=RESOURCE_POLICY_PAGE_MAX).contains(&limit) {
            return Err(SsmError::ResourcePolicyInvalidParameter);
        }
        let context = [
            RESOURCE_POLICY_PAGE_CONTEXT,
            owner.account_id.as_str(),
            owner.region.as_str(),
            resource.as_str(),
        ];
        let after = match input.next_token {
            Some(token) => {
                let bytes = STANDARD
                    .decode(token)
                    .map_err(|_| SsmError::ResourcePolicyInvalidParameter)?;
                let opened = self
                    .path_tokens
                    .open(&context, &bytes)
                    .map_err(|_| SsmError::ResourcePolicyInvalidParameter)?;
                String::from_utf8(opened.to_vec())
                    .map_err(|_| SsmError::ResourcePolicyInvalidParameter)?
            }
            None => String::new(),
        };
        let mut policies =
            self.store
                .resource_policy_page(&owner, &name, &after, limit as usize + 1)?;
        let next = if policies.len() > limit as usize {
            policies.truncate(limit as usize);
            let cursor = policies
                .last()
                .ok_or(SsmError::Internal)?
                .policy_id
                .as_bytes();
            Some(
                STANDARD.encode(
                    self.path_tokens
                        .seal(&context, cursor)
                        .map_err(|_| SsmError::Internal)?,
                ),
            )
        } else {
            None
        };
        let mut output = json!({"Policies":policies});
        if let Some(next) = next {
            output["NextToken"] = next.into();
        }
        Ok(output)
    }

    pub(super) async fn delete_resource_policy(
        &self,
        input: DeleteResourcePolicyRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        if input.policy_id.is_empty() || input.policy_hash.is_empty() {
            return Err(SsmError::ResourcePolicyInvalidParameter);
        }
        let (owner, name) = self.policy_resource(
            &input.resource_arn,
            scope,
            request,
            "ssm:DeleteResourcePolicy",
        )?;
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            store.delete_resource_policy(&owner, &name, &input.policy_id, &input.policy_hash)
        })
        .await
        .map_err(|_| SsmError::Internal)??;
        Ok(json!({}))
    }

    pub(super) fn authorize_parameter_read(
        &self,
        request: &ServiceRequest,
        action: &str,
        owner: &Scope,
        name: &str,
        parameter: Option<&ParameterSnapshot>,
    ) -> Result<(), SsmError> {
        let resource = owner.parameter_arn(name);
        let policies =
            parameter.map_or(&[][..], |parameter| parameter.resource_policies.as_slice());
        if policies.is_empty() && owner.account_id == request.account_id {
            return self.authorize(request, action, &resource);
        }
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .ok_or(SsmError::AccessDenied)?;
        let (request_identity, delegated_identity) =
            verified_caller(evaluator.as_ref(), request).map_err(|_| SsmError::AccessDenied)?;
        let mut context =
            locallycloud_core::integration::request_context::verified_request_context(request);
        for (key, value) in parameter.into_iter().flat_map(|parameter| &parameter.tags) {
            for namespace in ["aws:resourcetag", "ssm:resourcetag"] {
                context
                    .entry(format!("{namespace}/{}", key.to_ascii_lowercase()))
                    .or_default()
                    .push(value.clone());
            }
        }
        context.insert("aws:resourceaccount".into(), vec![owner.account_id.clone()]);
        let document = read_policy(
            policies,
            self.ram_read_grant(request, owner, name, parameter)?,
            &request.account_id,
            &resource,
        )?;
        evaluator
            .authorize_resource_policy_explained(
                AuthorizationRequest {
                    request_identity,
                    delegated_identity,
                    source_service: "ssm".into(),
                    action: action.into(),
                    resource,
                    context,
                },
                document.as_deref(),
                &owner.account_id,
            )
            .map_err(SsmError::from)
    }
}

fn combined_policy(policies: &[ResourcePolicy]) -> Result<Option<String>, SsmError> {
    if policies.is_empty() {
        return Ok(None);
    }
    let mut statements = Vec::new();
    for policy in policies {
        let document: Value =
            serde_json::from_str(&policy.policy).map_err(|_| SsmError::Internal)?;
        match document.get("Statement") {
            Some(Value::Array(items)) => statements.extend(items.iter().cloned()),
            Some(Value::Object(statement)) => statements.push(Value::Object(statement.clone())),
            _ => return Err(SsmError::Internal),
        }
    }
    Ok(Some(
        json!({"Version":"2012-10-17", "Statement":statements}).to_string(),
    ))
}

fn read_policy(
    policies: &[ResourcePolicy],
    ram_grant: Option<locallycloud_core::integration::sharing::ParameterShareGrant>,
    participant: &str,
    resource: &str,
) -> Result<Option<String>, SsmError> {
    let document = combined_policy(policies)?;
    let Some(ram_grant) = ram_grant else {
        return Ok(document);
    };
    let mut document = match document {
        Some(document) => {
            serde_json::from_str::<Value>(&document).map_err(|_| SsmError::Internal)?
        }
        None => json!({"Version":"2012-10-17","Statement":[]}),
    };
    document
        .get_mut("Statement")
        .and_then(Value::as_array_mut)
        .ok_or(SsmError::Internal)?
        .push(json!({
            "Effect":"Allow", "Principal":{"AWS":participant},
            "Action":["ssm:GetParameter","ssm:GetParameters"], "Resource":resource,
            "Condition":{"StringEquals":{"aws:PrincipalOrgID":ram_grant.organization_id}}
        }));
    Ok(Some(document.to_string()))
}
