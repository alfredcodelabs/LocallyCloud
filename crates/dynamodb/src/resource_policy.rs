//! Table resource policies. AWS contracts: API_PutResourcePolicy, API_GetResourcePolicy,
//! API_DeleteResourcePolicy and globaltables_MA_security in the DynamoDB documentation.

use std::sync::{Arc, Weak};

use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::authorization::{
    AuthorizationEvaluator, AuthorizationRequest, ResourcePolicyError,
};
use locallycloud_core::integration::identity::{trusted_role, CallerIdentity};
use locallycloud_core::integration::request_context::verified_request_context;
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use serde_json::{json, Value};

use crate::error::DdbError;
use crate::ops::Ctx;

const MAX_POLICY_BYTES: usize = 20 * 1024;
const MAX_RESOURCE_ARN_BYTES: usize = 1283;
const MAX_REVISION_BYTES: usize = 255;
const NO_POLICY: &str = "NO_POLICY";

pub(crate) fn revision() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn evaluator(
    registry: &Weak<ServiceRegistry>,
) -> Result<Arc<dyn AuthorizationEvaluator>, DdbError> {
    registry
        .upgrade()
        .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
        .ok_or_else(|| {
            DdbError::UnsupportedOperation(
                "ResourcePolicy requires the IAM policy evaluator".into(),
            )
        })
}

pub(crate) fn validate_document(
    registry: &Weak<ServiceRegistry>,
    document: &str,
) -> Result<(), DdbError> {
    if document.len() > MAX_POLICY_BYTES {
        return Err(DdbError::Validation(format!(
            "ResourcePolicy exceeds {MAX_POLICY_BYTES} bytes"
        )));
    }
    evaluator(registry)?
        .validate_resource_policy(document)
        .map_err(|error| match error {
            ResourcePolicyError::Malformed(_) => {
                DdbError::Validation("ResourcePolicy must be a valid resource-based policy".into())
            }
            ResourcePolicyError::Unsupported(_) => DdbError::UnsupportedOperation(
                "ResourcePolicy contains an unsupported policy construct".into(),
            ),
        })
}

pub(crate) fn create_document(
    registry: &Weak<ServiceRegistry>,
    body: &Value,
) -> Result<(), DdbError> {
    let Some(document) = body.get("ResourcePolicy") else {
        return Ok(());
    };
    let document = document
        .as_str()
        .ok_or_else(|| DdbError::Validation("ResourcePolicy must be a string".into()))?;
    validate_document(registry, document)
}

pub(crate) fn caller(request: &ServiceRequest) -> RequestIdentity {
    RequestIdentity {
        account_id: request.account_id.clone(),
        access_key_id: request
            .headers
            .get(http::header::AUTHORIZATION)
            .and_then(|header| header.to_str().ok())
            .and_then(RequestIdentity::access_key_from_authorization),
        arn: None,
    }
}

pub(crate) fn delegated(request: &ServiceRequest) -> Option<CallerIdentity> {
    trusted_role(request).or_else(|| {
        let internal = request
            .headers
            .get("x-locallycloud-verified-internal-scope")
            .is_some_and(|value| value == "1");
        let external = request
            .headers
            .get("x-locallycloud-verified-external-sigv4")
            .is_some_and(|value| value == "1");
        let principal = request
            .headers
            .get(locallycloud_core::integration::identity::PRINCIPAL_HEADER)?
            .to_str()
            .ok()?;
        (internal && !external && principal.ends_with(".amazonaws.com")).then(|| {
            CallerIdentity::ServicePrincipal {
                service: principal.into(),
            }
        })
    })
}

fn authorization(request: &ServiceRequest, action: &str, resource: &str) -> AuthorizationRequest {
    AuthorizationRequest {
        request_identity: caller(request),
        delegated_identity: delegated(request),
        source_service: "dynamodb".into(),
        action: format!("dynamodb:{action}"),
        resource: resource.into(),
        context: verified_request_context(request),
    }
}

pub(crate) fn authorize_association(
    registry: &Weak<ServiceRegistry>,
    request: &ServiceRequest,
    document: Option<&str>,
    resource_arn: &str,
    owner_account: &str,
) -> Result<(), DdbError> {
    let document = document.ok_or_else(|| {
        DdbError::AccessDenied(
            "AssociateTableReplica requires an existing member resource policy".into(),
        )
    })?;
    let authorization = authorization(request, "AssociateTableReplica", resource_arn);
    if authorization.request_identity.access_key_id.is_none()
        && !matches!(
            authorization.delegated_identity.as_ref(),
            Some(CallerIdentity::AssumedRole { .. })
        )
    {
        return Err(DdbError::AccessDenied(
            "AssociateTableReplica requires an authenticated IAM caller".into(),
        ));
    }
    evaluator(registry)?
        .authorize_resource_policy_explained(authorization, Some(document), owner_account)
        .map_err(|refusal| DdbError::denied("AssociateTableReplica", refusal))
}

pub(crate) fn authorize_replication(
    registry: &Weak<ServiceRegistry>,
    document: Option<&str>,
    resource_arn: &str,
    owner_account: &str,
    peer_arn: &str,
    peer_account: &str,
    action: &str,
) -> Result<(), DdbError> {
    if !matches!(
        action,
        "ReadDataForReplication" | "WriteDataForReplication" | "ReplicateSettings"
    ) {
        return Err(DdbError::Internal(
            "Invalid replication authorization action".into(),
        ));
    }
    let document = document.ok_or_else(|| {
        DdbError::AccessDenied("Global table replication requires a resource policy".into())
    })?;
    let context = [
        ("aws:sourcearn".into(), vec![peer_arn.into()]),
        ("aws:sourceaccount".into(), vec![peer_account.into()]),
    ]
    .into();
    evaluator(registry)?
        .authorize_resource_policy_explained(
            AuthorizationRequest {
                request_identity: RequestIdentity {
                    account_id: peer_account.into(),
                    access_key_id: None,
                    arn: None,
                },
                delegated_identity: Some(CallerIdentity::ServicePrincipal {
                    service: "replication.dynamodb.amazonaws.com".into(),
                }),
                source_service: "dynamodb".into(),
                action: format!("dynamodb:{action}"),
                resource: resource_arn.into(),
                context,
            },
            Some(document),
            owner_account,
        )
        .map_err(|refusal| DdbError::denied(action, refusal))
}

pub(crate) fn table_name<'a>(request: &ServiceRequest, arn: &'a str) -> Result<&'a str, DdbError> {
    if arn.len() > MAX_RESOURCE_ARN_BYTES {
        return Err(DdbError::Validation(
            "ResourceArn exceeds the maximum length".into(),
        ));
    }
    let prefix = format!(
        "arn:aws:dynamodb:{}:{}:table/",
        request.region, request.account_id
    );
    let name = arn.strip_prefix(&prefix).ok_or_else(|| {
        DdbError::UnsupportedOperation(
            "ResourceArn must identify a table in the request account and Region".into(),
        )
    })?;
    if name.contains("/stream/") {
        return Err(DdbError::UnsupportedOperation(
            "ResourcePolicy for streams is not supported".into(),
        ));
    }
    crate::store::validate_table_name(name)?;
    Ok(name)
}

fn required<'a>(body: &'a Value, field: &str) -> Result<&'a str, DdbError> {
    body.get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| DdbError::Validation(format!("{field} must be a nonempty string")))
}

fn expected(body: &Value) -> Result<Option<&str>, DdbError> {
    let Some(value) = body.get("ExpectedRevisionId") else {
        return Ok(None);
    };
    value
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= MAX_REVISION_BYTES)
        .map(Some)
        .ok_or_else(|| {
            DdbError::Validation("ExpectedRevisionId must contain between 1 and 255 bytes".into())
        })
}

fn check_revision(
    expected: Option<&str>,
    current: Option<&str>,
    allow_no_policy: bool,
) -> Result<(), DdbError> {
    if let Some(expected) = expected {
        if current == Some(expected)
            || (allow_no_policy && expected == NO_POLICY && current.is_none())
        {
            return Ok(());
        }
        return Err(policy_missing());
    }
    Ok(())
}

fn policy_missing() -> DdbError {
    DdbError::PolicyNotFound(
        "The resource policy does not exist or its revision does not match ExpectedRevisionId"
            .into(),
    )
}

pub(crate) async fn dispatch(
    registry: &Weak<ServiceRegistry>,
    request: &ServiceRequest,
    ctx: &Ctx<'_>,
    op: &str,
    body: &Value,
) -> Result<Value, DdbError> {
    let resource = required(body, "ResourceArn")?;
    let name = table_name(request, resource)?;
    let expected = expected(body)?;
    let table = ctx
        .store
        .get(ctx.account, ctx.region, name)
        .ok_or_else(|| DdbError::ResourceNotFound("Requested table does not exist".into()))?;
    match op {
        "GetResourcePolicy" => {
            let table = table.read().await;
            let policy = table.resource_policy.as_ref().ok_or_else(policy_missing)?;
            let revision = table.policy_revision.as_ref().ok_or_else(policy_missing)?;
            Ok(json!({"Policy":policy,"RevisionId":revision}))
        }
        "PutResourcePolicy" => {
            let document = required(body, "Policy")?;
            validate_document(registry, document)?;
            let confirm = body
                .get("ConfirmRemoveSelfResourceAccess")
                .map(|value| {
                    value.as_bool().ok_or_else(|| {
                        DdbError::Validation(
                            "ConfirmRemoveSelfResourceAccess must be a boolean".into(),
                        )
                    })
                })
                .transpose()?
                .unwrap_or(false);
            if !confirm {
                evaluator(registry)?.authorize_resource_policy_explained(authorization(request, "PutResourcePolicy", resource), Some(document), ctx.account)
                    .map_err(|_| DdbError::Validation("ConfirmRemoveSelfResourceAccess must be true when the new policy removes the caller's permission to update the policy".into()))?;
            }
            let mut table = table.write().await;
            check_revision(expected, table.policy_revision.as_deref(), true)?;
            if table.resource_policy.as_deref() != Some(document) {
                table.resource_policy = Some(document.into());
                table.policy_revision = Some(revision());
            }
            Ok(json!({"RevisionId":table.policy_revision}))
        }
        "DeleteResourcePolicy" => {
            let mut table = table.write().await;
            check_revision(expected, table.policy_revision.as_deref(), false)?;
            let revision = table.policy_revision.take();
            table.resource_policy = None;
            Ok(revision
                .map(|revision| json!({"RevisionId":revision}))
                .unwrap_or_else(|| json!({})))
        }
        _ => Err(DdbError::UnknownOperation(
            "Unknown resource policy operation".into(),
        )),
    }
}

#[cfg(test)]
mod tests;
