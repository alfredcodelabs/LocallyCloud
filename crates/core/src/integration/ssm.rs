//! Forward parameter references without changing the caller or account scope.
use super::authorization::{verified_caller, AuthorizationError};
use super::identity::{IdentityPropagator, PRINCIPAL_HEADER};
use super::request_context::{ForwardAccess, ForwardingService};
use super::{DispatchScope, InternalDispatcher};
use crate::handler::ServiceRequest;
use crate::registry::ServiceName;

use axum::response::Response;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Uri};

impl InternalDispatcher {
    /// Forward a single GetSecretValue in the original account and Region.
    /// The public caller must already be authenticated by Core in strict mode.
    pub async fn forward_ssm_secret_read(
        &self,
        request: &ServiceRequest,
        body: Bytes,
    ) -> Result<Response, AuthorizationError> {
        self.forward_parameter_reference(
            request,
            ForwardingService::Ssm,
            "secretsmanager",
            "secretsmanager.GetSecretValue",
            body,
        )
        .await
    }

    /// Resolve an EC2 image alias with the original caller's ssm:GetParameters access.
    pub async fn forward_ec2_image_parameter_read(
        &self,
        request: &ServiceRequest,
        name: &str,
    ) -> Result<Response, AuthorizationError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "Names": [name],
            "WithDecryption": false
        }))
        .map_err(|_| AuthorizationError::Internal)?;
        self.forward_parameter_reference(
            request,
            ForwardingService::Ec2,
            "ssm",
            "AmazonSSM.GetParameters",
            body.into(),
        )
        .await
    }

    async fn forward_parameter_reference(
        &self,
        request: &ServiceRequest,
        caller: ForwardingService,
        service: &'static str,
        target: &'static str,
        body: Bytes,
    ) -> Result<Response, AuthorizationError> {
        let registry = self
            .registry
            .upgrade()
            .ok_or(AuthorizationError::Unavailable)?;
        registry
            .native_handler(&ServiceName::new(service))
            .ok_or(AuthorizationError::Unavailable)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-amz-json-1.1"),
        );
        headers.insert("x-amz-target", HeaderValue::from_static(target));
        if let Some(evaluator) = registry
            .authorization_evaluator(&ServiceName::new("iam"))
            .filter(|evaluator| evaluator.strict_sigv4_required())
        {
            let (identity, role) = verified_caller(evaluator.as_ref(), request)?;
            if let Some(role) = role {
                IdentityPropagator::attach(&mut headers, &role);
            } else {
                let principal = evaluator
                    .resolve_caller_arn(&identity)?
                    .ok_or(AuthorizationError::Denied)?;
                let key_id = identity.access_key_id.ok_or(AuthorizationError::Denied)?;
                headers.insert(
                    PRINCIPAL_HEADER,
                    HeaderValue::from_str(&principal)
                        .map_err(|_| AuthorizationError::InvalidRequest)?,
                );
                // Carry the verified key ID in the target scope without reusing the public signature.
                headers.insert(
                    http::header::AUTHORIZATION,
                    HeaderValue::from_str(&format!(
                        "AWS4-HMAC-SHA256 Credential={key_id}/19700101/{}/{service}/aws4_request",
                        request.region
                    ))
                    .map_err(|_| AuthorizationError::InvalidRequest)?,
                );
            }
        }
        Ok(self
            .dispatch_in_scope(
                &Method::POST,
                &Uri::from_static("/"),
                &headers,
                body.into(),
                &request.request_id,
                Some(DispatchScope {
                    account: &request.account_id,
                    region: &request.region,
                    source_arn: None,
                    forward_access: Some(ForwardAccess::from_request(request, caller)),
                }),
                false,
                None,
                None,
                None,
            )
            .await)
    }
}
