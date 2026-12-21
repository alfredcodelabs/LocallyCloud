use super::{allowed, string, CognitoError, CognitoHandler, Map, ServiceRequest, Value};
use serde_json::json;

pub(super) const MFA_CONFIGURATION: &str = "MfaConfiguration";
pub(super) const MFA_OFF: &str = "OFF";
pub(super) const SMS_CONFIGURATION: &str = "SmsConfiguration";
pub(super) const SMS_AUTHENTICATION_MESSAGE: &str = "SmsAuthenticationMessage";
const SOFTWARE_TOKEN: &str = "SoftwareTokenMfaConfiguration";
const UNSUPPORTED_FACTORS: &[&str] = &[
    "SmsMfaConfiguration",
    "EmailMfaConfiguration",
    "WebAuthnConfiguration",
];
const MAX_USER_POOL_ID_LENGTH: usize = 55;

impl CognitoHandler {
    pub(super) fn get_pool_mfa_config(
        &self,
        request: &ServiceRequest,
        input: &Map<String, Value>,
    ) -> Result<Value, CognitoError> {
        allowed(input, &["UserPoolId"])?;
        self.disabled_mfa_config(request, input)
    }

    pub(super) fn set_pool_mfa_config(
        &self,
        request: &ServiceRequest,
        input: &Map<String, Value>,
    ) -> Result<Value, CognitoError> {
        if input.keys().any(|key| {
            !["UserPoolId", MFA_CONFIGURATION, SOFTWARE_TOKEN].contains(&key.as_str())
                && !UNSUPPORTED_FACTORS.contains(&key.as_str())
        }) {
            return Err(CognitoError::Unsupported);
        }
        validate_mode(input)?;
        reject_unimplemented_settings(input, UNSUPPORTED_FACTORS)?;
        if let Some(software_token) = input.get(SOFTWARE_TOKEN) {
            let settings = software_token
                .as_object()
                .ok_or(CognitoError::InvalidParameter)?;
            allowed(settings, &["Enabled"])?;
            match settings.get("Enabled").map(Value::as_bool) {
                None | Some(Some(false)) => {}
                Some(Some(true)) => return Err(CognitoError::UnsupportedProperty(SOFTWARE_TOKEN)),
                Some(None) => return Err(CognitoError::InvalidParameter),
            }
        }
        self.disabled_mfa_config(request, input)
    }

    fn disabled_mfa_config(
        &self,
        request: &ServiceRequest,
        input: &Map<String, Value>,
    ) -> Result<Value, CognitoError> {
        let id = string(input, "UserPoolId")?;
        let valid_id = id.len() <= MAX_USER_POOL_ID_LENGTH
            && id.rsplit_once('_').is_some_and(|(prefix, suffix)| {
                !prefix.is_empty()
                    && prefix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    && !suffix.is_empty()
                    && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
            });
        if !valid_id {
            return Err(CognitoError::InvalidParameter);
        }
        let pool = self.pool(request, id)?;
        let pool = pool.lock().map_err(|_| CognitoError::Internal)?;
        if pool.deleted {
            return Err(CognitoError::ResourceNotFound);
        }
        Ok(json!({MFA_CONFIGURATION: MFA_OFF}))
    }
}

pub(super) fn validate_mode(input: &Map<String, Value>) -> Result<(), CognitoError> {
    match input.get(MFA_CONFIGURATION).map(Value::as_str) {
        None | Some(Some(MFA_OFF)) => Ok(()),
        Some(Some("ON" | "OPTIONAL")) => Err(CognitoError::UnsupportedProperty(MFA_CONFIGURATION)),
        Some(Some(_) | None) => Err(CognitoError::InvalidParameter),
    }
}

pub(super) fn reject_unimplemented_settings(
    input: &Map<String, Value>,
    names: &[&'static str],
) -> Result<(), CognitoError> {
    for &name in names {
        if let Some(value) = input.get(name) {
            let settings = value.as_object().ok_or(CognitoError::InvalidParameter)?;
            if !settings.is_empty() {
                return Err(CognitoError::UnsupportedProperty(name));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use locallycloud_core::handler::NativeHandler;

    async fn call(
        handler: &CognitoHandler,
        request: &ServiceRequest,
        operation: &str,
        body: Value,
    ) -> (u16, Value) {
        let mut request = request.clone();
        request.headers.insert(
            "x-amz-target",
            format!("{}.{operation}", crate::TARGET_PREFIX)
                .parse()
                .unwrap(),
        );
        request.body = body.to_string().into();
        let response = handler.handle(request).await;
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn disabled_mfa_is_readable_only_on_an_existing_scoped_pool() {
        // AWS API Reference: API_GetUserPoolMfaConfig and API_SetUserPoolMfaConfig.
        let handler = CognitoHandler::new();
        let mut request = ServiceRequest {
            method: http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: Default::default(),
            body: Default::default(),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "mfa-test".into(),
        };
        request.headers.insert(
            "content-type",
            "application/x-amz-json-1.1".parse().unwrap(),
        );
        let (status, body) = call(
            &handler,
            &request,
            "CreateUserPool",
            json!({"PoolName":"requires-mfa","MfaConfiguration":"ON"}),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(body["__type"], "UnsupportedOperationException");
        let (_, body) = call(&handler, &request, "ListUserPools", json!({"MaxResults":1})).await;
        assert_eq!(body["UserPools"], json!([]));

        let (status, body) = call(
            &handler,
            &request,
            "CreateUserPool",
            json!({"PoolName":"no-mfa"}),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["UserPool"]["MfaConfiguration"], "OFF");
        let id = body["UserPool"]["Id"].as_str().unwrap();
        let lookup = json!({"UserPoolId":id});
        let off = json!({"MfaConfiguration":"OFF"});
        assert_eq!(
            call(&handler, &request, "GetUserPoolMfaConfig", lookup.clone()).await,
            (200, off.clone())
        );
        assert_eq!(
            call(
                &handler,
                &request,
                "SetUserPoolMfaConfig",
                json!({"UserPoolId":id,"MfaConfiguration":"OFF","SoftwareTokenMfaConfiguration":{"Enabled":false}}),
            )
            .await,
            (200, off.clone())
        );
        for (settings, property) in [
            (json!({"MfaConfiguration":"OPTIONAL"}), "MfaConfiguration"),
            (
                json!({"SoftwareTokenMfaConfiguration":{"Enabled":true}}),
                "SoftwareTokenMfaConfiguration",
            ),
            (
                json!({"SmsMfaConfiguration":{"SmsAuthenticationMessage":"Code: {####}"}}),
                "SmsMfaConfiguration",
            ),
            (
                json!({"EmailMfaConfiguration":{"Subject":"OTP"}}),
                "EmailMfaConfiguration",
            ),
            (
                json!({"WebAuthnConfiguration":{"RelyingPartyId":"example.test"}}),
                "WebAuthnConfiguration",
            ),
        ] {
            let mut body = settings;
            body["UserPoolId"] = id.into();
            let (status, body) = call(&handler, &request, "SetUserPoolMfaConfig", body).await;
            assert_eq!(status, 400);
            assert_eq!(body["__type"], "UnsupportedOperationException");
            assert!(body["message"].as_str().unwrap().contains(property));
        }
        assert_eq!(
            call(&handler, &request, "GetUserPoolMfaConfig", lookup.clone()).await,
            (200, off)
        );
        let mut foreign_account = request.clone();
        foreign_account.account_id = "111111111111".into();
        let mut foreign_region = request.clone();
        foreign_region.region = "us-west-2".into();
        for operation in ["GetUserPoolMfaConfig", "SetUserPoolMfaConfig"] {
            for scope in [&foreign_account, &foreign_region] {
                let (status, body) = call(&handler, scope, operation, lookup.clone()).await;
                assert_eq!(status, 400);
                assert_eq!(body["__type"], "ResourceNotFoundException");
            }
            let (status, body) =
                call(&handler, &request, operation, json!({"UserPoolId":"!"})).await;
            assert_eq!(status, 400);
            assert_eq!(body["__type"], "InvalidParameterException");
        }
        assert_eq!(
            call(&handler, &request, "DeleteUserPool", lookup.clone())
                .await
                .0,
            200
        );
        let (status, body) = call(&handler, &request, "GetUserPoolMfaConfig", lookup).await;
        assert_eq!(status, 400);
        assert_eq!(body["__type"], "ResourceNotFoundException");
    }
}
