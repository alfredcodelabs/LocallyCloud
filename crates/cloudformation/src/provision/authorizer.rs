//! REST and v2 authorizers use API Gateway's native lifecycle and validation.
use super::*;

const DEFAULT_AUTHORIZER_TTL_SECONDS: u64 = 300;

const FIELDS: &[(&str, &str)] = &[
    ("Name", "name"),
    ("Type", "type"),
    ("AuthorizerUri", "authorizerUri"),
    ("AuthorizerCredentials", "authorizerCredentials"),
    ("IdentitySource", "identitySource"),
    (
        "IdentityValidationExpression",
        "identityValidationExpression",
    ),
    (
        "AuthorizerResultTtlInSeconds",
        "authorizerResultTtlInSeconds",
    ),
    ("AuthType", "authType"),
    ("ProviderARNs", "providerARNs"),
];

const V2_FIELDS: &[(&str, &str)] = &[
    ("Name", "name"),
    ("AuthorizerType", "authorizerType"),
    ("AuthorizerUri", "authorizerUri"),
    ("AuthorizerCredentialsArn", "authorizerCredentialsArn"),
    (
        "AuthorizerPayloadFormatVersion",
        "authorizerPayloadFormatVersion",
    ),
    (
        "AuthorizerResultTtlInSeconds",
        "authorizerResultTtlInSeconds",
    ),
    ("EnableSimpleResponses", "enableSimpleResponses"),
    ("IdentitySource", "identitySource"),
    (
        "IdentityValidationExpression",
        "identityValidationExpression",
    ),
    ("JwtConfiguration", "jwtConfiguration"),
];

fn v2_body(logical: &str, props: &Value) -> Result<Value, CfnError> {
    let allowed: Vec<_> = std::iter::once("ApiId")
        .chain(V2_FIELDS.iter().map(|(key, _)| *key))
        .collect();
    ensure_known_properties(logical, "AWS::ApiGatewayV2::Authorizer", props, &allowed)?;
    for key in ["ApiId", "Name", "AuthorizerType"] {
        required_property(props, key, logical)?;
    }
    let mut payload = mapped_properties(props, V2_FIELDS);
    if let Some(jwt) = props.get("JwtConfiguration") {
        ensure_known_properties(logical, "JWTConfiguration", jwt, &["Audience", "Issuer"])?;
        payload["jwtConfiguration"] =
            mapped_properties(jwt, &[("Audience", "audience"), ("Issuer", "issuer")]);
    }
    Ok(payload)
}

fn body(logical: &str, props: &Value) -> Result<Value, CfnError> {
    let allowed: Vec<_> = std::iter::once("RestApiId")
        .chain(FIELDS.iter().map(|(key, _)| *key))
        .collect();
    ensure_known_properties(logical, "AWS::ApiGateway::Authorizer", props, &allowed)?;
    for key in ["RestApiId", "Name", "Type"] {
        required_property(props, key, logical)?;
    }
    Ok(mapped_properties(props, FIELDS))
}

impl Provisioner {
    pub(super) async fn apigateway_v2_authorizer(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let payload = v2_body(logical, props)?;
        let api = required_property(props, "ApiId", logical)?;
        let response = self
            .call_json(
                "apigatewayv2",
                Method::POST,
                &format!("/v2/apis/{}/authorizers", enc(&api)),
                payload,
                logical,
            )
            .await?;
        let id = required_response_string(&response, "authorizerId", logical)?;
        Ok(ResolvedResource {
            ref_value: id.clone(),
            attributes: [("AuthorizerId".into(), id)].into(),
        })
    }

    pub(super) async fn update_apigateway_v2_authorizer(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        v2_body(logical, previous)?;
        let mut payload = v2_body(logical, props)?;
        if previous.get("ApiId") != props.get("ApiId") {
            return Err(CfnError::ResourceFailed(format!(
                "Authorizer ApiId replacement is required for {logical}"
            )));
        }
        for (source, target, default) in [
            (
                "AuthorizerCredentialsArn",
                "authorizerCredentialsArn",
                Value::Null,
            ),
            (
                "AuthorizerPayloadFormatVersion",
                "authorizerPayloadFormatVersion",
                json!("2.0"),
            ),
            (
                "AuthorizerResultTtlInSeconds",
                "authorizerResultTtlInSeconds",
                json!(DEFAULT_AUTHORIZER_TTL_SECONDS),
            ),
            (
                "EnableSimpleResponses",
                "enableSimpleResponses",
                json!(false),
            ),
            (
                "IdentitySource",
                "identitySource",
                json!(["$request.header.Authorization"]),
            ),
            (
                "IdentityValidationExpression",
                "identityValidationExpression",
                Value::Null,
            ),
            ("AuthorizerUri", "authorizerUri", Value::Null),
            ("JwtConfiguration", "jwtConfiguration", Value::Null),
        ] {
            reset_removed_property(&mut payload, previous, props, source, target, default);
        }
        let api = required_property(props, "ApiId", logical)?;
        self.call_json(
            "apigatewayv2",
            Method::PATCH,
            &format!(
                "/v2/apis/{}/authorizers/{}",
                enc(&api),
                enc(&current.ref_value)
            ),
            payload,
            logical,
        )
        .await?;
        Ok(current.clone())
    }

    pub(super) async fn delete_apigateway_v2_authorizer(
        &self,
        id: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let api = required_property(props, "ApiId", id)?;
        self.delete_call(
            "apigatewayv2",
            &format!("/v2/apis/{}/authorizers/{}", enc(&api), enc(id)),
            id,
        )
        .await
    }

    pub(super) async fn apigateway_authorizer(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let payload = body(logical, props)?;
        let api = required_property(props, "RestApiId", logical)?;
        let response = self
            .call_json(
                "apigateway",
                Method::POST,
                &format!("/restapis/{}/authorizers", enc(&api)),
                payload,
                logical,
            )
            .await?;
        let id = required_response_string(&response, "id", logical)?;
        Ok(ResolvedResource {
            ref_value: id.clone(),
            attributes: [("AuthorizerId".into(), id)].into(),
        })
    }

    pub(super) async fn update_apigateway_authorizer(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        body(logical, previous)?;
        let desired = body(logical, props)?;
        if previous.get("RestApiId") != props.get("RestApiId") {
            return Err(CfnError::ResourceFailed(format!(
                "Authorizer RestApiId replacement is not implemented for {logical}"
            )));
        }
        let api = required_property(props, "RestApiId", logical)?;
        let path = format!(
            "/restapis/{}/authorizers/{}",
            enc(&api),
            enc(&current.ref_value)
        );
        let observed = self
            .call_json("apigateway", Method::GET, &path, json!({}), logical)
            .await?;
        let mut patches = Vec::new();
        for (property, field) in FIELDS {
            if previous.get(*property) == props.get(*property) {
                continue;
            }
            match desired.get(*field) {
                Some(value) => patches.push(json!({"op": if observed.get(*field).is_some() { "replace" } else { "add" }, "path":format!("/{field}"), "value":if let Some(value)=value.as_str() {value.to_string()} else {value.to_string()}})),
                None if *property == "AuthorizerResultTtlInSeconds" => patches.push(json!({"op":"replace","path":format!("/{field}"),"value":"300"})),
                None if observed.get(*field).is_some() => patches.push(json!({"op":"remove","path":format!("/{field}")})),
                None => {}
            }
        }
        if !patches.is_empty() {
            self.call_json(
                "apigateway",
                Method::PATCH,
                &path,
                json!({"patchOperations":patches}),
                logical,
            )
            .await?;
        }
        Ok(current.clone())
    }

    pub(super) async fn delete_apigateway_authorizer(
        &self,
        id: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let api = required_property(props, "RestApiId", id)?;
        self.delete_call(
            "apigateway",
            &format!("/restapis/{}/authorizers/{}", enc(&api), enc(id)),
            id,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn provisioned_http_lambda_authorizer_gates_the_backend() {
        use axum::body::Body;
        use locallycloud_core::handler::NativeHandler;
        use locallycloud_core::integration::InternalDispatcher;
        use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
        use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Default)]
        struct Lambda {
            authorizer_calls: AtomicUsize,
            backend_calls: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl NativeHandler for Lambda {
            async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
                assert!(request.uri.path().ends_with("/invocations"));
                let value = if request.uri.path().contains("authorizer") {
                    self.authorizer_calls.fetch_add(1, Ordering::SeqCst);
                    let event: Value = serde_json::from_slice(&request.body).unwrap();
                    json!({"isAuthorized": event.pointer("/headers/authorization").and_then(Value::as_str) == Some("allow")})
                } else {
                    self.backend_calls.fetch_add(1, Ordering::SeqCst);
                    json!({"statusCode":200,"body":"backend-ok"})
                };
                http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(value.to_string()))
                    .unwrap()
            }
        }
        let registry = ServiceRegistry::with_known_services();
        locallycloud_apigateway::register(&registry);
        let lambda = Arc::new(Lambda::default());
        registry.register_native(
            ServiceName::new("lambda"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            lambda.clone(),
        );
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: std::time::Duration::from_secs(1),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        )));
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let api = p
            .provision(
                "Api",
                "stack",
                "AWS::ApiGatewayV2::Api",
                &json!({"Name":"protected","ProtocolType":"HTTP"}),
            )
            .await
            .unwrap();
        let auth = p.provision("Auth", "stack", "AWS::ApiGatewayV2::Authorizer", &json!({"ApiId":api.ref_value,"Name":"token","AuthorizerType":"REQUEST",
            "AuthorizerUri":"arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:000000000000:function:authorizer/invocations",
            "AuthorizerPayloadFormatVersion":"2.0","EnableSimpleResponses":true,"AuthorizerResultTtlInSeconds":0,"IdentitySource":["$request.header.Authorization"]})).await.unwrap();
        let integration = p.provision("Integration", "stack", "AWS::ApiGatewayV2::Integration", &json!({"ApiId":api.ref_value,"IntegrationType":"AWS_PROXY",
            "IntegrationUri":"arn:aws:lambda:us-east-1:000000000000:function:backend","PayloadFormatVersion":"2.0"})).await.unwrap();
        p.provision("Route", "stack", "AWS::ApiGatewayV2::Route", &json!({"ApiId":api.ref_value,"RouteKey":"GET /health","Target":format!("integrations/{}",integration.ref_value),
            "AuthorizationType":"CUSTOM","AuthorizerId":auth.ref_value})).await.unwrap();
        p.provision(
            "Stage",
            "stack",
            "AWS::ApiGatewayV2::Stage",
            &json!({"ApiId":api.ref_value,"StageName":"$default","AutoDeploy":true}),
        )
        .await
        .unwrap();
        let gateway = registry
            .native_handler(&ServiceName::new("apigateway"))
            .unwrap();
        for (token, status, auth_calls, backend_calls) in [
            (None, 401, 0, 0),
            (Some("deny"), 403, 1, 0),
            (Some("allow"), 200, 2, 1),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                "host",
                format!("{}.execute-api.localhost", api.ref_value)
                    .parse()
                    .unwrap(),
            );
            if let Some(token) = token {
                headers.insert("authorization", token.parse().unwrap());
            }
            let response = gateway
                .handle(ServiceRequest {
                    method: Method::GET,
                    uri: "/health".parse().unwrap(),
                    headers,
                    body: Bytes::new(),
                    region: "us-east-1".into(),
                    account_id: "000000000000".into(),
                    request_id: "cfn-auth-probe".into(),
                })
                .await;
            assert_eq!(response.status().as_u16(), status);
            assert_eq!(lambda.authorizer_calls.load(Ordering::SeqCst), auth_calls);
            assert_eq!(lambda.backend_calls.load(Ordering::SeqCst), backend_calls);
        }
    }

    #[tokio::test]
    async fn v2_authorizers_create_update_replace_and_delete_through_native_api() {
        // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigatewayv2-authorizer.html
        let registry = ServiceRegistry::with_known_services();
        locallycloud_apigateway::register(&registry);
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let kind = "AWS::ApiGatewayV2::Authorizer";
        assert!(is_supported_resource_type(kind));
        let api = p
            .apigateway_v2_api("Api", &json!({"Name":"auth","ProtocolType":"HTTP"}))
            .await
            .unwrap();
        let next_api = p
            .apigateway_v2_api("NextApi", &json!({"Name":"next","ProtocolType":"HTTP"}))
            .await
            .unwrap();
        for (name, configuration) in [
            (
                "lambda",
                json!({"AuthorizerType":"REQUEST", "AuthorizerUri":"arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:000000000000:function:auth/invocations", "AuthorizerPayloadFormatVersion":"2.0", "EnableSimpleResponses":true, "AuthorizerResultTtlInSeconds":0}),
            ),
            (
                "jwt",
                json!({"AuthorizerType":"JWT", "JwtConfiguration":{"Issuer":"https://issuer.example.test","Audience":["client"]}}),
            ),
        ] {
            let mut props = configuration;
            props["Name"] = json!(name);
            props["ApiId"] = json!(api.ref_value);
            props["IdentitySource"] = json!(["$request.header.Authorization"]);
            let created = p.provision("Auth", "stack", kind, &props).await.unwrap();
            assert_eq!(created.attributes["AuthorizerId"], created.ref_value);
            let path = format!(
                "/v2/apis/{}/authorizers/{}",
                api.ref_value, created.ref_value
            );
            let observed = p
                .call_json("apigatewayv2", Method::GET, &path, Value::Null, "Auth")
                .await
                .unwrap();
            if name == "jwt" {
                assert_eq!(
                    observed["jwtConfiguration"],
                    json!({"issuer":"https://issuer.example.test","audience":["client"]})
                );
            } else {
                assert_eq!(observed["enableSimpleResponses"], true);
            }
            let mut changed = props.clone();
            changed["Name"] = json!(format!("{name}-updated"));
            changed["IdentitySource"] = json!(["$request.header.X-Token"]);
            if name == "lambda" {
                changed
                    .as_object_mut()
                    .unwrap()
                    .remove("EnableSimpleResponses");
            }
            let updated = p
                .update(
                    "Auth",
                    kind,
                    &created,
                    &props,
                    &changed,
                    Replacement::Update(ResourcePolicy::Delete),
                )
                .await
                .unwrap();
            assert_eq!(updated.ref_value, created.ref_value);
            let observed = p
                .call_json("apigatewayv2", Method::GET, &path, Value::Null, "Auth")
                .await
                .unwrap();
            assert_eq!(observed["name"], changed["Name"]);
            assert_eq!(observed["identitySource"], changed["IdentitySource"]);
            if name == "lambda" {
                assert_eq!(observed["enableSimpleResponses"], false);
            }
            let mut replaced_props = changed.clone();
            replaced_props["ApiId"] = json!(next_api.ref_value);
            let replaced = p
                .update(
                    "Auth",
                    kind,
                    &updated,
                    &changed,
                    &replaced_props,
                    Replacement::Update(ResourcePolicy::Delete),
                )
                .await
                .unwrap();
            assert_ne!(replaced.ref_value, updated.ref_value);
            // Deferred replacement keeps the original until the enclosing update succeeds.
            assert!(p
                .call_json("apigatewayv2", Method::GET, &path, Value::Null, "Auth")
                .await
                .is_ok());
            p.delete_apigateway_v2_authorizer(&updated.ref_value, &changed)
                .await
                .unwrap();
            p.delete_apigateway_v2_authorizer(&replaced.ref_value, &replaced_props)
                .await
                .unwrap();
            p.delete_apigateway_v2_authorizer(&replaced.ref_value, &replaced_props)
                .await
                .unwrap();
            assert!(p
                .call_json("apigatewayv2", Method::GET, &path, Value::Null, "Auth")
                .await
                .is_err());
        }
    }
    #[tokio::test]
    async fn authorizer_lifecycle_uses_native_configuration() {
        let registry = ServiceRegistry::with_known_services();
        locallycloud_apigateway::register(&registry);
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let api = p
            .apigateway_rest_api("Api", &json!({"Name":"review"}))
            .await
            .unwrap();
        let props = json!({"RestApiId":api.ref_value,"Name":"token","Type":"TOKEN","IdentitySource":"method.request.header.Auth","AuthorizerUri":"arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:000000000000:function:auth/invocations","AuthorizerResultTtlInSeconds":0});
        let resource = p.apigateway_authorizer("Auth", &props).await.unwrap();
        assert_eq!(resource.attributes["AuthorizerId"], resource.ref_value);
        let mut updated = props.clone();
        updated["Name"] = json!("request");
        updated["Type"] = json!("REQUEST");
        updated["AuthorizerResultTtlInSeconds"] = json!(60);
        p.update_apigateway_authorizer("Auth", &resource, &props, &updated)
            .await
            .unwrap();
        let path = format!(
            "/restapis/{}/authorizers/{}",
            api.ref_value, resource.ref_value
        );
        let found = p
            .call_json("apigateway", Method::GET, &path, json!({}), "Auth")
            .await
            .unwrap();
        assert_eq!(found["name"], "request");
        assert_eq!(found["type"], "REQUEST");
        assert_eq!(found["authorizerResultTtlInSeconds"], 60);
        p.delete_apigateway_authorizer(&resource.ref_value, &updated)
            .await
            .unwrap();
        p.delete_apigateway_authorizer(&resource.ref_value, &updated)
            .await
            .unwrap();
        assert!(p
            .call_json("apigateway", Method::GET, &path, json!({}), "Auth")
            .await
            .is_err());
    }
}
