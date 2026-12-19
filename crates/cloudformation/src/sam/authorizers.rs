//! Translate SAM HTTP authentication into native v2 resources, without circular API references.
use super::*;

pub(super) fn configure(
    generated: &mut Map<String, Value>,
    api: &str,
    auth: &Value,
) -> Result<(), CfnError> {
    let auth = object(auth, "HttpApi.Auth")?;
    only_keys(
        auth,
        &["Authorizers", "DefaultAuthorizer", "EnableIamAuthorizer"],
        "HttpApi.Auth",
    )?;
    if auth
        .get("EnableIamAuthorizer")
        .is_some_and(|v| !v.is_boolean())
    {
        return Err(unsupported("EnableIamAuthorizer must be boolean"));
    }
    if let Some(definitions) = auth.get("Authorizers") {
        for (name, definition) in object(definitions, "HttpApi.Auth.Authorizers")? {
            let definition = object(definition, "HTTP authorizer")?;
            let mut props = json!({"ApiId":{"Ref":api}, "Name":name});
            if let Some(jwt) = definition.get("JwtConfiguration") {
                only_keys(
                    definition,
                    &["JwtConfiguration", "IdentitySource", "AuthorizationScopes"],
                    "JWT authorizer",
                )?;
                let jwt = object(jwt, "JwtConfiguration")?;
                only_keys(
                    jwt,
                    &["Issuer", "issuer", "Audience", "audience"],
                    "JwtConfiguration",
                )?;
                for (upper, lower) in [("Issuer", "issuer"), ("Audience", "audience")] {
                    if jwt.contains_key(upper) && jwt.contains_key(lower) {
                        return Err(unsupported("duplicate JWT configuration property"));
                    }
                    props["JwtConfiguration"][upper] = jwt
                        .get(upper)
                        .or_else(|| jwt.get(lower))
                        .ok_or_else(|| unsupported(format!("JwtConfiguration requires {upper}")))?
                        .clone();
                }
                props["AuthorizerType"] = json!("JWT");
                props["IdentitySource"] = json!([definition
                    .get("IdentitySource")
                    .cloned()
                    .unwrap_or(json!("$request.header.Authorization"))]);
            } else {
                only_keys(
                    definition,
                    &[
                        "FunctionArn",
                        "FunctionInvokeRole",
                        "AuthorizerPayloadFormatVersion",
                        "EnableSimpleResponses",
                        "EnableFunctionDefaultPermissions",
                        "Identity",
                    ],
                    "Lambda authorizer",
                )?;
                let function = definition
                    .get("FunctionArn")
                    .ok_or_else(|| unsupported("Lambda authorizer requires FunctionArn"))?;
                let format = definition
                    .get("AuthorizerPayloadFormatVersion")
                    .ok_or_else(|| {
                        unsupported("Lambda authorizer requires AuthorizerPayloadFormatVersion")
                    })?;
                props["AuthorizerType"] = json!("REQUEST");
                props["AuthorizerUri"] = json!({"Fn::Sub":["arn:${AWS::Partition}:apigateway:${AWS::Region}:lambda:path/2015-03-31/functions/${FunctionArn}/invocations", {"FunctionArn":function}]});
                props["AuthorizerPayloadFormatVersion"] = match format.as_f64() {
                    Some(1.0) => json!("1.0"),
                    Some(2.0) => json!("2.0"),
                    _ => format.clone(),
                };
                for (source, target) in [
                    ("FunctionInvokeRole", "AuthorizerCredentialsArn"),
                    ("EnableSimpleResponses", "EnableSimpleResponses"),
                ] {
                    if let Some(value) = definition.get(source) {
                        props[target] = value.clone();
                    }
                }
                if let Some(identity) = definition.get("Identity") {
                    let identity = object(identity, "Lambda authorizer Identity")?;
                    only_keys(
                        identity,
                        &["Headers", "QueryStrings", "ReauthorizeEvery"],
                        "Lambda authorizer Identity",
                    )?;
                    let mut sources = Vec::new();
                    for (field, prefix) in [
                        ("Headers", "$request.header."),
                        ("QueryStrings", "$request.querystring."),
                    ] {
                        if let Some(names) = identity.get(field) {
                            for name in names
                                .as_array()
                                .ok_or_else(|| unsupported("identity sources must be lists"))?
                            {
                                let name =
                                    name.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
                                        unsupported(
                                            "identity source names must be non-empty strings",
                                        )
                                    })?;
                                sources.push(format!("{prefix}{name}"));
                            }
                        }
                    }
                    if !sources.is_empty() {
                        props["IdentitySource"] = json!(sources);
                    }
                    if let Some(ttl) = identity.get("ReauthorizeEvery") {
                        props["AuthorizerResultTtlInSeconds"] = ttl.clone();
                    }
                }
                if let Some(permissions) = definition.get("EnableFunctionDefaultPermissions") {
                    let enabled = permissions.as_bool().ok_or_else(|| {
                        unsupported("EnableFunctionDefaultPermissions must be boolean")
                    })?;
                    if enabled {
                        add_generated(
                            generated,
                            format!("{api}{name}AuthorizerPermission"),
                            json!({
                                "Type":"AWS::Lambda::Permission", "Properties":{
                                    "FunctionName":function, "Action":"lambda:InvokeFunction", "Principal":"apigateway.amazonaws.com",
                                    "SourceArn":{"Fn::Sub":["arn:${AWS::Partition}:execute-api:${AWS::Region}:${AWS::AccountId}:${Api}/authorizers/*",{"Api":{"Ref":api}}]}
                                }
                            }),
                        )?;
                    }
                }
            }
            add_generated(
                generated,
                format!("{api}{name}Authorizer"),
                json!({"Type":"AWS::ApiGatewayV2::Authorizer", "Properties":props}),
            )?;
        }
    }
    if let Some(default) = auth.get("DefaultAuthorizer") {
        let name = default
            .as_str()
            .ok_or_else(|| unsupported("DefaultAuthorizer must be a string"))?;
        if name != "AWS_IAM" && auth.get("Authorizers").and_then(|v| v.get(name)).is_none() {
            return Err(unsupported(
                "DefaultAuthorizer must name a configured authorizer",
            ));
        }
    }
    Ok(())
}

pub(super) fn route(
    api: &str,
    original: &Map<String, Value>,
    event: &Map<String, Value>,
) -> Result<Option<Value>, CfnError> {
    let auth = original
        .get(api)
        .and_then(|v| v.pointer("/Properties/Auth"));
    let override_auth = event
        .get("Auth")
        .map(|v| object(v, "HttpApi event Auth"))
        .transpose()?;
    if let Some(value) = override_auth {
        only_keys(
            value,
            &["Authorizer", "AuthorizationScopes"],
            "HttpApi event Auth",
        )?;
    }
    let selected = override_auth
        .and_then(|v| v.get("Authorizer"))
        .or_else(|| auth.and_then(|v| v.get("DefaultAuthorizer")));
    let Some(selected) = selected else {
        return Ok(None);
    };
    let name = selected
        .as_str()
        .ok_or_else(|| unsupported("HttpApi event Authorizer must be a string"))?;
    match name {
        "NONE" => Ok(None),
        "AWS_IAM" => {
            if auth
                .and_then(|v| v.get("EnableIamAuthorizer"))
                .and_then(Value::as_bool)
                != Some(true)
            {
                return Err(unsupported("AWS_IAM requires EnableIamAuthorizer"));
            }
            Ok(Some(json!({"AuthorizationType":"AWS_IAM"})))
        }
        name => {
            let definition = auth
                .and_then(|v| v.get("Authorizers"))
                .and_then(|v| v.get(name))
                .ok_or_else(|| unsupported("HttpApi event references an unknown authorizer"))?;
            let mut route = json!({"AuthorizationType":if definition.get("JwtConfiguration").is_some() {"JWT"} else {"CUSTOM"}, "AuthorizerId":{"Ref":format!("{api}{name}Authorizer")}});
            if let Some(scopes) = override_auth
                .and_then(|v| v.get("AuthorizationScopes"))
                .or_else(|| definition.get("AuthorizationScopes"))
            {
                route["AuthorizationScopes"] = scopes.clone();
            }
            Ok(Some(route))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sam_http_auth_generates_native_authorizers_and_protected_routes_without_cycles() {
        for (name, definition, expected) in [
            (
                "LocalToken",
                json!({"FunctionArn":{"Fn::GetAtt":["AuthFunction","Arn"]},"AuthorizerPayloadFormatVersion":2.0,"EnableSimpleResponses":true,"EnableFunctionDefaultPermissions":true,"Identity":{"Headers":["Authorization"],"ReauthorizeEvery":0}}),
                "CUSTOM",
            ),
            (
                "Jwt",
                json!({"JwtConfiguration":{"issuer":"https://issuer.example.test","audience":["client"]},"AuthorizationScopes":["read"]}),
                "JWT",
            ),
        ] {
            let mut template = json!({"Transform":"AWS::Serverless-2016-10-31","Resources":{
                "Api":{"Type":"AWS::Serverless::HttpApi","Properties":{"Auth":{"DefaultAuthorizer":name,"Authorizers":{name:definition}}}},
                "AuthFunction":{"Type":"AWS::Lambda::Function","Properties":{"Runtime":"nodejs22.x","Handler":"index.handler","Role":"arn:aws:iam::000000000000:role/test","Code":{"ZipFile":"exports.handler=async()=>({isAuthorized:true});"}}},
                "Function":{"Type":"AWS::Serverless::Function","Properties":{"CodeUri":"s3://artifacts/function.zip","Runtime":"nodejs22.x","Handler":"index.handler","Role":"arn:aws:iam::000000000000:role/test","Events":{
                    "Private":{"Type":"HttpApi","Properties":{"ApiId":{"Ref":"Api"},"Path":"/private","Method":"GET"}},
                    "Public":{"Type":"HttpApi","Properties":{"ApiId":{"Ref":"Api"},"Path":"/health","Method":"GET","Auth":{"Authorizer":"NONE"}}}
                }}}
            }});
            super::super::transform(&mut template).unwrap();
            let resources = &template["Resources"];
            let authorizer = format!("Api{name}Authorizer");
            assert_eq!(
                resources[&authorizer]["Type"],
                "AWS::ApiGatewayV2::Authorizer"
            );
            assert_eq!(
                resources["FunctionPrivateRoute"]["Properties"]["AuthorizationType"],
                expected
            );
            assert_eq!(
                resources["FunctionPrivateRoute"]["Properties"]["AuthorizerId"],
                json!({"Ref":authorizer})
            );
            assert_eq!(
                resources["FunctionPrivateRoute"]["Properties"]["RouteKey"],
                "GET /private"
            );
            assert!(resources["Api"]["Properties"]["Body"]["paths"]["/private"]
                .as_object()
                .unwrap()
                .is_empty());
            assert!(resources["Api"]["Properties"]["Body"]["paths"]["/health"]["get"].is_object());
            if expected == "CUSTOM" {
                assert_eq!(
                    resources[&authorizer]["Properties"]["AuthorizerPayloadFormatVersion"],
                    "2.0"
                );
                assert_eq!(
                    resources["ApiLocalTokenAuthorizerPermission"]["Type"],
                    "AWS::Lambda::Permission"
                );
            } else {
                assert_eq!(
                    resources[&authorizer]["Properties"]["JwtConfiguration"],
                    json!({"Issuer":"https://issuer.example.test","Audience":["client"]})
                );
                assert_eq!(
                    resources["FunctionPrivateRoute"]["Properties"]["AuthorizationScopes"],
                    json!(["read"])
                );
            }
            crate::template::Template::parse(&template.to_string()).unwrap();
        }
    }

    #[test]
    fn unknown_default_authorizer_does_not_publish_partial_sam_resources() {
        let mut template = json!({"Transform":"AWS::Serverless-2016-10-31","Resources":{
            "Api":{"Type":"AWS::Serverless::HttpApi","Properties":{"Auth":{"DefaultAuthorizer":"missing"}}}
        }});
        let original = template.clone();
        assert!(super::super::transform(&mut template).is_err());
        assert_eq!(template, original);
    }
}
