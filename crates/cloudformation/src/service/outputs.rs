//! Keep generated API invocation outputs usable locally, without rewriting resource properties.
use super::*;

pub(super) fn resolve_value(
    value: &Value,
    ctx: &ResolveCtx<'_>,
    endpoint: &str,
) -> Result<String, CfnError> {
    let resolved = crate::template::resolve_to_string(value, ctx)?;
    let Ok(uri) = resolved.parse::<http::Uri>() else {
        return Ok(resolved);
    };
    let websocket = match uri.scheme_str() {
        Some("http" | "https") => false,
        Some("ws" | "wss") => true,
        _ => return Ok(resolved),
    };
    let Some(authority) = uri.authority().filter(|v| !v.as_str().contains('@')) else {
        return Ok(resolved);
    };
    let owned = ctx.resources.iter().find(|(logical, resource)| {
        matches!(
            ctx.template.and_then(|t| t.resource_type(logical)),
            Some("AWS::ApiGatewayV2::Api" | "AWS::ApiGateway::RestApi")
        ) && (authority.host().eq_ignore_ascii_case(&format!(
            "{}.execute-api.{}.amazonaws.com",
            resource.ref_value, ctx.region
        )) || authority
            .host()
            .eq_ignore_ascii_case(&format!("{}.execute-api.localhost", resource.ref_value))
            || authority.host().eq_ignore_ascii_case(&format!(
                "{}.execute-api.{}.amazonaws.localhost",
                resource.ref_value, ctx.region
            )))
    });
    let Some((_, resource)) = owned else {
        return Ok(resolved);
    };
    let Some((_, rest)) = resolved.split_once("://") else {
        return Ok(resolved);
    };
    let Some(suffix) = rest.get(authority.as_str().len()..) else {
        return Ok(resolved);
    };
    let local = locallycloud_core::endpoint::ApiGatewayEndpoint::parse(endpoint)
        .map_err(|_| CfnError::Internal)?;
    Ok(format!(
        "{}{suffix}",
        local.url(&resource.ref_value, ctx.region, websocket)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framework_join_and_sub_outputs_use_local_origin_and_preserve_stage_path_and_query() {
        for kind in ["AWS::ApiGatewayV2::Api", "AWS::ApiGateway::RestApi"] {
            let template = Template::parse(
                &serde_json::json!({"Resources":{"Api":{"Type":kind}}}).to_string(),
            )
            .unwrap();
            let resources = BTreeMap::from([(
                "Api".into(),
                ResolvedResource {
                    ref_value: "api123".into(),
                    attributes: BTreeMap::from([(
                        "ApiEndpoint".into(),
                        "https://api123.execute-api.us-east-1.amazonaws.com".into(),
                    )]),
                },
            )]);
            let empty = BTreeMap::new();
            let ctx = ResolveCtx {
                template: Some(&template),
                exports: None,
                region: "us-east-1",
                account: "000000000000",
                stack_name: "probe",
                partition: "aws",
                resources: &resources,
                parameters: &empty,
                conditions: &BTreeMap::new(),
            };
            // Open Serverless compiles HttpApiUrl with Join rather than GetAtt ApiEndpoint.
            let join = serde_json::json!({"Fn::Join":["",["https://",{"Ref":"Api"},".execute-api.",{"Ref":"AWS::Region"},".",{"Ref":"AWS::URLSuffix"}]]});
            assert_eq!(
                resolve_value(&join, &ctx, "https://aws.localhost:14566").unwrap(),
                "https://api123.execute-api.us-east-1.amazonaws.localhost:14566"
            );
            let sub = serde_json::json!({"Fn::Sub":"https://${Api}.execute-api.${AWS::Region}.${AWS::URLSuffix}/isolated/health?mode=1"});
            assert_eq!(
                resolve_value(&sub, &ctx, "http://127.0.0.1:24566").unwrap(),
                "http://api123.execute-api.us-east-1.amazonaws.localhost:24566/isolated/health?mode=1"
            );
            let att = serde_json::json!({"Fn::GetAtt":["Api","ApiEndpoint"]});
            assert_eq!(
                resolve_value(&att, &ctx, "https://aws.localhost:14566").unwrap(),
                "https://api123.execute-api.us-east-1.amazonaws.localhost:14566"
            );
            // General intrinsic resolution stays faithful, including resource properties.
            assert_eq!(
                crate::template::resolve_to_string(&sub, &ctx).unwrap(),
                "https://api123.execute-api.us-east-1.amazonaws.com/isolated/health?mode=1"
            );
        }
    }

    #[test]
    fn output_normalization_preserves_foreign_urls_arns_and_non_api_resources() {
        let template =
            Template::parse(r#"{"Resources":{"Api":{"Type":"AWS::SQS::Queue"}}}"#).unwrap();
        let resources = BTreeMap::from([(
            "Api".into(),
            ResolvedResource {
                ref_value: "api123".into(),
                attributes: BTreeMap::new(),
            },
        )]);
        let empty = BTreeMap::new();
        let ctx = ResolveCtx {
            template: Some(&template),
            exports: None,
            region: "us-east-1",
            account: "000000000000",
            stack_name: "probe",
            partition: "aws",
            resources: &resources,
            parameters: &empty,
            conditions: &BTreeMap::new(),
        };
        for value in [
            "https://api123.execute-api.us-east-1.amazonaws.com/health",
            "https://foreign.execute-api.us-east-1.amazonaws.com",
            "https://api123.execute-api.us-east-1.amazonaws.com.evil/",
            "arn:aws:execute-api:us-east-1:000000000000:api123",
        ] {
            assert_eq!(
                resolve_value(
                    &Value::String(value.into()),
                    &ctx,
                    "https://aws.localhost:14566"
                )
                .unwrap(),
                value
            );
        }
        let native_template =
            Template::parse(r#"{"Resources":{"Api":{"Type":"AWS::ApiGatewayV2::Api"}}}"#).unwrap();
        let native = ResolveCtx {
            template: Some(&native_template),
            ..ctx
        };
        for value in [
            "https://foreign.execute-api.us-east-1.amazonaws.com",
            "https://api123.execute-api.us-west-2.amazonaws.com",
            "https://api123.execute-api.us-east-1.amazonaws.com.evil/",
            "https://user:password@api123.execute-api.us-east-1.amazonaws.com/",
            "arn:aws:execute-api:us-east-1:000000000000:api123",
        ] {
            assert_eq!(
                resolve_value(
                    &Value::String(value.into()),
                    &native,
                    "https://aws.localhost:14566"
                )
                .unwrap(),
                value
            );
        }
    }
}
