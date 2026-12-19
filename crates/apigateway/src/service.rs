//! API Gateway service handler. The v1 REST and v2 (HTTP/WebSocket) control planes sign with
//! the `apigateway` service name and speak REST-JSON; the operation is resolved from the HTTP
//! method + path. The v2 HTTP invoke path signs as `execute-api` and is recognised by the
//! `*.execute-api.*` host; it is dispatched to the execute module. The WebSocket runtime is a
//! later increment.

use std::sync::{Arc, RwLock, Weak};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::response::Response;
use http::Method;
use serde_json::Value;

use locallycloud_cognito::CognitoHandler;
use locallycloud_core::handler::{NativeHandler, PrivateApiIngress, ServiceRequest};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use locallycloud_wafv2::{StageResolver, WafEvaluator};

use crate::auth::JwtValidator;
use crate::domains::DomainBindings;
use crate::error::ApiGwError;
use crate::execute::{self, ExecuteCtx};
use crate::stage_path::control_stage_path;
use crate::store::ApiGwStore;
use crate::v1::Ctx;
use crate::{v1, v2, websocket};

pub(crate) struct ApiGwHandler {
    invoke_endpoint: crate::endpoint::InvokeEndpoint,
    store: Arc<ApiGwStore>,
    validator: JwtValidator,
    http: crate::http_integration::HttpIntegrationClient,
    registry: Weak<ServiceRegistry>,
    waf: RwLock<Option<Weak<dyn WafEvaluator>>>,
    domains: DomainBindings,
    persistence: Option<crate::store::Persistence>,
    configuration_gate: tokio::sync::RwLock<()>,
    trace_sampler: crate::xray::Sampler,
}

#[derive(Clone)]
pub struct ApiGatewayWafBinding {
    handler: Arc<ApiGwHandler>,
}

impl ApiGatewayWafBinding {
    pub async fn tls_certificate_arn(
        &self,
        account: &str,
        hostname: &str,
    ) -> Option<(String, String)> {
        self.handler.domains.certificate(account, hostname)
    }

    pub fn regional_alias_registered(&self, account: &str, target: &str, zone: &str) -> bool {
        self.handler.domains.alias_registered(account, target, zone)
    }

    pub fn set_cognito_jwks(&self, provider: Arc<CognitoHandler>) {
        self.handler.validator.set_local_cognito(provider);
    }

    pub fn set_waf_evaluator(&self, evaluator: Arc<dyn WafEvaluator>) {
        *self.handler.waf.write().expect("WAF binding lock poisoned") =
            Some(Arc::downgrade(&evaluator));
    }
}

impl StageResolver for ApiGatewayWafBinding {
    fn stage_exists(&self, account_id: &str, region: &str, stage_arn: &str) -> bool {
        let Ok(_configuration) = self.handler.configuration_gate.try_read() else {
            return false;
        };
        let prefix = format!("arn:aws:apigateway:{region}::/restapis/");
        let Some((api_id, stage)) = stage_arn
            .strip_prefix(&prefix)
            .and_then(|tail| tail.split_once("/stages/"))
        else {
            return false;
        };
        if api_id.is_empty() || api_id.contains('/') || stage.is_empty() || stage.contains('/') {
            return false;
        }
        self.handler
            .store
            .rest(account_id, region, api_id)
            .and_then(|record| {
                record
                    .try_read()
                    .ok()
                    .map(|record| record.stages.contains_key(stage))
            })
            .unwrap_or(false)
    }
}

impl ApiGwHandler {
    async fn detach_stage_binding(
        &self,
        request: &ServiceRequest,
        arn: &str,
    ) -> Result<(), ApiGwError> {
        let evaluator = {
            let binding = self
                .waf
                .read()
                .map_err(|_| ApiGwError::Internal("WAF evaluator unavailable".into()))?;
            binding
                .as_ref()
                .map(|evaluator| {
                    evaluator
                        .upgrade()
                        .ok_or_else(|| ApiGwError::Internal("WAF evaluator unavailable".into()))
                })
                .transpose()?
        };
        if let Some(evaluator) = evaluator {
            evaluator
                .detach_stage(&request.account_id, &request.region, arn)
                .await
                .map_err(|_| ApiGwError::Internal("WAF association cleanup failed".into()))?;
        }
        Ok(())
    }

    async fn new_stage_arn(
        &self,
        request: &ServiceRequest,
        segments: &[&str],
        body: &Value,
    ) -> Option<String> {
        if request.method != Method::POST {
            return None;
        }
        let ["restapis", api_id, "stages" | "deployments"] = segments else {
            return None;
        };
        let stage = body
            .get("stageName")?
            .as_str()
            .filter(|name| !name.is_empty())?;
        let api = self
            .store
            .rest(&request.account_id, &request.region, api_id)?;
        let exists = api.read().await.stages.contains_key(stage);
        (!exists).then(|| {
            format!(
                "arn:aws:apigateway:{}::/restapis/{api_id}/stages/{stage}",
                request.region
            )
        })
    }

    async fn detach_deleted_stage(
        &self,
        request: &ServiceRequest,
        segments: &[&str],
    ) -> Result<(), ApiGwError> {
        if request.method != Method::DELETE {
            return Ok(());
        }
        let ["restapis", api_id, "stages", stage] = segments else {
            return Ok(());
        };
        let arn = format!(
            "arn:aws:apigateway:{}::/restapis/{api_id}/stages/{stage}",
            request.region
        );
        self.detach_stage_binding(request, &arn).await
    }

    fn authorize_roles(
        &self,
        request: &ServiceRequest,
        segments: &[&str],
        body: &Value,
    ) -> Result<(), ApiGwError> {
        if !matches!(request.method, Method::POST | Method::PUT | Method::PATCH) {
            return Ok(());
        }
        let mut roles = [
            "credentials",
            "credentialsArn",
            "authorizerCredentials",
            "authorizerCredentialsArn",
        ]
        .into_iter()
        .filter_map(|key| body.get(key).and_then(Value::as_str))
        .collect::<Vec<_>>();
        for patch in body
            .get("patchOperations")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let field = patch.get("path").and_then(Value::as_str);
            if patch.get("op").and_then(Value::as_str) == Some("remove") {
                continue;
            }
            if matches!(
                field,
                Some(
                    "/credentials"
                        | "/credentialsArn"
                        | "/authorizerCredentials"
                        | "/authorizerCredentialsArn"
                )
            ) || (segments == ["account"] && field == Some("/cloudwatchRoleArn"))
            {
                if let Some(role) = patch.get("value").and_then(Value::as_str) {
                    roles.push(role);
                }
            }
        }
        if roles.is_empty() {
            return Ok(());
        }
        let Some(evaluator) = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
        else {
            return Ok(());
        };
        if !evaluator.strict_sigv4_required() {
            return Ok(());
        }
        if ![
            "x-locallycloud-verified-external-sigv4",
            "x-locallycloud-verified-internal-scope",
        ]
        .iter()
        .any(|header| {
            request
                .headers
                .get(*header)
                .is_some_and(|value| value == "1")
        }) {
            return Err(ApiGwError::Forbidden(
                "A verified identity is required to assign an API Gateway role".into(),
            ));
        }
        let caller = locallycloud_core::integration::RequestIdentity {
            account_id: request.account_id.clone(),
            access_key_id: request
                .headers
                .get(http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(
                    locallycloud_core::integration::RequestIdentity::access_key_from_authorization,
                ),
            arn: None,
        };
        roles.sort_unstable();
        roles.dedup();
        for role in roles.into_iter().filter(|role| !role.is_empty()) {
            let prefix = format!("arn:aws:iam::{}:role/", request.account_id);
            if role
                .strip_prefix(&prefix)
                .is_none_or(|name| name.is_empty())
            {
                return Err(ApiGwError::Forbidden(
                    "API Gateway roles must belong to the caller account".into(),
                ));
            }
            if segments == ["account"] {
                evaluator.authorize_service_role_assignment(locallycloud_core::integration::authorization::ServiceRoleAuthorizationRequest {
 execution_region: Some(request.region.clone()),
delegated_caller: locallycloud_core::integration::identity::trusted_role(request),
caller_context: locallycloud_core::integration::request_context::verified_request_context(request),
                    caller: caller.clone(), role_arn: role.into(), service_principal: "apigateway.amazonaws.com".into(),
                    source_arn: None, action: "logs:PutLogEvents".into(), resource: "*".into(),
                }).map_err(|_| ApiGwError::Forbidden("Not authorized to assign the API Gateway logging role".into()))?;
                continue;
            }
            evaluator
                .authorize_explained(
                    locallycloud_core::integration::authorization::AuthorizationRequest {
                        request_identity: caller.clone(),
                        delegated_identity: locallycloud_core::integration::identity::trusted_role(
                            request,
                        ),
                        source_service: "apigateway".into(),
                        action: "iam:PassRole".into(),
                        resource: role.into(),
                        context: {
                            let mut context = locallycloud_core::integration::request_context::verified_request_context(request);
                            context.insert("iam:passedtoservice".into(), vec!["apigateway.amazonaws.com".into()]);
                            context
                        },
                    },
                )
                .map_err(|refusal| {
                    ApiGwError::refused(refusal, crate::error::UNEXPLAINED_ROLE_DENIAL)
                })?;
        }
        Ok(())
    }

    pub(crate) fn new(registry: Weak<ServiceRegistry>) -> Self {
        let http = crate::http_integration::HttpIntegrationClient::with_config(
            &crate::ApiGatewayConfig::default(),
            &[],
        )
        .expect("default HTTP integration policy is valid");
        ApiGwHandler {
            store: Arc::new(ApiGwStore::new()),
            validator: JwtValidator::new(),
            http,
            registry,
            waf: RwLock::new(None),
            domains: DomainBindings::default(),
            persistence: None,
            configuration_gate: tokio::sync::RwLock::new(()),
            trace_sampler: crate::xray::Sampler::default(),
            invoke_endpoint: crate::endpoint::InvokeEndpoint::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn store(&self) -> &ApiGwStore {
        &self.store
    }

    async fn route(
        &self,
        method: &Method,
        segs: &[&str],
        query: Option<&str>,
        ctx: &Ctx<'_>,
        body: &Value,
    ) -> (Option<&'static str>, Result<(u16, Value), ApiGwError>) {
        match segs.first().copied() {
            Some("tags") => (
                None,
                crate::tags::route(
                    method,
                    &segs.iter().skip(1).copied().collect::<Vec<_>>().join("/"),
                    query,
                    ctx,
                    body,
                )
                .await,
            ),
            Some(
                "restapis"
                | "account"
                | "apikeys"
                | "usageplans"
                | "domainnames"
                | "domainnameaccessassociations",
            ) => route_v1(method, segs, query, ctx, body).await,
            Some("v2") => route_v2(method, segs, ctx, body).await,
            _ => (
                None,
                Err(ApiGwError::NotFound("Unknown API Gateway resource".into())),
            ),
        }
    }
}

async fn route_v1(
    method: &Method,
    segs: &[&str],
    query: Option<&str>,
    ctx: &Ctx<'_>,
    body: &Value,
) -> (Option<&'static str>, Result<(u16, Value), ApiGwError>) {
    match (method, segs) {
        (&Method::GET, ["account"]) => (Some("GetAccount"), v1::get_account(ctx).await),
        (&Method::PATCH, ["account"]) => {
            (Some("UpdateAccount"), v1::update_account(ctx, body).await)
        }
        (&Method::POST, ["restapis"]) => {
            (Some("CreateRestApi"), v1::create_rest_api(ctx, body).await)
        }
        (&Method::GET, ["restapis"]) => (Some("GetRestApis"), v1::get_rest_apis(ctx).await),
        (&Method::GET, ["restapis", id]) => (Some("GetRestApi"), v1::get_rest_api(ctx, id).await),
        (&Method::PATCH, ["restapis", id]) => (
            Some("UpdateRestApi"),
            v1::update_rest_api(ctx, id, body).await,
        ),
        (&Method::DELETE, ["restapis", id]) => {
            (Some("DeleteRestApi"), v1::delete_rest_api(ctx, id).await)
        }
        (&Method::GET, ["restapis", id, "resources"]) => {
            (Some("GetResources"), v1::get_resources(ctx, id).await)
        }
        (&Method::POST, ["restapis", id, "resources", parent]) => (Some("CreateResource"), {
            v1::create_resource(ctx, id, parent, body).await
        }),
        (&Method::GET, ["restapis", id, "resources", rid]) => {
            (Some("GetResource"), v1::get_resource(ctx, id, rid).await)
        }
        (&Method::DELETE, ["restapis", id, "resources", rid]) => (Some("DeleteResource"), {
            v1::delete_resource(ctx, id, rid).await
        }),
        (&Method::PUT, ["restapis", id, "resources", rid, "methods", m]) => (Some("PutMethod"), {
            v1::put_method(ctx, id, rid, m, body).await
        }),
        (&Method::PATCH, ["restapis", id, "resources", rid, "methods", m]) => {
            (Some("UpdateMethod"), {
                v1::update_method(ctx, id, rid, m, body).await
            })
        }
        (&Method::GET, ["restapis", id, "resources", rid, "methods", m]) => {
            (Some("GetMethod"), { v1::get_method(ctx, id, rid, m).await })
        }
        (&Method::DELETE, ["restapis", id, "resources", rid, "methods", m]) => {
            (Some("DeleteMethod"), {
                v1::delete_method(ctx, id, rid, m).await
            })
        }
        (&Method::PUT, ["restapis", id, "resources", rid, "methods", m, "integration"]) => {
            (Some("PutIntegration"), {
                v1::put_integration(ctx, id, rid, m, body).await
            })
        }
        (&Method::GET, ["restapis", id, "resources", rid, "methods", m, "integration"]) => {
            (Some("GetIntegration"), {
                v1::get_integration(ctx, id, rid, m).await
            })
        }
        (&Method::PUT, ["restapis", id, "resources", rid, "methods", m, "responses", sc]) => {
            (Some("PutMethodResponse"), {
                v1::put_method_response(ctx, id, rid, m, sc, body).await
            })
        }
        (&Method::GET, ["restapis", id, "resources", rid, "methods", m, "responses", sc]) => {
            (Some("GetMethodResponse"), {
                v1::get_method_response(ctx, id, rid, m, sc).await
            })
        }
        (
            &Method::PUT,
            ["restapis", id, "resources", rid, "methods", m, "integration", "responses", sc],
        ) => (
            Some("PutIntegrationResponse"),
            v1::put_integration_response(ctx, id, rid, m, sc, body).await,
        ),
        (
            &Method::GET,
            ["restapis", id, "resources", rid, "methods", m, "integration", "responses", sc],
        ) => (
            Some("GetIntegrationResponse"),
            v1::get_integration_response(ctx, id, rid, m, sc).await,
        ),
        (&Method::POST, ["restapis", id, "deployments"]) => (Some("CreateDeployment"), {
            v1::create_deployment(ctx, id, body).await
        }),
        (&Method::GET, ["restapis", id, "deployments"]) => {
            (Some("GetDeployments"), v1::get_deployments(ctx, id).await)
        }
        (&Method::GET, ["restapis", id, "deployments", dep]) => (Some("GetDeployment"), {
            v1::get_deployment(ctx, id, dep).await
        }),
        (&Method::DELETE, ["restapis", id, "deployments", dep]) => (Some("DeleteDeployment"), {
            v1::delete_deployment(ctx, id, dep).await
        }),
        (&Method::POST, ["restapis", id, "stages"]) => {
            (Some("CreateStage"), v1::create_stage(ctx, id, body).await)
        }
        (&Method::GET, ["restapis", id, "stages"]) => {
            (Some("GetStages"), v1::get_stages(ctx, id).await)
        }
        (&Method::GET, ["restapis", id, "stages", name]) => {
            (Some("GetStage"), v1::get_stage(ctx, id, name).await)
        }
        (&Method::PATCH, ["restapis", id, "stages", name]) => (Some("UpdateStage"), {
            v1::update_stage(ctx, id, name, body).await
        }),
        (&Method::DELETE, ["restapis", id, "stages", name]) => (Some("DeleteStage"), {
            v1::delete_stage(ctx, id, name).await
        }),
        (&Method::POST, ["restapis", id, "authorizers"]) => (Some("CreateAuthorizer"), {
            v1::create_authorizer(ctx, id, body).await
        }),
        (&Method::GET, ["restapis", id, "authorizers"]) => {
            (Some("GetAuthorizers"), v1::get_authorizers(ctx, id).await)
        }
        (&Method::GET, ["restapis", id, "authorizers", aid]) => (Some("GetAuthorizer"), {
            v1::get_authorizer(ctx, id, aid).await
        }),
        (&Method::PATCH, ["restapis", id, "authorizers", aid]) => (Some("UpdateAuthorizer"), {
            v1::update_authorizer(ctx, id, aid, body).await
        }),
        (&Method::DELETE, ["restapis", id, "authorizers", aid]) => (Some("DeleteAuthorizer"), {
            v1::delete_authorizer(ctx, id, aid).await
        }),
        (&Method::POST, ["restapis", id, "models"]) => {
            (Some("CreateModel"), v1::create_model(ctx, id, body).await)
        }
        (&Method::GET, ["restapis", id, "models"]) => {
            (Some("GetModels"), v1::get_models(ctx, id).await)
        }
        (&Method::GET, ["restapis", id, "models", name]) => {
            (Some("GetModel"), v1::get_model(ctx, id, name).await)
        }
        (&Method::PATCH, ["restapis", id, "models", name]) => (Some("UpdateModel"), {
            v1::update_model(ctx, id, name, body).await
        }),
        (&Method::DELETE, ["restapis", id, "models", name]) => (Some("DeleteModel"), {
            v1::delete_model(ctx, id, name).await
        }),
        (&Method::POST, ["restapis", id, "requestvalidators"]) => {
            (Some("CreateRequestValidator"), {
                v1::create_request_validator(ctx, id, body).await
            })
        }
        (&Method::GET, ["restapis", id, "requestvalidators"]) => (Some("GetRequestValidators"), {
            v1::get_request_validators(ctx, id).await
        }),
        (&Method::GET, ["restapis", id, "requestvalidators", vid]) => {
            (Some("GetRequestValidator"), {
                v1::get_request_validator(ctx, id, vid).await
            })
        }
        (&Method::PATCH, ["restapis", id, "requestvalidators", vid]) => {
            (Some("UpdateRequestValidator"), {
                v1::update_request_validator(ctx, id, vid, body).await
            })
        }
        (&Method::DELETE, ["restapis", id, "requestvalidators", vid]) => {
            (Some("DeleteRequestValidator"), {
                v1::delete_request_validator(ctx, id, vid).await
            })
        }
        (&Method::PUT, ["restapis", id, "gatewayresponses", response_type]) => {
            (Some("PutGatewayResponse"), {
                v1::put_gateway_response(ctx, id, response_type, body).await
            })
        }
        (&Method::GET, ["restapis", id, "gatewayresponses"]) => (Some("GetGatewayResponses"), {
            v1::get_gateway_responses(ctx, id).await
        }),
        (&Method::GET, ["restapis", id, "gatewayresponses", response_type]) => {
            (Some("GetGatewayResponse"), {
                v1::get_gateway_response(ctx, id, response_type).await
            })
        }
        (&Method::POST, ["apikeys"]) => (Some("CreateApiKey"), v1::create_api_key(ctx, body).await),
        (&Method::GET, ["apikeys"]) => (Some("GetApiKeys"), {
            v1::get_api_keys(ctx, query_flag(query, "includeValues")).await
        }),
        (&Method::GET, ["apikeys", id]) => (Some("GetApiKey"), {
            v1::get_api_key(ctx, id, query_flag(query, "includeValue")).await
        }),
        (&Method::PATCH, ["apikeys", id]) => (
            Some("UpdateApiKey"),
            v1::update_api_key(ctx, id, body).await,
        ),
        (&Method::DELETE, ["apikeys", id]) => {
            (Some("DeleteApiKey"), v1::delete_api_key(ctx, id).await)
        }
        (&Method::POST, ["usageplans"]) => (
            Some("CreateUsagePlan"),
            v1::create_usage_plan(ctx, body).await,
        ),
        (&Method::GET, ["usageplans"]) => (Some("GetUsagePlans"), v1::get_usage_plans(ctx).await),
        (&Method::GET, ["usageplans", id]) => {
            (Some("GetUsagePlan"), v1::get_usage_plan(ctx, id).await)
        }
        (&Method::PATCH, ["usageplans", id]) => (
            Some("UpdateUsagePlan"),
            v1::update_usage_plan(ctx, id, body).await,
        ),
        (&Method::DELETE, ["usageplans", id]) => (
            Some("DeleteUsagePlan"),
            v1::delete_usage_plan(ctx, id).await,
        ),
        (&Method::POST, ["usageplans", id, "keys"]) => (Some("CreateUsagePlanKey"), {
            v1::create_usage_plan_key(ctx, id, body).await
        }),
        (&Method::GET, ["usageplans", id, "keys"]) => (
            Some("GetUsagePlanKeys"),
            v1::get_usage_plan_keys(ctx, id).await,
        ),
        (&Method::GET, ["usageplans", id, "keys", key]) => (Some("GetUsagePlanKey"), {
            v1::get_usage_plan_key(ctx, id, key).await
        }),
        (&Method::DELETE, ["usageplans", id, "keys", key]) => (Some("DeleteUsagePlanKey"), {
            v1::delete_usage_plan_key(ctx, id, key).await
        }),
        (&Method::POST, ["domainnames"]) => (
            Some("CreateDomainName"),
            v1::create_domain_name(ctx, body).await,
        ),
        (&Method::GET, ["domainnames"]) => {
            (Some("GetDomainNames"), v1::get_domain_names(ctx).await)
        }
        (&Method::GET, ["domainnames", name]) => (Some("GetDomainName"), {
            let id = query_value(query, "domainNameId");
            v1::get_domain_name(ctx, name, id.as_deref()).await
        }),
        (&Method::PATCH, ["domainnames", name]) => (Some("UpdateDomainName"), {
            let id = query_value(query, "domainNameId");
            v1::update_domain_name(ctx, name, id.as_deref(), body).await
        }),
        (&Method::DELETE, ["domainnames", name]) => (Some("DeleteDomainName"), {
            let id = query_value(query, "domainNameId");
            v1::delete_domain_name(ctx, name, id.as_deref()).await
        }),
        (&Method::POST, ["domainnameaccessassociations"]) => {
            (Some("CreateDomainNameAccessAssociation"), {
                v1::create_domain_name_access_association(ctx, body).await
            })
        }
        (&Method::GET, ["domainnameaccessassociations"]) => {
            (Some("GetDomainNameAccessAssociations"), {
                let owner = query_value(query, "resourceOwner");
                let limit = query_value(query, "limit");
                let position = query_value(query, "position");
                v1::get_domain_name_access_associations(
                    ctx,
                    owner.as_deref(),
                    limit.as_deref(),
                    position.as_deref(),
                )
                .await
            })
        }
        (&Method::DELETE, ["domainnameaccessassociations", arn @ ..]) if !arn.is_empty() => {
            (Some("DeleteDomainNameAccessAssociation"), {
                let encoded = arn.join("/").replace('+', "%2B");
                let decoded = crate::proxy_event::percent_decode(&encoded);
                v1::delete_domain_name_access_association(ctx, &decoded).await
            })
        }
        (&Method::POST, ["domainnames", name, "basepathmappings"]) => {
            (Some("CreateBasePathMapping"), {
                let id = query_value(query, "domainNameId");
                v1::create_base_path_mapping(ctx, name, id.as_deref(), body).await
            })
        }
        (&Method::GET, ["domainnames", name, "basepathmappings"]) => {
            (Some("GetBasePathMappings"), {
                let id = query_value(query, "domainNameId");
                v1::get_base_path_mappings(ctx, name, id.as_deref()).await
            })
        }
        (&Method::GET, ["domainnames", name, "basepathmappings", base]) => {
            (Some("GetBasePathMapping"), {
                let id = query_value(query, "domainNameId");
                v1::get_base_path_mapping(ctx, name, id.as_deref(), base).await
            })
        }
        (&Method::PATCH, ["domainnames", name, "basepathmappings", base]) => {
            (Some("UpdateBasePathMapping"), {
                let id = query_value(query, "domainNameId");
                v1::update_base_path_mapping(ctx, name, id.as_deref(), base, body).await
            })
        }
        (&Method::DELETE, ["domainnames", name, "basepathmappings", base]) => {
            (Some("DeleteBasePathMapping"), {
                let id = query_value(query, "domainNameId");
                v1::delete_base_path_mapping(ctx, name, id.as_deref(), base).await
            })
        }
        _ => (
            None,
            Err(ApiGwError::NotFound(
                "Unknown API Gateway v1 operation".into(),
            )),
        ),
    }
}

async fn route_v2(
    method: &Method,
    segs: &[&str],
    ctx: &Ctx<'_>,
    body: &Value,
) -> (Option<&'static str>, Result<(u16, Value), ApiGwError>) {
    match (method, segs) {
        (&Method::POST, ["v2", "apis"]) => (Some("CreateApi"), v2::create_api(ctx, body).await),
        (&Method::GET, ["v2", "apis"]) => (Some("GetApis"), v2::get_apis(ctx).await),
        (&Method::GET, ["v2", "apis", id]) => (Some("GetApi"), v2::get_api(ctx, id).await),
        (&Method::PATCH, ["v2", "apis", id]) => {
            (Some("UpdateApi"), v2::update_api(ctx, id, body).await)
        }
        (&Method::DELETE, ["v2", "apis", id]) => (Some("DeleteApi"), v2::delete_api(ctx, id).await),
        (&Method::POST, ["v2", "apis", id, "routes"]) => {
            (Some("CreateRoute"), v2::create_route(ctx, id, body).await)
        }
        (&Method::GET, ["v2", "apis", id, "routes"]) => {
            (Some("GetRoutes"), v2::get_routes(ctx, id).await)
        }
        (&Method::GET, ["v2", "apis", id, "routes", rid]) => {
            (Some("GetRoute"), v2::get_route(ctx, id, rid).await)
        }
        (&Method::PATCH, ["v2", "apis", id, "routes", rid]) => (Some("UpdateRoute"), {
            v2::update_route(ctx, id, rid, body).await
        }),
        (&Method::DELETE, ["v2", "apis", id, "routes", rid]) => (Some("DeleteRoute"), {
            v2::delete_route(ctx, id, rid).await
        }),
        (&Method::POST, ["v2", "apis", id, "integrations"]) => (Some("CreateIntegration"), {
            v2::create_integration(ctx, id, body).await
        }),
        (&Method::GET, ["v2", "apis", id, "integrations"]) => {
            (Some("GetIntegrations"), v2::get_integrations(ctx, id).await)
        }
        (&Method::GET, ["v2", "apis", id, "integrations", iid]) => (Some("GetIntegration"), {
            v2::get_integration(ctx, id, iid).await
        }),
        (&Method::PATCH, ["v2", "apis", id, "integrations", iid]) => (Some("UpdateIntegration"), {
            v2::update_integration(ctx, id, iid, body).await
        }),
        (&Method::DELETE, ["v2", "apis", id, "integrations", iid]) => {
            (Some("DeleteIntegration"), {
                v2::delete_integration(ctx, id, iid).await
            })
        }
        (&Method::POST, ["v2", "apis", id, "deployments"]) => (Some("CreateDeployment"), {
            v2::create_deployment(ctx, id, body).await
        }),
        (&Method::GET, ["v2", "apis", id, "deployments"]) => {
            (Some("GetDeployments"), v2::get_deployments(ctx, id).await)
        }
        (&Method::GET, ["v2", "apis", id, "deployments", did]) => (Some("GetDeployment"), {
            v2::get_deployment(ctx, id, did).await
        }),
        (&Method::DELETE, ["v2", "apis", id, "deployments", did]) => (Some("DeleteDeployment"), {
            v2::delete_deployment(ctx, id, did).await
        }),
        (&Method::POST, ["v2", "apis", id, "stages"]) => {
            (Some("CreateStage"), v2::create_stage(ctx, id, body).await)
        }
        (&Method::GET, ["v2", "apis", id, "stages"]) => {
            (Some("GetStages"), v2::get_stages(ctx, id).await)
        }
        (&Method::GET, ["v2", "apis", id, "stages", name]) => {
            (Some("GetStage"), v2::get_stage(ctx, id, name).await)
        }
        (&Method::PATCH, ["v2", "apis", id, "stages", name]) => (Some("UpdateStage"), {
            v2::update_stage(ctx, id, name, body).await
        }),
        (&Method::DELETE, ["v2", "apis", id, "stages", name]) => (Some("DeleteStage"), {
            v2::delete_stage(ctx, id, name).await
        }),
        (&Method::POST, ["v2", "apis", id, "authorizers"]) => (Some("CreateAuthorizer"), {
            v2::create_authorizer(ctx, id, body).await
        }),
        (&Method::GET, ["v2", "apis", id, "authorizers"]) => {
            (Some("GetAuthorizers"), v2::get_authorizers(ctx, id).await)
        }
        (&Method::GET, ["v2", "apis", id, "authorizers", aid]) => (Some("GetAuthorizer"), {
            v2::get_authorizer(ctx, id, aid).await
        }),
        (&Method::PATCH, ["v2", "apis", id, "authorizers", aid]) => (Some("UpdateAuthorizer"), {
            v2::update_authorizer(ctx, id, aid, body).await
        }),
        (&Method::DELETE, ["v2", "apis", id, "authorizers", aid]) => (Some("DeleteAuthorizer"), {
            v2::delete_authorizer(ctx, id, aid).await
        }),
        (&Method::POST, ["v2", "domainnames"]) => (
            Some("CreateDomainName"),
            v2::create_domain_name(ctx, body).await,
        ),
        (&Method::GET, ["v2", "domainnames"]) => {
            (Some("GetDomainNames"), v2::get_domain_names(ctx).await)
        }
        (&Method::GET, ["v2", "domainnames", name]) => {
            (Some("GetDomainName"), v2::get_domain_name(ctx, name).await)
        }
        (&Method::PATCH, ["v2", "domainnames", name]) => (Some("UpdateDomainName"), {
            v2::update_domain_name(ctx, name, body).await
        }),
        (&Method::DELETE, ["v2", "domainnames", name]) => (
            Some("DeleteDomainName"),
            v2::delete_domain_name(ctx, name).await,
        ),
        (&Method::POST, ["v2", "domainnames", name, "apimappings"]) => {
            (Some("CreateApiMapping"), {
                v2::create_api_mapping(ctx, name, body).await
            })
        }
        (&Method::GET, ["v2", "domainnames", name, "apimappings"]) => (Some("GetApiMappings"), {
            v2::get_api_mappings(ctx, name).await
        }),
        (&Method::GET, ["v2", "domainnames", name, "apimappings", mid]) => {
            (Some("GetApiMapping"), {
                v2::get_api_mapping(ctx, name, mid).await
            })
        }
        (&Method::PATCH, ["v2", "domainnames", name, "apimappings", mid]) => {
            (Some("UpdateApiMapping"), {
                v2::update_api_mapping(ctx, name, mid, body).await
            })
        }
        (&Method::DELETE, ["v2", "domainnames", name, "apimappings", mid]) => {
            (Some("DeleteApiMapping"), {
                v2::delete_api_mapping(ctx, name, mid).await
            })
        }
        _ => (
            None,
            Err(ApiGwError::NotFound(
                "Unknown API Gateway v2 operation".into(),
            )),
        ),
    }
}

fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    query?
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| crate::proxy_event::percent_decode(value))
}

fn query_flag(query: Option<&str>, name: &str) -> bool {
    query
        .into_iter()
        .flat_map(|query| query.split('&'))
        .filter_map(|pair| pair.split_once('='))
        .any(|(key, value)| key == name && value.eq_ignore_ascii_case("true"))
}

fn is_invoke_path(path: &str) -> bool {
    let segs: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    if matches!(segs.as_slice(), ["execute-api", _, _, ..]) {
        return true;
    }
    if !matches!(segs.as_slice(), ["restapis", _, _, ..]) {
        return false;
    }
    if segs.get(3) == Some(&"_user_request_") {
        return true;
    }
    !matches!(
        segs[2],
        "resources"
            | "deployments"
            | "stages"
            | "authorizers"
            | "models"
            | "requestvalidators"
            | "gatewayresponses"
    )
}

fn mapping_remainder<'a>(path: &'a str, mapping_key: &str) -> Option<&'a str> {
    let path = path.trim_start_matches('/');
    let mapping_key = if mapping_key == "(none)" {
        ""
    } else {
        mapping_key.trim_matches('/')
    };
    if mapping_key.is_empty() {
        return Some(path);
    }
    if path == mapping_key {
        return Some("");
    }
    path.strip_prefix(mapping_key)?.strip_prefix('/')
}

async fn domain_host_is_private(
    store: &ApiGwStore,
    account: &str,
    region: &str,
    host: &str,
) -> Option<bool> {
    let domain_host = host.split(':').next().unwrap_or(host);
    let shared = store.shared(account, region);
    let guard = shared.read().await;
    if guard
        .domains
        .keys()
        .any(|name| name.eq_ignore_ascii_case(domain_host))
    {
        return Some(false);
    }
    guard
        .private_domains
        .values()
        .any(|domain| {
            domain
                .get("domainName")
                .and_then(Value::as_str)
                .is_some_and(|name| name.eq_ignore_ascii_case(domain_host))
        })
        .then_some(true)
}

pub(crate) async fn custom_domain_target(
    store: &ApiGwStore,
    account: &str,
    region: &str,
    host: &str,
    uri: &http::Uri,
) -> Option<(String, http::Uri)> {
    let domain_host = host.split(':').next().unwrap_or(host);
    let shared = store.shared(account, region);
    let guard = shared.read().await;
    let domain = guard
        .domains
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(domain_host))
        .map(|(_, domain)| domain)?;

    let mut best: Option<(usize, bool, String, String, String)> = None;
    for (storage_key, is_v2) in [("__basePathMappings", false), ("__apiMappings", true)] {
        for mapping in domain
            .get(storage_key)
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(_, mapping)| mapping)
        {
            let mapping_key = mapping
                .get(if is_v2 { "apiMappingKey" } else { "basePath" })
                .and_then(Value::as_str)
                .unwrap_or("");
            let remainder = match mapping_remainder(uri.path(), mapping_key) {
                Some(remainder) => remainder,
                None => continue,
            };
            let api_id = mapping
                .get(if is_v2 { "apiId" } else { "restApiId" })
                .and_then(Value::as_str)?;
            let stage = mapping.get("stage").and_then(Value::as_str)?;
            let score = mapping_key.trim_matches('/').len();
            if best.as_ref().is_none_or(|current| score > current.0) {
                best = Some((
                    score,
                    is_v2,
                    api_id.to_string(),
                    stage.to_string(),
                    remainder.to_string(),
                ));
            }
        }
    }
    drop(guard);

    let (_, is_v2, api_id, stage, remainder) = best?;
    let suffix = if remainder.is_empty() {
        String::new()
    } else {
        format!("/{remainder}")
    };
    let path = if is_v2 {
        format!("/execute-api/{api_id}/{stage}{suffix}")
    } else {
        format!("/restapis/{api_id}/{stage}/_user_request_{suffix}")
    };
    let path_and_query = match uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path,
    };
    let rewritten_uri = path_and_query.parse().ok()?;
    let rewritten_host = format!("{api_id}.execute-api.{region}.amazonaws.com");
    Some((rewritten_host, rewritten_uri))
}

fn management_target<'a>(host: &'a str, path: &'a str) -> Option<(&'a str, &'a str, &'a str)> {
    let api_id = host
        .split(':')
        .next()
        .unwrap_or(host)
        .split(".execute-api.")
        .next()?;
    if api_id.is_empty() || !host.to_ascii_lowercase().contains(".execute-api.") {
        return None;
    }
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    match segments.as_slice() {
        ["@connections", connection_id] => Some(("$default", *connection_id, api_id)),
        [stage, "@connections", connection_id] => Some((*stage, *connection_id, api_id)),
        _ => None,
    }
}

fn authorize_connection_management(
    registry: &Weak<ServiceRegistry>,
    request: &ServiceRequest,
    resource: String,
    context: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<(), ApiGwError> {
    use locallycloud_core::integration::authorization::{verified_caller, AuthorizationRequest};
    let Some(evaluator) = registry
        .upgrade()
        .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
    else {
        return Ok(());
    };
    if !evaluator.strict_sigv4_required() {
        return Ok(());
    }
    let denied = || ApiGwError::Forbidden(crate::error::UNEXPLAINED_CONNECTION_DENIAL.into());
    let (request_identity, delegated_identity) =
        verified_caller(evaluator.as_ref(), request).map_err(|_| denied())?;
    evaluator
        .authorize_explained(AuthorizationRequest {
            request_identity,
            delegated_identity,
            source_service: "execute-api".into(),
            action: "execute-api:ManageConnections".into(),
            resource,
            context: context.clone(),
        })
        .map_err(|refusal| {
            ApiGwError::refused(refusal, crate::error::UNEXPLAINED_CONNECTION_DENIAL)
        })
}

async fn connection_belongs_to_endpoint(
    store: &ApiGwStore,
    account: &str,
    region: &str,
    api_id: &str,
    stage: &str,
    connection_id: &str,
) -> bool {
    let shared = store.shared(account, region);
    let guard = shared.read().await;
    guard
        .connections
        .get(connection_id)
        .is_some_and(|connection| {
            connection.get("open").and_then(Value::as_bool) == Some(true)
                && connection.get("apiId").and_then(Value::as_str) == Some(api_id)
                && connection.get("stage").and_then(Value::as_str) == Some(stage)
        })
}

#[async_trait]
impl NativeHandler for ApiGwHandler {
    async fn public_invoke_region(&self, account: &str, host: &str, path: &str) -> Option<String> {
        let host = host.split(':').next().unwrap_or(host);
        let normalized = host.to_ascii_lowercase();
        let suffix = normalized
            .split_once(".execute-api.")
            .map(|(_, suffix)| suffix);
        let explicit_region = suffix.and_then(|suffix| {
            (!suffix.starts_with("localhost"))
                .then(|| suffix.split('.').next())
                .flatten()
        });
        let api_id = if suffix.is_some() || is_invoke_path(path) {
            execute::invocation_api_id(host, path)
        } else {
            None
        };
        if api_id.is_some() {
            if let Some(region) = explicit_region {
                // Regional public hosts never fall back to a different region's API.
                return Some(region.to_string());
            }
        }
        self.store.public_invoke_region(account, host, api_id).await
    }

    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        self.store.resource_regions(account).await
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        self.handle_request(request, None).await
    }

    async fn handle_private(
        &self,
        request: ServiceRequest,
        ingress: PrivateApiIngress,
    ) -> Response {
        self.handle_request(request, Some(ingress)).await
    }

    async fn handle_websocket(
        &self,
        mut request: ServiceRequest,
        upgrade: WebSocketUpgrade,
    ) -> Response {
        let host = request
            .headers
            .get("host")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();
        if domain_host_is_private(&self.store, &request.account_id, &request.region, &host).await
            == Some(true)
        {
            return ApiGwError::Forbidden("Forbidden".into())
                .into_response(&request.request_id, None);
        }
        let direct = host.to_ascii_lowercase().contains(".execute-api.");
        let mut custom_domain = None;
        let mut original_request = None;
        if !direct {
            if let Some((target_host, target_uri)) = custom_domain_target(
                &self.store,
                &request.account_id,
                &request.region,
                &host,
                &request.uri,
            )
            .await
            {
                let segments = target_uri
                    .path()
                    .split('/')
                    .filter(|segment| !segment.is_empty())
                    .collect::<Vec<_>>();
                if let ["execute-api", _, stage, remainder @ ..] = segments.as_slice() {
                    let mut path = format!("/{stage}");
                    if !remainder.is_empty() {
                        path.push('/');
                        path.push_str(&remainder.join("/"));
                    }
                    if let Some(query) = target_uri.query() {
                        path.push('?');
                        path.push_str(query);
                    }
                    if let (Ok(uri), Ok(parsed_host)) = (path.parse(), target_host.parse()) {
                        original_request = Some(request.clone());
                        request.uri = uri;
                        request.headers.insert(http::header::HOST, parsed_host);
                        custom_domain = Some(host.clone());
                    }
                }
            }
        }
        websocket::handle_websocket(
            self.store.clone(),
            self.registry.clone(),
            request,
            upgrade,
            custom_domain,
            original_request.as_ref(),
        )
        .await
    }
}

impl ApiGwHandler {
    async fn handle_request(
        &self,
        request: ServiceRequest,
        private_ingress: Option<PrivateApiIngress>,
    ) -> Response {
        let policy_context = match private_ingress.as_ref() {
            Some(ingress) => {
                if ingress.endpoint_account != request.account_id
                    || ingress.endpoint_region != request.region
                    || !ingress.secure_transport
                {
                    return ApiGwError::Forbidden("Forbidden".into())
                        .into_response(&request.request_id, None);
                }
                std::collections::BTreeMap::from([
                    (
                        "aws:requestedregion".into(),
                        vec![ingress.endpoint_region.clone()],
                    ),
                    (
                        "aws:securetransport".into(),
                        vec![ingress.secure_transport.to_string()],
                    ),
                    ("aws:sourcevpc".into(), vec![ingress.vpc_id.clone()]),
                    ("aws:sourcevpce".into(), vec![ingress.vpce_id.clone()]),
                    (
                        "aws:vpcsourceip".into(),
                        vec![ingress.original_source_ip.to_string()],
                    ),
                ])
            }
            None => {
                locallycloud_core::integration::request_context::verified_request_context(&request)
            }
        };
        let mut request = request;
        let trusted_peer_ip = request
            .headers
            .remove("x-locallycloud-trusted-peer-ip")
            .and_then(|value| value.to_str().ok().map(str::to_string));
        let host = request
            .headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let domain_kind =
            domain_host_is_private(&self.store, &request.account_id, &request.region, host).await;
        if domain_kind == Some(true) {
            return ApiGwError::Forbidden("Forbidden".into())
                .into_response(&request.request_id, None);
        }
        if let Some((stage, connection_id, api_id)) = management_target(host, request.uri.path()) {
            if private_ingress.is_some() {
                return ApiGwError::Forbidden("Forbidden".into())
                    .into_response(&request.request_id, None);
            }
            let decoded_id = crate::proxy_event::percent_decode(connection_id);
            if decoded_id.is_empty()
                || decoded_id.chars().any(|character| {
                    character.is_control()
                        || character.is_whitespace()
                        || matches!(character, '/' | '\\' | '%' | '?' | '#' | '\u{fffd}')
                })
            {
                return ApiGwError::BadRequest("Invalid connection ID".into())
                    .into_response(&request.request_id, None);
            }
            let connection_id = decoded_id.as_str();
            let resource = format!(
                "arn:aws:execute-api:{}:{}:{api_id}/{stage}/{}/@connections/{connection_id}",
                request.region, request.account_id, request.method
            );
            if let Err(error) =
                authorize_connection_management(&self.registry, &request, resource, &policy_context)
            {
                return error.into_response(&request.request_id, None);
            }
            if !connection_belongs_to_endpoint(
                &self.store,
                &request.account_id,
                &request.region,
                api_id,
                stage,
                connection_id,
            )
            .await
            {
                return ApiGwError::Gone(format!("The connection with id {connection_id} is gone"))
                    .into_response(&request.request_id, None);
            }
            let empty_success = request.method == Method::POST;
            let result = match request.method {
                Method::POST => {
                    websocket::post_to_connection(
                        &self.store,
                        &request.account_id,
                        &request.region,
                        connection_id,
                        &request.body,
                    )
                    .await
                }
                Method::GET => {
                    websocket::get_connection(
                        &self.store,
                        &request.account_id,
                        &request.region,
                        connection_id,
                    )
                    .await
                }
                Method::DELETE => {
                    websocket::delete_connection(
                        &self.store,
                        &request.account_id,
                        &request.region,
                        connection_id,
                    )
                    .await
                }
                _ => Err(ApiGwError::BadRequest(
                    "Unsupported @connections operation".into(),
                )),
            };
            return match result {
                Ok((status, _)) if empty_success => http::Response::builder()
                    .status(status)
                    .body(Body::empty())
                    .expect("management response is valid"),
                Ok((status, value)) => json_response(status, value),
                Err(error) => error.into_response(&request.request_id, None),
            };
        }
        let path_invoke = is_invoke_path(request.uri.path());
        let execute_host = host.to_ascii_lowercase().contains(".execute-api.");
        let custom_target =
            if execute_host || (path_invoke && domain_kind.is_none()) || host.is_empty() {
                None
            } else {
                custom_domain_target(
                    &self.store,
                    &request.account_id,
                    &request.region,
                    host,
                    &request.uri,
                )
                .await
            };
        if domain_kind == Some(false) && custom_target.is_none() {
            return ApiGwError::NotFound("Not Found".into())
                .into_response(&request.request_id, None);
        }
        if execute_host || path_invoke || custom_target.is_some() {
            let waf = match self.waf.read() {
                Ok(binding) => match binding.as_ref() {
                    Some(evaluator) => match evaluator.upgrade() {
                        Some(evaluator) => Some(evaluator),
                        None => {
                            return ApiGwError::Internal("WAF evaluator unavailable".into())
                                .into_response(&request.request_id, None)
                        }
                    },
                    None => None,
                },
                Err(_) => {
                    return ApiGwError::Internal("WAF evaluator unavailable".into())
                        .into_response(&request.request_id, None)
                }
            };
            let (invoke_host, invoke_uri) = custom_target
                .as_ref()
                .map(|(host, uri)| (host.as_str(), uri))
                .unwrap_or((host, &request.uri));
            let ctx = ExecuteCtx {
                original_request: Some(&request),
                private_ingress: private_ingress.as_ref(),
                store: &self.store,
                validator: &self.validator,
                http: &self.http,
                registry: &self.registry,
                account: &request.account_id,
                region: &request.region,
                request_id: &request.request_id,
                waf,
                policy_context: &policy_context,
                trusted_peer_ip: trusted_peer_ip.as_deref(),
                trace_header: request.headers.get("x-amzn-trace-id"),
                trace_sampler: &self.trace_sampler,
                stage_trace: None,
            };
            return execute::invoke(
                &ctx,
                &request.method,
                invoke_host,
                invoke_uri,
                &request.headers,
                request.body.clone(),
                custom_target.is_some(),
            )
            .await;
        }

        if private_ingress.is_some() {
            return ApiGwError::Forbidden("Forbidden".into())
                .into_response(&request.request_id, None);
        }
        let path = match control_stage_path(request.uri.path()) {
            Ok(path) => path,
            Err(error) => return error.into_response(&request.request_id, None),
        };
        if path.starts_with("/tags/") && path.contains("//") {
            return ApiGwError::BadRequest("Invalid tagging resource path".into())
                .into_response(&request.request_id, None);
        }
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let body: Value = if request.body.is_empty() {
            Value::Object(serde_json::Map::new())
        } else {
            match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(e) => {
                    return ApiGwError::BadRequest(format!("invalid JSON body: {e}"))
                        .into_response(&request.request_id, None)
                }
            }
        };
        if let Err(error) = self.authorize_roles(&request, &segs, &body) {
            return error.into_response(&request.request_id, None);
        }
        {
            let resource = format!("arn:aws:apigateway:{}::{}", request.region, path);
            if let Err(refusal) =
                locallycloud_core::integration::authorization::authorize_native_read_explained(
                    &self.registry,
                    &request,
                    "apigateway",
                    &format!("apigateway:{}", request.method),
                    &resource,
                )
            {
                return ApiGwError::refused(refusal, crate::error::UNEXPLAINED_RESOURCE_DENIAL)
                    .into_response(&request.request_id, None);
            }
        }
        let changes_policy = request.method == Method::PATCH
            && segs.len() == 2
            && segs[0] == "restapis"
            && body
                .get("patchOperations")
                .and_then(Value::as_array)
                .is_some_and(|patches| {
                    patches
                        .iter()
                        .any(|patch| patch.get("path").and_then(Value::as_str) == Some("/policy"))
                });
        if changes_policy {
            if let Err(refusal) =
                locallycloud_core::integration::authorization::authorize_native_read_explained(
                    &self.registry,
                    &request,
                    "apigateway",
                    "apigateway:UpdateRestApiPolicy",
                    &format!("arn:aws:apigateway:{}::{}", request.region, path),
                )
            {
                return ApiGwError::refused(refusal, crate::error::UNEXPLAINED_POLICY_DENIAL)
                    .into_response(&request.request_id, None);
            }
        }
        let write = !matches!(request.method, Method::GET | Method::HEAD | Method::OPTIONS);
        let _write = if write {
            Some(self.configuration_gate.write().await)
        } else {
            None
        };
        let _read = if !write {
            Some(self.configuration_gate.read().await)
        } else {
            None
        };
        // ponytail: clone only this scope's small configuration, never invocation bodies.
        let staged = if write && self.persistence.is_some() {
            let staged = ApiGwStore::new();
            staged.install_scope(
                &request.account_id,
                &request.region,
                self.store
                    .snapshot_scope(&request.account_id, &request.region)
                    .await,
            );
            Some(staged)
        } else {
            None
        };
        let domain_transaction = if staged.is_some() {
            match self.domains.transaction() {
                Ok(transaction) => Some(transaction),
                Err(error) => return error.into_response(&request.request_id, None),
            }
        } else {
            None
        };
        let ctx = Ctx {
            invoke_endpoint: &self.invoke_endpoint,
            store: staged.as_ref().unwrap_or(&self.store),
            registry: &self.registry,
            region: &request.region,
            account: &request.account_id,
            request_id: &request.request_id,
            waf: Some(&self.waf),
            domains: domain_transaction
                .as_ref()
                .map(|transaction| &transaction.staged)
                .unwrap_or(&self.domains),
        };
        // An interrupted deletion can leave an orphan association. Remove it while
        // the old stage is absent, before making a replacement with the same name visible.
        if let Some(arn) = self.new_stage_arn(&request, &segs, &body).await {
            if let Err(error) = self.detach_stage_binding(&request, &arn).await {
                return error.into_response(&request.request_id, None);
            }
        }
        let (operation, result) = self
            .route(&request.method, &segs, request.uri.query(), &ctx, &body)
            .await;
        match result {
            Ok((status, value)) => {
                if let (Some(staged), Some(persistence)) = (staged, &self.persistence) {
                    let snapshot = staged.into_scope_snapshot().await;
                    if self
                        .store
                        .publish_scope(&request.account_id, &request.region, snapshot, |snapshot| {
                            let commit =
                                || persistence.save(&request.account_id, &request.region, snapshot);
                            if tokio::runtime::Handle::current().runtime_flavor()
                                == tokio::runtime::RuntimeFlavor::MultiThread
                            {
                                tokio::task::block_in_place(commit)
                            } else {
                                commit()
                            }
                        })
                        .await
                        .is_err()
                    {
                        return ApiGwError::Internal(
                            "API Gateway configuration could not be committed".into(),
                        )
                        .into_response(&request.request_id, operation);
                    }
                    if let Some(transaction) = domain_transaction {
                        if let Err(error) = transaction.commit() {
                            return error.into_response(&request.request_id, operation);
                        }
                    }
                }
                // A failed API Gateway commit must leave the existing stage protected.
                if let Err(error) = self.detach_deleted_stage(&request, &segs).await {
                    return error.into_response(&request.request_id, operation);
                }
                json_response(status, value)
            }
            Err(err) => err.into_response(&request.request_id, operation),
        }
    }
}

fn json_response(status: u16, value: Value) -> Response {
    // 204 No Content must not carry a body.
    let body = if status == 204 {
        Body::empty()
    } else {
        Body::from(value.to_string())
    };
    http::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(body)
        .expect("rest-json response is valid")
}

/// Register API Gateway under both control-plane service names and `execute-api`; all names
/// share one handler and one in-memory store.
pub fn register(registry: &Arc<ServiceRegistry>) -> ApiGatewayWafBinding {
    register_handler(registry, ApiGwHandler::new(Arc::downgrade(registry)))
}

/// Register in-process services with explicit operational settings.
pub fn register_with_config(
    registry: &Arc<ServiceRegistry>,
    config: crate::ApiGatewayConfig,
) -> Result<ApiGatewayWafBinding, String> {
    config.validate()?;
    let http = crate::http_integration::HttpIntegrationClient::with_config(&config, &[])?;
    let mut handler = ApiGwHandler::new(Arc::downgrade(registry));
    handler.store = Arc::new(ApiGwStore::with_config(config)?);
    handler.http = http;
    Ok(register_handler(registry, handler))
}

pub fn register_with_acm(
    registry: &Arc<ServiceRegistry>,
    acm: Arc<dyn locallycloud_acm::AcmAssociationApi>,
) -> ApiGatewayWafBinding {
    let mut handler = ApiGwHandler::new(Arc::downgrade(registry));
    handler.domains = DomainBindings::with_acm(acm);
    register_handler(registry, handler)
}

/// Register durable API Gateway resources; initialization errors leave the service unregistered.
pub async fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
    acm: Arc<dyn locallycloud_acm::AcmAssociationApi>,
) -> Result<ApiGatewayWafBinding, String> {
    register_with_state_and_config(registry, state, acm, crate::ApiGatewayConfig::default()).await
}

/// Register durable resources with validated operational capacities.
pub async fn register_with_state_and_config(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
    acm: Arc<dyn locallycloud_acm::AcmAssociationApi>,
    config: crate::ApiGatewayConfig,
) -> Result<ApiGatewayWafBinding, String> {
    register_with_state_and_network(registry, state, acm, config, &[]).await
}

/// The composition root supplies real listener addresses, including wildcard bindings.
pub async fn register_with_state_and_network(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
    acm: Arc<dyn locallycloud_acm::AcmAssociationApi>,
    config: crate::ApiGatewayConfig,
    listeners: &[std::net::SocketAddr],
) -> Result<ApiGatewayWafBinding, String> {
    let listen = listeners.first().copied().unwrap_or_else(|| {
        locallycloud_core::config::LocallyCloudConfig::resolve(&|_| None)
            .expect("core defaults are valid")
            .listen_addr
    });
    let endpoint = locallycloud_core::endpoint::EndpointResolver::resolve(None, listen);
    register_with_state_and_endpoint(
        registry,
        state,
        acm,
        config,
        listeners,
        endpoint.guest_endpoint(),
    )
    .await
}

/// Advertise invocation URLs using the composition root's resolved protocol and port.
pub async fn register_with_state_and_endpoint(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
    acm: Arc<dyn locallycloud_acm::AcmAssociationApi>,
    config: crate::ApiGatewayConfig,
    listeners: &[std::net::SocketAddr],
    endpoint: &str,
) -> Result<ApiGatewayWafBinding, String> {
    config.validate()?;
    let http = crate::http_integration::HttpIntegrationClient::with_config(&config, listeners)?;
    let mut handler = ApiGwHandler::new(Arc::downgrade(registry));
    handler.invoke_endpoint = crate::endpoint::InvokeEndpoint::parse(endpoint)?;
    handler.store = Arc::new(ApiGwStore::with_config(config)?);
    handler.http = http;
    handler.domains = DomainBindings::with_acm(acm);
    let persistence = crate::store::Persistence::new(
        state,
        locallycloud_state::StateCipher::from_env().map_err(|e| e.to_string())?,
    )?;
    persistence.restore(&handler.store)?;
    handler
        .store
        .restore_domain_bindings(&handler.domains)
        .await
        .map_err(|e| e.to_string())?;
    handler.persistence = Some(persistence);
    Ok(register_handler(registry, handler))
}

fn register_handler(
    registry: &Arc<ServiceRegistry>,
    handler: ApiGwHandler,
) -> ApiGatewayWafBinding {
    let handler = Arc::new(handler);
    let binding = ApiGatewayWafBinding {
        handler: handler.clone(),
    };
    let handler: Arc<dyn NativeHandler> = handler;
    for service in ["apigateway", "apigatewayv2", "execute-api"] {
        registry.register_native(
            ServiceName::new(service),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            handler.clone(),
        );
    }
    binding
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::HeaderMap;
    use serde_json::json;

    fn test_handler(registry: Weak<ServiceRegistry>) -> ApiGwHandler {
        let mut handler = ApiGwHandler::new(registry);
        handler.domains = crate::domains::fixture_bindings();
        handler
    }

    #[tokio::test]
    async fn encoded_default_stage_round_trips_and_authorizes_the_decoded_resource() {
        use locallycloud_core::integration::authorization::{
            AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
        };
        struct StageAuthorization(String);
        impl AuthorizationEvaluator for StageAuthorization {
            fn strict_sigv4_required(&self) -> bool {
                true
            }
            fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
                if request.resource == self.0 {
                    Ok(())
                } else {
                    Err(AuthorizationError::Denied)
                }
            }
        }
        let registry = ServiceRegistry::with_known_services();
        let handler = test_handler(Arc::downgrade(&registry));
        let (_, api) = call(
            &handler,
            Method::POST,
            "/v2/apis",
            json!({"name":"encoded-stage","protocolType":"HTTP"}),
        )
        .await;
        let id = api["apiId"].as_str().unwrap();
        let stages = format!("/v2/apis/{id}/stages");
        assert_eq!(
            call(
                &handler,
                Method::POST,
                &stages,
                json!({"stageName":"$default","autoDeploy":true})
            )
            .await
            .0,
            201
        );
        let encoded = format!("{stages}/%24default");
        assert_eq!(
            call(&handler, Method::GET, &encoded, Value::Null).await.1["stageName"],
            "$default"
        );
        assert_eq!(
            call(
                &handler,
                Method::PATCH,
                &encoded,
                json!({"description":"updated"})
            )
            .await
            .0,
            200
        );
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(test_handler(Weak::new())),
            Arc::new(StageAuthorization(format!(
                "arn:aws:apigateway:us-east-1::{stages}/$default"
            ))),
        );
        for (name, expected) in [("%24default", 200), ("other", 403)] {
            let mut request = req(Method::GET, &format!("{stages}/{name}"), Value::Null);
            request.headers.insert(
                "x-locallycloud-verified-external-sigv4",
                "1".parse().unwrap(),
            );
            request.headers.insert(http::header::AUTHORIZATION, "AWS4-HMAC-SHA256 Credential=test/20261112/us-east-1/apigateway/aws4_request, SignedHeaders=host, Signature=test".parse().unwrap());
            assert_eq!(handler.handle(request).await.status(), expected);
        }
        let mut deletion = req(Method::DELETE, &encoded, Value::Null);
        deletion.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            "1".parse().unwrap(),
        );
        deletion.headers.insert(
            http::header::AUTHORIZATION,
            "AWS4-HMAC-SHA256 Credential=test/20261112/us-east-1/apigateway/aws4_request"
                .parse()
                .unwrap(),
        );
        assert_eq!(handler.handle(deletion).await.status(), 204);
        assert!(!handler
            .store
            .v2("000000000000", "us-east-1", id)
            .unwrap()
            .read()
            .await
            .stages
            .contains_key("$default"));
    }

    #[tokio::test]
    async fn rest_tags_lifecycle_validation_and_scope() {
        let handler = test_handler(Weak::new());
        let (status, api) = call(
            &handler,
            Method::POST,
            "/restapis",
            json!({"name":"tagged", "tags":{"Parent":"only"}}),
        )
        .await;
        assert_eq!(status, 201);
        let id = api["id"].as_str().unwrap();
        assert_eq!(
            call(
                &handler,
                Method::POST,
                &format!("/restapis/{id}/deployments"),
                json!({"stageName":"prod"})
            )
            .await
            .0,
            201
        );
        let arn = format!("arn:aws:apigateway:us-east-1::/restapis/{id}/stages/prod");
        let encoded = arn.replace(':', "%3A").replace('/', "%2F");
        let path = format!("/tags/{encoded}");
        // GetTags must not expose inherited REST API tags.
        assert_eq!(
            call(&handler, Method::GET, &path, Value::Null).await,
            (200, json!({"tags":{}}))
        );
        assert_eq!(
            call(
                &handler,
                Method::PUT,
                &path,
                json!({"tags":{"Team":"Finance", "a+b":"first", "日本語":"é 1"}})
            )
            .await,
            (204, Value::Null)
        );
        assert_eq!(
            call(
                &handler,
                Method::PUT,
                &path,
                json!({"tags":{"Team":"Accounting"}})
            )
            .await
            .0,
            204
        );
        assert_eq!(
            call(
                &handler,
                Method::GET,
                &format!("/restapis/{id}/stages/prod"),
                Value::Null
            )
            .await
            .1["tags"]["Team"],
            "Accounting"
        );
        for invalid in [
            json!({}),
            json!({"tags":null}),
            json!({"tags":{"x":2}}),
            json!({"tags":{"aws:owner":"x"}}),
            json!({"tags":{"x":"bad\nvalue"}}),
            json!({"tags":{"x":"x".repeat(257)}}),
        ] {
            assert_eq!(call(&handler, Method::PUT, &path, invalid).await.0, 400);
        }
        let additions: serde_json::Map<String, Value> = (0..50)
            .map(|n| (format!("key{n}"), json!("value")))
            .collect();
        assert_eq!(
            call(&handler, Method::PUT, &path, json!({"tags":additions}))
                .await
                .0,
            400
        );
        assert_eq!(
            call(&handler, Method::GET, &path, Value::Null).await.1["tags"]
                .as_object()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            call(
                &handler,
                Method::DELETE,
                &format!("{path}?tagKeys=Team&tagKeys=a%2Bb"),
                Value::Null
            )
            .await,
            (204, Value::Null)
        );
        assert_eq!(
            call(&handler, Method::GET, &path, Value::Null).await.1,
            json!({"tags":{"日本語":"é 1"}})
        );
        assert_eq!(
            call(&handler, Method::DELETE, &path, Value::Null).await.0,
            400
        );
        assert_eq!(
            call(
                &handler,
                Method::DELETE,
                &format!("{path}?tagKeys=%ZZ"),
                Value::Null
            )
            .await
            .0,
            400
        );
        assert_eq!(
            call(
                &handler,
                Method::GET,
                &format!("/tags/{arn}/methods/GET"),
                Value::Null
            )
            .await
            .0,
            400
        );
        assert_eq!(
            call(
                &handler,
                Method::GET,
                &path.replace("us-east-1", "us-east-2"),
                Value::Null
            )
            .await
            .0,
            400
        );
        let mut other = req(Method::GET, &path, Value::Null);
        other.account_id = "111111111111".into();
        assert_eq!(handler.handle(other).await.status(), 404);
        assert_eq!(
            call(
                &handler,
                Method::DELETE,
                &format!("/restapis/{id}/stages/prod"),
                Value::Null
            )
            .await
            .0,
            202
        );
        assert_eq!(call(&handler, Method::GET, &path, Value::Null).await.0, 404);
    }

    #[tokio::test]
    async fn rest_tags_share_native_resource_records() {
        let handler = test_handler(Weak::new());
        let mut arns = Vec::new();
        for endpoint in ["apikeys", "usageplans"] {
            let (status, resource) = call(
                &handler,
                Method::POST,
                &format!("/{endpoint}"),
                json!({"name":"tagged","tags":{"Initial":"yes"}}),
            )
            .await;
            assert_eq!(status, 201);
            arns.push(format!(
                "arn:aws:apigateway:us-east-1::/{endpoint}/{}",
                resource["id"].as_str().unwrap()
            ));
        }
        let (status, _) = call(&handler, Method::POST, "/domainnames", json!({"domainName":"tags.example.test", "regionalCertificateArn":"arn:aws:acm:us-east-1:000000000000:certificate/test", "endpointConfiguration":{"types":["REGIONAL"]}})).await;
        assert_eq!(status, 201);
        arns.push("arn:aws:apigateway:us-east-1::/domainnames/tags.example.test".into());
        let (status, private) = call(&handler, Method::POST, "/domainnames", json!({"domainName":"private-tags.example.test", "endpointConfiguration":{"types":["PRIVATE"]}})).await;
        assert_eq!(status, 201);
        arns.push(private["domainNameArn"].as_str().unwrap().into());
        let (status, association) = call(&handler, Method::POST, "/domainnameaccessassociations", json!({"domainNameArn":private["domainNameArn"], "accessAssociationSourceType":"VPCE", "accessAssociationSource":"vpce-aaaa"})).await;
        assert_eq!(status, 201);
        arns.push(
            association["domainNameAccessAssociationArn"]
                .as_str()
                .unwrap()
                .into(),
        );
        for arn in arns {
            let path = format!("/tags/{arn}");
            assert_eq!(
                call(
                    &handler,
                    Method::PUT,
                    &path,
                    json!({"tags":{"Owner":"Accounting"}})
                )
                .await
                .0,
                204
            );
            assert_eq!(
                call(&handler, Method::GET, &path, Value::Null).await.1["tags"]["Owner"],
                "Accounting"
            );
            assert_eq!(
                call(
                    &handler,
                    Method::DELETE,
                    &format!("{path}?tagKeys=Owner"),
                    Value::Null
                )
                .await
                .0,
                204
            );
            assert!(
                call(&handler, Method::GET, &path, Value::Null).await.1["tags"]
                    .get("Owner")
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn rest_tags_enforce_iam_on_get_put_and_delete() {
        use locallycloud_core::integration::authorization::{
            AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
        };
        struct TagAuthorization {
            resource: String,
            requests: std::sync::Mutex<Vec<AuthorizationRequest>>,
        }
        impl AuthorizationEvaluator for TagAuthorization {
            fn strict_sigv4_required(&self) -> bool {
                true
            }
            fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
                let allowed = request.resource == self.resource
                    && matches!(request.action.as_str(), "apigateway:GET" | "apigateway:PUT");
                self.requests.lock().unwrap().push(request);
                if allowed {
                    Ok(())
                } else {
                    Err(AuthorizationError::Denied)
                }
            }
        }
        let registry = ServiceRegistry::with_known_services();
        let handler = test_handler(Arc::downgrade(&registry));
        let (_, api) = call(
            &handler,
            Method::POST,
            "/restapis",
            json!({"name":"iam-tags"}),
        )
        .await;
        let path = format!(
            "/tags/arn%3Aaws%3Aapigateway%3Aus-east-1%3A%3A%2Frestapis%2F{}",
            api["id"].as_str().unwrap()
        );
        let evaluator = Arc::new(TagAuthorization {
            resource: format!("arn:aws:apigateway:us-east-1::{path}"),
            requests: std::sync::Mutex::new(Vec::new()),
        });
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(test_handler(Weak::new())),
            evaluator.clone(),
        );
        for method in [Method::GET, Method::PUT, Method::DELETE] {
            assert_eq!(
                handler
                    .handle(req(method, &path, json!({"tags":{"Owner":"x"}})))
                    .await
                    .status(),
                403
            );
        }
        for (method, suffix, status) in [
            (Method::PUT, "", 204),
            (Method::GET, "", 200),
            (Method::DELETE, "?tagKeys=Owner", 403),
        ] {
            let mut request = req(
                method,
                &format!("{path}{suffix}"),
                json!({"tags":{"Owner":"x"}}),
            );
            request.headers.insert(
                "x-locallycloud-verified-external-sigv4",
                "1".parse().unwrap(),
            );
            request.headers.insert(http::header::AUTHORIZATION, "AWS4-HMAC-SHA256 Credential=test/20261103/us-east-1/apigateway/aws4_request, SignedHeaders=host, Signature=test".parse().unwrap());
            assert_eq!(handler.handle(request).await.status(), status);
        }
        assert_eq!(
            evaluator
                .requests
                .lock()
                .unwrap()
                .iter()
                .map(|request| request.action.as_str())
                .collect::<Vec<_>>(),
            vec!["apigateway:PUT", "apigateway:GET", "apigateway:DELETE"]
        );
        assert_eq!(
            handler
                .store
                .rest("000000000000", "us-east-1", api["id"].as_str().unwrap())
                .unwrap()
                .read()
                .await
                .api["tags"]["Owner"],
            "x"
        );
    }

    #[tokio::test]
    async fn rest_tags_persist_and_failed_commit_does_not_publish() {
        let root =
            std::env::temp_dir().join(format!("locallycloud-apigw-tags-{}", uuid::Uuid::new_v4()));
        let state =
            Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
        let durable = || {
            let mut handler = test_handler(Weak::new());
            let persistence = crate::store::Persistence::new(
                state.clone(),
                locallycloud_state::StateCipher::with_key(&[7; 32]),
            )
            .unwrap();
            persistence.restore(&handler.store).unwrap();
            handler.persistence = Some(persistence);
            handler
        };
        let handler = durable();
        let (_, api) = call(
            &handler,
            Method::POST,
            "/restapis",
            json!({"name":"durable-tags"}),
        )
        .await;
        let id = api["id"].as_str().unwrap();
        let path = format!("/tags/arn:aws:apigateway:us-east-1::/restapis/{id}");
        assert_eq!(
            call(
                &handler,
                Method::PUT,
                &path,
                json!({"tags":{"Owner":"kept"}})
            )
            .await
            .0,
            204
        );
        drop(handler);
        let restored = durable();
        assert_eq!(
            call(&restored, Method::GET, &path, Value::Null).await.1,
            json!({"tags":{"Owner":"kept"}})
        );
        state.connection().unwrap().execute_batch("CREATE TRIGGER reject_tag_update BEFORE UPDATE ON apigateway_scopes BEGIN SELECT RAISE(ABORT,'forced commit failure'); END;").unwrap();
        assert_eq!(
            call(
                &restored,
                Method::PUT,
                &path,
                json!({"tags":{"Owner":"uncommitted"}})
            )
            .await
            .0,
            500
        );
        assert_eq!(
            call(
                &restored,
                Method::DELETE,
                &format!("{path}?tagKeys=Owner"),
                Value::Null
            )
            .await
            .0,
            500
        );
        assert_eq!(
            call(&restored, Method::GET, &path, Value::Null).await.1,
            json!({"tags":{"Owner":"kept"}})
        );
        state
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_tag_update;")
            .unwrap();
        assert_eq!(
            call(
                &restored,
                Method::DELETE,
                &format!("{path}?tagKeys=Owner"),
                Value::Null
            )
            .await
            .0,
            204
        );
        drop(restored);
        assert_eq!(
            call(&durable(), Method::GET, &path, Value::Null).await.1,
            json!({"tags":{}})
        );
        drop(state);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn durable_configuration_restores_and_failed_commit_stays_invisible() {
        let root =
            std::env::temp_dir().join(format!("locallycloud-apigw-state-{}", uuid::Uuid::new_v4()));
        let state =
            Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
        let registry = ServiceRegistry::with_known_services();
        let durable = || {
            let mut handler = test_handler(Arc::downgrade(&registry));
            let persistence = crate::store::Persistence::new(
                state.clone(),
                locallycloud_state::StateCipher::with_key(&[7; 32]),
            )
            .unwrap();
            persistence.restore(&handler.store).unwrap();
            handler.persistence = Some(persistence);
            handler
        };
        let handler = durable();
        let (status, rest) = call(
            &handler,
            Method::POST,
            "/restapis",
            serde_json::json!({"name":"persisted-rest"}),
        )
        .await;
        assert_eq!(status, 201);
        let rest_id = rest["id"].as_str().unwrap();
        {
            let shared = handler.store.shared("000000000000", "us-east-1");
            let mut shared = shared.write().await;
            shared.connections.insert(
                "live-connection".into(),
                serde_json::json!({"runtime":true}),
            );
            shared
                .authorizer_cache
                .insert("live-cache".into(), serde_json::json!({"runtime":true}));
        }
        let (status, api) = call(
            &handler,
            Method::POST,
            "/v2/apis",
            serde_json::json!({"name":"persisted-http","protocolType":"HTTP"}),
        )
        .await;
        assert_eq!(status, 201);
        let api_id = api["apiId"].as_str().unwrap();
        let (status, integration)=call(&handler,Method::POST,&format!("/v2/apis/{api_id}/integrations"),serde_json::json!({"integrationType":"HTTP_PROXY","integrationMethod":"GET","integrationUri":"https://example.com"})).await;
        assert_eq!(status, 201);
        let integration_id = integration["integrationId"].as_str().unwrap();
        assert_eq!(call(&handler,Method::POST,&format!("/v2/apis/{api_id}/routes"),serde_json::json!({"routeKey":"GET /orders","target":format!("integrations/{integration_id}")})).await.0,201);
        let (status, deployment) = call(
            &handler,
            Method::POST,
            &format!("/v2/apis/{api_id}/deployments"),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, 201);
        assert_eq!(
            call(
                &handler,
                Method::POST,
                &format!("/v2/apis/{api_id}/stages"),
                serde_json::json!({"stageName":"prod","deploymentId":deployment["deploymentId"]})
            )
            .await
            .0,
            201
        );
        assert_eq!(call(&handler,Method::POST,"/v2/domainnames",serde_json::json!({"domainName":"durable.example.test","domainNameConfigurations":[{"certificateArn":"arn:aws:acm:us-east-1:000000000000:certificate/test","endpointType":"REGIONAL"}]})).await.0,201);
        assert_eq!(
            call(
                &handler,
                Method::POST,
                "/v2/domainnames/durable.example.test/apimappings",
                serde_json::json!({"apiId":api_id,"stage":"prod","apiMappingKey":"orders"})
            )
            .await
            .0,
            201
        );
        {
            let shared = handler.store.shared("000000000000", "us-east-1");
            let shared = shared.read().await;
            assert!(shared.connections.contains_key("live-connection"));
            assert!(shared.authorizer_cache.contains_key("live-cache"));
        }
        let restored = durable();
        {
            let shared = restored.store.shared("000000000000", "us-east-1");
            let shared = shared.read().await;
            assert!(shared.connections.is_empty());
            assert!(shared.authorizer_cache.is_empty());
        }
        restored
            .store
            .restore_domain_bindings(&restored.domains)
            .await
            .unwrap();
        assert!(restored
            .domains
            .certificate("000000000000", "durable.example.test")
            .is_some());
        assert_eq!(
            call(
                &restored,
                Method::GET,
                "/v2/domainnames/durable.example.test/apimappings",
                Value::Null
            )
            .await
            .1["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            call(
                &restored,
                Method::GET,
                &format!("/restapis/{rest_id}"),
                Value::Null
            )
            .await
            .1["name"],
            "persisted-rest"
        );
        assert_eq!(
            call(
                &restored,
                Method::GET,
                &format!("/v2/apis/{api_id}/routes"),
                Value::Null
            )
            .await
            .1["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            call(
                &restored,
                Method::GET,
                &format!("/v2/apis/{api_id}/stages/prod"),
                Value::Null
            )
            .await
            .1["deploymentId"],
            deployment["deploymentId"]
        );
        let raw: Vec<u8> = state
            .connection()
            .unwrap()
            .query_row("SELECT payload FROM apigateway_scopes", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert!(!raw
            .windows(b"persisted-http".len())
            .any(|window| window == b"persisted-http"));
        let mut other = req(Method::GET, &format!("/v2/apis/{api_id}"), Value::Null);
        other.region = "eu-west-1".into();
        assert_eq!(restored.handle(other).await.status(), 404);
        state.connection().unwrap().execute_batch("CREATE TRIGGER reject_apigw_update BEFORE UPDATE ON apigateway_scopes BEGIN SELECT RAISE(ABORT,'forced commit failure'); END;").unwrap();
        assert_eq!(
            call(
                &restored,
                Method::PATCH,
                &format!("/v2/apis/{api_id}"),
                serde_json::json!({"name":"uncommitted"})
            )
            .await
            .0,
            500
        );
        assert_eq!(
            call(
                &restored,
                Method::GET,
                &format!("/v2/apis/{api_id}"),
                Value::Null
            )
            .await
            .1["name"],
            "persisted-http"
        );
        assert_eq!(
            call(
                &restored,
                Method::DELETE,
                "/v2/domainnames/durable.example.test",
                Value::Null
            )
            .await
            .0,
            500
        );
        assert!(restored
            .domains
            .certificate("000000000000", "durable.example.test")
            .is_some());
        assert_eq!(
            call(
                &restored,
                Method::GET,
                "/v2/domainnames/durable.example.test",
                Value::Null
            )
            .await
            .0,
            200
        );
        let after_failure = durable();
        assert_eq!(
            call(
                &after_failure,
                Method::GET,
                &format!("/v2/apis/{api_id}"),
                Value::Null
            )
            .await
            .1["name"],
            "persisted-http"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    fn req(method: Method, path: &str, body: Value) -> ServiceRequest {
        let body = if body.is_null() {
            Bytes::new()
        } else {
            Bytes::from(body.to_string())
        };
        ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers: HeaderMap::new(),
            body,
            region: "us-east-1".to_string(),
            account_id: "000000000000".to_string(),
            request_id: "rid".to_string(),
        }
    }

    async fn call(h: &ApiGwHandler, method: Method, path: &str, body: Value) -> (u16, Value) {
        let resp = h.handle(req(method, path, body)).await;
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    struct DetachFault {
        inner: Arc<locallycloud_wafv2::WafHandler>,
        fail: std::sync::atomic::AtomicBool,
    }
    #[async_trait]
    impl WafEvaluator for DetachFault {
        fn evaluate(
            &self,
            request: &locallycloud_wafv2::WafRequest<'_>,
        ) -> Result<locallycloud_wafv2::WafDecision, locallycloud_wafv2::WafEvaluationError>
        {
            self.inner.evaluate(request)
        }
        async fn detach_stage(
            &self,
            account: &str,
            region: &str,
            arn: &str,
        ) -> Result<(), locallycloud_wafv2::WafEvaluationError> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(locallycloud_wafv2::WafEvaluationError::StateUnavailable);
            }
            self.inner.detach_stage(account, region, arn).await
        }
    }

    #[tokio::test]
    async fn failed_stage_commit_keeps_protection_and_failed_detach_is_cleaned_before_name_reuse() {
        use super::aws_proxy_e2e::waf_call;
        use locallycloud_wafv2::{WafDecision, WafRequest};
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.kiro/localcloud-tmp/waf-stage-recovery")
            .join(uuid::Uuid::new_v4().to_string());
        let db = Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
        let mut handler = test_handler(Weak::new());
        let persistence = crate::store::Persistence::new(
            db.clone(),
            locallycloud_state::StateCipher::with_key(&[7; 32]),
        )
        .unwrap();
        persistence.restore(&handler.store).unwrap();
        handler.persistence = Some(persistence);
        let handler = Arc::new(handler);
        let binding = ApiGatewayWafBinding {
            handler: handler.clone(),
        };
        let waf =
            locallycloud_wafv2::WafHandler::new_with_stage_resolver(Arc::new(binding.clone()));
        let fault = Arc::new(DetachFault {
            inner: waf.clone(),
            fail: std::sync::atomic::AtomicBool::new(false),
        });
        binding.set_waf_evaluator(fault.clone());
        let (_, api) = call(
            &handler,
            Method::POST,
            "/restapis",
            json!({"name":"stage-recovery"}),
        )
        .await;
        let id = api["id"].as_str().unwrap();
        let (_, deployment) = call(
            &handler,
            Method::POST,
            &format!("/restapis/{id}/deployments"),
            json!({"stageName":"prod"}),
        )
        .await;
        let stage_path = format!("/restapis/{id}/stages/prod");
        let stage_arn = format!("arn:aws:apigateway:us-east-1::/restapis/{id}/stages/prod");
        let acl=waf_call(&waf,"CreateWebACL",json!({"Name":"protected","Scope":"REGIONAL","DefaultAction":{"Block":{}},"Rules":[],"VisibilityConfig":{"CloudWatchMetricsEnabled":false,"SampledRequestsEnabled":false,"MetricName":"recovery"}})).await;
        waf_call(
            &waf,
            "AssociateWebACL",
            json!({"WebACLArn":acl["Summary"]["ARN"],"ResourceArn":stage_arn}),
        )
        .await;
        let headers = HeaderMap::new();
        let evaluation = WafRequest {
            account_id: "000000000000",
            region: "us-east-1",
            resource_arn: &stage_arn,
            source_ip: "127.0.0.1",
            method: "GET",
            uri_path: "/",
            headers: &headers,
        };
        db.connection().unwrap().execute_batch("CREATE TRIGGER fail_stage_commit BEFORE UPDATE ON apigateway_scopes BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
        assert_eq!(
            call(&handler, Method::DELETE, &stage_path, Value::Null)
                .await
                .0,
            500
        );
        assert_eq!(
            call(&handler, Method::GET, &stage_path, Value::Null)
                .await
                .0,
            200
        );
        assert_eq!(waf.evaluate(&evaluation), Ok(WafDecision::Block));
        db.connection()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_stage_commit")
            .unwrap();
        fault.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            call(&handler, Method::DELETE, &stage_path, Value::Null)
                .await
                .0,
            500
        );
        assert_eq!(
            call(&handler, Method::GET, &stage_path, Value::Null)
                .await
                .0,
            404
        );
        let create = json!({"stageName":"prod","deploymentId":deployment["id"]});
        assert_eq!(
            call(
                &handler,
                Method::POST,
                &format!("/restapis/{id}/stages"),
                create.clone()
            )
            .await
            .0,
            500
        );
        assert_eq!(
            call(&handler, Method::GET, &stage_path, Value::Null)
                .await
                .0,
            404
        );
        fault.fail.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            call(
                &handler,
                Method::POST,
                &format!("/restapis/{id}/stages"),
                create
            )
            .await
            .0,
            201
        );
        assert_eq!(waf.evaluate(&evaluation), Ok(WafDecision::Unassociated));
        waf_call(
            &waf,
            "AssociateWebACL",
            json!({"WebACLArn":acl["Summary"]["ARN"],"ResourceArn":stage_arn}),
        )
        .await;
        assert_eq!(
            call(
                &handler,
                Method::POST,
                &format!("/restapis/{id}/deployments"),
                json!({"stageName":"prod"})
            )
            .await
            .0,
            201
        );
        assert_eq!(waf.evaluate(&evaluation), Ok(WafDecision::Block));
        std::fs::remove_dir_all(root).unwrap();
    }

    struct PeerProbe(std::sync::Mutex<Vec<(String, bool)>>);

    #[async_trait]
    impl WafEvaluator for PeerProbe {
        async fn detach_stage(
            &self,
            _account_id: &str,
            _region: &str,
            _resource_arn: &str,
        ) -> Result<(), locallycloud_wafv2::WafEvaluationError> {
            Ok(())
        }

        fn evaluate(
            &self,
            request: &locallycloud_wafv2::WafRequest<'_>,
        ) -> Result<locallycloud_wafv2::WafDecision, locallycloud_wafv2::WafEvaluationError>
        {
            self.0.lock().unwrap().push((
                request.source_ip.to_string(),
                request
                    .headers
                    .contains_key("x-locallycloud-trusted-peer-ip"),
            ));
            Ok(if request.source_ip.is_empty() {
                locallycloud_wafv2::WafDecision::Block
            } else {
                locallycloud_wafv2::WafDecision::Allow
            })
        }
    }

    #[tokio::test]
    async fn waf_uses_only_internal_peer_and_strips_it_from_request_headers() {
        let handler = Arc::new(test_handler(Weak::new()));
        let mut record = crate::store::RestApiRecord::default();
        record.stages.insert("prod".into(), json!({}));
        handler
            .store
            .insert_rest("000000000000", "us-east-1", "api123", record);
        let binding = ApiGatewayWafBinding {
            handler: handler.clone(),
        };
        let stage_arn = "arn:aws:apigateway:us-east-1::/restapis/api123/stages/prod";
        assert!(binding.stage_exists("000000000000", "us-east-1", stage_arn));
        assert!(!binding.stage_exists(
            "000000000000",
            "us-east-1",
            "arn:aws:apigateway:us-east-1::/restapis/api123/stages/missing"
        ));
        let probe = Arc::new(PeerProbe(std::sync::Mutex::new(Vec::new())));
        binding.set_waf_evaluator(probe.clone());

        let path = "/restapis/api123/prod/_user_request_/";
        let mut no_peer = req(Method::GET, path, Value::Null);
        no_peer
            .headers
            .insert("x-forwarded-for", "198.51.100.7".parse().unwrap());
        let response = handler.handle(no_peer).await;
        assert_eq!(response.status(), 403);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["message"],
            "Forbidden"
        );

        let mut peer = req(Method::GET, path, Value::Null);
        peer.headers.insert(
            "x-locallycloud-trusted-peer-ip",
            "127.0.0.1".parse().unwrap(),
        );
        let response = handler.handle(peer).await;
        assert_eq!(response.status(), 403);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["message"],
            "Missing Authentication Token"
        );
        assert_eq!(
            *probe.0.lock().unwrap(),
            vec![(String::new(), false), ("127.0.0.1".into(), false)]
        );
    }

    #[tokio::test]
    async fn v1_rest_api_full_lifecycle() {
        let h = test_handler(std::sync::Weak::new());
        let (s, api) = call(&h, Method::POST, "/restapis", json!({ "name": "my-api" })).await;
        assert_eq!(s, 201);
        let api_id = api["id"].as_str().unwrap().to_string();
        let root_id = api["rootResourceId"].as_str().unwrap().to_string();

        // Child resource off the root.
        let (s, res) = call(
            &h,
            Method::POST,
            &format!("/restapis/{api_id}/resources/{root_id}"),
            json!({ "pathPart": "items" }),
        )
        .await;
        assert_eq!(s, 201);
        assert_eq!(res["path"], "/items");
        let res_id = res["id"].as_str().unwrap().to_string();

        // Method + integration.
        let (s, _) = call(
            &h,
            Method::PUT,
            &format!("/restapis/{api_id}/resources/{res_id}/methods/GET"),
            json!({ "authorizationType": "NONE" }),
        )
        .await;
        assert_eq!(s, 201);
        let (s, _) = call(
            &h,
            Method::PUT,
            &format!("/restapis/{api_id}/resources/{res_id}/methods/GET/integration"),
            json!({ "type": "MOCK" }),
        )
        .await;
        assert_eq!(s, 201);

        // Integration is readable back, with the AWS-default timeout.
        let (s, integ) = call(
            &h,
            Method::GET,
            &format!("/restapis/{api_id}/resources/{res_id}/methods/GET/integration"),
            Value::Null,
        )
        .await;
        assert_eq!(s, 200);
        assert_eq!(integ["timeoutInMillis"], 29000);

        // Method response + integration response round-trip.
        let mr_path = format!("/restapis/{api_id}/resources/{res_id}/methods/GET/responses/200");
        let (s, _) = call(&h, Method::PUT, &mr_path, json!({})).await;
        assert_eq!(s, 201);
        let (s, mr) = call(&h, Method::GET, &mr_path, Value::Null).await;
        assert_eq!(s, 200);
        assert_eq!(mr["statusCode"], "200");
        let ir_path =
            format!("/restapis/{api_id}/resources/{res_id}/methods/GET/integration/responses/200");
        let (s, _) = call(&h, Method::PUT, &ir_path, json!({})).await;
        assert_eq!(s, 201);
        let (s, ir) = call(&h, Method::GET, &ir_path, Value::Null).await;
        assert_eq!(s, 200);
        assert_eq!(ir["statusCode"], "200");

        // Deployment with an inline stage.
        let (s, dep) = call(
            &h,
            Method::POST,
            &format!("/restapis/{api_id}/deployments"),
            json!({ "stageName": "prod" }),
        )
        .await;
        assert_eq!(s, 201);
        assert!(dep["id"].is_string());
        let dep_id = dep["id"].as_str().unwrap().to_string();
        let (s, got) = call(
            &h,
            Method::GET,
            &format!("/restapis/{api_id}/deployments/{dep_id}"),
            Value::Null,
        )
        .await;
        assert_eq!(s, 200);
        assert_eq!(got["id"], dep_id);
        let (s, stage) = call(
            &h,
            Method::GET,
            &format!("/restapis/{api_id}/stages/prod"),
            Value::Null,
        )
        .await;
        assert_eq!(s, 200);
        assert_eq!(stage["stageName"], "prod");

        // List then delete (202).
        let (s, list) = call(&h, Method::GET, "/restapis", Value::Null).await;
        assert_eq!(s, 200);
        assert_eq!(list["item"].as_array().unwrap().len(), 1);
        let (s, _) = call(
            &h,
            Method::DELETE,
            &format!("/restapis/{api_id}"),
            Value::Null,
        )
        .await;
        assert_eq!(s, 202);
        let (s, _) = call(&h, Method::GET, &format!("/restapis/{api_id}"), Value::Null).await;
        assert_eq!(s, 404);
    }

    #[tokio::test]
    async fn v1_missing_name_is_bad_request() {
        let h = test_handler(std::sync::Weak::new());
        let (s, body) = call(&h, Method::POST, "/restapis", json!({ "description": "x" })).await;
        assert_eq!(s, 400);
        assert_eq!(body["message"], "name is required");
    }

    #[tokio::test]
    async fn v1_sibling_path_part_conflict() {
        let h = test_handler(std::sync::Weak::new());
        let (_, api) = call(&h, Method::POST, "/restapis", json!({ "name": "a" })).await;
        let api_id = api["id"].as_str().unwrap().to_string();
        let root_id = api["rootResourceId"].as_str().unwrap().to_string();
        let base = format!("/restapis/{api_id}/resources/{root_id}");
        let (s, _) = call(&h, Method::POST, &base, json!({ "pathPart": "x" })).await;
        assert_eq!(s, 201);
        let (s, _) = call(&h, Method::POST, &base, json!({ "pathPart": "x" })).await;
        assert_eq!(s, 409);
    }

    #[tokio::test]
    async fn v2_http_api_lifecycle() {
        let h = test_handler(std::sync::Weak::new());
        let (s, api) = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({ "name": "http-api", "protocolType": "HTTP" }),
        )
        .await;
        assert_eq!(s, 201);
        assert_eq!(api["protocolType"], "HTTP");
        assert_eq!(
            api["routeSelectionExpression"],
            "$request.method $request.path"
        );
        assert!(api["apiEndpoint"].as_str().unwrap().starts_with("http://"));
        let api_id = api["apiId"].as_str().unwrap().to_string();

        // Integration (default payload format 2.0).
        let (s, integ) = call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/integrations"),
            json!({ "integrationType": "AWS_PROXY", "integrationUri": "arn:aws:lambda:us-east-1:000000000000:function:f" }),
        )
        .await;
        assert_eq!(s, 201);
        assert_eq!(integ["payloadFormatVersion"], "2.0");

        // Route + stage.
        let (s, route) = call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/routes"),
            json!({ "routeKey": "GET /items", "target": format!("integrations/{}", integ["integrationId"].as_str().unwrap()) }),
        )
        .await;
        assert_eq!(s, 201);
        assert_eq!(route["routeKey"], "GET /items");
        let (s, _) = call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/stages"),
            json!({ "stageName": "$default", "autoDeploy": true }),
        )
        .await;
        assert_eq!(s, 201);

        // Delete is 204 with no body.
        let (s, body) = call(
            &h,
            Method::DELETE,
            &format!("/v2/apis/{api_id}"),
            Value::Null,
        )
        .await;
        assert_eq!(s, 204);
        assert!(body.is_null());
    }

    #[tokio::test]
    async fn v2_websocket_api_with_reserved_routes() {
        let h = test_handler(std::sync::Weak::new());
        let (s, api) = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({ "name": "ws", "protocolType": "WEBSOCKET", "routeSelectionExpression": "$request.body.action" }),
        )
        .await;
        assert_eq!(s, 201);
        assert_eq!(api["protocolType"], "WEBSOCKET");
        assert_eq!(api["routeSelectionExpression"], "$request.body.action");
        assert!(api["apiEndpoint"].as_str().unwrap().starts_with("ws://"));
        let api_id = api["apiId"].as_str().unwrap().to_string();

        for key in ["$connect", "$disconnect", "$default", "sendMessage"] {
            let (s, _) = call(
                &h,
                Method::POST,
                &format!("/v2/apis/{api_id}/routes"),
                json!({ "routeKey": key }),
            )
            .await;
            assert_eq!(s, 201, "route {key}");
        }
        let (s, routes) = call(
            &h,
            Method::GET,
            &format!("/v2/apis/{api_id}/routes"),
            Value::Null,
        )
        .await;
        assert_eq!(s, 200);
        assert_eq!(routes["items"].as_array().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn v2_websocket_requires_route_selection_expression() {
        let h = test_handler(std::sync::Weak::new());
        let (s, _) = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({ "name": "ws", "protocolType": "WEBSOCKET" }),
        )
        .await;
        assert_eq!(s, 400);
    }

    #[tokio::test]
    async fn v2_invalid_protocol_type_is_bad_request() {
        let h = test_handler(std::sync::Weak::new());
        let (s, _) = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({ "name": "x", "protocolType": "GRPC" }),
        )
        .await;
        assert_eq!(s, 400);
    }

    #[tokio::test]
    async fn v1_api_key_route_honors_include_value_query() {
        let h = test_handler(std::sync::Weak::new());
        let (status, key) = call(
            &h,
            Method::POST,
            "/apikeys",
            json!({ "name": "key", "value": "secret" }),
        )
        .await;
        assert_eq!(status, 201);
        let key_id = key["id"].as_str().unwrap();

        let (status, hidden) =
            call(&h, Method::GET, &format!("/apikeys/{key_id}"), Value::Null).await;
        assert_eq!(status, 200);
        assert!(hidden.get("value").is_none());

        let (status, included) = call(
            &h,
            Method::GET,
            &format!("/apikeys/{key_id}?includeValue=true"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(included["value"], "secret");
    }

    #[tokio::test]
    async fn v2_deployment_route_is_dispatched() {
        let h = test_handler(std::sync::Weak::new());
        let (_, api) = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({ "name": "deploy", "protocolType": "HTTP" }),
        )
        .await;
        let api_id = api["apiId"].as_str().unwrap();
        let (status, deployment) = call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/deployments"),
            json!({ "description": "first" }),
        )
        .await;
        assert_eq!(status, 201);
        assert_eq!(deployment["description"], "first");
        assert!(deployment["deploymentId"].is_string());
    }

    #[test]
    fn register_installs_apigatewayv2_alias() {
        let registry = Arc::new(ServiceRegistry::with_known_services());
        register(&registry);
        assert!(registry
            .native_handler(&ServiceName::new("apigatewayv2"))
            .is_some());
    }

    #[test]
    fn path_invoke_forms_are_distinguished_from_control_plane_paths() {
        assert!(is_invoke_path("/restapis/api/prod"));
        assert!(is_invoke_path("/restapis/api/prod/_user_request_/items"));
        assert!(is_invoke_path("/execute-api/api/prod/items"));
        assert!(!is_invoke_path("/restapis/api/resources"));
    }

    #[tokio::test]
    async fn public_invocation_region_uses_existing_account_resources_and_unique_domains() {
        let h = test_handler(Weak::new());
        h.store
            .insert_rest("000000000000", "us-west-2", "westapi", Default::default());
        h.store
            .insert_rest("000000000001", "eu-west-1", "otherapi", Default::default());
        assert_eq!(
            h.public_invoke_region(
                "000000000000",
                "localhost:4566",
                "/restapis/westapi/dev/_user_request_/orders"
            )
            .await
            .as_deref(),
            Some("us-west-2")
        );
        assert_eq!(
            h.public_invoke_region(
                "000000000000",
                "westapi.execute-api.localhost:4566",
                "/dev/orders"
            )
            .await
            .as_deref(),
            Some("us-west-2")
        );
        assert_eq!(
            h.public_invoke_region(
                "000000000000",
                "westapi.execute-api.us-east-1.amazonaws.com",
                "/dev/orders"
            )
            .await
            .as_deref(),
            Some("us-east-1")
        );
        assert!(h
            .public_invoke_region(
                "000000000000",
                "localhost",
                "/restapis/otherapi/dev/_user_request_/orders"
            )
            .await
            .is_none());
        assert!(h
            .public_invoke_region("000000000000", "localhost", "/restapis/westapi/resources")
            .await
            .is_none());
        let private = "private.example.test";
        h.store
            .shared("000000000000", "us-west-2")
            .write()
            .await
            .private_domains
            .insert("private-id".into(), json!({"domainName":private}));
        assert_eq!(
            h.public_invoke_region("000000000000", private, "/orders")
                .await
                .as_deref(),
            Some("us-west-2")
        );
        let mut denied = req(Method::GET, "/orders", Value::Null);
        denied.region = "us-west-2".into();
        denied
            .headers
            .insert(http::header::HOST, private.parse().unwrap());
        assert_eq!(h.handle(denied).await.status(), 403);
        let domain = "orders.example.test";
        h.store
            .shared("000000000000", "us-west-2")
            .write()
            .await
            .domains
            .insert(domain.into(), json!({"domainName":domain}));
        assert_eq!(
            h.public_invoke_region("000000000000", domain, "/shop/orders")
                .await
                .as_deref(),
            Some("us-west-2")
        );
        for (method, path) in [(Method::POST, "/v2/apis"), (Method::GET, "/restapis")] {
            let mut public = req(
                method,
                path,
                json!({"name":"must-not-exist", "protocolType":"HTTP"}),
            );
            public.region = "us-west-2".into();
            public
                .headers
                .insert(http::header::HOST, domain.parse().unwrap());
            assert_eq!(h.handle(public).await.status(), 404);
        }
        assert!(h.store.list_v2("000000000000", "us-west-2").is_empty());
        h.store
            .shared("000000000000", "us-east-1")
            .write()
            .await
            .domains
            .insert(domain.into(), json!({"domainName":domain}));
        assert!(h
            .public_invoke_region("000000000000", domain, "/shop/orders")
            .await
            .is_none());
        h.store
            .insert_rest("000000000000", "eu-west-1", "westapi", Default::default());
        assert!(h
            .public_invoke_region(
                "000000000000",
                "localhost",
                "/restapis/westapi/dev/_user_request_/orders"
            )
            .await
            .is_none());
        assert!(h
            .public_invoke_region("000000000000", "unknown.example.test", "/orders")
            .await
            .is_none());
    }

    #[tokio::test]
    async fn regional_domain_certificate_binding_is_validated_and_removed_atomically() {
        let h = test_handler(Weak::new());
        let cert = "arn:aws:acm:us-east-1:000000000000:certificate/test";
        let body = json!({"domainName":"secured.example.test", "endpointConfiguration":{"types":["REGIONAL"]}, "regionalCertificateArn":cert});
        let (status, original) = call(&h, Method::POST, "/domainnames", body.clone()).await;
        assert_eq!(status, 201);
        let target = original["regionalDomainName"].as_str().unwrap();
        let zone = original["regionalHostedZoneId"].as_str().unwrap();
        assert_eq!(zone, "Z1UJRXOUMOOFQ8");
        assert_eq!(
            h.domains
                .certificate("000000000000", "SECURED.EXAMPLE.TEST."),
            Some(("us-east-1".into(), cert.into()))
        );
        assert!(h.domains.alias_registered(
            "000000000000",
            &format!("{target}."),
            &format!("/hostedzone/{zone}")
        ));
        for variant in ["SECURED.EXAMPLE.TEST", "secured.example.test."] {
            let mut duplicate = body.clone();
            duplicate["domainName"] = json!(variant);
            assert_eq!(
                call(&h, Method::POST, "/domainnames", duplicate).await.0,
                409
            );
            assert_eq!(
                h.domains.certificate("000000000000", variant),
                Some(("us-east-1".into(), cert.into()))
            );
            assert!(h.domains.alias_registered("000000000000", target, zone));
            assert_eq!(
                call(
                    &h,
                    Method::GET,
                    "/domainnames/secured.example.test",
                    Value::Null
                )
                .await
                .1,
                original
            );
        }
        assert!(!h.domains.alias_registered("000000000001", target, zone));
        assert!(!h
            .domains
            .alias_registered("000000000000", target, "wrong-zone"));
        for (path, value) in [
            (
                "/regionalCertificateArn",
                "arn:aws:acm:us-west-2:000000000000:certificate/test",
            ),
            ("/securityPolicy", "TLS_1_0"),
            ("/endpointConfiguration/types", "[\"EDGE\"]"),
            ("/mutualTlsAuthentication", "{}"),
        ] {
            let (status, _) = call(
                &h,
                Method::PATCH,
                "/domainnames/secured.example.test",
                json!({"patchOperations":[{"op":"replace","path":path,"value":value}]}),
            )
            .await;
            assert_eq!(status, 400);
            assert_eq!(
                call(
                    &h,
                    Method::GET,
                    "/domainnames/secured.example.test",
                    Value::Null
                )
                .await
                .1,
                original
            );
        }
        let mut duplicate = req(
            Method::POST,
            "/domainnames",
            json!({"domainName":"secured.example.test", "endpointConfiguration":{"types":["REGIONAL"]}, "regionalCertificateArn":"arn:aws:acm:us-west-2:000000000000:certificate/test"}),
        );
        duplicate.region = "us-west-2".into();
        assert_eq!(h.handle(duplicate).await.status(), 409);
        assert!(h
            .store
            .shared("000000000000", "us-west-2")
            .read()
            .await
            .domains
            .is_empty());
        assert_eq!(
            call(
                &h,
                Method::DELETE,
                "/domainnames/secured.example.test",
                Value::Null
            )
            .await
            .0,
            202
        );
        assert!(h
            .domains
            .certificate("000000000000", "secured.example.test")
            .is_none());
        assert!(!h.domains.alias_registered("000000000000", target, zone));

        let body = json!({"domainName":"http-secured.example.test", "domainNameConfigurations":[{"certificateArn":cert,"endpointType":"REGIONAL"}]});
        let (status, original) = call(&h, Method::POST, "/v2/domainnames", body).await;
        assert_eq!(status, 201);
        let target = original["domainNameConfigurations"][0]["apiGatewayDomainName"]
            .as_str()
            .unwrap();
        for variant in ["HTTP-SECURED.EXAMPLE.TEST", "http-secured.example.test."] {
            let duplicate = json!({"domainName":variant,"domainNameConfigurations":[{"certificateArn":cert,"endpointType":"REGIONAL"}]});
            assert_eq!(
                call(&h, Method::POST, "/v2/domainnames", duplicate).await.0,
                409
            );
            assert_eq!(
                h.domains.certificate("000000000000", variant),
                Some(("us-east-1".into(), cert.into()))
            );
            assert!(h.domains.alias_registered(
                "000000000000",
                target,
                original["domainNameConfigurations"][0]["hostedZoneId"]
                    .as_str()
                    .unwrap()
            ));
        }
        let invalid = json!({"domainNameConfigurations":[{"certificateArn":"missing","endpointType":"REGIONAL"}]});
        assert_eq!(
            call(
                &h,
                Method::PATCH,
                "/v2/domainnames/http-secured.example.test",
                invalid
            )
            .await
            .0,
            400
        );
        assert_eq!(
            call(
                &h,
                Method::GET,
                "/v2/domainnames/http-secured.example.test",
                Value::Null
            )
            .await
            .1,
            original
        );
        assert_eq!(
            call(
                &h,
                Method::DELETE,
                "/v2/domainnames/http-secured.example.test",
                Value::Null
            )
            .await
            .0,
            204
        );
        assert!(h
            .domains
            .certificate("000000000000", "http-secured.example.test")
            .is_none());
        assert!(!h
            .domains
            .alias_registered("000000000000", target, "Z1UJRXOUMOOFQ8"));
        let unconfigured = ApiGwHandler::new(Weak::new());
        assert_eq!(call(&unconfigured, Method::POST, "/domainnames", json!({"domainName":"missing.example.test", "endpointConfiguration":{"types":["REGIONAL"]}, "regionalCertificateArn":cert})).await.0, 400);
        assert!(unconfigured
            .store
            .shared("000000000000", "us-east-1")
            .read()
            .await
            .domains
            .is_empty());
    }

    #[tokio::test]
    async fn custom_domain_mapping_dispatches_to_execute() {
        let h = test_handler(std::sync::Weak::new());
        let (_, api) = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({ "name": "custom", "protocolType": "HTTP" }),
        )
        .await;
        let api_id = api["apiId"].as_str().unwrap();
        call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/stages"),
            json!({ "stageName": "prod" }),
        )
        .await;
        call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/routes"),
            json!({ "routeKey": "$default" }),
        )
        .await;
        call(
            &h,
            Method::POST,
            "/v2/domainnames",
            json!({ "domainName": "api.example.test", "domainNameConfigurations":[{"certificateArn":"arn:aws:acm:us-east-1:000000000000:certificate/test", "endpointType":"REGIONAL"}] }),
        )
        .await;
        let (status, _) = call(
            &h,
            Method::POST,
            "/v2/domainnames/api.example.test/apimappings",
            json!({ "apiId": api_id, "stage": "prod", "apiMappingKey": "api" }),
        )
        .await;
        assert_eq!(status, 201);

        let mut request = req(Method::GET, "/api/items?x=1", Value::Null);
        request.headers.insert(
            "host",
            http::HeaderValue::from_static("api.example.test:4566"),
        );
        let response = h.handle(request).await;
        assert_eq!(response.status(), 500);
    }

    #[tokio::test]
    async fn private_domain_requires_id_and_preserves_public_domain() {
        let h = test_handler(std::sync::Weak::new());
        let name = "ledger.example.test";
        let policy = r#"{"Version":"2012-10-17","Statement":[]}"#;
        let (status, private) = call(
            &h,
            Method::POST,
            "/domainnames",
            json!({
                "domainName": name,
                "certificateArn": "arn:aws:acm:us-east-1:000000000000:certificate/test",
                "endpointConfiguration": {"types": ["PRIVATE"], "ipAddressType": "dualstack"},
                "policy": policy,
            }),
        )
        .await;
        assert_eq!(status, 201);
        let id = private["domainNameId"].as_str().unwrap();
        assert_eq!(id.len(), 8);
        assert_eq!(private["domainNameStatus"], "AVAILABLE");
        assert_eq!(
            private["domainNameArn"],
            format!("arn:aws:apigateway:us-east-1:000000000000:/domainnames/{name}+{id}")
        );
        assert_eq!(private["policy"], policy);

        let (status, _) = call(
            &h,
            Method::GET,
            &format!("/domainnames/{name}"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 400);
        let (status, _) = call(
            &h,
            Method::GET,
            &format!("/domainnames/{name}?domainNameId=wrong"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 404);
        let (status, fetched) = call(
            &h,
            Method::GET,
            &format!("/domainnames/{name}?domainNameId={id}"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(fetched["domainNameArn"], private["domainNameArn"]);

        let (status, patched) = call(&h, Method::PATCH, &format!("/domainnames/{name}?domainNameId={id}"),
            json!({"patchOperations": [{"op": "replace", "path": "/managementPolicy", "value": policy}]})).await;
        assert_eq!(status, 200);
        assert_eq!(patched["managementPolicy"], policy);

        let (status, public) = call(
            &h,
            Method::POST,
            "/domainnames",
            json!({"domainName": name, "endpointConfiguration": {"types": ["REGIONAL"]}, "regionalCertificateArn":"arn:aws:acm:us-east-1:000000000000:certificate/test"}),
        )
        .await;
        assert_eq!(status, 201);
        assert!(public.get("domainNameId").is_none());
        let (status, fetched_public) = call(
            &h,
            Method::GET,
            &format!("/domainnames/{name}"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 200);
        assert!(fetched_public.get("domainNameId").is_none());
        let (status, listed) = call(&h, Method::GET, "/domainnames", Value::Null).await;
        assert_eq!(status, 200);
        assert_eq!(listed["item"].as_array().unwrap().len(), 2);

        let (status, _) = call(
            &h,
            Method::DELETE,
            &format!("/domainnames/{name}?domainNameId={id}"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 202);
        let (status, _) = call(
            &h,
            Method::GET,
            &format!("/domainnames/{name}?domainNameId={id}"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 404);
        let (status, _) = call(
            &h,
            Method::GET,
            &format!("/domainnames/{name}"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 200);
    }

    #[tokio::test]
    async fn private_domain_associations_paginate_and_delete_by_encoded_arn() {
        let h = test_handler(std::sync::Weak::new());
        let (_, domain) = call(&h, Method::POST, "/domainnames", json!({
            "domainName": "private.example.test", "endpointConfiguration": {"types": ["PRIVATE"]}
        })).await;
        let domain_arn = domain["domainNameArn"].as_str().unwrap();
        let id = domain["domainNameId"].as_str().unwrap();
        let (status, _) = call(&h, Method::POST, "/domainnameaccessassociations", json!({
            "domainNameArn": domain_arn, "accessAssociationSourceType": "VPC", "accessAssociationSource": "vpce-aaaa"
        })).await;
        assert_eq!(status, 400);
        let (status, first) = call(&h, Method::POST, "/domainnameaccessassociations", json!({
            "domainNameArn": domain_arn, "accessAssociationSourceType": "VPCE", "accessAssociationSource": "vpce-aaaa"
        })).await;
        assert_eq!(status, 201);
        let association_arn = first["domainNameAccessAssociationArn"].as_str().unwrap();
        assert!(
            association_arn.contains(&format!("private.example.test+{id}/vpcesource/vpce-aaaa"))
        );
        let (status, _) = call(&h, Method::POST, "/domainnameaccessassociations", json!({
            "domainNameArn": domain_arn, "accessAssociationSourceType": "VPCE", "accessAssociationSource": "vpce-aaaa"
        })).await;
        assert_eq!(status, 409);
        let (status, _) = call(&h, Method::POST, "/domainnameaccessassociations", json!({
            "domainNameArn": domain_arn, "accessAssociationSourceType": "VPCE", "accessAssociationSource": "vpce-bbbb"
        })).await;
        assert_eq!(status, 201);
        let (status, page) = call(
            &h,
            Method::GET,
            "/domainnameaccessassociations?limit=1",
            Value::Null,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(page["item"].as_array().unwrap().len(), 1);
        assert_eq!(page["position"], "1");
        let (status, page) = call(
            &h,
            Method::GET,
            "/domainnameaccessassociations?limit=1&position=1",
            Value::Null,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(page["item"].as_array().unwrap().len(), 1);
        assert!(page.get("position").is_none());
        let encoded = association_arn.replace('+', "%2B").replace('/', "%2F");
        let (status, _) = call(
            &h,
            Method::DELETE,
            &format!("/domainnameaccessassociations/{encoded}"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 202);
        let (status, _) = call(
            &h,
            Method::DELETE,
            &format!("/domainnameaccessassociations/{encoded}"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 404);
    }

    #[tokio::test]
    async fn private_base_path_mapping_requires_matching_domain_id() {
        let h = test_handler(std::sync::Weak::new());
        let (_, domain) = call(&h, Method::POST, "/domainnames", json!({
            "domainName": "mapping.example.test", "endpointConfiguration": {"types": ["PRIVATE"]}
        })).await;
        let id = domain["domainNameId"].as_str().unwrap();
        let (_, public_api) =
            call(&h, Method::POST, "/restapis", json!({"name": "public-api"})).await;
        let public_api_id = public_api["id"].as_str().unwrap();
        h.store
            .rest("000000000000", "us-east-1", public_api_id)
            .unwrap()
            .write()
            .await
            .stages
            .insert("prod".into(), json!({}));
        let public_mapping =
            json!({"basePath": "ledger", "restApiId": public_api_id, "stage": "prod"});
        let (status, _) = call(
            &h,
            Method::POST,
            "/domainnames/mapping.example.test/basepathmappings",
            public_mapping.clone(),
        )
        .await;
        assert_eq!(status, 400);
        let (status, _) = call(
            &h,
            Method::POST,
            "/domainnames/mapping.example.test/basepathmappings?domainNameId=wrong",
            public_mapping.clone(),
        )
        .await;
        assert_eq!(status, 404);
        let (status, error) = call(
            &h,
            Method::POST,
            &format!("/domainnames/mapping.example.test/basepathmappings?domainNameId={id}"),
            public_mapping,
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(
            error["message"],
            "PRIVATE custom domains require a PRIVATE REST API"
        );

        let (_, private_api) = call(
            &h,
            Method::POST,
            "/restapis",
            json!({"name": "private-api", "endpointConfiguration": {"types": ["PRIVATE"]}}),
        )
        .await;
        let private_api_id = private_api["id"].as_str().unwrap();
        h.store
            .rest("000000000000", "us-east-1", private_api_id)
            .unwrap()
            .write()
            .await
            .stages
            .insert("prod".into(), json!({}));
        let mapping = json!({"basePath": "ledger", "restApiId": private_api_id, "stage": "prod"});
        let (status, created) = call(
            &h,
            Method::POST,
            &format!("/domainnames/mapping.example.test/basepathmappings?domainNameId={id}"),
            mapping,
        )
        .await;
        assert_eq!(status, 201);
        assert_eq!(created["basePath"], "ledger");
        let (status, mappings) = call(
            &h,
            Method::GET,
            &format!("/domainnames/mapping.example.test/basepathmappings?domainNameId={id}"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(mappings["item"].as_array().unwrap().len(), 1);
        let (status, _) = call(
            &h,
            Method::PATCH,
            &format!("/domainnames/mapping.example.test/basepathmappings/ledger?domainNameId={id}"),
            json!({"patchOperations": [{"op": "replace", "path": "/restApiId", "value": public_api_id}]}),
        )
        .await;
        assert_eq!(status, 400);
        let (status, existing) = call(
            &h,
            Method::GET,
            &format!("/domainnames/mapping.example.test/basepathmappings/ledger?domainNameId={id}"),
            Value::Null,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(existing["restApiId"], private_api_id);
    }

    #[tokio::test]
    async fn public_domain_host_routes_when_private_domain_has_same_name() {
        let h = test_handler(std::sync::Weak::new());
        let name = "shared.example.test";
        let (_, api) = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({
                "name": "public-http", "protocolType": "HTTP"
            }),
        )
        .await;
        let api_id = api["apiId"].as_str().unwrap();
        let (status, _) = call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/stages"),
            json!({"stageName": "prod"}),
        )
        .await;
        assert_eq!(status, 201);
        let (status, _) = call(
            &h,
            Method::POST,
            "/v2/domainnames",
            json!({"domainName": name, "domainNameConfigurations":[{"certificateArn":"arn:aws:acm:us-east-1:000000000000:certificate/test", "endpointType":"REGIONAL"}]}),
        )
        .await;
        assert_eq!(status, 201);
        let (status, _) = call(
            &h,
            Method::POST,
            &format!("/v2/domainnames/{name}/apimappings"),
            json!({
                "apiId": api_id, "stage": "prod", "apiMappingKey": "api"
            }),
        )
        .await;
        assert_eq!(status, 201);
        let (status, _) = call(
            &h,
            Method::POST,
            "/domainnames",
            json!({
                "domainName": name, "endpointConfiguration": {"types": ["PRIVATE"]}
            }),
        )
        .await;
        assert_eq!(status, 201);
        let uri: http::Uri = "/api/items".parse().unwrap();
        let (target_host, target_uri) =
            custom_domain_target(&h.store, "000000000000", "us-east-1", name, &uri)
                .await
                .unwrap();
        assert!(target_host.contains(api_id));
        assert_eq!(
            target_uri.path(),
            format!("/execute-api/{api_id}/prod/items")
        );
        let mut request = req(Method::GET, "/api/items", Value::Null);
        request.headers.insert(
            "host",
            http::HeaderValue::from_static("shared.example.test:4566"),
        );
        let response = h.handle(request).await;
        assert_ne!(response.status(), 403);
    }

    #[tokio::test]
    async fn private_domain_host_is_forbidden_even_with_association() {
        let h = test_handler(std::sync::Weak::new());
        let (_, private) = call(&h, Method::POST, "/domainnames", json!({
            "domainName": "private.example.test", "endpointConfiguration": {"types": ["PRIVATE"]}
        })).await;
        let (_, _) = call(&h, Method::POST, "/domainnameaccessassociations", json!({
            "domainNameArn": private["domainNameArn"], "accessAssociationSourceType": "VPCE", "accessAssociationSource": "vpce-aaaa"
        })).await;
        let mut request = req(Method::GET, "/prod/items", Value::Null);
        request.headers.insert(
            "host",
            http::HeaderValue::from_static("private.example.test:4566"),
        );
        request.headers.insert(
            "x-amzn-vpce-id",
            http::HeaderValue::from_static("vpce-aaaa"),
        );
        let response = h.handle(request).await;
        assert_eq!(response.status(), 403);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["message"],
            "Forbidden"
        );
    }

    #[tokio::test]
    async fn unknown_resource_is_not_found() {
        let h = test_handler(std::sync::Weak::new());
        let (s, _) = call(&h, Method::GET, "/bogus", Value::Null).await;
        assert_eq!(s, 404);
    }

    #[tokio::test]
    async fn api_endpoint_reads_follow_the_current_listener_after_restart_or_reconfiguration() {
        let mut h = test_handler(std::sync::Weak::new());
        h.invoke_endpoint =
            crate::endpoint::InvokeEndpoint::parse("https://aws.localhost:14566").unwrap();
        let (status, api) = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({"name":"local","protocolType":"HTTP"}),
        )
        .await;
        assert_eq!(status, 201);
        let id = api["apiId"].as_str().unwrap();
        assert_eq!(
            api["apiEndpoint"],
            format!("https://{id}.execute-api.us-east-1.amazonaws.localhost:14566")
        );
        h.invoke_endpoint =
            crate::endpoint::InvokeEndpoint::parse("http://127.0.0.1:24566").unwrap();
        let expected = format!("http://{id}.execute-api.us-east-1.amazonaws.localhost:24566");
        let (_, found) = call(&h, Method::GET, &format!("/v2/apis/{id}"), Value::Null).await;
        assert_eq!(found["apiEndpoint"], expected);
        let (_, listed) = call(&h, Method::GET, "/v2/apis", Value::Null).await;
        assert_eq!(listed["items"][0]["apiEndpoint"], expected);
        let (_, updated) = call(
            &h,
            Method::PATCH,
            &format!("/v2/apis/{id}"),
            json!({"name":"renamed"}),
        )
        .await;
        assert_eq!(updated["apiEndpoint"], expected);
    }

    #[tokio::test]
    async fn route_scope_shape_is_validated_before_creation_or_update() {
        let h = test_handler(std::sync::Weak::new());
        let (_, api) = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({"name":"scopes","protocolType":"HTTP"}),
        )
        .await;
        let path = format!("/v2/apis/{}/routes", api["apiId"].as_str().unwrap());
        for invalid in [
            json!("read"),
            json!({"read":true}),
            json!([true]),
            json!([""]),
        ] {
            let (status, _) = call(
                &h,
                Method::POST,
                &path,
                json!({"routeKey":"GET /health","authorizationScopes":invalid}),
            )
            .await;
            assert_eq!(status, 400);
        }
        let (_, routes) = call(&h, Method::GET, &path, Value::Null).await;
        assert_eq!(routes["items"], json!([]));
        let (_, route) = call(
            &h,
            Method::POST,
            &path,
            json!({"routeKey":"GET /health","authorizationScopes":[]}),
        )
        .await;
        let route_path = format!("{path}/{}", route["routeId"].as_str().unwrap());
        let (status, _) = call(
            &h,
            Method::PATCH,
            &route_path,
            json!({"authorizationScopes":"read"}),
        )
        .await;
        assert_eq!(status, 400);
        let (_, observed) = call(&h, Method::GET, &route_path, Value::Null).await;
        assert_eq!(observed["authorizationScopes"], json!([]));
    }

    #[tokio::test]
    async fn http_identity_sources_are_optional_only_for_uncached_request_authorizers() {
        let h = test_handler(std::sync::Weak::new());
        let (_, api) = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({"name":"sources","protocolType":"HTTP"}),
        )
        .await;
        let path = format!("/v2/apis/{}/authorizers", api["apiId"].as_str().unwrap());
        let request = |ttl: Option<u64>, sources: Option<Value>| {
            let mut body = json!({"name":"auth","authorizerType":"REQUEST",
                "authorizerUri":"arn:aws:lambda:us-east-1:000000000000:function:auth",
                "authorizerPayloadFormatVersion":"2.0","enableSimpleResponses":true});
            if let Some(ttl) = ttl {
                body["authorizerResultTtlInSeconds"] = json!(ttl);
            }
            if let Some(sources) = sources {
                body["identitySource"] = sources;
            }
            body
        };
        let jwt = json!({"name":"jwt","authorizerType":"JWT","identitySource":[],
            "jwtConfiguration":{"issuer":"https://issuer","audience":["aud"]}});
        for (body, expected) in [
            (request(Some(0), Some(json!([]))), 201),
            (request(Some(0), None), 201),
            (
                request(Some(0), Some(json!("$request.header.Authorization"))),
                400,
            ),
            (request(Some(0), Some(json!([1]))), 400),
            (request(Some(300), Some(json!([]))), 400),
            (request(None, Some(json!([]))), 201),
            (jwt, 400),
        ] {
            let (status, created) = call(&h, Method::POST, &path, body.clone()).await;
            assert_eq!(status, expected, "{body}: {created}");
        }
        let (_, created) = call(&h, Method::POST, &path, request(Some(0), None)).await;
        assert!(created.get("identitySource").is_none(), "{created}");
        let (_, omitted) = call(&h, Method::POST, &path, request(None, None)).await;
        assert!(omitted.get("identitySource").is_none(), "{omitted}");
        assert!(
            omitted.get("authorizerResultTtlInSeconds").is_none(),
            "{omitted}"
        );
        let (_, cached) = call(
            &h,
            Method::POST,
            &path,
            request(Some(60), Some(json!(["$request.header.Authorization"]))),
        )
        .await;

        let id = cached["authorizerId"].as_str().unwrap();
        let item = format!("{path}/{id}");
        let (status, _) = call(&h, Method::PATCH, &item, json!({"identitySource":[]})).await;
        assert_eq!(
            status, 400,
            "a cached authorizer keeps its identity sources"
        );
        let (status, _) = call(
            &h,
            Method::PATCH,
            &item,
            json!({"authorizerResultTtlInSeconds":0}),
        )
        .await;
        assert_eq!(status, 200);
        let (status, updated) = call(&h, Method::PATCH, &item, json!({"identitySource":[]})).await;
        assert_eq!(status, 200);
        assert!(updated.get("identitySource").is_none(), "{updated}");
        let (status, _) = call(
            &h,
            Method::PATCH,
            &item,
            json!({"authorizerResultTtlInSeconds":60}),
        )
        .await;
        assert_eq!(status, 400, "caching needs identity sources as its key");
    }

    mod websocket_management_tests {
        include!("service/websocket_management_tests.rs");
    }
}

/// End-to-end JWT authorizer tests: a real RSA-signed token is validated against a real
/// local JWKS endpoint, and the integration only runs when the token is valid.
#[cfg(test)]
mod jwt_authorizer_e2e {
    use super::*;
    use axum::routing::get;
    use axum::Router;
    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue};
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use serde_json::json;

    const SIGNING_KEY_PEM: &str = include_str!("../tests/fixtures/jwt_signing_key.pem");
    const JWKS_JSON: &str = include_str!("../tests/fixtures/jwks.json");

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    /// Control-plane call (no execute-api host) returning `(status, json)`.
    async fn call(h: &ApiGwHandler, method: Method, path: &str, body: Value) -> (u16, Value) {
        let req = ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::from(body.to_string()),
            region: "us-east-1".to_string(),
            account_id: "000000000000".to_string(),
            request_id: "rid".to_string(),
        };
        let resp = h.handle(req).await;
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    /// A real OIDC issuer: serves discovery + JWKS. Returns its base URL (the issuer).
    async fn spawn_issuer() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let disco_base = base.clone();
        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let base = disco_base.clone();
                    async move {
                        axum::Json(
                            json!({ "issuer": base, "jwks_uri": format!("{base}/jwks.json") }),
                        )
                    }
                }),
            )
            .route(
                "/jwks.json",
                get(|| async { ([("content-type", "application/json")], JWKS_JSON) }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        base
    }

    /// A real backend for the HTTP_PROXY integration.
    async fn spawn_backend() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(get(|| async { "backend-ok" }));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        base
    }

    fn sign(issuer: &str, claims: Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key-1".to_string());
        let key =
            EncodingKey::from_rsa_pem(SIGNING_KEY_PEM.as_bytes()).expect("fixture key parses");
        let mut full = claims;
        full["iss"] = json!(issuer);
        encode(&header, &full, &key).expect("sign")
    }

    /// Build an invoke request to the execute path.
    fn invoke_req(api_id: &str, path: &str, auth: Option<&str>) -> ServiceRequest {
        let mut headers = HeaderMap::new();
        headers.insert(
            "host",
            HeaderValue::from_str(&format!("{api_id}.execute-api.us-east-1.amazonaws.com"))
                .unwrap(),
        );
        if let Some(a) = auth {
            headers.insert("authorization", HeaderValue::from_str(a).unwrap());
        }
        ServiceRequest {
            method: Method::GET,
            uri: path.parse().unwrap(),
            headers,
            body: Bytes::new(),
            region: "us-east-1".to_string(),
            account_id: "000000000000".to_string(),
            request_id: "rid".to_string(),
        }
    }

    /// Wire an HTTP API with a `$default` route guarded by a JWT authorizer and an HTTP_PROXY
    /// integration, returning the api id.
    async fn wire_api(h: &ApiGwHandler, issuer: &str, backend: &str) -> String {
        let (_, api) = call(
            h,
            Method::POST,
            "/v2/apis",
            json!({ "name": "secured", "protocolType": "HTTP" }),
        )
        .await;
        let api_id = api["apiId"].as_str().unwrap().to_string();
        let (_, integ) = call(
            h,
            Method::POST,
            &format!("/v2/apis/{api_id}/integrations"),
            json!({ "integrationType": "HTTP_PROXY", "integrationUri": backend, "integrationMethod": "GET" }),
        )
        .await;
        let integ_id = integ["integrationId"].as_str().unwrap().to_string();
        let (_, auth) = call(
            h,
            Method::POST,
            &format!("/v2/apis/{api_id}/authorizers"),
            json!({
                "name": "jwt",
                "authorizerType": "JWT",
                "identitySource": ["$request.header.Authorization"],
                "jwtConfiguration": { "issuer": issuer, "audience": ["my-aud"] }
            }),
        )
        .await;
        let auth_id = auth["authorizerId"].as_str().unwrap().to_string();
        let (_, route) = call(
            h,
            Method::POST,
            &format!("/v2/apis/{api_id}/routes"),
            json!({ "routeKey": "$default", "target": format!("integrations/{integ_id}") }),
        )
        .await;
        let route_id = route["routeId"].as_str().unwrap().to_string();
        let (s, _) = call(
            h,
            Method::PATCH,
            &format!("/v2/apis/{api_id}/routes/{route_id}"),
            json!({ "authorizationType": "JWT", "authorizerId": auth_id }),
        )
        .await;
        assert_eq!(s, 200);
        call(
            h,
            Method::POST,
            &format!("/v2/apis/{api_id}/stages"),
            json!({ "stageName": "prod" }),
        )
        .await;
        api_id
    }

    #[tokio::test]
    async fn valid_token_reaches_integration() {
        let issuer = spawn_issuer().await;
        let backend = spawn_backend().await;
        let mut h = ApiGwHandler::new(std::sync::Weak::new());
        h.http = crate::http_integration::HttpIntegrationClient::new(
            &[backend.clone(), issuer.clone()],
            &[],
        )
        .unwrap();
        let api_id = wire_api(&h, &issuer, &backend).await;

        let token = sign(
            &issuer,
            json!({ "aud": "my-aud", "exp": now() + 3600, "iat": now() - 5, "sub": "u1" }),
        );
        let resp = h
            .handle(invoke_req(
                &api_id,
                "/prod/anything",
                Some(&format!("Bearer {token}")),
            ))
            .await;
        assert_eq!(resp.status(), 200);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"backend-ok");
    }

    #[tokio::test]
    async fn missing_token_is_401() {
        let issuer = spawn_issuer().await;
        let backend = spawn_backend().await;
        let mut h = ApiGwHandler::new(std::sync::Weak::new());
        h.http = crate::http_integration::HttpIntegrationClient::new(
            &[backend.clone(), issuer.clone()],
            &[],
        )
        .unwrap();
        let api_id = wire_api(&h, &issuer, &backend).await;
        let resp = h.handle(invoke_req(&api_id, "/prod/anything", None)).await;
        assert_eq!(resp.status(), 401);
    }

    #[tokio::test]
    async fn expired_token_is_401() {
        let issuer = spawn_issuer().await;
        let backend = spawn_backend().await;
        let mut h = ApiGwHandler::new(std::sync::Weak::new());
        h.http = crate::http_integration::HttpIntegrationClient::new(
            &[backend.clone(), issuer.clone()],
            &[],
        )
        .unwrap();
        let api_id = wire_api(&h, &issuer, &backend).await;
        let token = sign(
            &issuer,
            json!({ "aud": "my-aud", "exp": now() - 3600, "iat": now() - 7200 }),
        );
        let resp = h
            .handle(invoke_req(
                &api_id,
                "/prod/anything",
                Some(&format!("Bearer {token}")),
            ))
            .await;
        assert_eq!(resp.status(), 401);
    }

    #[tokio::test]
    async fn malformed_nbf_is_401() {
        let issuer = spawn_issuer().await;
        let backend = spawn_backend().await;
        let mut h = ApiGwHandler::new(std::sync::Weak::new());
        h.http = crate::http_integration::HttpIntegrationClient::new(
            &[backend.clone(), issuer.clone()],
            &[],
        )
        .unwrap();
        let api_id = wire_api(&h, &issuer, &backend).await;
        let token = sign(
            &issuer,
            json!({ "aud": "my-aud", "exp": now() + 3600, "nbf": "99999999999" }),
        );
        let resp = h
            .handle(invoke_req(
                &api_id,
                "/prod/anything",
                Some(&format!("Bearer {token}")),
            ))
            .await;
        assert_eq!(resp.status(), 401);
    }

    #[tokio::test]
    async fn wrong_audience_is_401() {
        let issuer = spawn_issuer().await;
        let backend = spawn_backend().await;
        let mut h = ApiGwHandler::new(std::sync::Weak::new());
        h.http = crate::http_integration::HttpIntegrationClient::new(
            &[backend.clone(), issuer.clone()],
            &[],
        )
        .unwrap();
        let api_id = wire_api(&h, &issuer, &backend).await;
        let token = sign(
            &issuer,
            json!({ "aud": "other", "exp": now() + 3600, "iat": now() - 5 }),
        );
        let resp = h
            .handle(invoke_req(
                &api_id,
                "/prod/anything",
                Some(&format!("Bearer {token}")),
            ))
            .await;
        assert_eq!(resp.status(), 401);
    }

    #[tokio::test]
    async fn wrong_issuer_is_401() {
        let issuer = spawn_issuer().await;
        let backend = spawn_backend().await;
        let mut h = ApiGwHandler::new(std::sync::Weak::new());
        h.http = crate::http_integration::HttpIntegrationClient::new(
            &[backend.clone(), issuer.clone()],
            &[],
        )
        .unwrap();
        let api_id = wire_api(&h, &issuer, &backend).await;
        // Sign with a different iss than the authorizer's configured issuer.
        let token = sign(
            "http://evil.example",
            json!({ "aud": "my-aud", "exp": now() + 3600, "iat": now() - 5 }),
        );
        let resp = h
            .handle(invoke_req(
                &api_id,
                "/prod/anything",
                Some(&format!("Bearer {token}")),
            ))
            .await;
        assert_eq!(resp.status(), 401);
    }
}

/// AWS_PROXY execute path: verifies the proxy event is built and dispatched to the Lambda
/// service through the registry, and the structured Lambda response is interpreted. A
/// stand-in Lambda handler stands for the (not-yet-implemented) Lambda data plane.
#[cfg(test)]
mod aws_proxy_e2e {
    use super::*;
    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue};
    use locallycloud_core::integration::InternalDispatcher;
    use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
    use serde_json::json;
    use std::time::Duration;

    /// Echoes the proxy event's routeKey back inside a structured v2 proxy response.
    struct EchoLambda;

    #[async_trait]
    impl NativeHandler for EchoLambda {
        async fn handle(&self, request: ServiceRequest) -> Response {
            let event: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            let route_key = event
                .get("routeKey")
                .and_then(Value::as_str)
                .unwrap_or("none");
            let claims_sub = event
                .pointer("/requestContext/authorizer/jwt/claims/sub")
                .and_then(Value::as_str)
                .unwrap_or("no-sub");
            let out = json!({
                "statusCode": 200,
                "headers": { "x-route": route_key, "x-sub": claims_sub },
                "body": "lambda-ok"
            });
            http::Response::builder()
                .status(200)
                .body(Body::from(out.to_string()))
                .unwrap()
        }
    }

    async fn call(h: &Arc<dyn NativeHandler>, method: Method, path: &str, body: Value) -> Value {
        let req = ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::from(body.to_string()),
            region: "us-east-1".to_string(),
            account_id: "000000000000".to_string(),
            request_id: "rid".to_string(),
        };
        let resp = h.handle(req).await;
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        }
    }

    #[derive(Default)]
    struct RecordingLambda(std::sync::Mutex<Vec<Value>>);

    #[async_trait]
    impl NativeHandler for RecordingLambda {
        async fn handle(&self, request: ServiceRequest) -> Response {
            self.0
                .lock()
                .unwrap()
                .push(serde_json::from_slice(&request.body).unwrap());
            http::Response::builder()
                .status(200)
                .body(Body::from(r#"{"statusCode":200,"body":"reached"}"#))
                .unwrap()
        }
    }

    pub(super) async fn waf_call(
        waf: &locallycloud_wafv2::WafHandler,
        operation: &str,
        body: Value,
    ) -> Value {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            HeaderValue::from_static("application/x-amz-json-1.1"),
        );
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("AWSWAF_20190729.{operation}")).unwrap(),
        );
        let response = waf
            .handle(ServiceRequest {
                method: Method::POST,
                uri: "/".parse().unwrap(),
                headers,
                body: Bytes::from(body.to_string()),
                region: "us-east-1".into(),
                account_id: "000000000000".into(),
                request_id: "rid".into(),
            })
            .await;
        assert_eq!(response.status(), 200, "WAF {operation}");
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn deleting_stage_detaches_only_its_waf_association_before_name_reuse() {
        let registry = ServiceRegistry::with_known_services();
        let binding = crate::register(&registry);
        let waf =
            locallycloud_wafv2::WafHandler::new_with_stage_resolver(Arc::new(binding.clone()));
        binding.set_waf_evaluator(waf.clone());
        let gateway = registry
            .native_handler(&ServiceName::new("apigateway"))
            .unwrap();
        let api = call(
            &gateway,
            Method::POST,
            "/restapis",
            json!({"name":"cleanup"}),
        )
        .await;
        let api_id = api["id"].as_str().unwrap();
        let deployment = call(
            &gateway,
            Method::POST,
            &format!("/restapis/{api_id}/deployments"),
            json!({"stageName":"prod"}),
        )
        .await;
        let deployment_id = deployment["id"].as_str().unwrap();
        call(
            &gateway,
            Method::POST,
            &format!("/restapis/{api_id}/stages"),
            json!({"stageName":"other","deploymentId":deployment_id}),
        )
        .await;
        let visibility = json!({"CloudWatchMetricsEnabled":false,"SampledRequestsEnabled":false,"MetricName":"cleanup"});
        let acl = waf_call(
            &waf,
            "CreateWebACL",
            json!({"Name":"deny","Scope":"REGIONAL","DefaultAction":{"Block":{}},"Rules":[],"VisibilityConfig":visibility}),
        )
        .await;
        let acl_arn = acl["Summary"]["ARN"].as_str().unwrap();
        let prod_arn = format!("arn:aws:apigateway:us-east-1::/restapis/{api_id}/stages/prod");
        let other_arn = format!("arn:aws:apigateway:us-east-1::/restapis/{api_id}/stages/other");
        for arn in [&prod_arn, &other_arn] {
            waf_call(
                &waf,
                "AssociateWebACL",
                json!({"WebACLArn":acl_arn,"ResourceArn":arn}),
            )
            .await;
        }
        let before = waf_call(
            &waf,
            "ListResourcesForWebACL",
            json!({"WebACLArn":acl_arn,"ResourceType":"API_GATEWAY"}),
        )
        .await;
        assert_eq!(before["ResourceArns"].as_array().unwrap().len(), 2);

        let deleted = gateway
            .handle(ServiceRequest {
                method: Method::DELETE,
                uri: format!("/restapis/{api_id}/stages/prod").parse().unwrap(),
                headers: HeaderMap::new(),
                body: Bytes::new(),
                region: "us-east-1".into(),
                account_id: "000000000000".into(),
                request_id: "rid".into(),
            })
            .await;
        assert_eq!(deleted.status(), 202);
        let remaining = waf_call(
            &waf,
            "ListResourcesForWebACL",
            json!({"WebACLArn":acl_arn,"ResourceType":"API_GATEWAY"}),
        )
        .await;
        assert_eq!(remaining["ResourceArns"], json!([other_arn]));

        let recreated = call(
            &gateway,
            Method::POST,
            &format!("/restapis/{api_id}/stages"),
            json!({"stageName":"prod","deploymentId":deployment_id}),
        )
        .await;
        assert_eq!(recreated["stageName"], "prod");
        let no_acl = waf.evaluate(&locallycloud_wafv2::WafRequest {
            account_id: "000000000000",
            region: "us-east-1",
            resource_arn: &prod_arn,
            source_ip: "127.0.0.1",
            method: "GET",
            uri_path: "/",
            headers: &HeaderMap::new(),
        });
        assert_eq!(no_acl, Ok(locallycloud_wafv2::WafDecision::Unassociated));
    }

    #[tokio::test]
    async fn rest_request_authorizer_resolves_context_and_stage_identity_sources() {
        let reg = ServiceRegistry::with_known_services();
        let lambda = Arc::new(RecordingLambda::default());
        reg.register_native(
            ServiceName::new("lambda"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            lambda.clone(),
        );
        reg.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &reg,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(true),
            "us-east-1".into(),
            "000000000000".into(),
        )));
        crate::register(&reg);
        let gateway = reg.native_handler(&ServiceName::new("apigateway")).unwrap();
        let api = call(
            &gateway,
            Method::POST,
            "/restapis",
            json!({"name":"identity"}),
        )
        .await;
        let api_path = format!("/restapis/{}", api["id"].as_str().unwrap());
        // https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-use-lambda-authorizer.html
        let authorizer = call(
            &gateway,
            Method::POST,
            &format!("{api_path}/authorizers"),
            json!({
                "name":"request-identity",
                "type":"REQUEST",
                "authorizerUri":"arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/auth/invocations",
                "identitySource":"method.request.header.Authorization, context.httpMethod, context.path, stageVariables.environment",
                "authorizerResultTtlInSeconds":300
            }),
        ).await;
        let resource = api["rootResourceId"].as_str().unwrap();
        call(
            &gateway,
            Method::PUT,
            &format!("{api_path}/resources/{resource}/methods/GET"),
            json!({"authorizationType":"CUSTOM", "authorizerId":authorizer["id"]}),
        )
        .await;
        call(
            &gateway,
            Method::PUT,
            &format!("{api_path}/resources/{resource}/methods/GET/integration"),
            json!({"type":"MOCK"}),
        )
        .await;
        let deployment = call(
            &gateway,
            Method::POST,
            &format!("{api_path}/deployments"),
            json!({}),
        )
        .await;
        for (stage, variables) in [
            ("prod", json!({"environment":"production"})),
            ("test", json!({})),
        ] {
            call(
                &gateway,
                Method::POST,
                &format!("{api_path}/stages"),
                json!({"stageName":stage, "deploymentId":deployment["id"], "variables":variables}),
            )
            .await;
        }
        for (stage, token, expected) in [
            ("prod", None, 401),
            ("test", Some("present"), 401),
            // The recording Lambda receives the event and returns a proxy response,
            // which is invalid as an authorizer policy.
            ("prod", Some("present"), 500),
        ] {
            let mut headers = HeaderMap::new();
            if let Some(token) = token {
                headers.insert("authorization", HeaderValue::from_static(token));
            }
            let response = gateway
                .handle(ServiceRequest {
                    method: Method::GET,
                    uri: format!("{api_path}/{stage}/_user_request_/")
                        .parse()
                        .unwrap(),
                    headers,
                    body: Bytes::new(),
                    region: "us-east-1".into(),
                    account_id: "000000000000".into(),
                    request_id: "rid".into(),
                })
                .await;
            assert_eq!(response.status(), expected, "{stage}");
        }
        let events = lambda.0.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["type"], "REQUEST");
        assert_eq!(events[0]["httpMethod"], "GET");
        assert_eq!(events[0]["stageVariables"]["environment"], "production");
    }

    #[tokio::test]
    async fn associated_waf_blocks_without_peer_and_hides_internal_header_from_lambda() {
        let reg = ServiceRegistry::with_known_services();
        let lambda = Arc::new(RecordingLambda::default());
        reg.register_native(
            ServiceName::new("lambda"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            lambda.clone(),
        );
        reg.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &reg,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(true),
            "us-east-1".into(),
            "000000000000".into(),
        )));
        let binding = crate::register(&reg);
        let waf =
            locallycloud_wafv2::WafHandler::new_with_stage_resolver(Arc::new(binding.clone()));
        binding.set_waf_evaluator(waf.clone());
        let gateway = reg.native_handler(&ServiceName::new("apigateway")).unwrap();
        let api = call(
            &gateway,
            Method::POST,
            "/restapis",
            json!({"name":"waf-test"}),
        )
        .await;
        let api_id = api["id"].as_str().unwrap();
        let root_id = api["rootResourceId"].as_str().unwrap();
        call(
            &gateway,
            Method::PUT,
            &format!("/restapis/{api_id}/resources/{root_id}/methods/GET"),
            json!({"authorizationType":"NONE"}),
        )
        .await;
        call(&gateway, Method::PUT, &format!("/restapis/{api_id}/resources/{root_id}/methods/GET/integration"),
            json!({"type":"AWS_PROXY","integrationHttpMethod":"POST","uri":"arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/f/invocations"})).await;
        call(
            &gateway,
            Method::POST,
            &format!("/restapis/{api_id}/deployments"),
            json!({"stageName":"prod"}),
        )
        .await;
        let visibility = json!({"CloudWatchMetricsEnabled":false,"SampledRequestsEnabled":false,"MetricName":"wafTest"});
        let acl = waf_call(
            &waf,
            "CreateWebACL",
            json!({"Name":"deny", "Scope":"REGIONAL",
            "DefaultAction":{"Block":{}}, "Rules":[], "VisibilityConfig":visibility}),
        )
        .await;
        let arn = acl["Summary"]["ARN"].as_str().unwrap();
        let id = acl["Summary"]["Id"].as_str().unwrap();
        let lock = acl["Summary"]["LockToken"].as_str().unwrap();
        let stage_arn = format!("arn:aws:apigateway:us-east-1::/restapis/{api_id}/stages/prod");
        waf_call(
            &waf,
            "AssociateWebACL",
            json!({"WebACLArn":arn,"ResourceArn":stage_arn}),
        )
        .await;

        let path = format!("/restapis/{api_id}/prod/_user_request_/");
        let mut no_peer = ServiceRequest {
            method: Method::GET,
            uri: path.parse().unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "rid".into(),
        };
        no_peer
            .headers
            .insert("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));
        let response = gateway.handle(no_peer).await;
        assert_eq!(response.status(), 403);
        assert!(lambda.0.lock().unwrap().is_empty());

        waf_call(&waf, "UpdateWebACL", json!({"Name":"deny","Scope":"REGIONAL","Id":id,
            "LockToken":lock,"DefaultAction":{"Allow":{}},"Rules":[],"VisibilityConfig":visibility})).await;
        let mut trusted = ServiceRequest {
            method: Method::GET,
            uri: format!("/restapis/{api_id}/prod/_user_request_/")
                .parse()
                .unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "rid".into(),
        };
        trusted.headers.insert(
            "x-locallycloud-trusted-peer-ip",
            HeaderValue::from_static("127.0.0.1"),
        );
        let response = gateway.handle(trusted).await;
        assert_eq!(response.status(), 200);
        let events = lambda.0.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0]["headers"]
            .get("x-locallycloud-trusted-peer-ip")
            .is_none());
        assert!(events[0]["multiValueHeaders"]
            .get("x-locallycloud-trusted-peer-ip")
            .is_none());
    }

    /// Records the `X-Amzn-Trace-Id` header of each Lambda invoke dispatch.
    #[derive(Default)]
    struct TraceLambda(std::sync::Mutex<Vec<Option<String>>>);

    #[async_trait]
    impl NativeHandler for TraceLambda {
        async fn handle(&self, request: ServiceRequest) -> Response {
            let trace = request
                .headers
                .get("x-amzn-trace-id")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            self.0.lock().unwrap().push(trace);
            http::Response::builder()
                .status(200)
                .body(Body::from(r#"{"statusCode":200,"body":"ok"}"#))
                .unwrap()
        }
    }

    #[tokio::test]
    async fn aws_proxy_forwards_client_trace_header_to_lambda() {
        let reg = ServiceRegistry::with_known_services();
        let lambda = Arc::new(TraceLambda::default());
        reg.register_native(
            ServiceName::new("lambda"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            lambda.clone(),
        );
        reg.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &reg,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(true),
            "us-east-1".into(),
            "000000000000".into(),
        )));
        crate::register(&reg);
        let h = reg.native_handler(&ServiceName::new("apigateway")).unwrap();
        let api = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({ "name": "traced", "protocolType": "HTTP" }),
        )
        .await;
        let api_id = api["apiId"].as_str().unwrap().to_string();
        let integ = call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/integrations"),
            json!({ "integrationType": "AWS_PROXY", "integrationUri": "arn:aws:lambda:us-east-1:000000000000:function:f", "payloadFormatVersion": "2.0" }),
        )
        .await;
        let integ_id = integ["integrationId"].as_str().unwrap().to_string();
        call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/routes"),
            json!({ "routeKey": "$default", "target": format!("integrations/{integ_id}") }),
        )
        .await;
        call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/stages"),
            json!({ "stageName": "prod" }),
        )
        .await;
        let trace = "Root=1-5759e988-bd862e3fe1be46a994272793;Parent=53995c3f42cd8ad8;Sampled=1";
        for client_trace in [Some(trace), None] {
            let mut headers = HeaderMap::new();
            headers.insert(
                "host",
                HeaderValue::from_str(&format!("{api_id}.execute-api.us-east-1.amazonaws.com"))
                    .unwrap(),
            );
            if let Some(value) = client_trace {
                headers.insert("x-amzn-trace-id", HeaderValue::from_static(value));
            }
            let resp = h
                .handle(ServiceRequest {
                    method: Method::GET,
                    uri: "/prod/thing".parse().unwrap(),
                    headers,
                    body: Bytes::new(),
                    region: "us-east-1".to_string(),
                    account_id: "000000000000".to_string(),
                    request_id: "rid".to_string(),
                })
                .await;
            assert_eq!(resp.status(), 200);
        }
        assert_eq!(
            *lambda.0.lock().unwrap(),
            vec![Some(trace.to_string()), None]
        );
    }

    /// Records the scope and documents of each X-Ray `PutTraceSegments` call.
    #[derive(Default)]
    struct RecordingXray(std::sync::Mutex<Vec<(String, String, Vec<Value>)>>);

    #[async_trait]
    impl NativeHandler for RecordingXray {
        async fn handle(&self, request: ServiceRequest) -> Response {
            assert_eq!(request.uri.path(), "/TraceSegments");
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let documents = body["TraceSegmentDocuments"]
                .as_array()
                .unwrap()
                .iter()
                .map(|document| serde_json::from_str(document.as_str().unwrap()).unwrap())
                .collect();
            self.0
                .lock()
                .unwrap()
                .push((request.account_id, request.region, documents));
            http::Response::builder()
                .status(200)
                .body(Body::from(r#"{"UnprocessedTraceSegments":[]}"#))
                .unwrap()
        }
    }

    #[tokio::test]
    async fn traced_rest_stage_emits_stage_segment_and_parents_lambda_on_its_subsegment() {
        let reg = ServiceRegistry::with_known_services();
        let lambda = Arc::new(TraceLambda::default());
        let xray = Arc::new(RecordingXray::default());
        reg.register_native(
            ServiceName::new("lambda"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            lambda.clone(),
        );
        reg.register_native(
            ServiceName::new("xray"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            xray.clone(),
        );
        reg.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &reg,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(true),
            "us-east-1".into(),
            "000000000000".into(),
        )));
        crate::register(&reg);
        let h = reg.native_handler(&ServiceName::new("apigateway")).unwrap();
        let send = |method: Method, path: String, body: Value| {
            let h = h.clone();
            async move {
                let response = h
                    .handle(ServiceRequest {
                        method,
                        uri: path.parse().unwrap(),
                        headers: HeaderMap::new(),
                        body: Bytes::from(body.to_string()),
                        region: "us-east-1".into(),
                        account_id: "000000000000".into(),
                        request_id: "rid".into(),
                    })
                    .await;
                let status = response.status().as_u16();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                (
                    status,
                    serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
                )
            }
        };
        let api = call(&h, Method::POST, "/restapis", json!({"name":"orders"})).await;
        let api_id = api["id"].as_str().unwrap().to_string();
        let root_id = api["rootResourceId"].as_str().unwrap();
        call(
            &h,
            Method::PUT,
            &format!("/restapis/{api_id}/resources/{root_id}/methods/GET"),
            json!({"authorizationType":"NONE"}),
        )
        .await;
        call(&h, Method::PUT, &format!("/restapis/{api_id}/resources/{root_id}/methods/GET/integration"),
            json!({"type":"AWS_PROXY","integrationHttpMethod":"POST","uri":"arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:000000000000:function:f/invocations"})).await;
        let deployment = call(
            &h,
            Method::POST,
            &format!("/restapis/{api_id}/deployments"),
            json!({"stageName":"prod"}),
        )
        .await;
        let deployment_id = deployment["id"].as_str().unwrap();

        // Control plane: off by default, CreateStage and UpdateStage set it, Get(s) show it.
        let stage_path = format!("/restapis/{api_id}/stages/prod");
        let (_, stage) = send(Method::GET, stage_path.clone(), json!({})).await;
        assert_eq!(stage["tracingEnabled"], false);
        let (status, _) = send(
            Method::POST,
            format!("/restapis/{api_id}/stages"),
            json!({"stageName":"beta","deploymentId":deployment_id,"tracingEnabled":"yes"}),
        )
        .await;
        assert_eq!(status, 400);
        let (status, beta) = send(
            Method::POST,
            format!("/restapis/{api_id}/stages"),
            json!({"stageName":"beta","deploymentId":deployment_id,"tracingEnabled":true}),
        )
        .await;
        assert_eq!((status, &beta["tracingEnabled"]), (201, &json!(true)));
        let patch = |value: &str| json!({"patchOperations":[{"op":"replace","path":"/tracingEnabled","value":value}]});
        let (status, _) = send(Method::PATCH, stage_path.clone(), patch("yes")).await;
        assert_eq!(status, 400);
        let (status, stage) = send(Method::PATCH, stage_path.clone(), patch("true")).await;
        assert_eq!((status, &stage["tracingEnabled"]), (200, &json!(true)));
        let (_, stages) = send(Method::GET, format!("/restapis/{api_id}/stages"), json!({})).await;
        assert!(stages["item"]
            .as_array()
            .unwrap()
            .iter()
            .all(|stage| stage["tracingEnabled"] == true));

        let invoke = |client_trace: Option<&'static str>| {
            let h = h.clone();
            let api_id = api_id.clone();
            async move {
                let mut headers = HeaderMap::new();
                if let Some(value) = client_trace {
                    headers.insert("x-amzn-trace-id", HeaderValue::from_static(value));
                }
                h.handle(ServiceRequest {
                    method: Method::GET,
                    uri: format!("/restapis/{api_id}/prod/_user_request_/?q=1")
                        .parse()
                        .unwrap(),
                    headers,
                    body: Bytes::new(),
                    region: "us-east-1".into(),
                    account_id: "000000000000".into(),
                    request_id: "rid".into(),
                })
                .await
                .status()
            }
        };
        let documents = |count: usize| {
            let xray = xray.clone();
            async move {
                for _ in 0..250 {
                    if xray.0.lock().unwrap().len() >= count {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                let calls = xray.0.lock().unwrap();
                calls
                    .iter()
                    .map(|(account, region, documents)| {
                        assert_eq!(
                            (account.as_str(), region.as_str()),
                            ("000000000000", "us-east-1")
                        );
                        assert_eq!(documents.len(), 1);
                        documents[0].clone()
                    })
                    .collect::<Vec<_>>()
            }
        };
        let last_lambda_trace = || lambda.0.lock().unwrap().last().cloned().flatten().unwrap();
        let field = |trace: &str, name: &str| {
            trace
                .split(';')
                .find_map(|part| part.strip_prefix(name)?.strip_prefix('='))
                .map(str::to_owned)
        };

        // A caller-sampled request: the stage segment continues the caller's trace and Lambda
        // is parented on the segment's `Lambda` subsegment.
        const ROOT: &str = "1-5759e988-bd862e3fe1be46a994272793";
        const CALLER: &str =
            "Root=1-5759e988-bd862e3fe1be46a994272793;Parent=53995c3f42cd8ad8;Sampled=1";
        assert_eq!(invoke(Some(CALLER)).await, 200);
        let forwarded = last_lambda_trace();
        assert_eq!(field(&forwarded, "Root").as_deref(), Some(ROOT));
        assert_eq!(field(&forwarded, "Sampled").as_deref(), Some("1"));
        let parent = field(&forwarded, "Parent").unwrap();
        assert_ne!(parent, "53995c3f42cd8ad8");
        let found = documents(1).await;
        assert_eq!(found.len(), 1);
        let segment = &found[0];
        assert_eq!(segment["name"], "orders/prod");
        assert_eq!(segment["origin"], "AWS::ApiGateway::Stage");
        assert_eq!(segment["trace_id"], ROOT);
        assert_eq!(segment["parent_id"], "53995c3f42cd8ad8");
        assert_eq!(
            segment["resource_arn"],
            format!("arn:aws:apigateway:us-east-1::/restapis/{api_id}/stages/prod")
        );
        assert_eq!(segment["http"]["request"]["method"], "GET");
        assert!(segment["http"]["request"]["url"]
            .as_str()
            .unwrap()
            .ends_with("/prod/_user_request_/?q=1"));
        assert_eq!(segment["http"]["response"]["status"], 200);
        assert!(segment.get("fault").is_none() && segment.get("error").is_none());
        let subsegment = &segment["subsegments"][0];
        assert_eq!(subsegment["id"], parent.as_str());
        assert_eq!(subsegment["name"], "Lambda");
        assert_eq!(subsegment["aws"]["function_name"], "f");
        assert_ne!(segment["id"], parent.as_str());

        // A caller's `Sampled=0` is honored: Lambda gets the decision, no segment is stored.
        assert_eq!(
            invoke(Some("Root=1-5759e988-bd862e3fe1be46a994272793;Sampled=0")).await,
            200
        );
        assert_eq!(last_lambda_trace(), format!("Root={ROOT};Sampled=0"));
        // Without a header the stage's rule samples (the reservoir slot of this second) and
        // starts a new trace with the segment as its root.
        assert_eq!(invoke(None).await, 200);
        let forwarded = last_lambda_trace();
        let root = field(&forwarded, "Root").unwrap();
        assert_ne!(root, ROOT);
        let found = documents(2).await;
        assert_eq!(found.len(), 2);
        let segment = &found[1];
        assert_eq!(segment["trace_id"], root.as_str());
        assert!(segment.get("parent_id").is_none());
        assert_eq!(segment["aws"]["xray"]["sampling_rule_name"], "Default");
        assert_eq!(
            segment["subsegments"][0]["id"].as_str(),
            field(&forwarded, "Parent").as_deref()
        );

        // Tracing off again: the client's header passes through unchanged and nothing is sent.
        let (status, _) = send(Method::PATCH, stage_path, patch("false")).await;
        assert_eq!(status, 200);
        assert_eq!(invoke(Some(CALLER)).await, 200);
        assert_eq!(last_lambda_trace(), CALLER);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(documents(0).await.len(), 2);
    }

    #[tokio::test]
    async fn aws_proxy_dispatches_event_and_interprets_response() {
        let reg = ServiceRegistry::with_known_services();
        reg.register_native(
            ServiceName::new("lambda"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            Arc::new(EchoLambda),
        );
        reg.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &reg,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            LegacyHealth::new(true),
            "us-east-1".into(),
            "000000000000".into(),
        )));
        crate::register(&reg);
        let h = reg.native_handler(&ServiceName::new("apigateway")).unwrap();

        let api = call(
            &h,
            Method::POST,
            "/v2/apis",
            json!({ "name": "p", "protocolType": "HTTP" }),
        )
        .await;
        let api_id = api["apiId"].as_str().unwrap().to_string();
        let integ = call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/integrations"),
            json!({ "integrationType": "AWS_PROXY", "integrationUri": "arn:aws:lambda:us-east-1:000000000000:function:f", "payloadFormatVersion": "2.0" }),
        )
        .await;
        let integ_id = integ["integrationId"].as_str().unwrap().to_string();
        call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/routes"),
            json!({ "routeKey": "$default", "target": format!("integrations/{integ_id}") }),
        )
        .await;
        call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/stages"),
            json!({ "stageName": "prod" }),
        )
        .await;

        let mut headers = HeaderMap::new();
        headers.insert(
            "host",
            HeaderValue::from_str(&format!("{api_id}.execute-api.us-east-1.amazonaws.com"))
                .unwrap(),
        );
        let invoke = ServiceRequest {
            method: Method::GET,
            uri: "/prod/thing".parse().unwrap(),
            headers,
            body: Bytes::new(),
            region: "us-east-1".to_string(),
            account_id: "000000000000".to_string(),
            request_id: "rid".to_string(),
        };
        let resp = h.handle(invoke).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers().get("x-route").unwrap(), "$default");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"lambda-ok");

        // The `$default` stage carries no stage segment in the invoke path.
        call(
            &h,
            Method::POST,
            &format!("/v2/apis/{api_id}/stages"),
            json!({ "stageName": "$default" }),
        )
        .await;
        let mut headers = HeaderMap::new();
        headers.insert(
            "host",
            HeaderValue::from_str(&format!("{api_id}.execute-api.us-east-1.amazonaws.com"))
                .unwrap(),
        );
        let invoke = ServiceRequest {
            method: Method::GET,
            uri: "/thing2".parse().unwrap(),
            headers,
            body: Bytes::new(),
            region: "us-east-1".to_string(),
            account_id: "000000000000".to_string(),
            request_id: "rid".to_string(),
        };
        let resp = h.handle(invoke).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers().get("x-route").unwrap(), "$default");
    }
}

#[cfg(test)]
#[path = "service/http_redirect_tests.rs"]
mod http_redirect_tests;

#[cfg(test)]
#[path = "service/http_body_tests.rs"]
mod http_body_tests;

#[cfg(test)]
#[path = "service/private_endpoint_tests.rs"]
mod private_endpoint_tests;
