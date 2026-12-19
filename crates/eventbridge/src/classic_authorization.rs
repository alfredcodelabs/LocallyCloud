//! IAM boundary for the public EventBridge Classic JSON API.

use std::collections::BTreeMap;
use std::sync::Weak;

use crate::store::EbStore;
use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::authorization::{
    verified_caller, AuthorizationRequest, ServiceRoleAuthorizationRequest,
};
use locallycloud_core::integration::{identity::CallerIdentity, RequestIdentity};
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use serde_json::json;
use serde_json::Value;

use crate::error::EventsError;

fn required<'a>(body: &'a Value, key: &str) -> Result<&'a str, EventsError> {
    body.get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| EventsError::Validation(format!("{key} is required")))
}

fn bus_name(value: &str) -> &str {
    value
        .split_once(":event-bus/")
        .map(|(_, name)| name)
        .unwrap_or(value)
}

fn bus(req: &ServiceRequest, name: &str) -> String {
    format!(
        "arn:aws:events:{}:{}:event-bus/{}",
        req.region,
        req.account_id,
        bus_name(name)
    )
}

fn rule(req: &ServiceRequest, bus_name: &str, name: &str) -> String {
    let prefix = if bus_name == "default" {
        String::new()
    } else {
        format!("{bus_name}/")
    };
    format!(
        "arn:aws:events:{}:{}:rule/{prefix}{name}",
        req.region, req.account_id
    )
}

fn named(req: &ServiceRequest, kind: &str, name: &str) -> String {
    format!(
        "arn:aws:events:{}:{}:{kind}/{name}",
        req.region, req.account_id
    )
}

fn is_service_producer(req: &ServiceRequest, principal: &str) -> bool {
    req.headers
        .get("x-locallycloud-verified-internal-scope")
        .is_some_and(|v| v == "1")
        && req
            .headers
            .get("x-locallycloud-verified-external-sigv4")
            .is_none_or(|v| v != "1")
        && req
            .headers
            .get(locallycloud_core::integration::identity::PRINCIPAL_HEADER)
            .is_some_and(|v| v == principal)
}

fn service_producer(req: &ServiceRequest) -> Option<crate::events::ProducerScope> {
    [
        crate::events::ProducerScope::S3,
        crate::events::ProducerScope::Lambda,
    ]
    .into_iter()
    .find(|producer| is_service_producer(req, &format!("{}.amazonaws.com", producer.service())))
}

fn verified_service_source<'a>(
    req: &'a ServiceRequest,
    entry: &Value,
) -> Result<(&'a str, &'a str), EventsError> {
    let source = req
        .headers
        .get("x-locallycloud-source-arn")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(EventsError::unexplained_denial)?;
    let owner = req
        .headers
        .get("x-locallycloud-source-account")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(EventsError::unexplained_denial)?;
    let producer = service_producer(req).ok_or_else(EventsError::unexplained_denial)?;
    let valid_resource = match producer {
        crate::events::ProducerScope::S3 => {
            source.strip_prefix("arn:aws:s3:::").is_some_and(|bucket| {
                !bucket.is_empty() && bucket.len() <= 63 && !bucket.contains(['/', ':', '*', '?'])
            })
        }
        crate::events::ProducerScope::Lambda => {
            let prefix = format!("arn:aws:lambda:{}:{}:function:", req.region, req.account_id);
            source
                .strip_prefix(&prefix)
                .is_some_and(|name| !name.is_empty() && !name.contains(['/', '*', '?']))
        }
        crate::events::ProducerScope::Untrusted => false,
    };
    let selected = entry
        .get("EventBusName")
        .and_then(Value::as_str)
        .unwrap_or("default");
    if !valid_resource
        || (selected != "default" && selected != bus(req, "default"))
        || owner != req.account_id
        || entry.get("Source").and_then(Value::as_str) != Some(producer.source())
        || entry
            .get("Resources")
            .and_then(Value::as_array)
            .is_none_or(|resources| {
                resources.len() != 1 || resources.first().and_then(Value::as_str) != Some(source)
            })
    {
        return Err(EventsError::unexplained_denial());
    }
    Ok((source, owner))
}

use crate::delivery::{EVENT_BUS_FORWARDING_HEADER, FORWARDED_EVENT_FIELD};

fn forwarded_event(
    store: &EbStore,
    req: &ServiceRequest,
    operation: &str,
    body: &Value,
) -> Result<Option<Value>, EventsError> {
    if req.headers.get(EVENT_BUS_FORWARDING_HEADER).is_none() {
        return Ok(None);
    }
    if req
        .headers
        .get(EVENT_BUS_FORWARDING_HEADER)
        .is_none_or(|value| value != "1")
        || operation != "PutEvents"
        || req
            .headers
            .get("x-locallycloud-verified-external-sigv4")
            .is_some_and(|value| value == "1")
        || (locallycloud_core::integration::identity::trusted_role(req).is_none()
            && !is_service_producer(req, "events.amazonaws.com"))
    {
        return Err(EventsError::unexplained_denial());
    }
    let source = req
        .headers
        .get("x-locallycloud-source-arn")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(EventsError::unexplained_denial)?;
    if !crate::global_endpoints::replication_source(store, req, source, body)? {
        match crate::arn::EbArn::parse(source)? {
            crate::arn::EbArn::Rule {
                account, region, ..
            } if account == req.account_id && region == req.region => {}
            _ => return Err(EventsError::unexplained_denial()),
        }
    }
    let entries = crate::events::event_entries(body)?;
    let [entry] = entries else {
        return Err(EventsError::unexplained_denial());
    };
    let destination = crate::arn::EbArn::event_bus(
        required(entry, "EventBusName")?,
        &req.account_id,
        &req.region,
    )?;
    if destination.account() != req.account_id
        && locallycloud_core::integration::identity::trusted_role(req).is_none()
    {
        return Err(EventsError::unexplained_denial());
    }
    let event = body
        .get(FORWARDED_EVENT_FIELD)
        .filter(|event| event.is_object())
        .ok_or_else(EventsError::unexplained_denial)?;
    let nonempty = |key: &str| {
        event
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
    };
    if !["id", "account", "region", "time", "source", "detail-type"]
        .into_iter()
        .all(nonempty)
        || event.get("detail").is_none_or(|detail| !detail.is_object())
        || event
            .get("resources")
            .is_none_or(|resources| !resources.is_array())
        || event.get("source") != entry.get("Source")
        || event.get("detail-type") != entry.get("DetailType")
        || event.get("resources") != entry.get("Resources")
        || event.get("time") != entry.get("Time")
        || entry
            .get("Detail")
            .and_then(Value::as_str)
            .and_then(|detail| serde_json::from_str::<Value>(detail).ok())
            .as_ref()
            != event.get("detail")
    {
        return Err(EventsError::unexplained_denial());
    }
    Ok(Some(event.clone()))
}

pub(super) async fn check(
    store: &EbStore,
    registry: &Weak<ServiceRegistry>,
    req: &ServiceRequest,
    operation: &str,
    body: &Value,
) -> Result<crate::events::RequestAuthorization, EventsError> {
    let forwarded_event = forwarded_event(store, req, operation, body)?;
    let producer = if let Some(producer) = service_producer(req) {
        if operation != "PutEvents" {
            return Err(EventsError::unexplained_denial());
        }
        for entry in crate::events::event_entries(body)? {
            verified_service_source(req, entry)?;
        }
        producer
    } else {
        crate::events::ProducerScope::Untrusted
    };
    let Some(registry) = registry.upgrade() else {
        return Err(EventsError::unexplained_denial());
    };
    let Some(evaluator) = registry.authorization_evaluator(&ServiceName::new("iam")) else {
        return Ok(crate::events::RequestAuthorization {
            endpoint: None,
            forwarded_event: forwarded_event.clone(),
            producer,
            entry_results: None,
        });
    };
    if !evaluator.strict_sigv4_required() {
        return Ok(crate::events::RequestAuthorization {
            endpoint: None,
            forwarded_event: forwarded_event.clone(),
            producer,
            entry_results: None,
        });
    }
    let internal_service = !matches!(producer, crate::events::ProducerScope::Untrusted);
    let (identity, delegated_identity) = if internal_service {
        if operation != "PutEvents" {
            return Err(EventsError::unexplained_denial());
        }
        (
            RequestIdentity {
                account_id: req.account_id.clone(),
                access_key_id: None,
                arn: None,
            },
            Some(CallerIdentity::ServicePrincipal {
                service: producer.service().into(),
            }),
        )
    } else {
        verified_caller(evaluator.as_ref(), req).map_err(|_| EventsError::unexplained_denial())?
    };
    let authorize_action = |action: &str,
                            resource: String,
                            mut context: BTreeMap<String, Vec<String>>| {
        context
            .extend(locallycloud_core::integration::request_context::verified_request_context(req));
        evaluator
            .authorize_explained(AuthorizationRequest {
                request_identity: identity.clone(),
                delegated_identity: delegated_identity.clone(),
                source_service: "events".into(),
                action: action.into(),
                resource,
                context,
            })
            .map_err(EventsError::from)
    };
    let authorize = |resource: String, context: BTreeMap<String, Vec<String>>| {
        authorize_action(&format!("events:{operation}"), resource, context)
    };
    if operation == "PutPartnerEvents" {
        return Err(EventsError::NotImplemented(
            "Strict PutPartnerEvents requires partner source ownership, which is not implemented"
                .into(),
        ));
    }
    if operation == "PutEvents" {
        let entries = crate::events::event_entries(body)?;
        let mut entry_results = Vec::with_capacity(entries.len());
        for entry in entries {
            let result = async {
            let selected_bus = entry
                .get("EventBusName")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let destination =
                crate::arn::EbArn::event_bus(selected_bus, &req.account_id, &req.region)?;
            let crate::arn::EbArn::EventBus {
                name: selected_bus, ..
            } = &destination
            else {
                return Err(EventsError::unexplained_denial());
            };
            let mut context = BTreeMap::new();
            if let Some(source) = entry.get("Source").and_then(Value::as_str) {
                context.insert("events:source".into(), vec![source.into()]);
            }
            if let Some(detail_type) = entry.get("DetailType").and_then(Value::as_str) {
                context.insert("events:detail-type".into(), vec![detail_type.into()]);
            }
            let resource = destination.to_string();
            let mut policy = match store.scope_if_present(destination.account(), destination.region()) {
                Some(scope) => scope.read().await.buses.get(selected_bus).and_then(|bus| bus.policy.clone()),
                None => None,
            };
            context.extend(
                locallycloud_core::integration::request_context::verified_request_context(req),
            );
            context.insert("events:eventbusinvocation".into(), vec![forwarded_event.is_some().to_string()]);
            if forwarded_event.is_some() {
                let source_arn = req.headers.get("x-locallycloud-source-arn").and_then(|value| value.to_str().ok()).ok_or_else(EventsError::unexplained_denial)?;
                let Some(CallerIdentity::AssumedRole { role_arn, .. }) = delegated_identity.as_ref() else { return Err(EventsError::unexplained_denial()); };
                evaluator.authorize_service_role_trust(ServiceRoleAuthorizationRequest {
        execution_region: Some(req.region.clone()),
                    delegated_caller: None,
                    caller_context: Default::default(),
                    source_arn: Some(source_arn.into()),
                    caller: RequestIdentity { account_id: req.account_id.clone(), access_key_id: None, arn: None },
                    role_arn: role_arn.clone(),
                    service_principal: "events.amazonaws.com".into(),
                    action: "events:PutEvents".into(),
                    resource: resource.clone(),
                }).map_err(|_| EventsError::unexplained_denial())?;
                context.insert("aws:sourcearn".into(), vec![source_arn.into()]);
                context.insert("aws:sourceaccount".into(), vec![req.account_id.clone()]);
            }
            if internal_service {
                let (source, owner) = verified_service_source(req, entry)?;
                context.insert("aws:sourcearn".into(), vec![source.into()]);
                context.insert("aws:sourceaccount".into(), vec![owner.into()]);
                let grant = json!({"Effect":"Allow","Principal":{"Service":format!("{}.amazonaws.com", producer.service())},"Action":"events:PutEvents","Resource":resource,
                    "Condition":{"ArnEquals":{"aws:SourceArn":source},"StringEquals":{"aws:SourceAccount":owner,"events:source":producer.source()}}});
                let document =
                    policy.get_or_insert_with(|| json!({"Version":"2012-10-17","Statement":[]}));
                let object = document
                    .as_object_mut()
                    .ok_or_else(EventsError::unexplained_denial)?;
                let statements = object
                    .get_mut("Statement")
                    .ok_or_else(EventsError::unexplained_denial)?;
                match statements {
                    Value::Array(statements) => statements.push(grant),
                    Value::Object(_) => *statements = Value::Array(vec![statements.clone(), grant]),
                    _ => return Err(EventsError::unexplained_denial()),
                }
            }
            let document = policy.as_ref().map(Value::to_string);
            evaluator
                .authorize_resource_policy_explained(
                    AuthorizationRequest {
                        request_identity: identity.clone(),
                        delegated_identity: delegated_identity.clone(),
                        source_service: "events".into(),
                        action: "events:PutEvents".into(),
                        resource,
                        context,
                    },
                    document.as_deref(),
                    destination.account(),
                )
                .map_err(EventsError::from)?;
                Ok(())
            }.await;
            entry_results.push(result);
        }
        return Ok(crate::events::RequestAuthorization {
            endpoint: None,
            forwarded_event: forwarded_event.clone(),
            producer,
            entry_results: Some(entry_results),
        });
    }
    let default_bus = body
        .get("EventBusName")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let resource = match operation {
        "CreateEndpoint" | "UpdateEndpoint" | "DeleteEndpoint" | "DescribeEndpoint" => {
            let region = body
                .get("HomeRegion")
                .and_then(Value::as_str)
                .unwrap_or(&req.region);
            format!(
                "arn:aws:events:{region}:{}:endpoint/{}",
                req.account_id,
                required(body, "Name")?
            )
        }
        "ListEndpoints" => "*".into(),
        "CreateEventBus" | "DeleteEventBus" => bus(req, required(body, "Name")?),
        "UpdateEventBus" | "DescribeEventBus" => bus(
            req,
            body.get("Name")
                .and_then(Value::as_str)
                .unwrap_or("default"),
        ),
        "PutPermission" | "RemovePermission" => "*".into(),
        "PutRule" | "DeleteRule" | "DescribeRule" | "EnableRule" | "DisableRule" => {
            rule(req, bus_name(default_bus), required(body, "Name")?)
        }
        "PutTargets" | "RemoveTargets" | "ListTargetsByRule" => {
            rule(req, bus_name(default_bus), required(body, "Rule")?)
        }
        "CreateArchive" => {
            authorize(required(body, "EventSourceArn")?.into(), BTreeMap::new())?;
            named(req, "archive", required(body, "ArchiveName")?)
        }
        "DescribeArchive" | "UpdateArchive" | "DeleteArchive" => {
            named(req, "archive", required(body, "ArchiveName")?)
        }
        "StartReplay" => {
            let archive = required(body, "EventSourceArn")?.to_string();
            let destination = body
                .get("Destination")
                .and_then(|value| value.get("Arn"))
                .and_then(Value::as_str)
                .ok_or_else(|| EventsError::Validation("Destination.Arn is required".into()))?;
            authorize(archive, BTreeMap::new())?;
            authorize(destination.into(), BTreeMap::new())?;
            named(req, "replay", required(body, "ReplayName")?)
        }
        "DescribeReplay" | "CancelReplay" => named(req, "replay", required(body, "ReplayName")?),
        "CreateConnection" | "DescribeConnection" | "UpdateConnection" | "DeleteConnection" => {
            named(req, "connection", required(body, "Name")?)
        }
        "CreateApiDestination" => {
            authorize(required(body, "ConnectionArn")?.into(), BTreeMap::new())?;
            named(req, "api-destination", required(body, "Name")?)
        }
        "DescribeApiDestination" | "UpdateApiDestination" | "DeleteApiDestination" => {
            named(req, "api-destination", required(body, "Name")?)
        }
        "TagResource" | "UntagResource" | "ListTagsForResource" => body
            .get("ResourceARN")
            .or_else(|| body.get("ResourceArn"))
            .and_then(Value::as_str)
            .ok_or_else(|| EventsError::Validation("ResourceARN is required".into()))?
            .to_string(),
        "ListEventBuses"
        | "ListRules"
        | "ListRuleNamesByTarget"
        | "ListArchives"
        | "ListReplays"
        | "ListConnections"
        | "ListApiDestinations"
        | "TestEventPattern" => "*".into(),
        _ => return Err(EventsError::unexplained_denial()),
    };
    authorize(resource, BTreeMap::new())?;
    if matches!(operation, "CreateEventBus" | "PutRule")
        && body
            .get("Tags")
            .and_then(Value::as_array)
            .is_some_and(|tags| !tags.is_empty())
    {
        let resource = if operation == "CreateEventBus" {
            bus(req, required(body, "Name")?)
        } else {
            rule(req, bus_name(default_bus), required(body, "Name")?)
        };
        authorize_action("events:TagResource", resource, BTreeMap::new())?;
    }
    if matches!(operation, "CreateEndpoint" | "UpdateEndpoint") {
        if let Some(role) = body.get("RoleArn").and_then(Value::as_str) {
            evaluator
                .authorize_service_role_assignment(ServiceRoleAuthorizationRequest {
                    execution_region: Some(req.region.clone()),
                    delegated_caller: locallycloud_core::integration::identity::trusted_role(req),
                    caller_context:
                        locallycloud_core::integration::request_context::verified_request_context(
                            req,
                        ),
                    source_arn: Some(crate::global_endpoints::assignment_source(
                        store,
                        &req.account_id,
                        &req.region,
                        body,
                    )?),
                    caller: identity.clone(),
                    role_arn: role.into(),
                    service_principal: "events.amazonaws.com".into(),
                    action: "iam:PassRole".into(),
                    resource: role.into(),
                })
                .map_err(|_| EventsError::unexplained_denial())?;
        }
    }
    if operation == "PutRule" {
        if let Some(role) = body.get("RoleArn").and_then(Value::as_str) {
            evaluator
                .authorize_service_role_assignment(ServiceRoleAuthorizationRequest {
                    execution_region: Some(req.region.clone()),
                    delegated_caller: locallycloud_core::integration::identity::trusted_role(req),
                    caller_context:
                        locallycloud_core::integration::request_context::verified_request_context(
                            req,
                        ),
                    source_arn: Some(rule(req, bus_name(default_bus), required(body, "Name")?)),
                    caller: identity.clone(),

                    role_arn: role.into(),

                    service_principal: "events.amazonaws.com".into(),

                    action: "iam:PassRole".into(),

                    resource: role.into(),
                })
                .map_err(|_| EventsError::unexplained_denial())?;
        }
    }
    if operation == "PutTargets" {
        for target in body
            .get("Targets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(role) = target.get("RoleArn").and_then(Value::as_str) {
                evaluator
                    .authorize_service_role_assignment(ServiceRoleAuthorizationRequest {
        execution_region: Some(req.region.clone()),
delegated_caller: locallycloud_core::integration::identity::trusted_role(req),
caller_context: locallycloud_core::integration::request_context::verified_request_context(req),
                        source_arn: Some(rule(req, bus_name(default_bus), required(body, "Rule")?)),
                        caller: identity.clone(),

                        role_arn: role.into(),

                        service_principal: "events.amazonaws.com".into(),

                        action: "iam:PassRole".into(),

                        resource: role.into(),
                    })
                    .map_err(|_| EventsError::unexplained_denial())?;
            }
        }
    }
    Ok(crate::events::RequestAuthorization {
        endpoint: None,
        forwarded_event: forwarded_event.clone(),
        producer,
        entry_results: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn forwarding_requires_internal_role_and_source_scope() {
        let event = json!({"id":"original", "account":"999999999999", "region":"us-east-1", "time":"2024-01-02T03:04:05Z", "source":"app", "detail-type":"created", "resources":[], "detail":{}});
        let mut body = json!({"Entries":[{"Source":"app", "DetailType":"created", "Detail":"{}", "Resources":[], "Time":"2024-01-02T03:04:05Z", "EventBusName":"arn:aws:events:us-east-1:222222222222:event-bus/shared"}]});
        body[FORWARDED_EVENT_FIELD] = event.clone();
        let mut req = ServiceRequest {
            method: http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: Default::default(),
            body: Default::default(),
            account_id: "111111111111".into(),
            region: "us-east-1".into(),
            request_id: "forward".into(),
        };
        assert!(forwarded_event(&EbStore::new(), &req, "PutEvents", &body)
            .unwrap()
            .is_none());
        req.headers
            .insert(EVENT_BUS_FORWARDING_HEADER, "1".parse().unwrap());
        assert!(forwarded_event(&EbStore::new(), &req, "PutEvents", &body).is_err());
        locallycloud_core::integration::identity::IdentityPropagator::attach(
            &mut req.headers,
            &CallerIdentity::AssumedRole {
                role_arn: "arn:aws:iam::111111111111:role/forward".into(),
                session_name: "events".into(),
            },
        );
        req.headers.insert(
            "x-locallycloud-verified-internal-scope",
            "1".parse().unwrap(),
        );
        req.headers.insert(
            "x-locallycloud-source-arn",
            "arn:aws:events:us-east-1:111111111111:rule/source"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            forwarded_event(&EbStore::new(), &req, "PutEvents", &body).unwrap(),
            Some(event)
        );
        req.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            "1".parse().unwrap(),
        );
        assert!(forwarded_event(&EbStore::new(), &req, "PutEvents", &body).is_err());
    }

    #[tokio::test]
    async fn put_events_authorizes_the_receiver_policy_without_replacing_the_caller() {
        use locallycloud_core::integration::authorization::{
            AuthorizationError, AuthorizationEvaluator,
        };
        use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct Evaluator(Mutex<Vec<(AuthorizationRequest, Option<String>, String)>>);
        impl AuthorizationEvaluator for Evaluator {
            fn strict_sigv4_required(&self) -> bool {
                true
            }
            fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
                Err(AuthorizationError::Denied)
            }
            fn authorize_resource_policy(
                &self,
                request: AuthorizationRequest,
                policy: Option<&str>,
                owner: &str,
            ) -> Result<(), AuthorizationError> {
                self.0
                    .lock()
                    .unwrap()
                    .push((request, policy.map(str::to_owned), owner.into()));
                Err(AuthorizationError::Denied)
            }
        }
        struct Handler;
        #[async_trait::async_trait]
        impl locallycloud_core::handler::NativeHandler for Handler {
            async fn handle(&self, _: ServiceRequest) -> axum::response::Response {
                axum::response::Response::new(axum::body::Body::empty())
            }
        }
        let store = EbStore::new();
        let arn = "arn:aws:events:us-west-2:222222222222:event-bus/shared";
        let policy = json!({"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"events:PutEvents","Resource":arn}]});
        for (account, region, receiver) in [
            ("111111111111", "us-east-1", false),
            ("222222222222", "us-west-2", true),
        ] {
            let scope = store.scope(account, region).await;
            let mut state = scope.write().await;
            let mut bus = state.buses["default"].clone();
            bus.name = "shared".into();
            bus.arn = format!("arn:aws:events:{region}:{account}:event-bus/shared");
            bus.policy = Some(if receiver {
                policy.clone()
            } else {
                json!({"Statement":[]})
            });
            state.buses.insert("shared".into(), bus);
        }
        let registry = Arc::new(ServiceRegistry::with_known_services());
        let evaluator = Arc::new(Evaluator::default());
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(Handler),
            evaluator.clone(),
        );
        let mut req = ServiceRequest {
            method: http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: http::HeaderMap::new(),
            body: bytes::Bytes::new(),
            account_id: "111111111111".into(),
            region: "us-east-1".into(),
            request_id: "request".into(),
        };
        req.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            "1".parse().unwrap(),
        );
        req.headers.insert(
            "authorization",
            "AWS4-HMAC-SHA256 Credential=caller/20261209/us-east-1/events/aws4_request"
                .parse()
                .unwrap(),
        );
        req.headers
            .insert("x-amz-event-bus-invocation", "true".parse().unwrap());
        let body = json!({"Entries":[{"Source":"app.orders","DetailType":"created","Detail":"{}","EventBusName":arn,"EventBusInvocation":true}]});
        let authorization = check(&store, &Arc::downgrade(&registry), &req, "PutEvents", &body)
            .await
            .unwrap();
        assert!(authorization.entry_results.unwrap()[0].is_err());
        {
            let calls = evaluator.0.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0.request_identity.account_id, req.account_id);
            assert_eq!(calls[0].0.resource, arn);
            assert_eq!(calls[0].0.context["events:source"], ["app.orders"]);
            assert_eq!(calls[0].0.context["events:eventbusinvocation"], ["false"]);
            assert_eq!(calls[0].1, Some(policy.to_string()));
            assert_eq!(calls[0].2, "222222222222");
        }
        let absent_owner = "333333333333";
        assert!(store.scope_if_present(absent_owner, "us-west-2").is_none());
        let mut absent = body.clone();
        absent["Entries"][0]["EventBusName"] = json!(format!(
            "arn:aws:events:us-west-2:{absent_owner}:event-bus/default"
        ));
        let denied = check(
            &store,
            &Arc::downgrade(&registry),
            &req,
            "PutEvents",
            &absent,
        )
        .await
        .unwrap();
        assert!(denied.entry_results.unwrap()[0].is_err());
        assert!(store.scope_if_present(absent_owner, "us-west-2").is_none());
    }

    #[test]
    fn managed_s3_source_requires_attested_producer_and_exact_scope() {
        let mut req = ServiceRequest {
            method: http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: http::HeaderMap::new(),
            body: bytes::Bytes::new(),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "s3-source".into(),
        };
        for (key, value) in [
            ("x-locallycloud-verified-internal-scope", "1"),
            ("x-locallycloud-caller-principal", "s3.amazonaws.com"),
            ("x-locallycloud-source-arn", "arn:aws:s3:::bucket"),
            ("x-locallycloud-source-account", "000000000000"),
        ] {
            req.headers.insert(key, value.parse().unwrap());
        }
        let entry = json!({"Source":"aws.s3","Resources":["arn:aws:s3:::bucket"]});
        assert!(verified_service_source(&req, &entry).is_ok());
        for (field, value) in [
            ("Source", json!("aws.ec2")),
            ("Source", json!("app.test")),
            ("Resources", json!(["arn:aws:s3:::other"])),
            ("EventBusName", json!("other")),
            (
                "EventBusName",
                json!("arn:aws:events:us-east-1:111111111111:event-bus/default"),
            ),
        ] {
            let mut wrong = entry.clone();
            wrong[field] = value;
            assert!(verified_service_source(&req, &wrong).is_err(), "{wrong}");
        }
        req.headers.insert(
            "x-locallycloud-source-account",
            "111111111111".parse().unwrap(),
        );
        assert!(verified_service_source(&req, &entry).is_err());
        req.headers.insert(
            "x-locallycloud-source-account",
            "000000000000".parse().unwrap(),
        );
        req.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            "1".parse().unwrap(),
        );
        assert!(verified_service_source(&req, &entry).is_err());
        req.headers.remove("x-locallycloud-verified-internal-scope");
        assert!(verified_service_source(&req, &entry).is_err());
    }
    #[test]
    fn managed_lambda_source_requires_owner_region_and_core_attestation() {
        let source = "arn:aws:lambda:eu-west-1:123456789012:function:orders:$LATEST";
        let mut req = ServiceRequest {
            method: http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: http::HeaderMap::new(),
            body: bytes::Bytes::new(),
            region: "eu-west-1".into(),
            account_id: "123456789012".into(),
            request_id: "lambda-state".into(),
        };
        for (key, value) in [
            ("x-locallycloud-verified-internal-scope", "1"),
            ("x-locallycloud-caller-principal", "lambda.amazonaws.com"),
            ("x-locallycloud-source-arn", source),
            ("x-locallycloud-source-account", "123456789012"),
        ] {
            req.headers.insert(key, value.parse().unwrap());
        }
        let event = json!({"Source":"aws.lambda","Resources":[source],"EventBusName":"default"});
        assert!(verified_service_source(&req, &event).is_ok());
        let mut wrong = event.clone();
        wrong["EventBusName"] = json!("custom");
        assert!(verified_service_source(&req, &wrong).is_err());
        wrong = event.clone();
        wrong["Source"] = json!("aws.s3");
        assert!(verified_service_source(&req, &wrong).is_err());
        req.region = "us-east-1".into();
        assert!(verified_service_source(&req, &event).is_err());
        req.region = "eu-west-1".into();
        req.account_id = "111111111111".into();
        assert!(verified_service_source(&req, &event).is_err());
        req.account_id = "123456789012".into();
        req.headers.remove("x-locallycloud-verified-internal-scope");
        assert!(service_producer(&req).is_none());
        assert!(verified_service_source(&req, &event).is_err());
    }
}
