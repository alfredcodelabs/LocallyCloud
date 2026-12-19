use super::*;
use axum::body::to_bytes;
use bytes::Bytes;
use http::{HeaderMap, Method};
use locallycloud_core::{
    handler::ServiceRequest,
    integration::{
        correlation::CorrelationContext,
        delivery::{CrossServiceCall, DeliveryEngine},
        identity::CallerIdentity,
    },
    registry::ServiceName,
};
const HEALTH_RESPONSE_LIMIT: usize = 64 * 1024;
const MAX_ENDPOINT_ID: usize = 50;
const MAX_HEALTH_CHECK_ID_LENGTH: usize = 64;
const MAX_HEALTH_RESPONSE_DEPTH: usize = 32;

pub(super) async fn health(
    registry: &Weak<ServiceRegistry>,
    account: &str,
    region: &str,
    arn: &str,
) -> Result<bool, EventsError> {
    let id = arn
        .strip_prefix("arn:aws:route53:::healthcheck/")
        .filter(|id| {
            !id.is_empty()
                && id.len() <= MAX_HEALTH_CHECK_ID_LENGTH
                && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        .ok_or_else(|| validation("HealthCheck must be a Route 53 health-check ARN"))?;
    let registry = registry
        .upgrade()
        .ok_or_else(|| EventsError::Internal("Registry unavailable".into()))?;
    let dispatcher = registry
        .internal_dispatcher()
        .ok_or_else(|| EventsError::Internal("Internal dispatch unavailable".into()))?;
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        format!("AWS4-HMAC-SHA256 Credential=internal/19700101/{region}/route53/aws4_request")
            .parse()
            .map_err(|_| validation("Invalid Region"))?,
    );
    let response = DeliveryEngine::new(dispatcher)
        .deliver_sync(CrossServiceCall {
            source_service: ServiceName::new("events"),
            account_id: account.into(),
            region: region.into(),
            method: Method::GET,
            uri: format!("/2013-04-01/healthcheck/{id}/status")
                .parse()
                .map_err(|_| validation("Invalid health check"))?,
            headers,
            body: Bytes::new(),
            identity: CallerIdentity::ServicePrincipal {
                service: "events".into(),
            },
            correlation: CorrelationContext::root(),
            pattern: None,
        })
        .await;
    if !response.status().is_success() {
        return Err(EventsError::ResourceNotFound(
            "HealthCheck is unavailable or unsupported by the native Route 53 handler".into(),
        ));
    }
    let body = to_bytes(response.into_body(), HEALTH_RESPONSE_LIMIT)
        .await
        .map_err(|_| EventsError::Internal("Health check response unavailable".into()))?;
    let mut reader = quick_xml::Reader::from_reader(body.as_ref());
    reader.config_mut().trim_text(true);
    let (mut depth, mut in_status, mut status) = (0_usize, false, None);
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(element)) => {
                depth += 1;
                if depth > MAX_HEALTH_RESPONSE_DEPTH {
                    return Err(validation("Invalid health response"));
                }
                in_status = element.local_name().as_ref() == "Status";
            }
            Ok(quick_xml::events::Event::Text(text)) if in_status => {
                let text: &str = text.as_ref();
                let healthy = text.starts_with("Success");
                status = Some(status.unwrap_or(true) && healthy);
            }
            Ok(quick_xml::events::Event::End(_)) => {
                depth = depth.saturating_sub(1);
                in_status = false;
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Err(_) => return Err(validation("Invalid health response")),
            _ => {}
        }
    }
    status.ok_or_else(|| {
        EventsError::NotImplemented("Health check has no native observations".into())
    })
}

pub(crate) async fn prepare(
    store: &EbStore,
    registry: &Weak<ServiceRegistry>,
    request: &mut ServiceRequest,
    operation: &str,
    body: &mut Value,
) -> Result<Option<Endpoint>, EventsError> {
    let asymmetric = locallycloud_core::integration::sigv4::is_asymmetric(&request.headers);
    let Some(id) = body.get("EndpointId") else {
        if asymmetric {
            return Err(validation("SigV4a requires PutEvents with EndpointId"));
        }
        return Ok(None);
    };
    if operation != "PutEvents" {
        return Err(validation("EndpointId is only supported by PutEvents"));
    }
    let id = id
        .as_str()
        .filter(|id| {
            id.len() <= MAX_ENDPOINT_ID
                && id.split('.').count() == 2
                && id.split('.').all(|s| {
                    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
        })
        .ok_or_else(|| validation("Invalid EndpointId"))?;
    let endpoint = store.endpoints.by_id(&request.account_id, id)?;
    let home = endpoint
        .arn
        .split(':')
        .nth(3)
        .ok_or_else(|| validation("Invalid endpoint home Region"))?;
    let healthy = health(
        registry,
        &request.account_id,
        home,
        &endpoint.routing_config.failover_config.primary.health_check,
    )
    .await?;
    let selected = if healthy {
        home
    } else {
        &endpoint.routing_config.failover_config.secondary.route
    };
    if !locallycloud_core::integration::sigv4::region_permitted(&request.headers, selected) {
        return Err(EventsError::unexplained_denial());
    }
    let bus = endpoint
        .event_buses
        .iter()
        .find(|bus| EbArn::parse(&bus.event_bus_arn).is_ok_and(|arn| arn.region() == selected))
        .ok_or_else(|| validation("Endpoint destination unavailable"))?;
    let selected_bus = EbArn::parse(&bus.event_bus_arn)?;
    let EbArn::EventBus { name, .. } = &selected_bus else {
        return Err(validation("Invalid endpoint bus"));
    };
    let entries = body
        .get_mut("Entries")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| validation("Entries is required"))?;
    for entry in entries {
        let selector = entry
            .get("EventBusName")
            .and_then(Value::as_str)
            .ok_or_else(|| validation("EventBusName is required for global endpoints"))?;
        if selector != name
            && !endpoint
                .event_buses
                .iter()
                .any(|bus| bus.event_bus_arn == selector)
        {
            return Err(validation(
                "EventBusName is not configured on this endpoint",
            ));
        }
        let object = entry
            .as_object_mut()
            .ok_or_else(|| validation("Invalid event entry"))?;
        object.insert("EventBusName".into(), json!(bus.event_bus_arn));
    }
    request.region = selected.into();
    Ok(Some(endpoint))
}

/// A cross-region forwarding hop must match a live endpoint's managed rule and role.
pub(crate) fn replication_source(
    store: &EbStore,
    request: &ServiceRequest,
    source: &str,
    body: &Value,
) -> Result<bool, EventsError> {
    let EbArn::Rule {
        region,
        account,
        bus,
        name,
    } = EbArn::parse(source)?
    else {
        return Ok(false);
    };
    let Some(rule) = store
        .endpoints
        .managed_rule(&account, &region, &bus, &name)?
    else {
        return Ok(false);
    };
    let role = locallycloud_core::integration::identity::trusted_role(request);
    let Some(CallerIdentity::AssumedRole { role_arn, .. }) = role else {
        return Err(EventsError::unexplained_denial());
    };
    let entry = crate::events::event_entries(body)?
        .first()
        .ok_or_else(EventsError::unexplained_denial)?;
    let destination = required(entry, "EventBusName")?;
    if account != request.account_id
        || rule.role_arn.as_ref() != Some(&role_arn)
        || !rule.targets.iter().any(|target| target.arn == destination)
    {
        return Err(EventsError::unexplained_denial());
    }
    Ok(true)
}
