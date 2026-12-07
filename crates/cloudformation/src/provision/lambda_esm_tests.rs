use super::*;
use async_trait::async_trait;
use axum::body::Body;
use locallycloud_core::handler::NativeHandler;
use locallycloud_core::integration::authorization::{
    AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
    ServiceRoleAuthorizationRequest,
};
use locallycloud_core::integration::InternalDispatcher;
use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
use std::sync::Arc;
use std::time::Duration;

struct Authorization;
impl AuthorizationEvaluator for Authorization {
    fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
        Ok(())
    }
    fn authorize_service_role_execution(
        &self,
        _: ServiceRoleAuthorizationRequest,
    ) -> Result<(), AuthorizationError> {
        Ok(())
    }
}
#[async_trait]
impl NativeHandler for Authorization {
    async fn handle(&self, _: ServiceRequest) -> axum::response::Response {
        http::Response::new(Body::empty())
    }
}

#[test]
fn provisioned_fifo_mapping_validates_bounds_conflicts_and_batch_window() {
    let props = json!({"FunctionName":"worker","EventSourceArn":"arn:aws:sqs:us-east-1:000000000000:queue.fifo","BatchSize":10000,"MaximumBatchingWindowInSeconds":300,"ProvisionedPollerConfig":{"MinimumPollers":2,"MaximumPollers":10000}});
    validate_lambda_event_source_mapping("Mapping", &props).unwrap();
    assert_eq!(
        lambda_event_source_mapping_create_body(&props)["ProvisionedPollerConfig"],
        props["ProvisionedPollerConfig"]
    );
    for config in [
        json!({}),
        json!({"MinimumPollers":1}),
        json!({"MinimumPollers":201}),
        json!({"MaximumPollers":10001}),
        json!({"MinimumPollers":3,"MaximumPollers":2}),
        json!({"MinimumPollers":"2"}),
        json!({"PollerGroupName":"x"}),
        Value::Null,
    ] {
        let mut bad = props.clone();
        bad["ProvisionedPollerConfig"] = config;
        assert!(validate_lambda_event_source_mapping("Mapping", &bad).is_err());
    }
    let mut bad = props.clone();
    bad["ScalingConfig"] = json!({"MaximumConcurrency":2});
    assert!(validate_lambda_event_source_mapping("Mapping", &bad).is_err());
    bad["ScalingConfig"] = json!({});
    validate_lambda_event_source_mapping("Mapping", &bad).unwrap();
    for (size, window) in [(10001, 300), (10000, 0)] {
        let mut bad = props.clone();
        bad["BatchSize"] = json!(size);
        bad["MaximumBatchingWindowInSeconds"] = json!(window);
        assert!(validate_lambda_event_source_mapping("Mapping", &bad).is_err());
    }
    let mut ordinary = props.clone();
    ordinary
        .as_object_mut()
        .unwrap()
        .remove("ProvisionedPollerConfig");
    ordinary["BatchSize"] = json!(10);
    ordinary["MaximumBatchingWindowInSeconds"] = json!(0);
    validate_lambda_event_source_mapping("Mapping", &ordinary).unwrap();
    ordinary["MaximumBatchingWindowInSeconds"] = json!(1);
    assert!(validate_lambda_event_source_mapping("Mapping", &ordinary).is_err());
}

// Verify the resulting native mapping, including property removal in one update.
// https://docs.aws.amazon.com/lambda/latest/dg/with-sqs.html
#[tokio::test]
async fn native_provisioned_fifo_mapping_create_update_remove_and_mode_switch() {
    let registry = ServiceRegistry::with_known_services();
    locallycloud_sqs::register(&registry);
    locallycloud_lambda::register(&registry);
    let authorization = Arc::new(Authorization);
    registry.register_native_with_authorization_evaluator(
        ServiceName::new("iam"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        authorization.clone(),
        authorization,
    );
    registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
        &registry,
        ProxyConfig {
            backend_url: "http://127.0.0.1:1".into(),
            upstream_timeout: Duration::from_secs(1),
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
    p.sqs_queue(
        "Queue",
        "stack",
        &json!({"QueueName":"queue.fifo","FifoQueue":true}),
    )
    .await
    .unwrap();
    p.lambda_function("Worker","stack",&json!({"FunctionName":"worker","Runtime":"python3.13","Handler":"index.handler","Role":"arn:aws:iam::000000000000:role/worker","Code":{"ZipFile":"def handler(event, context): return {}\n"}})).await.unwrap();
    let props = json!({"FunctionName":"worker","EventSourceArn":"arn:aws:sqs:us-east-1:000000000000:queue.fifo","BatchSize":10000,"MaximumBatchingWindowInSeconds":300,"Enabled":false,"ProvisionedPollerConfig":{"MinimumPollers":3,"MaximumPollers":4}});
    let resource = p
        .lambda_event_source_mapping("Mapping", &props)
        .await
        .unwrap();
    let path = format!("/2015-03-31/event-source-mappings/{}", resource.ref_value);
    let read = || p.call_json("lambda", Method::GET, &path, json!({}), "Mapping");
    let created = read().await.unwrap();
    assert_eq!(created["BatchSize"], 10000);
    assert_eq!(
        created["ProvisionedPollerConfig"],
        props["ProvisionedPollerConfig"]
    );
    let mut invalid = props.clone();
    invalid
        .as_object_mut()
        .unwrap()
        .remove("ProvisionedPollerConfig");
    assert!(p
        .update_lambda_event_source_mapping("Mapping", &resource, &props, &invalid)
        .await
        .is_err());
    assert_eq!(
        read().await.unwrap()["ProvisionedPollerConfig"],
        props["ProvisionedPollerConfig"]
    );
    let ordinary = json!({"FunctionName":"worker","EventSourceArn":"arn:aws:sqs:us-east-1:000000000000:queue.fifo","Enabled":false});
    p.update_lambda_event_source_mapping("Mapping", &resource, &props, &ordinary)
        .await
        .unwrap();
    let cleared = read().await.unwrap();
    assert_eq!(cleared["BatchSize"], 10);
    assert_eq!(cleared["MaximumBatchingWindowInSeconds"], 0);
    assert!(cleared.get("ProvisionedPollerConfig").is_none());
    let mut scaling = ordinary.clone();
    scaling["ScalingConfig"] = json!({"MaximumConcurrency":2});
    p.update_lambda_event_source_mapping("Mapping", &resource, &ordinary, &scaling)
        .await
        .unwrap();
    p.update_lambda_event_source_mapping("Mapping", &resource, &scaling, &props)
        .await
        .unwrap();
    let switched = read().await.unwrap();
    assert!(switched.get("ScalingConfig").is_none());
    assert_eq!(
        switched["ProvisionedPollerConfig"],
        props["ProvisionedPollerConfig"]
    );
    p.update_lambda_event_source_mapping("Mapping", &resource, &props, &scaling)
        .await
        .unwrap();
    let switched = read().await.unwrap();
    assert!(switched.get("ProvisionedPollerConfig").is_none());
    assert_eq!(switched["ScalingConfig"], scaling["ScalingConfig"]);
}
