use super::*;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::{
    AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
};
use locallycloud_core::integration::InternalDispatcher;
use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};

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
        http::Response::new(axum::body::Body::empty())
    }
}

async fn data(registry: &Arc<ServiceRegistry>, op: &str, body: Value) -> Value {
    dispatch_source(
        &Arc::downgrade(registry),
        "000000000000",
        "us-east-1",
        &format!("AmazonSQS.{op}"),
        body,
    )
    .await
    .unwrap()
}

async fn fixture() -> (
    Arc<ServiceRegistry>,
    Arc<dyn BatchSource>,
    EventSourceMapping,
    String,
) {
    use base64::Engine;
    use std::io::Write;
    let registry = ServiceRegistry::with_known_services();
    locallycloud_sqs::register(&registry);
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
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file("app.py", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(b"def handler(event, context): return {}\n")
        .unwrap();
    let functions = Arc::new(FunctionStore::new());
    crate::control_plane::create_function(&functions, "us-east-1", "000000000000", &json!({"FunctionName":"consumer", "Runtime":"python3.13", "Handler":"app.handler", "Role":"arn:aws:iam::000000000000:role/consumer", "Code":{"ZipFile":base64::engine::general_purpose::STANDARD.encode(zip.finish().unwrap().into_inner())}}), None).unwrap();
    let queue = data(
        &registry,
        "CreateQueue",
        json!({"QueueName":"events.fifo", "Attributes":{"FifoQueue":"true"}}),
    )
    .await;
    let url = queue["QueueUrl"].as_str().unwrap().to_string();
    let arn = "arn:aws:sqs:us-east-1:000000000000:events.fifo";
    let function = "arn:aws:lambda:us-east-1:000000000000:function:consumer";
    let mapping = create_mapping("us-east-1", function, &json!({"EventSourceArn":arn,"BatchSize":25,"MaximumBatchingWindowInSeconds":1,"ProvisionedPollerConfig":{"MinimumPollers":2,"MaximumPollers":3},"FunctionResponseTypes":["ReportBatchItemFailures"]})).unwrap();
    let source = Arc::new(
        SqsBatchSource::new(
            Arc::downgrade(&registry),
            functions,
            function,
            arn,
            "000000000000",
            "us-east-1",
        )
        .unwrap(),
    );
    (registry, source, mapping, url)
}

// AWS explicitly caps each group at ten records, even for 10K provisioned batches:
// https://docs.aws.amazon.com/lambda/latest/dg/with-sqs.html
#[tokio::test]
async fn native_fifo_aggregates_groups_without_receiving_past_a_group_lease() {
    let (registry, source, mapping, url) = fixture().await;
    for id in 0..35 {
        let group = if id < 20 {
            "ordered".into()
        } else {
            format!("group-{id}")
        };
        data(&registry, "SendMessage", json!({"QueueUrl":url,"MessageBody":id.to_string(),"MessageGroupId":group,"MessageDeduplicationId":id.to_string()})).await;
    }
    poll_once(&mapping, &source, |event| async move {
        let records = event["Records"].as_array().unwrap();
        assert_eq!(records.len(), 25);
        let ordered: Vec<_> = records
            .iter()
            .filter(|record| record["attributes"]["MessageGroupId"] == "ordered")
            .collect();
        assert_eq!(ordered.len(), 10);
        for (id, record) in ordered.iter().enumerate() {
            assert_eq!(record["body"], id.to_string());
        }
        Some(Vec::new())
    })
    .await
    .unwrap();
    let remainder = source.poll(10, Duration::ZERO).await.unwrap();
    assert_eq!(remainder.len(), 10);
    for (id, record) in remainder.iter().enumerate() {
        assert_eq!(record.body["body"], (id + 10).to_string());
    }
    source
        .ack(
            &remainder
                .iter()
                .map(|record| record.ack_token.clone())
                .collect::<Vec<_>>(),
        )
        .await
        .unwrap();
    assert!(source.poll(10, Duration::ZERO).await.unwrap().is_empty());
}

#[tokio::test]
async fn native_sqs_batch_stays_under_invoke_budget_and_keeps_overflow_unacknowledged() {
    let (registry, source, _, url) = fixture().await;
    let body = "x".repeat(1024 * 1024 - 1024);
    for id in 0..8 {
        data(&registry,"SendMessage",json!({"QueueUrl":url,"MessageBody":body,"MessageGroupId":id.to_string(),"MessageDeduplicationId":id.to_string()})).await;
    }
    let records = source.poll(10000, Duration::from_secs(1)).await.unwrap();
    assert!(!records.is_empty());
    assert!(records.len() < 8);
    let event = build_batch_event(
        SourceType::Sqs,
        "arn:aws:sqs:us-east-1:000000000000:events.fifo",
        &records,
    );
    assert!(
        serde_json::to_vec(&event).unwrap().len()
            <= locallycloud_core::integration::lambda::MAX_SYNC_PAYLOAD_BYTES
    );
    source
        .ack(
            &records
                .iter()
                .map(|record| record.ack_token.clone())
                .collect::<Vec<_>>(),
        )
        .await
        .unwrap();
    let attributes = data(&registry,"GetQueueAttributes",json!({"QueueUrl":url,"AttributeNames":["ApproximateNumberOfMessagesNotVisible","ApproximateNumberOfMessages"]})).await;
    let invisible: usize = attributes["Attributes"]["ApproximateNumberOfMessagesNotVisible"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let visible: usize = attributes["Attributes"]["ApproximateNumberOfMessages"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(invisible + visible + records.len(), 8);
    assert!(invisible > 0);
}
