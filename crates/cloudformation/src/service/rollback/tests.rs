use super::*;
use locallycloud_core::integration::InternalDispatcher;
use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
use locallycloud_state::{StateCipher, StateDb};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tokio::sync::Notify;

struct Fault {
    inner: Arc<dyn NativeHandler>,
    deny: AtomicBool,
    hold: AtomicBool,
    entered: Notify,
    release: Notify,
    values: Mutex<Vec<String>>,
}
#[async_trait]
impl NativeHandler for Fault {
    async fn handle(&self, request: ServiceRequest) -> Response {
        if request
            .headers
            .get("x-amz-target")
            .is_some_and(|target| target == "AmazonSQS.SetQueueAttributes")
        {
            let value: Value = serde_json::from_slice(&request.body).unwrap();
            if let Some(timeout) = value["Attributes"]["VisibilityTimeout"].as_str() {
                self.values.lock().unwrap().push(timeout.into());
                if timeout == "60" {
                    if self.hold.load(Ordering::Acquire) {
                        self.entered.notify_one();
                        self.release.notified().await;
                    }
                    if self.deny.load(Ordering::Acquire) {
                        return Response::builder().status(500).body(Body::from(r#"{"__type":"InternalError","message":"injected rollback denial"}"#)).unwrap();
                    }
                }
            }
        }
        self.inner.handle(request).await
    }
}
fn template(timeout: u32, fail: bool) -> Value {
    let mut value = serde_json::json!({"Resources":{"Queue":{"Type":"AWS::SQS::Queue","Properties":{"QueueName":"rollback-queue","VisibilityTimeout":timeout}}}});
    if fail {
        value["Resources"]["ZFailure"] = serde_json::json!({"Type":"AWS::SQS::Queue","DependsOn":"Queue","Properties":{"QueueName":"invalid/name"}});
    }
    value
}
async fn call(
    handler: &CfnHandler,
    action: &str,
    template: Option<Value>,
) -> (http::StatusCode, String) {
    let mut body = format!("Action={action}&StackName=recovery");
    if let Some(template) = template {
        body.push_str("&TemplateBody=");
        for byte in template.to_string().bytes() {
            body.push_str(&format!("%{byte:02X}"));
        }
    }
    let response = handler
        .handle(ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers: [
                (http::header::AUTHORIZATION, http::HeaderValue::from_static("AWS4-HMAC-SHA256 Credential=OPERATOR/19700101/us-east-1/cloudformation/aws4_request")),
                (http::header::HeaderName::from_static("x-locallycloud-verified-external-sigv4"), http::HeaderValue::from_static("1")),
            ].into_iter().collect(),
            body: Bytes::from(body),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "recovery-test".into(),
        })
        .await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}
async fn terminal(handler: &CfnHandler) -> Stack {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let stack = handler
                .store
                .get("000000000000", "us-east-1", "recovery")
                .unwrap();
            if !stack.status.is_in_progress()
                && handler
                    .store
                    .operation("000000000000", "us-east-1", "recovery")
                    .is_ok()
            {
                return stack;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn continue_rollback_restores_resources_after_restart_and_excludes_concurrent_mutations() {
    let registry = ServiceRegistry::with_known_services();
    locallycloud_sqs::register(&registry);
    let service = registry.lookup(&ServiceName::new("sqs")).unwrap();
    let fault = Arc::new(Fault {
        inner: service.handler.unwrap(),
        deny: AtomicBool::new(true),
        hold: AtomicBool::new(false),
        entered: Notify::new(),
        release: Notify::new(),
        values: Mutex::new(vec![]),
    });
    registry.register_native(ServiceName::new("sqs"), service.metadata, fault.clone());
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
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.kiro/localcloud-tmp/rollback-tests")
        .join(uuid::Uuid::new_v4().to_string());
    let db = StateDb::open(root.join("state.sqlite3")).unwrap();
    let mut handler = CfnHandler {
        store: CfnStore::with_cipher(&db, StateCipher::with_key(&[7; 32])).unwrap(),
        ..CfnHandler::new(Arc::downgrade(&registry))
    };
    assert!(call(&handler, "CreateStack", Some(template(60, false)))
        .await
        .0
        .is_success());
    assert_eq!(terminal(&handler).await.status, StackStatus::CreateComplete);
    assert!(!call(&handler, "ContinueUpdateRollback", None)
        .await
        .0
        .is_success());
    let (status, body) = call(&handler, "UpdateStack", Some(template(120, true))).await;
    assert!(status.is_success(), "{body}");
    let failed = terminal(&handler).await;
    assert_eq!(
        failed.status,
        StackStatus::UpdateRollbackFailed,
        "{:?}",
        failed.events
    );
    assert!(failed.resource("Queue").unwrap().rollback.is_some());
    assert_eq!(fault.values.lock().unwrap().as_slice(), ["120", "60"]);
    assert!(!call(&handler, "UpdateStack", Some(template(240, false)))
        .await
        .0
        .is_success());
    // Restore from encrypted ownership metadata, keeping the downstream service independent.
    drop(handler);
    handler = CfnHandler {
        store: CfnStore::with_cipher(&db, StateCipher::with_key(&[7; 32])).unwrap(),
        ..CfnHandler::new(Arc::downgrade(&registry))
    };
    assert!(call(&handler, "ContinueUpdateRollback", None)
        .await
        .0
        .is_success());
    let failed_again = terminal(&handler).await;
    assert_eq!(failed_again.status, StackStatus::UpdateRollbackFailed);
    assert!(failed_again
        .events
        .last()
        .unwrap()
        .reason
        .as_deref()
        .unwrap()
        .contains("injected rollback denial"));
    fault.deny.store(false, Ordering::Release);
    fault.hold.store(true, Ordering::Release);
    assert!(call(&handler, "ContinueUpdateRollback", None)
        .await
        .0
        .is_success());
    tokio::time::timeout(std::time::Duration::from_secs(5), fault.entered.notified())
        .await
        .unwrap();
    for action in ["ContinueUpdateRollback", "UpdateStack", "DeleteStack"] {
        let (status, body) = call(
            &handler,
            action,
            (action == "UpdateStack").then(|| template(240, false)),
        )
        .await;
        assert_eq!(status, http::StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("operation in progress"), "{body}");
    }
    fault.hold.store(false, Ordering::Release);
    fault.release.notify_one();
    let recovered = terminal(&handler).await;
    assert_eq!(
        recovered.status,
        StackStatus::UpdateRollbackComplete,
        "{:?}",
        recovered.events
    );
    assert!(recovered.resource("Queue").unwrap().rollback.is_none());
    assert_eq!(
        recovered
            .resource("Queue")
            .unwrap()
            .lifecycle
            .as_ref()
            .unwrap()
            .properties["VisibilityTimeout"],
        60
    );
    assert_eq!(fault.values.lock().unwrap().last().unwrap(), "60");
    assert!(call(&handler, "UpdateStack", Some(template(240, false)))
        .await
        .0
        .is_success());
    assert_eq!(terminal(&handler).await.status, StackStatus::UpdateComplete);
    assert_eq!(fault.values.lock().unwrap().last().unwrap(), "240");
    drop(handler);
    drop(db);
    std::fs::remove_dir_all(root).unwrap();
}

struct LegacyFirehose {
    interval: Mutex<u64>,
    updates: std::sync::atomic::AtomicUsize,
}
#[async_trait]
impl NativeHandler for LegacyFirehose {
    async fn handle(&self, request: ServiceRequest) -> Response {
        use locallycloud_core::integration::identity::{trusted_role, CallerIdentity};
        assert!(
            matches!(trusted_role(&request),Some(CallerIdentity::AssumedRole {role_arn,..}) if role_arn=="arn:aws:iam::000000000000:role/recovery")
        );
        let value: Value = serde_json::from_slice(&request.body).unwrap();
        let output = if request.headers["x-amz-target"]
            == "Firehose_20150804.DescribeDeliveryStream"
        {
            serde_json::json!({"DeliveryStreamDescription":{"VersionId":"1","Destinations":[{"DestinationId":"destination-id","IcebergDestinationDescription":{"DestinationTableConfigurationList":[{"DestinationTableName":"ledger","PartitionSpec":null}],"S3DestinationDescription":{"BucketARN":"arn:aws:s3:::backup"},"BufferingHints":{"IntervalInSeconds":*self.interval.lock().unwrap(),"SizeInMBs":128}}}]}})
        } else {
            assert_eq!(
                request.headers["x-amz-target"],
                "Firehose_20150804.UpdateDestination"
            );
            assert_eq!(value["CurrentDeliveryStreamVersionId"], "1");
            *self.interval.lock().unwrap() = value["IcebergDestinationUpdate"]["BufferingHints"]
                ["IntervalInSeconds"]
                .as_u64()
                .unwrap();
            self.updates.fetch_add(1, Ordering::AcqRel);
            Value::Null
        };
        Response::builder()
            .status(200)
            .body(if output.is_null() {
                Body::empty()
            } else {
                Body::from(output.to_string())
            })
            .unwrap()
    }
}
struct RoleGate {
    deny_continue: AtomicBool,
}
impl locallycloud_core::integration::authorization::AuthorizationEvaluator for RoleGate {
    fn strict_sigv4_required(&self) -> bool {
        true
    }
    fn authorize(
        &self,
        request: locallycloud_core::integration::authorization::AuthorizationRequest,
    ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
        if request.action == "cloudformation:ContinueUpdateRollback"
            && self.deny_continue.load(Ordering::Acquire)
        {
            return Err(locallycloud_core::integration::authorization::AuthorizationError::Denied);
        }
        Ok(())
    }
    fn authorize_service_role_trust(
        &self,
        request: locallycloud_core::integration::authorization::ServiceRoleAuthorizationRequest,
    ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
        assert_eq!(request.role_arn, "arn:aws:iam::000000000000:role/recovery");
        Ok(())
    }
}
#[async_trait]
impl NativeHandler for RoleGate {
    async fn handle(&self, _: ServiceRequest) -> Response {
        Response::builder().status(501).body(Body::empty()).unwrap()
    }
}
#[tokio::test]
async fn legacy_firehose_rollback_reads_actual_buffer_and_reuses_the_saved_execution_role() {
    let registry = ServiceRegistry::with_known_services();
    let role = Arc::new(RoleGate {
        deny_continue: AtomicBool::new(true),
    });
    registry.register_native_with_authorization_evaluator(
        ServiceName::new("iam"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        role.clone(),
        role.clone(),
    );
    let firehose = Arc::new(LegacyFirehose {
        interval: Mutex::new(120),
        updates: std::sync::atomic::AtomicUsize::new(0),
    });
    registry.register_native(
        ServiceName::new("firehose"),
        ServiceMetadata::new(AwsProtocol::Json11, Some("Firehose_20150804")),
        firehose.clone(),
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
    let handler = CfnHandler::new(Arc::downgrade(&registry));
    let properties = serde_json::json!({"DeliveryStreamName":"ledger","IcebergDestinationConfiguration":{"DestinationTableConfigurationList":[{"DestinationTableName":"ledger"}],"S3Configuration":{"BucketARN":"arn:aws:s3:::backup","CompressionFormat":"UNCOMPRESSED"},"BufferingHints":{"IntervalInSeconds":300,"SizeInMBs":128}}});
    let resource = StackResource {
        logical_id: "LedgerFirehoseStream".into(),
        rollback: None,
        physical_id: "ledger".into(),
        resource_type: "AWS::KinesisFirehose::DeliveryStream".into(),
        status: "UPDATE_ROLLBACK_FAILED".into(),
        attributes: Default::default(),
        pending_cleanup: vec![],
        lifecycle: Some(crate::model::ResourceLifecycle {
            properties: properties.clone(),
            depends_on: vec![],
            retain_on_delete: false,
        }),
    };
    let stack=Stack{revision: 0, last_stable: None, termination_protection: false,
stack_policy: None,
links: Default::default(),
request_tokens: Default::default(),
current_token: None,
rollback_token: None,role_arn:Some("arn:aws:iam::000000000000:role/recovery".into()),stack_id:make_stack_id("us-east-1","000000000000","recovery"),stack_name:"recovery".into(),status:StackStatus::UpdateRollbackFailed,template_body:serde_json::json!({"Resources":{"LedgerFirehoseStream":{"Type":"AWS::KinesisFirehose::DeliveryStream","Properties":properties}}}).to_string(),parameters:Default::default(),ssm_keys:Default::default(),resources:vec![resource],outputs:vec![],events:vec![],tags:vec![],creation_time:now_iso(),last_updated_time:None,disable_rollback:false};
    handler
        .store
        .put("000000000000", "us-east-1", stack)
        .unwrap();
    let (denied, _) = call(&handler, "ContinueUpdateRollback", None).await;
    assert_eq!(denied, http::StatusCode::FORBIDDEN);
    assert_eq!(
        handler
            .store
            .get("000000000000", "us-east-1", "recovery")
            .unwrap()
            .status,
        StackStatus::UpdateRollbackFailed
    );
    role.deny_continue.store(false, Ordering::Release);
    let (status, body) = call(&handler, "ContinueUpdateRollback", None).await;
    assert!(status.is_success(), "{body}");
    assert!(body.contains("ContinueUpdateRollbackResult"));
    let recovered = terminal(&handler).await;
    assert_eq!(
        recovered.status,
        StackStatus::UpdateRollbackComplete,
        "{:?}",
        recovered.events
    );
    assert_eq!(*firehose.interval.lock().unwrap(), 300);
    assert_eq!(firehose.updates.load(Ordering::Acquire), 1);
    assert_eq!(
        recovered.role_arn.as_deref(),
        Some("arn:aws:iam::000000000000:role/recovery")
    );
}
