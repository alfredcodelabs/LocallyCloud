use super::*;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::InternalDispatcher;
use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Default)]
struct Receiver {
    allowed: AtomicBool,
    attempts: AtomicUsize,
}

#[async_trait::async_trait]
impl NativeHandler for Receiver {
    async fn handle(&self, _: ServiceRequest) -> axum::response::Response {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let body = if self.allowed.load(Ordering::SeqCst) {
            json!({"FailedEntryCount":0,"Entries":[{"EventId":"accepted"}]})
        } else {
            json!({"FailedEntryCount":1,"Entries":[{"ErrorCode":"AccessDeniedException"}]})
        };
        axum::response::Response::new(axum::body::Body::from(body.to_string()))
    }
}

#[derive(Default)]
struct Queues {
    observer: AtomicUsize,
    dead_letter: AtomicUsize,
    rejected: AtomicUsize,
}

#[async_trait::async_trait]
impl NativeHandler for Queues {
    async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let dead_letter = body["QueueUrl"].as_str().unwrap().ends_with("/dlq");
        let rejected = body["QueueUrl"].as_str().unwrap().ends_with("/rejected");
        let denied = dead_letter || rejected;
        if dead_letter {
            self.dead_letter.fetch_add(1, Ordering::SeqCst);
        } else if rejected {
            self.rejected.fetch_add(1, Ordering::SeqCst);
        } else {
            self.observer.fetch_add(1, Ordering::SeqCst);
        }
        axum::response::Response::builder()
            .status(if denied { 403 } else { 200 })
            .body(axum::body::Body::from("{}"))
            .unwrap()
    }
}

// A terminal result is finished after its bounded retry/DLQ policy. Permission
// changes must not resurrect it or replay targets that have already succeeded.
#[tokio::test]
async fn denied_receiver_and_dlq_complete_fanout_without_later_replay() {
    let registry = ServiceRegistry::with_known_services();
    let receiver = Arc::new(Receiver::default());
    let queues = Arc::new(Queues::default());
    for (name, handler) in [
        ("events", receiver.clone() as Arc<dyn NativeHandler>),
        ("sqs", queues.clone() as Arc<dyn NativeHandler>),
    ] {
        registry.register_native(
            ServiceName::new(name),
            ServiceMetadata::new(AwsProtocol::Json11, None),
            handler,
        );
    }
    registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
        &registry,
        ProxyConfig {
            backend_url: "http://127.0.0.1:1".into(),
            upstream_timeout: std::time::Duration::from_secs(1),
        },
        LegacyHealth::new(false),
        "us-east-1".into(),
        "111111111111".into(),
    )));
    let store = Arc::new(EbStore::new());
    let service = EventsService::new(
        store.clone(),
        Arc::downgrade(&registry),
        Arc::new(crate::schedule::SystemClock),
        Arc::new(crate::http_client::CurlHttpClient::default()),
    );
    let ctx = RequestContext {
        account: "111111111111",
        region: "us-east-1",
        request_id: "terminal-forward",
    };
    service
        .dispatch(
            "PutRule",
            &ctx,
            &json!({"Name":"source","EventPattern":"{\"source\":[\"app\"]}"}),
        )
        .await
        .unwrap();
    service.dispatch("PutTargets", &ctx, &json!({"Rule":"source","Targets":[
        {"Id":"bus","Arn":"arn:aws:events:us-east-1:222222222222:event-bus/receiver","RoleArn":"arn:aws:iam::111111111111:role/events","RetryPolicy":{"MaximumRetryAttempts":0},"DeadLetterConfig":{"Arn":"arn:aws:sqs:us-east-1:111111111111:dlq"}},
        {"Id":"rejected","Arn":"arn:aws:sqs:us-east-1:111111111111:rejected","RetryPolicy":{"MaximumRetryAttempts":0},"DeadLetterConfig":{"Arn":"arn:aws:sqs:us-east-1:111111111111:dlq"}},
        {"Id":"observer","Arn":"arn:aws:sqs:us-east-1:111111111111:observer","RetryPolicy":{"MaximumRetryAttempts":0}}
    ]})).await.unwrap();
    let rule = store
        .scope(ctx.account, ctx.region)
        .await
        .read()
        .await
        .buses["default"]
        .rules["source"]
        .clone();
    store.enqueue_fanout(PendingFanout {
        forwarded:Some(false), accepted_at:Some(OffsetDateTime::now_utc()), id:"pending-terminal".into(), account:ctx.account.into(), region:ctx.region.into(),
        event:json!({"version":"0","id":"original","account":ctx.account,"region":ctx.region,"time":OffsetDateTime::now_utc().format(&Rfc3339).unwrap(),"source":"app","detail-type":"created","resources":[],"detail":{}}), rules:vec![rule],
    }).await.unwrap();
    service.resume_pending().await;
    assert!(store.pending_fanouts().await.unwrap().is_empty());
    assert_eq!(receiver.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(queues.dead_letter.load(Ordering::SeqCst), 2);
    assert_eq!(queues.rejected.load(Ordering::SeqCst), 1);
    assert_eq!(queues.observer.load(Ordering::SeqCst), 1);
    receiver.allowed.store(true, Ordering::SeqCst);
    service.resume_pending().await;
    assert_eq!(receiver.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(queues.dead_letter.load(Ordering::SeqCst), 2);
    assert_eq!(queues.rejected.load(Ordering::SeqCst), 1);
    assert_eq!(queues.observer.load(Ordering::SeqCst), 1);
}
