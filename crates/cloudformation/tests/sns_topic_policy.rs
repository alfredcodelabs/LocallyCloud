// Contract: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-topicpolicy.html
const TEMPLATE: &str = r#"
Resources:
  T: { Type: AWS::SNS::Topic }
  P:
    Type: AWS::SNS::TopicPolicy
    Properties:
      Topics: [!Ref T]
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: { Service: cloudwatch.amazonaws.com }
            Action: sns:Publish
            Resource: !Ref T
"#;

#[test]
fn sns_topic_policy_template_accepts_topic_refs() {
    locallycloud_cloudformation::template::Template::parse(TEMPLATE).unwrap();
}

use bytes::Bytes;
use http::{HeaderMap, Method};
use locallycloud_cloudformation::{
    provision::{Provisioner, Replacement},
    template::ResourcePolicy,
};
use locallycloud_core::{
    handler::ServiceRequest,
    registry::{ServiceName, ServiceRegistry},
};
use serde_json::{json, Value};
use std::sync::Arc;

async fn sns(registry: &ServiceRegistry, operation: &str, input: Value) -> Value {
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        "application/x-amz-json-1.0".parse().unwrap(),
    );
    headers.insert(
        "x-amz-target",
        format!("AmazonSimpleNotificationService.{operation}")
            .parse()
            .unwrap(),
    );
    let response = registry
        .native_handler(&ServiceName::new("sns"))
        .unwrap()
        .handle(ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers,
            body: Bytes::from(input.to_string()),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "sns-policy-regression".into(),
        })
        .await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert!(
        status.is_success(),
        "{status}: {}",
        String::from_utf8_lossy(&body)
    );
    if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    }
}

async fn policy(registry: &ServiceRegistry, topic: &str) -> Value {
    let attributes = sns(registry, "GetTopicAttributes", json!({"TopicArn":topic})).await;
    serde_json::from_str(attributes["Attributes"]["Policy"].as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn sns_topic_policy_native_lifecycle_persists_and_preserves_identity() {
    let directory = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("sns-policy-{}", uuid::Uuid::new_v4()));
    let database = directory.join("state.sqlite3");
    let state = tokio::task::spawn_blocking(move || {
        Arc::new(locallycloud_state::StateDb::open(database).unwrap())
    })
    .await
    .unwrap();
    let registry = Arc::new(ServiceRegistry::with_known_services());
    locallycloud_sns::register_with_state(&registry, state.clone()).unwrap();
    let p = Provisioner::new(
        Arc::downgrade(&registry),
        "us-east-1".into(),
        "000000000000".into(),
    );
    let first = sns(&registry, "CreateTopic", json!({"Name":"first"})).await["TopicArn"]
        .as_str()
        .unwrap()
        .to_owned();
    let second = sns(&registry, "CreateTopic", json!({"Name":"second"})).await["TopicArn"]
        .as_str()
        .unwrap()
        .to_owned();
    let default = policy(&registry, &first).await;
    let document = json!({"Version":"2012-10-17","Statement":[{
        "Effect":"Allow", "Principal":{"Service":"cloudwatch.amazonaws.com"},
        "Action":"sns:Publish", "Resource":"*"
    }]});
    for invalid in [
        json!({"Topics":[],"PolicyDocument":document}),
        json!({"Topics":[first,12],"PolicyDocument":document}),
        json!({"Topics":[first],"PolicyDocument":"{}"}),
        json!({"Topics":[first]}),
    ] {
        assert!(p
            .provision("Invalid", "stack", "AWS::SNS::TopicPolicy", &invalid)
            .await
            .is_err());
        assert_eq!(policy(&registry, &first).await, default);
    }
    let initial = json!({"Topics":[first], "PolicyDocument":document});
    let resource = p
        .provision("Policy", "stack", "AWS::SNS::TopicPolicy", &initial)
        .await
        .unwrap();
    assert_eq!(resource.attributes["Id"], resource.ref_value);
    assert_eq!(policy(&registry, &first).await, document);
    let next = json!({"Topics":[second], "PolicyDocument":document});
    let updated = p
        .update(
            "Policy",
            "AWS::SNS::TopicPolicy",
            &resource,
            &initial,
            &next,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .unwrap();
    assert_eq!(updated.ref_value, resource.ref_value);
    assert_eq!(policy(&registry, &first).await, default);
    assert_eq!(policy(&registry, &second).await, document);
    // A missing later target must leave the earlier topic unchanged.
    let invalid = json!({"Topics":[first,"arn:aws:sns:us-east-1:000000000000:missing"],"PolicyDocument":document});
    assert!(p
        .provision("Invalid", "stack", "AWS::SNS::TopicPolicy", &invalid)
        .await
        .is_err());
    assert_eq!(policy(&registry, &first).await, default);
    drop(p);
    drop(registry);
    let restored = Arc::new(ServiceRegistry::with_known_services());
    locallycloud_sns::register_with_state(&restored, state.clone()).unwrap();
    assert_eq!(policy(&restored, &second).await, document);
    let p = Provisioner::new(
        Arc::downgrade(&restored),
        "us-east-1".into(),
        "000000000000".into(),
    );
    p.deprovision("AWS::SNS::TopicPolicy", &resource.ref_value, &next)
        .await
        .unwrap();
    assert_ne!(policy(&restored, &second).await, document);
    sns(&restored, "DeleteTopic", json!({"TopicArn":second})).await;
    p.deprovision("AWS::SNS::TopicPolicy", &resource.ref_value, &next)
        .await
        .unwrap();
    drop(p);
    drop(restored);
    drop(state);
    tokio::fs::remove_dir_all(directory).await.unwrap();
}

struct FailSecondWrite {
    inner: Arc<dyn locallycloud_core::handler::NativeHandler>,
    writes: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl locallycloud_core::handler::NativeHandler for FailSecondWrite {
    async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
        if request
            .headers
            .get("x-amz-target")
            .is_some_and(|target| target == "AmazonSimpleNotificationService.SetTopicAttributes")
            && self
                .writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                == 1
        {
            return http::Response::builder()
                .status(500)
                .body(axum::body::Body::from(r#"{"__type":"InternalError"}"#))
                .unwrap();
        }
        self.inner.handle(request).await
    }
}

#[tokio::test]
async fn sns_topic_policy_restores_existing_policy_after_later_write_fails() {
    let registry = Arc::new(ServiceRegistry::with_known_services());
    locallycloud_sns::register(&registry).unwrap();
    let p = Provisioner::new(
        Arc::downgrade(&registry),
        "us-east-1".into(),
        "000000000000".into(),
    );
    let first = sns(&registry, "CreateTopic", json!({"Name":"a"})).await["TopicArn"]
        .as_str()
        .unwrap()
        .to_owned();
    let second = sns(&registry, "CreateTopic", json!({"Name":"b"})).await["TopicArn"]
        .as_str()
        .unwrap()
        .to_owned();
    let previous = json!({"Version":"2012-10-17","Statement":[],"Id":"previous"});
    sns(
        &registry,
        "SetTopicAttributes",
        json!({
            "TopicArn":first,"AttributeName":"Policy","AttributeValue":previous.to_string()
        }),
    )
    .await;
    let second_previous = policy(&registry, &second).await;
    let inner = registry.native_handler(&ServiceName::new("sns")).unwrap();
    let fault = Arc::new(FailSecondWrite {
        inner,
        writes: std::sync::atomic::AtomicUsize::new(0),
    });
    registry.register_native(
        ServiceName::new("sns"),
        locallycloud_core::registry::ServiceMetadata::new(
            locallycloud_core::registry::AwsProtocol::Json10,
            None,
        ),
        fault.clone(),
    );
    let props = json!({"Topics":[first,second],"PolicyDocument":{"Statement":[]}});
    assert!(p
        .provision("Policy", "stack", "AWS::SNS::TopicPolicy", &props)
        .await
        .is_err());
    assert_eq!(policy(&registry, &first).await, previous);
    assert_eq!(policy(&registry, &second).await, second_previous);
    let resource = p
        .provision("Policy", "stack", "AWS::SNS::TopicPolicy", &props)
        .await
        .unwrap();
    fault.writes.store(0, std::sync::atomic::Ordering::SeqCst);
    let next = json!({"Topics":[second],"PolicyDocument":{"Statement":[],"Id":"updated"}});
    assert!(p
        .update(
            "Policy",
            "AWS::SNS::TopicPolicy",
            &resource,
            &props,
            &next,
            Replacement::Update(ResourcePolicy::Delete)
        )
        .await
        .is_err());
    assert_eq!(policy(&registry, &first).await, props["PolicyDocument"]);
    assert_eq!(policy(&registry, &second).await, props["PolicyDocument"]);
}

async fn cfn(registry: &ServiceRegistry, operation: &str, params: &[(&str, &str)]) -> String {
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        "application/x-www-form-urlencoded".parse().unwrap(),
    );
    let mut form =
        format!("Action={operation}&Version=2010-05-15&StackName=topic-policy-regression");
    for (key, value) in params {
        form.push_str(&format!("&{key}="));
        for byte in value.bytes() {
            form.push_str(&format!("%{byte:02X}"));
        }
    }
    let response = registry
        .native_handler(&ServiceName::new("cloudformation"))
        .unwrap()
        .handle(ServiceRequest {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers,
            body: Bytes::from(form),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "topic-policy-stack".into(),
        })
        .await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(status.is_success(), "{status}: {body}");
    body
}

#[tokio::test]
async fn sns_topic_policy_reported_template_creates_a_real_topic_policy() {
    let registry = Arc::new(ServiceRegistry::with_known_services());
    locallycloud_sns::register(&registry).unwrap();
    locallycloud_cloudformation::register(&registry);
    cfn(&registry, "CreateStack", &[("TemplateBody", TEMPLATE)]).await;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let stack = cfn(&registry, "DescribeStacks", &[]).await;
            if stack.contains("<StackStatus>CREATE_COMPLETE</StackStatus>") {
                break;
            }
            assert!(
                !stack.contains("FAILED") && !stack.contains("ROLLBACK"),
                "{stack}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let topics = sns(&registry, "ListTopics", json!({})).await;
    let arn = topics["Topics"][0]["TopicArn"].as_str().unwrap();
    let actual = policy(&registry, arn).await;
    assert_eq!(actual["Statement"][0]["Resource"], arn);
    assert_eq!(
        actual["Statement"][0]["Principal"]["Service"],
        "cloudwatch.amazonaws.com"
    );
    cfn(&registry, "DeleteStack", &[]).await;
}
