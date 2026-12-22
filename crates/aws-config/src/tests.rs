use super::*;
use locallycloud_core::integration::s3::{
    S3DeliveryAuthorizationApi, S3DeliveryAuthorizationError, S3DeliveryAuthorizationRequest,
    S3DeliveryBucket,
};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;

const FIXTURE_BUCKET: &str = "config-fixture-bucket";
const REPLACEMENT_BUCKET: &str = "config-fixture-replacement";

#[derive(Default)]
struct TestBucket {
    pause_next: AtomicBool,
    paused: Notify,
    resume: Notify,
    replacement_checked: std::sync::atomic::AtomicUsize,
}

impl TestBucket {
    fn register(registry: &ServiceRegistry) -> Arc<Self> {
        let bucket = Arc::new(Self::default());
        registry.register_native_with_s3_delivery_api(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            bucket.clone(),
            bucket.clone(),
        );
        bucket
    }
}

#[async_trait::async_trait]
impl NativeHandler for TestBucket {
    async fn handle(&self, _request: ServiceRequest) -> Response {
        StatusCode::NOT_IMPLEMENTED.into_response()
    }
}

#[async_trait::async_trait]
impl S3DeliveryAuthorizationApi for TestBucket {
    async fn authorize_delivery(
        &self,
        _request: S3DeliveryAuthorizationRequest,
    ) -> Result<(), S3DeliveryAuthorizationError> {
        Err(S3DeliveryAuthorizationError::Unavailable)
    }

    async fn authorize_role_delivery(
        &self,
        _request: S3DeliveryAuthorizationRequest,
        role_arn: &str,
    ) -> Result<(), S3DeliveryAuthorizationError> {
        if role_arn.ends_with("/blocked") {
            return Err(S3DeliveryAuthorizationError::Denied);
        }
        Ok(())
    }

    async fn delivery_bucket(
        &self,
        bucket: &str,
    ) -> Result<Option<S3DeliveryBucket>, S3DeliveryAuthorizationError> {
        if self.pause_next.swap(false, Ordering::SeqCst) {
            self.paused.notify_one();
            self.resume.notified().await;
        }
        if bucket == REPLACEMENT_BUCKET {
            self.replacement_checked.fetch_add(1, Ordering::SeqCst);
        }
        Ok(
            matches!(bucket, FIXTURE_BUCKET | REPLACEMENT_BUCKET).then(|| S3DeliveryBucket {
                region: TARGET_REGION.into(),
                default_retention_enabled: false,
            }),
        )
    }
}

const OWNER: &str = "111122223333";
const OTHER: &str = "777788889999";
const AGGREGATOR: &str = "444455556666";
const REGION: &str = "us-east-1";
const TARGET_REGION: &str = "us-west-2";

struct Fixture {
    path: std::path::PathBuf,
    registry: Arc<ServiceRegistry>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            path: std::env::temp_dir()
                .join(format!("locallycloud-config-{}", uuid::Uuid::new_v4())),
            registry: Arc::new(ServiceRegistry::new()),
        }
    }

    fn handler(&self) -> Handler {
        let db = StateDb::open(self.path.join("state.sqlite3")).unwrap();
        Handler {
            registry: Arc::downgrade(&self.registry),
            store: Arc::new(Store::new(Arc::new(db), StateCipher::with_key(&[42; 32])).unwrap()),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn request(action: &str, account: &str, region: &str, body: Value) -> ServiceRequest {
    ServiceRequest {
        method: Method::POST,
        uri: "/".parse().unwrap(),
        headers: [
            (
                header::CONTENT_TYPE,
                http::HeaderValue::from_static(wire::CONTENT_TYPE),
            ),
            (
                http::HeaderName::from_static("x-amz-target"),
                format!("{}.{action}", wire::TARGET).parse().unwrap(),
            ),
        ]
        .into_iter()
        .collect(),
        body: body.to_string().into(),
        account_id: account.into(),
        region: region.into(),
        request_id: "aws-config-test".into(),
    }
}

fn pair() -> Value {
    json!({"AuthorizedAccountId":AGGREGATOR,"AuthorizedAwsRegion":TARGET_REGION})
}

#[tokio::test]
async fn create_only_does_not_adopt_existing_grant_and_direct_put_ignores_new_tags() {
    let fixture = Fixture::new();
    let handler = fixture.handler();
    let mut input = pair();
    input["Tags"] = json!([{"Key":"owner","Value":"original"}]);
    let first = handler
        .handle_operation(request(
            "PutAggregationAuthorization",
            OWNER,
            REGION,
            input.clone(),
        ))
        .await
        .unwrap()
        .unwrap();
    let grant = &first["AggregationAuthorization"];
    let arn = format!(
        "arn:aws:config:{REGION}:{OWNER}:aggregation-authorization/{AGGREGATOR}/{TARGET_REGION}"
    );
    assert_eq!(grant["AggregationAuthorizationArn"], arn);
    assert!(grant["CreationTime"].is_number());
    assert!(grant.get("Tags").is_none());

    input["Tags"] = json!([{"Key":"owner","Value":"updated"}]);
    let mut request_with_precondition =
        request("PutAggregationAuthorization", OWNER, REGION, input);
    request_with_precondition
        .headers
        .insert(header::IF_NONE_MATCH, http::HeaderValue::from_static("*"));
    assert_eq!(
        handler
            .handle_operation(request_with_precondition.clone())
            .await
            .unwrap(),
        Some(first)
    );
    request_with_precondition.headers.insert(
        "x-locallycloud-verified-internal-scope",
        http::HeaderValue::from_static("1"),
    );
    assert!(matches!(
        handler.handle_operation(request_with_precondition).await,
        Err(Error::Exists)
    ));

    assert!(matches!(
        handler
            .handle_operation(request(
                "TagResource",
                OTHER,
                REGION,
                json!({"ResourceArn":arn,"Tags":[{"Key":"owner","Value":"foreign"}]})
            ))
            .await,
        Err(Error::NotFound)
    ));
    let tags = handler
        .handle_operation(request(
            "ListTagsForResource",
            OWNER,
            REGION,
            json!({"ResourceArn":arn}),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tags["Tags"], json!([{"Key":"owner","Value":"original"}]));

    handler
        .handle_operation(request(
            "TagResource",
            OWNER,
            REGION,
            json!({"ResourceArn":arn,"Tags":[{"Key":"owner","Value":"current"}]}),
        ))
        .await
        .unwrap();
    drop(handler);
    let handler = fixture.handler();
    let tags = handler
        .handle_operation(request(
            "ListTagsForResource",
            OWNER,
            REGION,
            json!({"ResourceArn":arn}),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tags["Tags"], json!([{"Key":"owner","Value":"current"}]));
    handler
        .handle_operation(request(
            "UntagResource",
            OWNER,
            REGION,
            json!({"ResourceArn":arn,"TagKeys":["owner"]}),
        ))
        .await
        .unwrap();
    let tags = handler
        .handle_operation(request(
            "ListTagsForResource",
            OWNER,
            REGION,
            json!({"ResourceArn":arn}),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tags["Tags"], json!([]));
    for _ in 0..2 {
        let response = handler
            .handle(request(
                "DeleteAggregationAuthorization",
                OWNER,
                REGION,
                pair(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 32)
                .await
                .unwrap()
                .len(),
            0
        );
    }
}

#[tokio::test]
async fn cursor_is_scoped_and_wire_shape_is_strict() {
    let fixture = Fixture::new();
    let handler = fixture.handler();
    for region in ["us-west-2", "us-east-2"] {
        let mut input = pair();
        input["AuthorizedAwsRegion"] = json!(region);
        handler
            .handle_operation(request("PutAggregationAuthorization", OWNER, REGION, input))
            .await
            .unwrap();
    }
    let first = handler
        .handle_operation(request(
            "DescribeAggregationAuthorizations",
            OWNER,
            REGION,
            json!({"Limit":1}),
        ))
        .await
        .unwrap()
        .unwrap();
    let token = &first["NextToken"];
    assert_eq!(
        first["AggregationAuthorizations"][0]["AuthorizedAwsRegion"],
        "us-east-2"
    );
    let next = handler
        .handle_operation(request(
            "DescribeAggregationAuthorizations",
            OWNER,
            REGION,
            json!({"Limit":1,"NextToken":token}),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        next["AggregationAuthorizations"][0]["AuthorizedAwsRegion"],
        "us-west-2"
    );
    assert!(next.get("NextToken").is_none());
    for (account, region) in [(OTHER, REGION), (OWNER, TARGET_REGION)] {
        assert!(matches!(
            handler
                .handle_operation(request(
                    "DescribeAggregationAuthorizations",
                    account,
                    region,
                    json!({"NextToken":token})
                ))
                .await,
            Err(Error::InvalidNextToken)
        ));
    }
    assert!(matches!(
        handler
            .handle_operation(request(
                "DescribeAggregationAuthorizations.extra",
                OWNER,
                REGION,
                json!({})
            ))
            .await,
        Err(Error::UnknownOperation)
    ));
}

#[tokio::test]
async fn tagged_creation_requires_tag_permission_before_writing() {
    use locallycloud_core::integration::authorization::AuthorizationError;

    struct Iam;
    #[async_trait::async_trait]
    impl NativeHandler for Iam {
        async fn handle(&self, _: ServiceRequest) -> Response {
            StatusCode::NOT_IMPLEMENTED.into_response()
        }
    }
    impl AuthorizationEvaluator for Iam {
        fn strict_sigv4_required(&self) -> bool {
            true
        }

        fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
            match request.action.as_str() {
                "config:TagResource" => {
                    assert_eq!(request.context["aws:TagKeys"], ["owner"]);
                    Err(AuthorizationError::Denied)
                }
                "config:PutAggregationAuthorization" => {
                    assert_eq!(request.resource, format!("arn:aws:config:{REGION}:{OWNER}:aggregation-authorization/{AGGREGATOR}/{TARGET_REGION}"));
                    Ok(())
                }
                "config:DescribeAggregationAuthorizations" => {
                    assert_eq!(request.resource, "*");
                    Ok(())
                }
                _ => Err(AuthorizationError::Denied),
            }
        }
    }

    let fixture = Fixture::new();
    fixture
        .registry
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(Iam),
            Arc::new(Iam),
        );
    let handler = fixture.handler();
    let signed = |action, body| {
        let mut signed = request(action, OWNER, REGION, body);
        signed.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            http::HeaderValue::from_static("1"),
        );
        signed.headers.insert(
            header::AUTHORIZATION,
            http::HeaderValue::from_static(
                "AWS4-HMAC-SHA256 Credential=fixture/20261221/us-east-1/config/aws4_request",
            ),
        );
        signed
    };

    let mut tagged = pair();
    tagged["Tags"] = json!([{"Key":"owner","Value":"fixture"}]);
    assert!(matches!(
        handler
            .handle_operation(signed("PutAggregationAuthorization", tagged))
            .await,
        Err(Error::Denied)
    ));
    let state = handler
        .handle_operation(signed("DescribeAggregationAuthorizations", json!({})))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state["AggregationAuthorizations"], json!([]));

    assert!(matches!(
        handler
            .handle_operation(request(
                "PutAggregationAuthorization",
                OWNER,
                REGION,
                pair()
            ))
            .await,
        Err(Error::Denied)
    ));
    assert!(handler
        .handle_operation(signed("PutAggregationAuthorization", pair()))
        .await
        .unwrap()
        .is_some());
}

fn recorder_input(name: &str, role: &str) -> Value {
    json!({"ConfigurationRecorder": {
        "name": name,
        "roleARN": format!("arn:aws:iam::{OWNER}:role/{role}"),
        "recordingGroup": {"allSupported": true, "includeGlobalResourceTypes": true},
        "recordingMode": {"recordingFrequency": "CONTINUOUS"}
    }})
}

fn channel_input() -> Value {
    json!({"DeliveryChannel": {
        "s3BucketName": FIXTURE_BUCKET,
        "s3KeyPrefix": "records/",
        "configSnapshotDeliveryProperties": {"deliveryFrequency": "TwentyFour_Hours"}
    }})
}

// AWS Config PutDeliveryChannel requires a recorder, and only one recorder and one
// channel can be associated with each account and Region.
#[tokio::test]
async fn config_metadata_preserves_singletons_across_restarts() {
    use recording::RecordingError;

    let fixture = Fixture::new();
    TestBucket::register(&fixture.registry);
    let handler = fixture.handler();
    let make = |action, body| request(action, OWNER, REGION, body);
    assert!(matches!(
        handler
            .handle_operation(make("PutDeliveryChannel", channel_input()))
            .await,
        Err(Error::Recording(RecordingError::NoRecorder))
    ));
    let name = "config-recording-fixture";
    let original = recorder_input(name, "original");
    let mut create = make("PutConfigurationRecorder", original.clone());
    create.headers.insert(
        "x-locallycloud-verified-internal-scope",
        http::HeaderValue::from_static("1"),
    );
    create
        .headers
        .insert(header::IF_NONE_MATCH, http::HeaderValue::from_static("*"));
    let inserted = handler
        .handle_operation(create.clone())
        .await
        .unwrap()
        .unwrap();
    let arn = &inserted["ConfigurationRecorder"]["arn"];
    assert!(arn.as_str().unwrap().starts_with(&format!(
        "arn:aws:config:{REGION}:{OWNER}:configuration-recorder/{name}/"
    )));
    assert!(matches!(
        handler.handle_operation(create).await,
        Err(Error::Recording(RecordingError::RecorderLimit))
    ));
    assert!(matches!(
        handler
            .handle_operation(make(
                "PutConfigurationRecorder",
                recorder_input("another", "original")
            ))
            .await,
        Err(Error::Recording(RecordingError::RecorderLimit))
    ));
    assert!(matches!(
        handler
            .handle_operation(make(
                "StartConfigurationRecorder",
                json!({"ConfigurationRecorderName":name})
            ))
            .await,
        Err(Error::Recording(RecordingError::NoChannel))
    ));

    handler
        .handle_operation(make("PutDeliveryChannel", channel_input()))
        .await
        .unwrap();
    let mut clear = make(
        "PutDeliveryChannel",
        json!({"DeliveryChannel": {
            "s3BucketName":FIXTURE_BUCKET
        }}),
    );
    clear
        .headers
        .insert(header::IF_MATCH, http::HeaderValue::from_static("*"));
    // External clients cannot request CloudFormation's replacement semantics.
    handler.handle_operation(clear.clone()).await.unwrap();
    let before = handler
        .handle_operation(make("DescribeDeliveryChannels", json!({})))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(before["DeliveryChannels"][0]["s3KeyPrefix"], "records/");
    clear.headers.insert(
        "x-locallycloud-verified-internal-scope",
        http::HeaderValue::from_static("1"),
    );
    handler.handle_operation(clear).await.unwrap();

    drop(handler);
    let handler = fixture.handler();
    let actual = handler
        .handle_operation(make("DescribeConfigurationRecorders", json!({"Arn":arn})))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        actual["ConfigurationRecorders"][0],
        inserted["ConfigurationRecorder"]
    );
    let actual = handler
        .handle_operation(make("DescribeDeliveryChannels", json!({})))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        actual["DeliveryChannels"],
        json!([{"name":"default","s3BucketName":FIXTURE_BUCKET}])
    );
    for (account, region) in [(OWNER, TARGET_REGION), (OTHER, REGION)] {
        let scope = handler
            .handle_operation(request(
                "DescribeConfigurationRecorders",
                account,
                region,
                json!({}),
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(scope["ConfigurationRecorders"], json!([]));
    }
    assert!(matches!(
        handler
            .handle_operation(make(
                "StartConfigurationRecorder",
                json!({"ConfigurationRecorderName":name})
            ))
            .await,
        Err(Error::Unsupported(_))
    ));
    let status = handler
        .handle_operation(make("DescribeConfigurationRecorderStatus", json!({})))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        status["ConfigurationRecordersStatus"][0]["recording"],
        false
    );
    assert!(matches!(
        handler
            .handle_operation(make(
                "DeliverConfigSnapshot",
                json!({"deliveryChannelName":"default"})
            ))
            .await,
        Err(Error::Recording(RecordingError::NoRunningRecorder))
    ));
}

#[tokio::test]
async fn recorder_pass_role_denial_leaves_no_metadata() {
    use locallycloud_core::integration::authorization::AuthorizationError;

    struct DenyPassRole;

    #[async_trait::async_trait]
    impl NativeHandler for DenyPassRole {
        async fn handle(&self, _: ServiceRequest) -> Response {
            StatusCode::NOT_IMPLEMENTED.into_response()
        }
    }

    impl AuthorizationEvaluator for DenyPassRole {
        fn strict_sigv4_required(&self) -> bool {
            true
        }

        fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
            match request.action.as_str() {
                "config:PutConfigurationRecorder" => {
                    assert!(request.resource.starts_with(&format!(
                        "arn:aws:config:{REGION}:{OWNER}:configuration-recorder/fixture/"
                    )));
                    Ok(())
                }
                "iam:PassRole" => {
                    assert_eq!(
                        request.context["iam:PassedToService"],
                        ["config.amazonaws.com"]
                    );
                    assert_eq!(
                        request.resource,
                        format!("arn:aws:iam::{OWNER}:role/blocked")
                    );
                    Err(AuthorizationError::Denied)
                }
                "config:DescribeConfigurationRecorders" => Ok(()),
                action => panic!("unexpected authorization action {action}"),
            }
        }
    }

    let fixture = Fixture::new();
    let iam = Arc::new(DenyPassRole);
    fixture
        .registry
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            iam.clone(),
            iam,
        );
    let handler = fixture.handler();
    let signed = |action, body| {
        let mut signed = request(action, OWNER, REGION, body);
        signed.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            http::HeaderValue::from_static("1"),
        );
        signed.headers.insert(
            header::AUTHORIZATION,
            http::HeaderValue::from_static(
                "AWS4-HMAC-SHA256 Credential=fixture/20261221/us-east-1/config/aws4_request",
            ),
        );
        signed
    };
    assert!(matches!(
        handler
            .handle_operation(signed(
                "PutConfigurationRecorder",
                recorder_input("fixture", "blocked")
            ))
            .await,
        Err(Error::Denied)
    ));
    let result = handler
        .handle_operation(signed("DescribeConfigurationRecorders", json!({})))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result["ConfigurationRecorders"], json!([]));
}

#[tokio::test]
async fn partial_channel_update_rechecks_a_concurrent_destination_change() {
    let fixture = Fixture::new();
    let bucket = TestBucket::register(&fixture.registry);
    let handler = Arc::new(fixture.handler());
    let make = |action, body| request(action, OWNER, REGION, body);
    handler
        .handle_operation(make(
            "PutConfigurationRecorder",
            recorder_input("default", "recorder"),
        ))
        .await
        .unwrap();
    handler
        .handle_operation(make("PutDeliveryChannel", channel_input()))
        .await
        .unwrap();

    bucket.pause_next.store(true, Ordering::SeqCst);
    let partial = tokio::spawn({
        let handler = handler.clone();
        async move {
            handler
                .handle_operation(make(
                    "PutDeliveryChannel",
                    json!({
                        "DeliveryChannel": {"s3KeyPrefix": "new-prefix"}
                    }),
                ))
                .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), bucket.paused.notified())
        .await
        .unwrap();
    handler
        .handle_operation(make(
            "PutDeliveryChannel",
            json!({
                "DeliveryChannel": {"s3BucketName": REPLACEMENT_BUCKET}
            }),
        ))
        .await
        .unwrap();
    bucket.resume.notify_one();
    partial.await.unwrap().unwrap();

    assert_eq!(bucket.replacement_checked.load(Ordering::SeqCst), 2);
    let channels = handler
        .handle_operation(make("DescribeDeliveryChannels", json!({})))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        channels["DeliveryChannels"][0]["s3BucketName"],
        REPLACEMENT_BUCKET
    );
    assert_eq!(channels["DeliveryChannels"][0]["s3KeyPrefix"], "new-prefix");
}

#[tokio::test]
async fn channel_update_rechecks_a_concurrent_recorder_role_change() {
    let fixture = Fixture::new();
    let bucket = TestBucket::register(&fixture.registry);
    let handler = Arc::new(fixture.handler());
    let make = |action, body| request(action, OWNER, REGION, body);
    handler
        .handle_operation(make(
            "PutConfigurationRecorder",
            recorder_input("default", "recorder"),
        ))
        .await
        .unwrap();
    handler
        .handle_operation(make("PutDeliveryChannel", channel_input()))
        .await
        .unwrap();

    bucket.pause_next.store(true, Ordering::SeqCst);
    let update = tokio::spawn({
        let handler = handler.clone();
        async move {
            handler
                .handle_operation(make(
                    "PutDeliveryChannel",
                    json!({
                        "DeliveryChannel": {"s3KeyPrefix":"different-prefix"}
                    }),
                ))
                .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), bucket.paused.notified())
        .await
        .unwrap();
    handler
        .handle_operation(make(
            "PutConfigurationRecorder",
            recorder_input("default", "blocked"),
        ))
        .await
        .unwrap();
    bucket.resume.notify_one();
    assert!(matches!(
        update.await.unwrap(),
        Err(Error::Recording(recording::RecordingError::BucketPolicy))
    ));

    let channels = handler
        .handle_operation(make("DescribeDeliveryChannels", json!({})))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(channels["DeliveryChannels"][0]["s3KeyPrefix"], "records/");
}
