//! CloudFormation resource lifecycle against the registered native Firehose service.
#![cfg(feature = "services")]
use axum::body::to_bytes;
use bytes::Bytes;
use http::{HeaderMap, Method, Uri};
use locallycloud_cloudformation::{
    provision::{Provisioner, Replacement},
    template::ResourcePolicy,
};
use locallycloud_core::{
    integration::InternalDispatcher,
    proxy::{LegacyHealth, ProxyConfig},
    registry::ServiceRegistry,
};
use serde_json::{json, Value};
use std::sync::Arc;

async fn call_aws_json_11(
    registry: &Arc<ServiceRegistry>,
    _service: &str,
    target: &str,
    body: Value,
    _logical: &str,
) -> Result<Value, String> {
    let dispatcher = InternalDispatcher::new_shared(
        registry,
        ProxyConfig {
            backend_url: "http://127.0.0.1:1".into(),
            upstream_timeout: std::time::Duration::from_secs(1),
        },
        LegacyHealth::new(false),
        "us-east-1".into(),
        "000000000000".into(),
    );
    let mut headers = HeaderMap::new();
    headers.insert("x-amz-target", target.parse().unwrap());
    headers.insert(
        "content-type",
        "application/x-amz-json-1.1".parse().unwrap(),
    );
    let response = dispatcher
        .dispatch_scoped(
            &Method::POST,
            &Uri::from_static("/"),
            &headers,
            Bytes::from(body.to_string()),
            "test",
            "000000000000",
            "us-east-1",
        )
        .await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    if !status.is_success() {
        return Err(String::from_utf8_lossy(&bytes).into_owned());
    }
    Ok(serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn firehose_lifecycle_reaches_the_native_service() {
    let registry = ServiceRegistry::with_known_services();
    let _delivery = locallycloud_firehose::register(&registry);
    let provisioner = Provisioner::new(
        Arc::downgrade(&registry),
        "us-east-1".into(),
        "000000000000".into(),
    );
    let props = json!({"DeliveryStreamName":"accounting-ledger",
        "DeliveryStreamEncryptionConfigurationInput":{"KeyType":"AWS_OWNED_CMK"},
        "ExtendedS3DestinationConfiguration":{
        "RoleARN":"arn:aws:iam::000000000000:role/firehose", "BucketARN":"arn:aws:s3:::ledger",
        "Prefix":"records/", "BufferingHints":{"SizeInMBs":1,"IntervalInSeconds":60}
    }});
    let resource = provisioner
        .provision(
            "LedgerStream",
            "accounting",
            "AWS::KinesisFirehose::DeliveryStream",
            &props,
        )
        .await
        .unwrap();
    assert_eq!(resource.ref_value, "accounting-ledger");
    assert_eq!(
        resource.attributes["Arn"],
        "arn:aws:firehose:us-east-1:000000000000:deliverystream/accounting-ledger"
    );
    let description = call_aws_json_11(
        &registry,
        "firehose",
        "Firehose_20150804.DescribeDeliveryStream",
        json!({"DeliveryStreamName":resource.ref_value}),
        "LedgerStream",
    )
    .await
    .unwrap();
    assert_eq!(
        description["DeliveryStreamDescription"]["DeliveryStreamStatus"],
        "ACTIVE"
    );
    assert_eq!(
        description["DeliveryStreamDescription"]["DeliveryStreamEncryptionConfiguration"],
        json!({"KeyType":"AWS_OWNED_CMK","Status":"ENABLED"})
    );
    let customer = json!({"DeliveryStreamName":"accounting-cmk",
            "DeliveryStreamEncryptionConfigurationInput":{"KeyType":"CUSTOMER_MANAGED_CMK",
                "KeyARN":"arn:aws:kms:us-east-1:000000000000:key/x"},
            "ExtendedS3DestinationConfiguration": props["ExtendedS3DestinationConfiguration"]});
    assert!(provisioner
        .provision(
            "CmkStream",
            "accounting",
            "AWS::KinesisFirehose::DeliveryStream",
            &customer
        )
        .await
        .is_err());
    provisioner
        .update(
            "LedgerStream",
            "AWS::KinesisFirehose::DeliveryStream",
            &resource,
            &props,
            &props,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .unwrap();
    provisioner
        .deprovision(
            "AWS::KinesisFirehose::DeliveryStream",
            &resource.ref_value,
            &props,
        )
        .await
        .unwrap();
    provisioner
        .deprovision(
            "AWS::KinesisFirehose::DeliveryStream",
            &resource.ref_value,
            &props,
        )
        .await
        .unwrap();
    assert!(call_aws_json_11(
        &registry,
        "firehose",
        "Firehose_20150804.DescribeDeliveryStream",
        json!({"DeliveryStreamName":resource.ref_value}),
        "LedgerStream"
    )
    .await
    .is_err());
}

#[tokio::test]
async fn iceberg_buffering_stack_update_preserves_the_existing_stream() {
    use locallycloud_core::registry::ServiceName;
    use std::time::Duration;
    let registry = ServiceRegistry::with_known_services();
    locallycloud_s3::register(&registry);
    locallycloud_analytics::register(&registry);
    locallycloud_cloudformation::register(&registry);
    let delivery = locallycloud_firehose::register(&registry);
    let dispatcher = Arc::new(InternalDispatcher::new_shared(
        &registry,
        ProxyConfig {
            backend_url: "http://127.0.0.1:1".into(),
            upstream_timeout: Duration::from_secs(1),
        },
        LegacyHealth::new(false),
        "us-east-1".into(),
        "000000000000".into(),
    ));
    registry.set_internal_dispatcher(dispatcher.clone());
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        "AWS4-HMAC-SHA256 Credential=test/19700101/us-east-1/s3/aws4_request"
            .parse()
            .unwrap(),
    );
    let response = dispatcher
        .dispatch_scoped(
            &Method::PUT,
            &"/update-lake".parse().unwrap(),
            &headers,
            Bytes::new(),
            "test",
            "000000000000",
            "us-east-1",
        )
        .await;
    assert!(response.status().is_success());
    call_aws_json_11(
        &registry,
        "glue",
        "AWSGlue.CreateDatabase",
        json!({"DatabaseInput":{"Name":"lake"}}),
        "db",
    )
    .await
    .unwrap();
    call_aws_json_11(&registry,"glue","AWSGlue.CreateTable",json!({"DatabaseName":"lake","Name":"ledger",
        "OpenTableFormatInput":{"IcebergInput":{"MetadataOperation":"CREATE","Version":"2","CreateIcebergTableInput":{
            "Location":"s3://update-lake/ledger/","Schema":{"Type":"struct","Fields":[{"Id":1,"Name":"id","Type":"long","Required":true}]}
        }}}}),"table").await.unwrap();
    async fn cfn(registry: &Arc<ServiceRegistry>, action: &str, template: Option<Value>) -> String {
        let mut form = format!("Action={action}&StackName=update-buffer-stack");
        if let Some(template) = template {
            form.push_str("&TemplateBody=");
            for byte in template.to_string().bytes() {
                form.push_str(&format!("%{byte:02X}"));
            }
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        headers.insert(
            "authorization",
            "AWS4-HMAC-SHA256 Credential=test/19700101/us-east-1/cloudformation/aws4_request"
                .parse()
                .unwrap(),
        );
        let response = registry
            .internal_dispatcher()
            .unwrap()
            .dispatch_scoped(
                &Method::POST,
                &Uri::from_static("/"),
                &headers,
                Bytes::from(form),
                "test",
                "000000000000",
                "us-east-1",
            )
            .await;
        let status = response.status();
        let body = String::from_utf8(
            to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(status.is_success(), "{action}: {body}");
        body
    }
    async fn wait_stack(registry: &Arc<ServiceRegistry>, expected: &str) {
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let body = cfn(registry, "DescribeStacks", None).await;
                if body.contains(&format!("<StackStatus>{expected}</StackStatus>")) {
                    return;
                }
                assert!(!body.contains("FAILED</StackStatus>"), "{body}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    let template = |interval| {
        json!({"Resources":{"LedgerFirehoseStream":{"Type":"AWS::KinesisFirehose::DeliveryStream","Properties":{
            "DeliveryStreamName":"cfn-ledger","IcebergDestinationConfiguration":{
                "AppendOnly":true,"RoleARN":"arn:aws:iam::000000000000:role/firehose",
                "CatalogConfiguration":{"CatalogARN":"arn:aws:glue:us-east-1:000000000000:catalog"},
                "S3Configuration":{"RoleARN":"arn:aws:iam::000000000000:role/firehose","BucketARN":"arn:aws:s3:::update-lake"},
                "DestinationTableConfigurationList":[{"DestinationDatabaseName":"lake","DestinationTableName":"ledger"}],
                "BufferingHints":{"IntervalInSeconds":interval,"SizeInMBs":128}
            }
        }}}})
    };
    cfn(&registry, "CreateStack", Some(template(300))).await;
    wait_stack(&registry, "CREATE_COMPLETE").await;
    let describe = json!({"DeliveryStreamName":"cfn-ledger"});
    let before = call_aws_json_11(
        &registry,
        "firehose",
        "Firehose_20150804.DescribeDeliveryStream",
        describe.clone(),
        "stream",
    )
    .await
    .unwrap();
    cfn(&registry, "UpdateStack", Some(template(120))).await;
    wait_stack(&registry, "UPDATE_COMPLETE").await;
    let after = call_aws_json_11(
        &registry,
        "firehose",
        "Firehose_20150804.DescribeDeliveryStream",
        describe,
        "stream",
    )
    .await
    .unwrap();
    let mut expected = before;
    expected["DeliveryStreamDescription"]["VersionId"] = json!("2");
    expected["DeliveryStreamDescription"]["Destinations"][0]["IcebergDestinationDescription"]
        ["BufferingHints"]["IntervalInSeconds"] = json!(120);
    assert_eq!(after, expected);
    assert!(registry
        .native_handler(&ServiceName::new("firehose"))
        .is_some());
    cfn(&registry, "DeleteStack", None).await;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if cfn(&registry, "ListStacks", None)
                .await
                .contains("<StackStatus>DELETE_COMPLETE</StackStatus>")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    delivery.shutdown().await;
}
