use std::{future::Future, sync::Arc};

use aws_sdk_sqs::{
    config::{retry::RetryConfig, Credentials, Region},
    Client,
};
use locallycloud_core::{
    config::LocallyCloudConfig, integration::InternalDispatcher, registry::ServiceRegistry,
};
use locallycloud_sdk::InProcessHttpClient;

// No I/O driver: an accidental TCP or DNS attempt fails instead of reaching AWS.
fn without_io(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(test);
}

fn registry() -> Arc<ServiceRegistry> {
    let registry = ServiceRegistry::with_known_services();
    locallycloud_sqs::register(&registry);
    locallycloud_iam_sts::register(&registry);
    InternalDispatcher::ensure_standalone(&registry);
    registry
}

fn transport(registry: Arc<ServiceRegistry>) -> InProcessHttpClient {
    InProcessHttpClient::new(registry, &LocallyCloudConfig::resolve(&|_| None).unwrap()).unwrap()
}

fn sqs(transport: InProcessHttpClient) -> Client {
    Client::from_conf(
        aws_sdk_sqs::Config::builder()
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new("test", "test", None, None, "test"))
            .retry_config(RetryConfig::disabled())
            .http_client(transport)
            .build(),
    )
}

#[test]
fn sdk_clients_share_state_and_decode_json_errors_without_sockets() {
    without_io(async {
        let adapter = transport(registry());
        let first = sqs(adapter.clone());
        let second = sqs(adapter);
        let queue = first
            .create_queue()
            .queue_name("shared")
            .send()
            .await
            .unwrap()
            .queue_url
            .unwrap();
        second
            .send_message()
            .queue_url(&queue)
            .message_body("hello")
            .send()
            .await
            .unwrap();
        let messages = first
            .receive_message()
            .queue_url(&queue)
            .send()
            .await
            .unwrap();
        assert_eq!(messages.messages()[0].body(), Some("hello"));
        first
            .delete_message()
            .queue_url(&queue)
            .receipt_handle(messages.messages()[0].receipt_handle().unwrap())
            .send()
            .await
            .unwrap();
        assert!(second
            .receive_message()
            .queue_url(&queue)
            .send()
            .await
            .unwrap()
            .messages()
            .is_empty());
        first.delete_queue().queue_url(&queue).send().await.unwrap();
        let error = second
            .get_queue_url()
            .queue_name("shared")
            .send()
            .await
            .unwrap_err();
        assert!(error.as_service_error().unwrap().is_queue_does_not_exist());
    });
}

#[test]
fn independent_registries_isolate_resources() {
    without_io(async {
        let first = sqs(transport(registry()));
        let second = sqs(transport(registry()));
        let queue = first
            .create_queue()
            .queue_name("isolated")
            .send()
            .await
            .unwrap()
            .queue_url
            .unwrap();
        let error = second
            .get_queue_url()
            .queue_name("isolated")
            .send()
            .await
            .unwrap_err();
        assert!(error.as_service_error().unwrap().is_queue_does_not_exist());
        let other = second
            .create_queue()
            .queue_name("isolated")
            .send()
            .await
            .unwrap()
            .queue_url
            .unwrap();
        assert_eq!(queue, other);
        first
            .send_message()
            .queue_url(&queue)
            .message_body("private")
            .send()
            .await
            .unwrap();
        assert!(second
            .receive_message()
            .queue_url(&other)
            .send()
            .await
            .unwrap()
            .messages()
            .is_empty());
    });
}

#[test]
fn sdk_query_xml_and_strict_signature_verification() {
    without_io(async {
        use locallycloud_iam_sts::{enforcement::EnforcementMode, IamConfig, IamCredentials};
        let registry = ServiceRegistry::with_known_services();
        let config = IamConfig {
            enforcement: EnforcementMode::Strict,
        };
        const ID: &str = "AKIA1234567890123456";
        const SECRET: &str = "1234567890123456789012345678901234567890";
        let credentials = IamCredentials::from_lookup("000000000000", config, |key| match key {
            "LOCALLYCLOUD_BOOTSTRAP_ACCESS_KEY_ID" => Some(ID.into()),
            "LOCALLYCLOUD_BOOTSTRAP_SECRET_ACCESS_KEY" => Some(SECRET.into()),
            _ => None,
        })
        .unwrap();
        locallycloud_iam_sts::register_with_account_and_inputs(
            &registry,
            "000000000000",
            config,
            credentials,
        )
        .unwrap();
        InternalDispatcher::ensure_standalone(&registry);
        let adapter = transport(registry);
        let client = |secret: &'static str| {
            aws_sdk_sts::Client::from_conf(
                aws_sdk_sts::Config::builder()
                    .region(Region::new("us-east-1"))
                    .credentials_provider(Credentials::new(ID, secret, None, None, "test"))
                    .retry_config(RetryConfig::disabled())
                    .http_client(adapter.clone())
                    .build(),
            )
        };
        let identity = client(SECRET).get_caller_identity().send().await.unwrap();
        assert_eq!(identity.account(), Some("000000000000"));
        assert!(identity
            .arn()
            .unwrap()
            .ends_with("user/locallycloud-bootstrap"));
        let error = client("wrong")
            .get_caller_identity()
            .send()
            .await
            .unwrap_err();
        use aws_sdk_sts::error::ProvideErrorMetadata;
        assert_eq!(
            error.as_service_error().unwrap().code(),
            Some("SignatureDoesNotMatch")
        );
    });
}
