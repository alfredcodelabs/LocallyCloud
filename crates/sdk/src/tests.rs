use super::*;
use locallycloud_core::{
    handler::{NativeHandler, ServiceRequest},
    registry::{AwsProtocol, ServiceMetadata, ServiceName},
};
use std::{
    collections::VecDeque,
    io,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Frames(VecDeque<Frame<Bytes>>);

impl Body for Frames {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Poll::Ready(self.0.pop_front().map(Ok))
    }
}

struct Probe {
    calls: Arc<AtomicUsize>,
    delay: Duration,
}

#[async_trait::async_trait]
impl NativeHandler for Probe {
    async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
        self.calls.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(self.delay).await;
        assert_eq!(request.method, http::Method::POST);
        assert_eq!(
            request.uri.path_and_query().unwrap().as_str(),
            "/a%2Fb?key=x%2By&key=z"
        );
        assert_eq!(request.headers[HOST], "sqs.us-east-1.amazonaws.com");
        assert_eq!(request.headers.get_all("x-test").iter().count(), 2);
        assert!(!request
            .headers
            .contains_key("x-locallycloud-verified-internal-scope"));
        assert!(!request
            .headers
            .contains_key("x-locallycloud-verified-secure-transport"));
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-checksum", "verified".parse().unwrap());
        let body = Frames(vec![Frame::data(request.body), Frame::trailers(trailers)].into());
        http::Response::builder()
            .status(201)
            .header("x-result", "first")
            .header("x-result", "second")
            .body(axum::body::Body::new(body))
            .unwrap()
    }
}

fn client(delay: Duration, limit: usize) -> (InProcessHttpClient, Arc<AtomicUsize>) {
    let registry = ServiceRegistry::with_known_services();
    let calls = Arc::new(AtomicUsize::new(0));
    registry.register_native(
        ServiceName::new("sqs"),
        ServiceMetadata::new(AwsProtocol::Json10, Some("AmazonSQS")),
        Arc::new(Probe {
            calls: calls.clone(),
            delay,
        }),
    );
    InternalDispatcher::ensure_standalone(&registry);
    let mut config = LocallyCloudConfig::resolve(&|_| None).unwrap();
    config.max_request_body_bytes = limit;
    (InProcessHttpClient::new(registry, &config).unwrap(), calls)
}

fn request(body: SdkBody) -> HttpRequest {
    let request = http::Request::builder()
        .method("POST")
        .uri("https://sqs.us-east-1.amazonaws.com/a%2Fb?key=x%2By&key=z")
        .header("x-amz-target", "AmazonSQS.Probe")
        .header("x-test", "first")
        .header("x-test", "second")
        .header("x-locallycloud-verified-internal-scope", "1")
        .header("x-locallycloud-verified-secure-transport", "1")
        .body(body)
        .unwrap();
    HttpRequest::try_from(request).unwrap()
}

#[test]
fn missing_dispatcher_is_actionable() {
    let error = InProcessHttpClient::new(
        ServiceRegistry::with_known_services(),
        &LocallyCloudConfig::resolve(&|_| None).unwrap(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("register native services"));
}

#[tokio::test]
async fn preserves_encoded_uri_binary_body_headers_and_trailers() {
    let (client, calls) = client(Duration::ZERO, 1024);
    let response = client
        .dispatch(request(SdkBody::from(vec![0, 255, 1])))
        .await
        .unwrap();
    let response = response.try_into_http1x().unwrap();
    assert_eq!(response.status(), 201);
    assert_eq!(response.headers().get_all("x-result").iter().count(), 2);
    let body = response.into_body().collect().await.unwrap();
    assert_eq!(body.trailers().unwrap()["x-checksum"], "verified");
    assert_eq!(body.to_bytes(), Bytes::from_static(&[0, 255, 1]));
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn rejects_oversized_unknown_length_body_before_dispatch() {
    let (client, calls) = client(Duration::ZERO, 3);
    let body = Frames(
        vec![
            Frame::data(Bytes::from_static(b"ab")),
            Frame::data(Bytes::from_static(b"cd")),
        ]
        .into(),
    );
    let error = client
        .dispatch(request(SdkBody::from_body_1_x(body)))
        .await
        .unwrap_err();
    assert!(error.is_user());
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn connector_honors_read_timeout() {
    let (client, calls) = client(Duration::from_secs(60), 1024);
    let connector = Connector {
        client,
        read_timeout: Some(Duration::from_millis(10)),
    };
    let error = connector.call(request(SdkBody::empty())).await.unwrap_err();
    assert!(error.is_timeout());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}
