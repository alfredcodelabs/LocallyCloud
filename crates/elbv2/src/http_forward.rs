//! HTTP/1 forwarding over an already authorized target connection.
use axum::body::{Body, Bytes};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::Limited;
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::{TokioIo, TokioTimer};
use locallycloud_core::metering::{AlbCounters, AlbTraffic, UsageObserver, HOUR_MS};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Duration};

const MAX_HEAD_BYTES: usize = 16 * 1024;
// This limits bytes forwarded per HTTP message without buffering the body.
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
const FREE_RULE_EVALUATIONS_PER_REQUEST: u64 = 10;

pub(super) struct TrafficTarget {
    pub observer: Arc<dyn UsageObserver>,
    pub account: String,
    pub region: String,
    pub load_balancer_arn: String,
}

pub(super) struct Traffic {
    target: Arc<TrafficTarget>,
    start: Instant,
    epoch_ms: u64,
    hours: Mutex<BTreeMap<u64, AlbCounters>>,
}

impl Traffic {
    fn now_ms(&self) -> u64 {
        let elapsed = self.start.elapsed().min(CONNECTION_TIMEOUT);
        self.epoch_ms + elapsed.as_millis() as u64
    }

    fn count(&self, now: u64, update: impl FnOnce(&mut AlbCounters)) {
        if let Ok(mut hours) = self.hours.lock() {
            update(hours.entry(now / HOUR_MS).or_default());
        }
    }

    pub(super) fn count_rules(&self, evaluated: u64) {
        let billed = evaluated.saturating_sub(FREE_RULE_EVALUATIONS_PER_REQUEST);
        if billed > 0 {
            self.count(self.now_ms(), |hour| hour.billed_rule_evaluations += billed);
        }
    }

    fn count_duration(&self, mut start: u64, end: u64) {
        while start < end {
            let next = end.min((start / HOUR_MS + 1) * HOUR_MS);
            self.count(start, |hour| hour.connection_ms += next - start);
            start = next;
        }
    }
}

impl Drop for Traffic {
    fn drop(&mut self) {
        let Ok(hours) = self.hours.get_mut() else {
            return;
        };
        for (&epoch_hour, &counters) in hours.iter() {
            self.target.observer.alb_traffic(AlbTraffic {
                account: &self.target.account,
                region: &self.target.region,
                load_balancer_arn: &self.target.load_balancer_arn,
                epoch_hour,
                counters,
            });
        }
    }
}

#[derive(Clone, Copy)]
enum ConnectionSide {
    Client,
    Target,
}

struct MeteredIo<I> {
    socket: I,
    connection: Option<(Arc<Traffic>, u64)>,
    side: ConnectionSide,
}

impl<I> MeteredIo<I> {
    fn new(socket: I, traffic: Option<Arc<Traffic>>, side: ConnectionSide) -> Self {
        let connection = traffic.map(|traffic| {
            let start = traffic.now_ms();
            traffic.count(start, |hour| hour.new_connections += 1);
            (traffic, start)
        });
        Self {
            socket,
            connection,
            side,
        }
    }

    fn client_traffic(&self) -> Option<&Traffic> {
        self.connection
            .as_ref()
            .filter(|_| matches!(self.side, ConnectionSide::Client))
            .map(|(traffic, _)| traffic.as_ref())
    }

    fn count_write(&self, result: &Poll<std::io::Result<usize>>) {
        if let (Some(traffic), Poll::Ready(Ok(bytes))) = (self.client_traffic(), result) {
            if *bytes > 0 {
                traffic.count(traffic.now_ms(), |hour| hour.sent_bytes += *bytes as u64);
            }
        }
    }
}

impl<I> Drop for MeteredIo<I> {
    fn drop(&mut self) {
        if let Some((traffic, start)) = &self.connection {
            traffic.count_duration(*start, traffic.now_ms());
        }
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for MeteredIo<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.socket).poll_read(cx, buf);
        if let (Some(traffic), Poll::Ready(Ok(()))) = (self.client_traffic(), &result) {
            let bytes = buf.filled().len().saturating_sub(before);
            if bytes > 0 {
                traffic.count(traffic.now_ms(), |hour| hour.received_bytes += bytes as u64);
            }
        }
        result
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for MeteredIo<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.socket).poll_write(cx, buf);
        self.count_write(&result);
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.socket).poll_write_vectored(cx, bufs);
        self.count_write(&result);
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

pub(super) async fn serve<I, F, Fut>(
    client: I,
    connect: F,
    target: Option<Arc<TrafficTarget>>,
    scheme: HeaderValue,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(String, String, Option<Arc<Traffic>>) -> Fut + Send + Sync,
    Fut: Future<Output = Option<TcpStream>> + Send,
{
    let traffic = target.map(|target| {
        Arc::new(Traffic {
            target,
            start: Instant::now(),
            epoch_ms: SystemTime::UNIX_EPOCH
                .elapsed()
                .unwrap_or_default()
                .as_millis() as u64,
            hours: Mutex::default(),
        })
    });
    let tunnel = Mutex::new(None);
    let service = hyper::service::service_fn(|request| {
        if let Some(traffic) = &traffic {
            traffic.count(traffic.now_ms(), |hour| hour.requests += 1);
        }
        let connect = &connect;
        let tunnel = &tunnel;
        let traffic = traffic.clone();
        let scheme = scheme.clone();
        async move { Ok::<_, Infallible>(forward(request, connect, tunnel, traffic, scheme).await) }
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(MAX_HEAD_BYTES)
        .serve_connection(
            TokioIo::new(MeteredIo::new(
                client,
                traffic.clone(),
                ConnectionSide::Client,
            )),
            service,
        )
        .with_upgrades();
    let _ = timeout(CONNECTION_TIMEOUT, async {
        if connection.await.is_ok() {
            let upgraded = tunnel.lock().ok().and_then(|mut slot| slot.take());
            if let Some(tunnel) = upgraded {
                tunnel.copy().await;
            }
        }
    })
    .await;
}

/// Use the listener's ordinary HTTP parser over an in-process connection.
pub(super) async fn origin_request(
    listener: &tokio::sync::mpsc::Sender<(tokio::io::DuplexStream, super::IngressSource)>,
    source: super::IngressSource,
    tls: Option<(&locallycloud_core::tls::OriginTls, &str)>,
    request: Request<Body>,
) -> Option<Response<Body>> {
    let permit = match listener.try_reserve() {
        Ok(permit) => permit,
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            return Some(empty(StatusCode::SERVICE_UNAVAILABLE));
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return None,
    };
    let (client, ingress) = tokio::io::duplex(MAX_HEAD_BYTES);
    permit.send((ingress, source));
    match tls {
        Some((connector, hostname)) => {
            transmit_origin(connector.connect(client, hostname).await?, request).await
        }
        None => transmit_origin(client, request).await,
    }
}

async fn transmit_origin(
    client: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    mut request: Request<Body>,
) -> Option<Response<Body>> {
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(MAX_HEAD_BYTES)
        .handshake(TokioIo::new(client))
        .await
        .ok()?;
    let driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    request
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    let response = sender.send_request(request).await.ok()?;
    Some(response.map(|body| {
        Body::new(ForwardBody {
            body: Body::new(Limited::new(body, MAX_BODY_BYTES)),
            _driver: driver,
        })
    }))
}

async fn forward<F, Fut>(
    mut request: Request<Incoming>,
    connect: &F,
    tunnel: &Mutex<Option<Tunnel>>,
    traffic: Option<Arc<Traffic>>,
    scheme: HeaderValue,
) -> Response<Body>
where
    F: Fn(String, String, Option<Arc<Traffic>>) -> Fut,
    Fut: Future<Output = Option<TcpStream>>,
{
    let Some(host) = request_host(&request) else {
        return empty(StatusCode::BAD_REQUEST);
    };
    let path = request.uri().path();
    if request.method() == Method::CONNECT
        || request.uri().scheme().is_some()
        || request.uri().authority().is_some()
        || !(path.starts_with('/') || request.method() == Method::OPTIONS && path == "*")
    {
        return empty(StatusCode::BAD_REQUEST);
    }
    if !validate_transfer_coding(request.headers_mut()) {
        return empty(StatusCode::NOT_IMPLEMENTED);
    }
    if request.body().size_hint().lower() > MAX_BODY_BYTES as u64 {
        return empty(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let websocket = request.method() == Method::GET && websocket_upgrade(request.headers());
    let upgrade = websocket.then(|| hyper::upgrade::on(&mut request));
    let Ok(Some(stream)) = timeout(
        CONNECT_TIMEOUT,
        connect(
            host,
            normalized_rule_path(request.uri().path()),
            traffic.clone(),
        ),
    )
    .await
    else {
        return empty(StatusCode::SERVICE_UNAVAILABLE);
    };
    let Ok((mut sender, connection)) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(MAX_HEAD_BYTES)
        .handshake(TokioIo::new(MeteredIo::new(
            stream,
            traffic,
            ConnectionSide::Target,
        )))
        .await
    else {
        return empty(StatusCode::BAD_GATEWAY);
    };
    let driver = Driver(tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    }));

    // Preserve the already validated Host when stripping Connection-nominated fields.
    let host_header = request.headers().get(header::HOST).cloned();
    strip_hop_headers(request.headers_mut());
    if let Some(host_header) = host_header {
        request.headers_mut().insert(header::HOST, host_header);
    }
    request.headers_mut().insert("x-forwarded-proto", scheme);
    if websocket {
        set_websocket_headers(request.headers_mut());
    } else {
        request
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    let Ok(mut response) = sender
        .send_request(request.map(|body| Limited::new(body, MAX_BODY_BYTES)))
        .await
    else {
        return empty(StatusCode::BAD_GATEWAY);
    };
    if !validate_transfer_coding(response.headers_mut()) {
        return empty(StatusCode::BAD_GATEWAY);
    }
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(client) = upgrade.filter(|_| websocket_upgrade(response.headers())) else {
            return empty(StatusCode::BAD_GATEWAY);
        };
        let server = hyper::upgrade::on(&mut response);
        let Ok(mut slot) = tunnel.lock() else {
            return empty(StatusCode::BAD_GATEWAY);
        };
        *slot = Some(Tunnel {
            client,
            server,
            _driver: driver,
        });
        strip_hop_headers(response.headers_mut());
        set_websocket_headers(response.headers_mut());
        return response.map(|_| Body::empty());
    }
    if response.body().size_hint().lower() > MAX_BODY_BYTES as u64 {
        return empty(StatusCode::BAD_GATEWAY);
    }
    strip_hop_headers(response.headers_mut());
    response.map(|body| {
        Body::new(ForwardBody {
            body: Body::new(Limited::new(body, MAX_BODY_BYTES)),
            _driver: driver,
        })
    })
}

fn request_host(request: &Request<Incoming>) -> Option<String> {
    let hosts = request.headers().get_all(header::HOST);
    let mut hosts = hosts.iter();
    let Some(host) = hosts.next() else {
        return (request.version() == Version::HTTP_10).then(String::new);
    };
    if hosts.next().is_some() {
        return None;
    }
    let authority: http::uri::Authority = host.to_str().ok()?.parse().ok()?;
    let hostname = authority.host();
    if authority.as_str().contains('@')
        || hostname.is_empty()
        || (authority.as_str() != hostname && authority.port_u16().is_none())
    {
        return None;
    }
    Some(hostname.to_ascii_lowercase())
}

// Apply RFC 3986 syntax normalization to the matcher input only.
// https://docs.aws.amazon.com/elasticloadbalancing/latest/application/rule-condition-types.html
// https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.2
fn normalized_rule_path(path: &str) -> String {
    let mut normalized = String::new();
    let mut previous = 0;
    for (offset, _) in path.match_indices('%') {
        let Some(digits) = path.get(offset + 1..offset + 3) else {
            continue;
        };
        let Ok(byte) = u8::from_str_radix(digits, 16) else {
            continue;
        };
        if !byte.is_ascii_alphanumeric() && !matches!(byte, b'-' | b'.' | b'_' | b'~') {
            continue;
        }
        normalized.push_str(&path[previous..offset]);
        normalized.push(char::from(byte));
        previous = offset + 3;
    }
    normalized.push_str(&path[previous..]);
    let Some(absolute) = normalized.strip_prefix('/') else {
        return normalized;
    };
    if !normalized.contains("/.") {
        return normalized;
    }

    let mut segments = absolute.split('/').peekable();
    let mut retained = Vec::new();
    while let Some(segment) = segments.next() {
        match segment {
            "." | ".." => {
                if segment == ".." {
                    retained.pop();
                }
                if segments.peek().is_none() {
                    retained.push("");
                }
            }
            segment => retained.push(segment),
        }
    }
    format!("/{}", retained.join("/"))
}

fn connection_tokens(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
}

fn websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && connection_tokens(headers).any(|token| token.eq_ignore_ascii_case("upgrade"))
}

fn set_websocket_headers(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

fn validate_transfer_coding(headers: &mut HeaderMap) -> bool {
    let codings = headers.get_all(header::TRANSFER_ENCODING);
    let mut codings = codings.iter();
    let Some(value) = codings.next() else {
        return true;
    };
    if codings.next().is_some()
        || !value
            .to_str()
            .is_ok_and(|value| value.trim().eq_ignore_ascii_case("chunked"))
    {
        return false;
    }
    // Hyper decoded the body using chunked framing. Do not forward a stale
    // Content-Length when rebuilding the outbound message's framing.
    headers.remove(header::CONTENT_LENGTH);
    true
}

// https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.1
fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = connection_tokens(headers)
        .filter_map(|token| HeaderName::from_bytes(token.as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

struct Driver(JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct ForwardBody {
    body: Body,
    _driver: Driver,
}

impl HttpBody for ForwardBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

struct Tunnel {
    client: OnUpgrade,
    server: OnUpgrade,
    _driver: Driver,
}

impl Tunnel {
    async fn copy(self) {
        let Self {
            client,
            server,
            _driver,
        } = self;
        if let Ok((client, server)) = tokio::try_join!(client, server) {
            let _ =
                tokio::io::copy_bidirectional(&mut TokioIo::new(client), &mut TokioIo::new(server))
                    .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tokio::net::TcpListener;

    #[test]
    fn only_chunked_transfer_coding_is_reframed() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("20"));
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("gzip, chunked"),
        );
        assert!(!validate_transfer_coding(&mut headers));
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("Chunked"),
        );
        assert!(validate_transfer_coding(&mut headers));
        strip_hop_headers(&mut headers);
        assert!(!headers.contains_key(header::CONTENT_LENGTH));
        assert!(!headers.contains_key(header::TRANSFER_ENCODING));
        assert_eq!(headers[header::CONTENT_ENCODING], "gzip");
    }

    #[test]
    fn path_matching_retains_encoded_delimiters_and_trailing_separators() {
        assert_eq!(
            normalized_rule_path("/a/%2E%2e/%2F%3f/~/%41"),
            "/%2F%3f/~/A"
        );
        assert_eq!(normalized_rule_path("/a/b/.."), "/a/");
        assert_eq!(normalized_rule_path("/a//./b"), "/a//b");
        assert_eq!(normalized_rule_path("/%252e/%00"), "/%252e/%00");
    }

    #[tokio::test]
    async fn routes_each_request_on_one_client_connection() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = first.local_addr().unwrap();
        let b = second.local_addr().unwrap();
        let incoming = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = incoming.local_addr().unwrap();
        let proxy = async {
            let (client, _) = incoming.accept().await.unwrap();
            serve(
                client,
                |host, path, _| async move {
                    let target = match (host.as_str(), path.as_str()) {
                        ("one.example", "/first") => a,
                        ("two.example", "/second") => b,
                        _ => return None,
                    };
                    TcpStream::connect(target).await.ok()
                },
                None,
                HeaderValue::from_static("http"),
            )
            .await;
        };
        let client = async {
            let stream = TcpStream::connect(address).await.unwrap();
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .unwrap();
            let requests = async move {
                for (host, uri, request_body, expected) in [
                    ("One.Example:8080", "/first?x=1", "left", "first"),
                    (
                        "two.example",
                        "/discard/%2e%2e/%73econd?x=2",
                        "right",
                        "second",
                    ),
                ] {
                    let request = Request::post(uri)
                        .header(header::HOST, host)
                        .body(Body::from(request_body))
                        .unwrap();
                    let response = sender.send_request(request).await.unwrap();
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(
                        response.into_body().collect().await.unwrap().to_bytes(),
                        expected
                    );
                }
            };
            let _ = tokio::join!(requests, connection);
        };
        timeout(Duration::from_secs(5), async {
            let _ = tokio::join!(
                proxy,
                client,
                echo_target(first, "/first?x=1", "left", "first"),
                echo_target(second, "/discard/%2e%2e/%73econd?x=2", "right", "second"),
            );
        })
        .await
        .unwrap();
    }

    // https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-listeners.html
    #[tokio::test]
    async fn forwards_websocket_upgrade_to_selected_target() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_address = target.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let proxy = async {
            let (client, _) = listener.accept().await.unwrap();
            serve(
                client,
                |host, path, _| async move {
                    assert_eq!(host, "ws.example");
                    assert_eq!(path, "/ws");
                    TcpStream::connect(target_address).await.ok()
                },
                None,
                HeaderValue::from_static("http"),
            )
            .await;
        };
        let backend = async {
            let (stream, _) = target.accept().await.unwrap();
            let upgrade = Mutex::new(None);
            let service = hyper::service::service_fn(|mut request: Request<Incoming>| {
                let upgrade = &upgrade;
                async move {
                    assert!(websocket_upgrade(request.headers()));
                    *upgrade.lock().unwrap() = Some(hyper::upgrade::on(&mut request));
                    let mut response = empty(StatusCode::SWITCHING_PROTOCOLS);
                    set_websocket_headers(response.headers_mut());
                    Ok::<_, Infallible>(response)
                }
            });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await
                .unwrap();
            let upgraded = upgrade.into_inner().unwrap().unwrap().await.unwrap();
            let mut upgraded = TokioIo::new(upgraded);
            let mut packet = [0; 4];
            upgraded.read_exact(&mut packet).await.unwrap();
            assert_eq!(&packet, b"ping");
            upgraded.write_all(b"pong").await.unwrap();
        };
        let client = async {
            let stream = TcpStream::connect(address).await.unwrap();
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .unwrap();
            let request = async move {
                let mut req = Request::get("/ws")
                    .header(header::HOST, "ws.example")
                    .body(Body::empty())
                    .unwrap();
                set_websocket_headers(req.headers_mut());
                let mut response = sender.send_request(req).await.unwrap();
                assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
                assert!(websocket_upgrade(response.headers()));
                let mut upgraded = TokioIo::new(hyper::upgrade::on(&mut response).await.unwrap());
                upgraded.write_all(b"ping").await.unwrap();
                let mut packet = [0; 4];
                upgraded.read_exact(&mut packet).await.unwrap();
                assert_eq!(&packet, b"pong");
            };
            let (_, result) = tokio::join!(request, connection.with_upgrades());
            result.unwrap();
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(proxy, backend, client);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn meters_http_wire_bytes_on_the_client_side_once() {
        use locallycloud_core::{
            audit::DispatchOutcome,
            metering::{BillableUnits, LambdaUsage},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Default)]
        struct Recorder(Mutex<Vec<AlbCounters>>);
        impl UsageObserver for Recorder {
            fn lambda(&self, _: LambdaUsage<'_>) {}
            fn record(
                &self,
                _: &DispatchOutcome,
                _: &str,
                _: Option<&str>,
                _: u64,
                _: Option<BillableUnits>,
            ) {
            }
            fn alb_traffic(&self, sample: AlbTraffic<'_>) {
                assert_eq!(sample.load_balancer_arn, "test-alb");
                self.0.lock().unwrap().push(sample.counters);
            }
        }

        let recorder = Arc::new(Recorder::default());
        let traffic = Arc::new(TrafficTarget {
            observer: recorder.clone(),
            account: "111111111111".into(),
            region: "us-east-1".into(),
            load_balancer_arn: "test-alb".into(),
        });
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let ingress = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = ingress.local_addr().unwrap();
        let request = b"POST /meter HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata";
        let proxy = async {
            let (socket, _) = ingress.accept().await.unwrap();
            serve(
                socket,
                |_, _, _| async { TcpStream::connect(target_addr).await.ok() },
                Some(traffic),
                HeaderValue::from_static("http"),
            )
            .await;
        };
        let client = async {
            let mut socket = TcpStream::connect(address).await.unwrap();
            socket.write_all(request).await.unwrap();
            let mut response = Vec::new();
            socket.read_to_end(&mut response).await.unwrap();
            assert!(response.ends_with(b"received"));
            response.len()
        };
        let (_, response_len, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                proxy,
                client,
                echo_target(target, "/meter", "data", "received")
            )
        })
        .await
        .unwrap();
        timeout(Duration::from_secs(1), async {
            while recorder.0.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let samples = recorder.0.lock().unwrap();
        assert_eq!(samples.iter().map(|s| s.requests).sum::<u64>(), 1);
        assert_eq!(
            samples.iter().map(|s| s.received_bytes).sum::<u64>(),
            request.len() as u64
        );
        assert_eq!(
            samples.iter().map(|s| s.sent_bytes).sum::<u64>(),
            response_len as u64
        );
        assert_eq!(samples.iter().map(|s| s.new_connections).sum::<u64>(), 2);
    }

    #[test]
    fn splits_connection_time_at_utc_hour_and_applies_rule_allowance_per_request() {
        struct Noop;
        impl UsageObserver for Noop {
            fn lambda(&self, _: locallycloud_core::metering::LambdaUsage<'_>) {}
            fn record(
                &self,
                _: &locallycloud_core::audit::DispatchOutcome,
                _: &str,
                _: Option<&str>,
                _: u64,
                _: Option<locallycloud_core::metering::BillableUnits>,
            ) {
            }
        }
        let meter = Traffic {
            target: Arc::new(TrafficTarget {
                observer: Arc::new(Noop),
                account: String::new(),
                region: String::new(),
                load_balancer_arn: String::new(),
            }),
            start: Instant::now(),
            epoch_ms: 0,
            hours: Mutex::default(),
        };
        meter.count_rules(9);
        meter.count_rules(10);
        meter.count_rules(12);
        meter.count_duration(HOUR_MS - 7, HOUR_MS + 11);
        let hours = meter.hours.lock().unwrap();
        assert_eq!(hours.len(), 2);
        assert_eq!(hours[&0].connection_ms, 7);
        assert_eq!(hours[&1].connection_ms, 11);
        assert_eq!(hours[&0].billed_rule_evaluations, 2);
    }

    async fn echo_target(
        listener: TcpListener,
        uri: &'static str,
        input: &'static str,
        body: &'static str,
    ) {
        let (stream, _) = listener.accept().await.unwrap();
        let service = hyper::service::service_fn(move |request: Request<Incoming>| async move {
            assert_eq!(request.uri(), uri);
            assert_eq!(
                request.into_body().collect().await.unwrap().to_bytes(),
                input
            );
            Ok::<_, Infallible>(Response::new(Body::from(body)))
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await
            .unwrap();
    }
}
