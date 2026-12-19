//! HTTP transport shared by the isolated Gen 3 site and backend gateways.
use std::{future::Future, io, time::Duration};

use axum::{
    body::{to_bytes, Body, Bytes},
    response::Response,
};
use http::{header, HeaderMap, HeaderName, Method, Request, StatusCode, Uri, Version};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, oneshot},
    time::{timeout, timeout_at, Instant},
};

const INVOCATION_LIMIT: Duration = Duration::from_secs(30);
pub(super) const REQUEST_LIMIT: usize = 6 * 1024 * 1024;
const RESPONSE_LIMIT: usize = 20 * 1024 * 1024;
const STREAM_QUEUE: usize = 3;

fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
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

pub(super) fn scope_site_cookies(headers: &mut HeaderMap) {
    let cookies: Vec<_> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .cloned()
        .collect();
    headers.remove(header::SET_COOKIE);
    for cookie in cookies {
        let Ok(text) = cookie.to_str() else {
            continue;
        };
        let mut parts = text.split(';');
        let Some(value) = parts.next() else {
            continue;
        };
        let mut scoped = value.to_owned();
        for attribute in parts {
            let name = attribute
                .split_once('=')
                .map_or(attribute, |(name, _)| name);
            if !name.trim().eq_ignore_ascii_case("domain") {
                scoped.push(';');
                scoped.push_str(attribute);
            }
        }
        if let Ok(value) = scoped.parse() {
            headers.append(header::SET_COOKIE, value);
        }
    }
    headers.remove("clear-site-data");
}

pub(super) async fn request_to_guest(request: Request<Body>) -> Result<Request<Body>, StatusCode> {
    let (mut parts, body) = request.into_parts();
    if !matches!(
        parts.method,
        Method::GET
            | Method::HEAD
            | Method::POST
            | Method::PUT
            | Method::PATCH
            | Method::DELETE
            | Method::OPTIONS
    ) || parts.headers.contains_key(header::UPGRADE)
    {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let host = parts
        .headers
        .get(header::HOST)
        .cloned()
        .or_else(|| parts.uri.authority()?.as_str().parse().ok());
    parts.uri = Uri::from(
        parts
            .uri
            .path_and_query()
            .cloned()
            .ok_or(StatusCode::BAD_REQUEST)?,
    );
    parts.version = Version::HTTP_11;
    let body = timeout(INVOCATION_LIMIT, to_bytes(body, REQUEST_LIMIT))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    strip_hop_headers(&mut parts.headers);
    if let Some(host) = host {
        parts.headers.insert(header::HOST, host);
    }
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::EXPECT);
    parts.headers.remove("forwarded");
    parts.headers.remove("x-forwarded-host");
    parts.headers.remove("x-forwarded-for");
    parts.headers.remove("x-forwarded-port");
    parts.headers.insert(
        "x-forwarded-proto",
        header::HeaderValue::from_static("https"),
    );
    Ok(Request::from_parts(parts, Body::from(body)))
}

type Chunk = Result<Bytes, io::Error>;
pub(super) type Reply = oneshot::Sender<Result<Response, StatusCode>>;

pub(super) async fn serve<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    socket: impl Future<Output = Result<T, StatusCode>>,
    request: Request<Body>,
    mut reply: Reply,
) {
    let deadline = Instant::now() + INVOCATION_LIMIT;
    let result = tokio::select! {
        _ = reply.closed() => return,
        response = timeout_at(deadline, connect(socket, request)) => response,
    };
    let (response, connection) = match result {
        Ok(Ok(result)) => result,
        Ok(Err(status)) => {
            let _ = reply.send(Err(status));
            return;
        }
        Err(_) => {
            let _ = reply.send(Err(StatusCode::GATEWAY_TIMEOUT));
            return;
        }
    };
    let (mut parts, mut body) = response.into_parts();
    if parts.status == StatusCode::SWITCHING_PROTOCOLS {
        let _ = reply.send(Err(StatusCode::BAD_GATEWAY));
        return;
    }
    strip_hop_headers(&mut parts.headers);
    scope_site_cookies(&mut parts.headers);
    if parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
        .is_some_and(|size| size > RESPONSE_LIMIT)
    {
        let _ = reply.send(Err(StatusCode::BAD_GATEWAY));
        return;
    }
    let (tx, rx) = mpsc::channel::<Chunk>(STREAM_QUEUE);
    let Ok(terminal) = tx.try_reserve() else {
        let _ = reply.send(Err(StatusCode::BAD_GATEWAY));
        return;
    };
    let body_stream = futures_util::stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|chunk| (chunk, rx))
    });
    if reply
        .send(Ok(Response::from_parts(
            parts,
            Body::from_stream(body_stream),
        )))
        .is_err()
    {
        return;
    }
    let forwarded = async {
        let mut sent = 0usize;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(io::Error::other)?;
            if let Ok(data) = frame.into_data() {
                sent += data.len();
                if sent > RESPONSE_LIMIT {
                    return Err(io::Error::other(
                        "Amplify Gen 3 guest response exceeds the local limit",
                    ));
                }
                if tx.send(Ok(data)).await.is_err() {
                    return Ok(());
                }
            }
        }
        Ok(())
    };
    let error = tokio::select! {
        _ = tx.closed() => None,
        result = timeout_at(deadline, forwarded) => match result {
            Ok(result) => result.err(),
            Err(_) => Some(io::Error::new(io::ErrorKind::TimedOut, "Amplify Gen 3 guest response timed out")),
        },
    };
    drop(connection);
    if let Some(error) = error {
        terminal.send(Err(error));
    }
}

struct Connection(tokio::task::JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn connect<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    socket: impl Future<Output = Result<T, StatusCode>>,
    request: Request<Body>,
) -> Result<(http::Response<hyper::body::Incoming>, Connection), StatusCode> {
    let socket = socket.await?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let connection = Connection(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok((response, connection))
}
