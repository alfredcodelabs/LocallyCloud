//! HTTP surface of the Lambda Runtime API (`2018-06-01`), backed by the [`InvocationBroker`].
//!
//! A guest runtime reaches these routes at `http://$AWS_LAMBDA_RUNTIME_API/2018-06-01/...`.
//! Because a single host server multiplexes every execution environment, the environment key
//! is carried as a `/e/<key>` path prefix (embedded in the guest's `AWS_LAMBDA_RUNTIME_API`),
//! standing in for AWS's per-microVM endpoint. The routes implement the long-poll `next`,
//! `response`, `error`, and `init/error` contract (Requirements 22, 23, 24).

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use http::{HeaderMap, StatusCode};
use tower::ServiceExt;

use crate::runtime_api::{
    ExtensionError, FunctionErrorType, InitError, InvocationBroker, Outcome, SupervisedExit,
};

const MAX_RUNTIME_LOG_BYTES: usize = 1024 * 1024;
const MAX_RUNTIME_LOG_LINES: usize = 10_000;
const MAX_RUNTIME_INIT_ERROR_BYTES: usize = 256 * 1024;
const MAX_EXTENSION_BODY_BYTES: usize = 64 * 1024;
const MAX_ERROR_TYPE_BYTES: usize = 128;

/// Build the Runtime API router bound to `broker`.
pub fn router(broker: Arc<InvocationBroker>) -> Router {
    Router::new()
        .route("/e/{key}/2018-06-01/runtime/invocation/next", get(next))
        .route(
            "/e/{key}/2018-06-01/runtime/invocation/{rid}/response",
            post(response),
        )
        .route(
            "/e/{key}/2018-06-01/runtime/invocation/{rid}/logs",
            post(logs),
        )
        .route(
            "/e/{key}/2018-06-01/runtime/invocation/{rid}/error",
            post(error),
        )
        .route("/e/{key}/2018-06-01/runtime/init/error", post(init_error))
        .route("/e/{key}/2018-06-01/runtime/init/logs", post(init_logs))
        .route(
            "/e/{key}/locallycloud/supervisor/exit",
            post(supervisor_exit),
        )
        .route(
            "/e/{key}/2020-01-01/extension/register",
            post(extension_register),
        )
        .route(
            "/e/{key}/2020-01-01/extension/event/next",
            get(extension_next),
        )
        .route(
            "/e/{key}/2020-01-01/extension/init/error",
            post(extension_error),
        )
        .route(
            "/e/{key}/2020-01-01/extension/exit/error",
            post(extension_error),
        )
        .with_state(broker)
}

/// AWS clients require an authority-only endpoint. A private listener scopes the
/// standard paths to one environment without changing the official runtime client.
pub fn environment_router(broker: Arc<InvocationBroker>, key: String) -> Router {
    let native = router(broker);
    Router::new().fallback(move |mut request: axum::extract::Request| {
        let native = native.clone();
        let key = key.clone();
        async move {
            let suffix = request
                .uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/");
            let Ok(uri) = format!("/e/{key}{suffix}").parse() else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            *request.uri_mut() = uri;
            match native.oneshot(request).await {
                Ok(response) => response,
                Err(never) => match never {},
            }
        }
    })
}

/// `GET .../invocation/next` — long-poll the next invocation for the environment.
async fn next(State(broker): State<Arc<InvocationBroker>>, Path(key): Path<String>) -> Response {
    match broker.next(&key).await {
        Some(inv) => Response::builder()
            .status(StatusCode::OK)
            .header("Lambda-Runtime-Aws-Request-Id", inv.request_id.clone())
            .header(
                "Lambda-Runtime-Invoked-Function-Arn",
                inv.invoked_function_arn.clone(),
            )
            .header("Lambda-Runtime-Deadline-Ms", inv.deadline_ms.to_string())
            .header("Lambda-Runtime-Trace-Id", inv.trace_id.clone())
            .header("content-type", "application/json")
            .body(Body::from(inv.payload))
            .expect("runtime next response is valid"),
        // The environment was stopped: signal the runtime loop to exit.
        None => Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .expect("204 is valid"),
    }
}

/// `POST .../invocation/{rid}/response` — deliver a successful result.
async fn response(
    State(broker): State<Arc<InvocationBroker>>,
    Path((_key, rid)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    broker.complete(&rid, Outcome::Success(body.to_vec()));
    accepted()
}

/// `POST .../invocation/{rid}/logs` — record managed-runtime output before completion.
async fn logs(
    State(broker): State<Arc<InvocationBroker>>,
    Path((_key, rid)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let lines = match parse_log_lines(&body) {
        Ok(lines) => lines,
        Err(status) => return status.into_response(),
    };
    if broker.record_logs(&rid, lines) {
        accepted()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

/// `POST .../init/logs` — record managed-runtime output produced during Init (locallycloud
/// extension of the Runtime API, like `.../logs`).
async fn init_logs(
    State(broker): State<Arc<InvocationBroker>>,
    Path(key): Path<String>,
    body: Bytes,
) -> Response {
    let lines = match parse_log_lines(&body) {
        Ok(lines) => lines,
        Err(status) => return status.into_response(),
    };
    if broker.record_init_logs(&key, lines) {
        accepted()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

fn parse_log_lines(body: &[u8]) -> Result<Vec<String>, StatusCode> {
    if body.len() > MAX_RUNTIME_LOG_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let lines = serde_json::from_slice::<Vec<String>>(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if lines.len() > MAX_RUNTIME_LOG_LINES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(lines)
}

/// `POST .../invocation/{rid}/error` — deliver a handler-reported function error.
async fn error(
    State(broker): State<Arc<InvocationBroker>>,
    Path((_key, rid)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let error_type = classify(&headers);
    broker.complete(
        &rid,
        Outcome::Error {
            error_type,
            payload: body.to_vec(),
        },
    );
    accepted()
}

/// `POST .../init/error` — the runtime failed to initialize. The bounded error body and its
/// normalized error type are kept for the invocation result and logs, then the environment
/// is torn down so its pending invocation fails `Unhandled`.
async fn init_error(
    State(broker): State<Arc<InvocationBroker>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let payload = if body.len() > MAX_RUNTIME_INIT_ERROR_BYTES {
        Vec::new()
    } else {
        body.to_vec()
    };
    broker.record_init_error(
        &key,
        InitError {
            error_type: normalize_error_type(headers.get("Lambda-Runtime-Function-Error-Type")),
            payload,
        },
    );
    accepted()
}

/// `POST /e/{key}/locallycloud/supervisor/exit` — private route of the guest extension
/// supervisor: `Locallycloud-Exited` names the process class (`runtime` or `extension`) that
/// exited unexpectedly. It only classifies the failure and stops the environment.
async fn supervisor_exit(
    State(broker): State<Arc<InvocationBroker>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(exit) = headers
        .get("Locallycloud-Exited")
        .and_then(|value| value.to_str().ok())
        .and_then(SupervisedExit::parse)
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if broker.record_supervisor_exit(&key, exit) {
        accepted()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

/// Lambda keeps `<Category.Reason>` values (Category `Runtime` or `Function`, Reason starting
/// with an uppercase letter) and normalizes anything else to `Runtime.Unknown` or
/// `Function.Unknown`.
fn normalize_error_type(header: Option<&http::HeaderValue>) -> String {
    let value = header.and_then(|v| v.to_str().ok()).unwrap_or_default();
    let well_formed = |category: &str| {
        value
            .strip_prefix(category)
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(|reason| {
                reason.len() <= MAX_ERROR_TYPE_BYTES
                    && reason.starts_with(|c: char| c.is_ascii_uppercase())
                    && reason.chars().all(|c| c.is_ascii_alphanumeric())
            })
    };
    if well_formed("Runtime") || well_formed("Function") {
        value.to_owned()
    } else if value.starts_with("Function") {
        "Function.Unknown".to_owned()
    } else {
        "Runtime.Unknown".to_owned()
    }
}

/// Private header of the platform RICs: the runtime itself failed (its log delivery broke)
/// and the environment must be reset rather than reused.
const RUNTIME_FAULT_HEADER: &str = "Locallycloud-Runtime-Fault";

/// A reported error leaves the runtime running, whatever `Lambda-Runtime-Function-Error-Type`
/// says (the AWS clients send none; Lambda accepts any value), unless a platform RIC flags a
/// runtime fault.
fn classify(headers: &HeaderMap) -> FunctionErrorType {
    if headers.contains_key(RUNTIME_FAULT_HEADER) {
        FunctionErrorType::Unhandled
    } else {
        FunctionErrorType::Reported
    }
}

fn accepted() -> Response {
    Response::builder()
        .status(StatusCode::ACCEPTED)
        .header("content-type", "application/json")
        .body(Body::from(r#"{"status":"OK"}"#))
        .expect("202 is valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_api::FunctionErrorType;

    /// Bind the router on an ephemeral port and return its base URL.
    async fn serve(broker: Arc<InvocationBroker>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router(broker)).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn guest_polls_next_and_posts_response_over_http() {
        let broker = Arc::new(InvocationBroker::new());
        let base = serve(broker.clone()).await;
        let key = "envA";

        // Host submits an invocation.
        let (rid, rx) = broker.submit(key, b"{\"n\":1}".to_vec(), "arn:aws:lambda:...:fn", 5000);

        // A real guest runtime client: GET next, then POST response.
        let client = reqwest::Client::new();
        let next = client
            .get(format!("{base}/e/{key}/2018-06-01/runtime/invocation/next"))
            .send()
            .await
            .unwrap();
        assert_eq!(next.status(), 200);
        assert_eq!(
            next.headers()
                .get("Lambda-Runtime-Aws-Request-Id")
                .unwrap()
                .to_str()
                .unwrap(),
            rid
        );
        let deadline_ms: i64 = next.headers()["Lambda-Runtime-Deadline-Ms"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let now_ms = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
        assert!(i128::from(deadline_ms) > now_ms);
        assert_eq!(
            next.headers()["Lambda-Runtime-Invoked-Function-Arn"],
            "arn:aws:lambda:...:fn"
        );
        let trace = next.headers()["Lambda-Runtime-Trace-Id"].to_str().unwrap();
        assert!(trace.starts_with("Root=1-"), "{trace}");
        assert!(trace.ends_with(";Sampled=0"), "{trace}");
        let event = next.text().await.unwrap();
        assert_eq!(event, "{\"n\":1}");

        let posted = client
            .post(format!(
                "{base}/e/{key}/2018-06-01/runtime/invocation/{rid}/response"
            ))
            .body("{\"ok\":true}")
            .send()
            .await
            .unwrap();
        assert_eq!(posted.status(), 202);

        // The host's submit resolves with the byte-exact response.
        assert_eq!(
            rx.await.unwrap(),
            Outcome::Success(b"{\"ok\":true}".to_vec())
        );
    }

    #[tokio::test]
    async fn next_returns_the_submitted_trace_header() {
        let broker = Arc::new(InvocationBroker::new());
        let base = serve(broker.clone()).await;
        let trace = "Root=1-5759e988-bd862e3fe1be46a994272793;Parent=53995c3f42cd8ad8;Sampled=0";
        let (_rid, _rx) =
            broker.submit_traced("envT", b"{}".to_vec(), "arn", 5000, trace.to_owned());
        let next = reqwest::Client::new()
            .get(format!("{base}/e/envT/2018-06-01/runtime/invocation/next"))
            .send()
            .await
            .unwrap();
        assert_eq!(next.status(), 200);
        assert_eq!(next.headers()["Lambda-Runtime-Trace-Id"], trace);
    }

    #[tokio::test]
    async fn guest_posts_error() {
        let broker = Arc::new(InvocationBroker::new());
        let base = serve(broker.clone()).await;
        let client = reqwest::Client::new();
        // The public error-type header never decides the classification; only the
        // platform RICs' private runtime-fault header resets the environment.
        for (header, expected) in [
            (None, FunctionErrorType::Reported),
            (
                Some(("Lambda-Runtime-Function-Error-Type", "Unhandled")),
                FunctionErrorType::Reported,
            ),
            (
                Some(("Lambda-Runtime-Function-Error-Type", "Handled")),
                FunctionErrorType::Reported,
            ),
            (
                Some((RUNTIME_FAULT_HEADER, "1")),
                FunctionErrorType::Unhandled,
            ),
        ] {
            let (rid, rx) = broker.submit("envB", b"e".to_vec(), "arn", 5000);
            client
                .get(format!("{base}/e/envB/2018-06-01/runtime/invocation/next"))
                .send()
                .await
                .unwrap();
            let mut request = client
                .post(format!(
                    "{base}/e/envB/2018-06-01/runtime/invocation/{rid}/error"
                ))
                .body(r#"{"errorMessage":"boom"}"#);
            if let Some((name, value)) = header {
                request = request.header(name, value);
            }
            request.send().await.unwrap();
            match rx.await.unwrap() {
                Outcome::Error {
                    error_type,
                    payload,
                } => {
                    assert_eq!(error_type, expected, "{header:?}");
                    assert_eq!(error_type.as_str(), "Unhandled");
                    assert_eq!(payload, br#"{"errorMessage":"boom"}"#);
                }
                other => panic!("expected error, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn next_returns_204_after_stop() {
        let broker = Arc::new(InvocationBroker::new());
        let base = serve(broker.clone()).await;
        broker.stop("envC");
        let client = reqwest::Client::new();
        let resp = client
            .get(format!("{base}/e/envC/2018-06-01/runtime/invocation/next"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 204);
    }

    #[tokio::test]
    async fn init_error_keeps_bounded_body_and_normalized_type() {
        let broker = Arc::new(InvocationBroker::new());
        broker
            .discover_expected_extensions("envI", vec![], "fn", "$LATEST", "h")
            .unwrap();
        let base = serve(broker.clone()).await;
        let client = reqwest::Client::new();
        let logs = client
            .post(format!("{base}/e/envI/2018-06-01/runtime/init/logs"))
            .body(r#"["import output\n"]"#)
            .send()
            .await
            .unwrap();
        assert_eq!(logs.status(), 202);
        let body =
            r#"{"errorType":"Runtime.ImportModuleError","errorMessage":"m","stackTrace":[]}"#;
        for (header, body) in [("Runtime.ImportModuleError", body), ("Unhandled", "{}")] {
            let posted = client
                .post(format!("{base}/e/envI/2018-06-01/runtime/init/error"))
                .header("Lambda-Runtime-Function-Error-Type", header)
                .body(body)
                .send()
                .await
                .unwrap();
            assert_eq!(posted.status(), 202);
        }
        // The first report wins; a later supervisor report must not replace it.
        let error = broker.take_init_error("envI").unwrap();
        assert_eq!(error.error_type, "Runtime.ImportModuleError");
        assert_eq!(error.payload, body.as_bytes());
        assert_eq!(
            broker.take_init_logs("envI").unwrap().concat(),
            "import output\n"
        );
        assert!(broker.init_failed("envI"));
        assert!(broker.next("envI").await.is_none());

        // Unregistered environments cannot accumulate Init state.
        let unknown = client
            .post(format!("{base}/e/nope/2018-06-01/runtime/init/logs"))
            .body(r#"["x"]"#)
            .send()
            .await
            .unwrap();
        assert_eq!(unknown.status(), 404);
        let oversized = client
            .post(format!("{base}/e/nope/2018-06-01/runtime/init/error"))
            .body(vec![b'x'; 300 * 1024])
            .send()
            .await
            .unwrap();
        assert_eq!(oversized.status(), 202);
        assert!(broker.take_init_error("nope").is_none());
        let supervisor = client
            .post(format!("{base}/e/nope/locallycloud/supervisor/exit"))
            .header("Locallycloud-Exited", "runtime")
            .send()
            .await
            .unwrap();
        assert_eq!(supervisor.status(), 404);
        assert!(!broker.has_queue("nope"));
    }

    /// A runtime `/init/error` wins over an extension error, which wins over the
    /// supervisor's classification, regardless of arrival order.
    #[tokio::test]
    async fn init_error_precedence_runtime_then_extension_then_supervisor() {
        let broker = Arc::new(InvocationBroker::new());
        let base = serve(broker.clone()).await;
        let client = reqwest::Client::new();
        let supervisor = |key: &str, exited: &str| {
            client
                .post(format!("{base}/e/{key}/locallycloud/supervisor/exit"))
                .header("Locallycloud-Exited", exited.to_owned())
                .send()
        };
        let register = |key: &str| {
            broker
                .discover_expected_extensions(key, vec!["ext".into()], "fn", "$LATEST", "h")
                .unwrap();
            broker
                .register_extension(key, "ext", vec!["INVOKE".into()])
                .unwrap()
                .0
        };

        // Supervisor only: the exited process class decides the type.
        for (key, exited, expected) in [
            ("sup-runtime", "runtime", "Runtime.ExitError"),
            ("sup-extension", "extension", "Extension.Crash"),
        ] {
            register(key);
            assert_eq!(supervisor(key, exited).await.unwrap().status(), 202);
            assert!(broker.init_failed(key));
            assert!(
                broker
                    .wait_supervisor_exit(key, tokio::time::Instant::now())
                    .await
            );
            let error = broker.take_init_error(key).unwrap();
            assert_eq!(error.error_type, expected);
            let payload: serde_json::Value = serde_json::from_slice(&error.payload).unwrap();
            assert_eq!(payload["errorType"], expected);
        }
        register("bad-class");
        assert_eq!(
            supervisor("bad-class", "other").await.unwrap().status(),
            400
        );
        assert!(!broker.init_failed("bad-class"));

        // The extension's typed error wins over the supervisor noticing it exit.
        let id = register("ext-error");
        let reported = client
            .post(format!(
                "{base}/e/ext-error/2020-01-01/extension/init/error"
            ))
            .header("Lambda-Extension-Identifier", &id)
            .header(
                "Lambda-Extension-Function-Error-Type",
                "Extension.ConfigInvalid",
            )
            .json(&serde_json::json!({"errorMessage":"bad config"}))
            .send()
            .await
            .unwrap();
        assert_eq!(reported.status(), 202);
        assert_eq!(
            supervisor("ext-error", "extension").await.unwrap().status(),
            202
        );
        let error = broker.take_init_error("ext-error").unwrap();
        assert_eq!(error.error_type, "Extension.ConfigInvalid");
        let payload: serde_json::Value = serde_json::from_slice(&error.payload).unwrap();
        assert_eq!(payload["errorMessage"], "bad config");

        // A runtime `/init/error` wins over both, even when it arrives last.
        let id = register("runtime-error");
        broker
            .report_extension_error(
                "runtime-error",
                &id,
                InitError {
                    error_type: "Extension.ConfigInvalid".into(),
                    payload: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(
            supervisor("runtime-error", "runtime")
                .await
                .unwrap()
                .status(),
            202
        );
        let posted = client
            .post(format!(
                "{base}/e/runtime-error/2018-06-01/runtime/init/error"
            ))
            .header(
                "Lambda-Runtime-Function-Error-Type",
                "Runtime.ImportModuleError",
            )
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(posted.status(), 202);
        assert_eq!(
            broker.take_init_error("runtime-error").unwrap().error_type,
            "Runtime.ImportModuleError"
        );
        assert!(broker.take_init_error("runtime-error").is_none());
    }

    #[test]
    fn init_error_type_is_normalized() {
        let normalized =
            |value: &str| normalize_error_type(Some(&http::HeaderValue::from_str(value).unwrap()));
        assert_eq!(
            normalized("Runtime.HandlerNotFound"),
            "Runtime.HandlerNotFound"
        );
        assert_eq!(normalized("Function.Custom1"), "Function.Custom1");
        assert_eq!(normalized("Function.bad"), "Function.Unknown");
        assert_eq!(normalized("Runtime.Bad Type"), "Runtime.Unknown");
        assert_eq!(normalized("TypeError"), "Runtime.Unknown");
        assert_eq!(normalize_error_type(None), "Runtime.Unknown");
    }
}

fn extension_status(error: ExtensionError) -> Response {
    match error {
        ExtensionError::BadRequest => StatusCode::BAD_REQUEST.into_response(),
        ExtensionError::Forbidden => StatusCode::FORBIDDEN.into_response(),
        ExtensionError::Failed => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn required_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, StatusCode> {
    headers
        .get(name)
        .ok_or(StatusCode::BAD_REQUEST)?
        .to_str()
        .map_err(|_| StatusCode::BAD_REQUEST)
}

async fn extension_register(
    State(broker): State<Arc<InvocationBroker>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(name) = required_header(&headers, "Lambda-Extension-Name") else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if body.len() > MAX_EXTENSION_BODY_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let value: serde_json::Value = if body.is_empty() {
        serde_json::json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        }
    };
    let Some(object) = value.as_object() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let events = match object.get("events") {
        None => Vec::new(),
        Some(serde_json::Value::Array(values)) => {
            let Some(events) = values
                .iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
            else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            events
        }
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    match broker.register_extension(&key, name, events) {
        Ok((id, response)) => Response::builder()
            .status(StatusCode::OK)
            .header("Lambda-Extension-Identifier", id)
            .header("content-type", "application/json")
            .body(Body::from(response.to_string()))
            .expect("extension register response is valid"),
        Err(error) => extension_status(error),
    }
}

async fn extension_next(
    State(broker): State<Arc<InvocationBroker>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(id) = required_header(&headers, "Lambda-Extension-Identifier") else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match broker.next_extension(&key, id).await {
        Ok(event) => Response::builder()
            .status(StatusCode::OK)
            .header("Lambda-Extension-Event-Identifier", event.id)
            .header("content-type", "application/json")
            .body(Body::from(event.payload.to_string()))
            .expect("extension event response is valid"),
        Err(error) => extension_status(error),
    }
}

async fn extension_error(
    State(broker): State<Arc<InvocationBroker>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(id) = required_header(&headers, "Lambda-Extension-Identifier") else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(error_type) = required_header(&headers, "Lambda-Extension-Function-Error-Type") else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if body.len() > MAX_EXTENSION_BODY_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let request = if body.is_empty() {
        serde_json::Value::Null
    } else {
        match serde_json::from_slice::<serde_json::Value>(&body) {
            Ok(value) => value,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        }
    };
    // Lambda accepts any string; keep it log-safe because it is written to `INIT_REPORT`.
    let error_type = if !error_type.is_empty()
        && error_type.len() <= MAX_ERROR_TYPE_BYTES
        && error_type.bytes().all(|b| b.is_ascii_graphic())
    {
        error_type.to_owned()
    } else {
        "Extension.Unknown".to_owned()
    };
    let message = request["errorMessage"]
        .as_str()
        .unwrap_or("Extension failed")
        .to_owned();
    let payload = serde_json::json!({"errorType": error_type, "errorMessage": message})
        .to_string()
        .into_bytes();
    let error = InitError {
        error_type,
        payload,
    };
    match broker.report_extension_error(&key, id, error) {
        Ok(()) => accepted(),
        Err(error) => extension_status(error),
    }
}

#[cfg(test)]
mod extension_tests {
    use super::*;
    use tokio::time::{Duration, Instant};

    async fn serve(broker: Arc<InvocationBroker>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router(broker)).await.unwrap() });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn two_extensions_init_invoke_rearm_and_shutdown() {
        let broker = Arc::new(InvocationBroker::new());
        broker
            .discover_expected_extensions(
                "a",
                vec!["one".into(), "two".into()],
                "fn",
                "7",
                "handler",
            )
            .unwrap();
        let base = serve(broker.clone()).await;
        let client = reqwest::Client::new();
        let mut ids = Vec::new();
        for name in ["one", "two"] {
            let response = client
                .post(format!("{base}/e/a/2020-01-01/extension/register"))
                .header("Lambda-Extension-Name", name)
                .json(&serde_json::json!({"events":["INVOKE","SHUTDOWN"]}))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            ids.push(
                response.headers()["Lambda-Extension-Identifier"]
                    .to_str()
                    .unwrap()
                    .to_owned(),
            );
        }
        // An identifier from another environment cannot poll this environment.
        let other = client
            .get(format!("{base}/e/b/2020-01-01/extension/event/next"))
            .header("Lambda-Extension-Identifier", &ids[0])
            .send()
            .await
            .unwrap();
        assert_eq!(other.status(), 403);
        let mut polls = Vec::new();
        for id in &ids {
            let client = client.clone();
            let url = format!("{base}/e/a/2020-01-01/extension/event/next");
            let id = id.clone();
            polls.push(tokio::spawn(async move {
                client
                    .get(url)
                    .header("Lambda-Extension-Identifier", id)
                    .send()
                    .await
                    .unwrap()
            }));
        }
        let runtime_client = client.clone();
        let runtime_url = format!("{base}/e/a/2018-06-01/runtime/invocation/next");
        let runtime_poll =
            tokio::spawn(async move { runtime_client.get(runtime_url).send().await.unwrap() });
        broker
            .wait_init_ready("a", Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        let (rid, _rx) = broker.submit("a", b"{}".to_vec(), "arn:fn", 5000);
        for poll in polls {
            let response = poll.await.unwrap();
            assert_eq!(response.status(), 200);
            assert!(response
                .headers()
                .contains_key("Lambda-Extension-Event-Identifier"));
            let event: serde_json::Value = response.json().await.unwrap();
            assert_eq!(event["eventType"], "INVOKE");
            assert_eq!(event["requestId"], rid);
            assert!(event["tracing"]["value"]
                .as_str()
                .unwrap()
                .starts_with("Root=1-"));
        }
        assert_eq!(runtime_poll.await.unwrap().status(), 200);
        assert!(broker
            .wait_extensions_rearmed("a", &rid, Instant::now() + Duration::from_millis(20))
            .await
            .is_err());
        let mut next_polls = Vec::new();
        for id in &ids {
            let client = client.clone();
            let url = format!("{base}/e/a/2020-01-01/extension/event/next");
            let id = id.clone();
            next_polls.push(tokio::spawn(async move {
                client
                    .get(url)
                    .header("Lambda-Extension-Identifier", id)
                    .send()
                    .await
                    .unwrap()
            }));
        }
        let runtime_client = client.clone();
        let runtime_url = format!("{base}/e/a/2018-06-01/runtime/invocation/next");
        let runtime_rearm =
            tokio::spawn(async move { runtime_client.get(runtime_url).send().await.unwrap() });
        broker
            .wait_extensions_rearmed("a", &rid, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        broker.begin_shutdown("a", "SPINDOWN", 12345);
        for poll in next_polls {
            let response = poll.await.unwrap();
            assert_eq!(response.status(), 200);
            let event: serde_json::Value = response.json().await.unwrap();
            assert_eq!(event["eventType"], "SHUTDOWN");
            assert_eq!(event["shutdownReason"], "SPINDOWN");
        }
        runtime_rearm.abort();
        let _ = runtime_rearm.await;
        broker.extension_exited("a", "one");
        broker.extension_exited("a", "two");
        broker
            .wait_shutdown_done("a", Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn canceled_broker_polls_revoke_init_and_warm_readiness() {
        let broker = Arc::new(InvocationBroker::new());
        broker
            .discover_expected_extensions("cancel", vec!["one".into()], "fn", "3", "h")
            .unwrap();
        let base = serve(broker.clone()).await;
        let client = reqwest::Client::new();
        let register = client
            .post(format!("{base}/e/cancel/2020-01-01/extension/register"))
            .header("Lambda-Extension-Name", "one")
            .json(&serde_json::json!({"events":["INVOKE","SHUTDOWN"]}))
            .send()
            .await
            .unwrap();
        let id = register.headers()["Lambda-Extension-Identifier"]
            .to_str()
            .unwrap()
            .to_owned();
        let body: serde_json::Value = register.json().await.unwrap();
        assert_eq!(body["functionVersion"], "3");
        let ext = broker.clone();
        let ext_id = id.clone();
        let first_poll = tokio::spawn(async move { ext.next_extension("cancel", &ext_id).await });
        let runtime = broker.clone();
        let runtime_poll = tokio::spawn(async move { runtime.next("cancel").await });
        broker
            .wait_init_ready("cancel", Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        let concurrent = client
            .get(format!("{base}/e/cancel/2020-01-01/extension/event/next"))
            .header("Lambda-Extension-Identifier", &id)
            .send()
            .await
            .unwrap();
        assert_eq!(concurrent.status(), 400);
        first_poll.abort();
        let _ = first_poll.await;
        assert!(broker
            .wait_init_ready("cancel", Instant::now() + Duration::from_millis(20))
            .await
            .is_err());
        let ext = broker.clone();
        let ext_id = id.clone();
        let second_poll = tokio::spawn(async move { ext.next_extension("cancel", &ext_id).await });
        broker
            .wait_init_ready("cancel", Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        runtime_poll.abort();
        let _ = runtime_poll.await;
        assert!(broker
            .wait_init_ready("cancel", Instant::now() + Duration::from_millis(20))
            .await
            .is_err());
        let runtime = broker.clone();
        let runtime_poll = tokio::spawn(async move { runtime.next("cancel").await });
        broker
            .wait_init_ready("cancel", Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        let (rid, _rx) = broker.submit("cancel", b"{}".to_vec(), "arn:fn", 5000);
        assert_eq!(
            second_poll.await.unwrap().unwrap().payload["eventType"],
            "INVOKE"
        );
        assert_eq!(runtime_poll.await.unwrap().unwrap().request_id, rid);
        let ext = broker.clone();
        let ext_id = id.clone();
        let rearm = tokio::spawn(async move { ext.next_extension("cancel", &ext_id).await });
        let runtime = broker.clone();
        let runtime_rearm = tokio::spawn(async move { runtime.next("cancel").await });
        broker
            .wait_extensions_rearmed("cancel", &rid, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        assert!(broker.environment_healthy("cancel"));
        rearm.abort();
        let _ = rearm.await;
        runtime_rearm.abort();
        let _ = runtime_rearm.await;
        assert!(broker
            .wait_extensions_rearmed("cancel", &rid, Instant::now() + Duration::from_millis(20))
            .await
            .is_err());
        assert!(!broker.environment_healthy("cancel"));
    }

    #[tokio::test]
    async fn registration_validation_error_and_empty_environment() {
        let broker = Arc::new(InvocationBroker::new());
        broker
            .discover_expected_extensions("empty", vec![], "fn", "$LATEST", "h")
            .unwrap();
        assert!(!broker.has_extensions("empty"));
        let runtime = broker.clone();
        tokio::spawn(async move { runtime.next("empty").await });
        broker
            .wait_init_ready("empty", Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        assert!(broker
            .discover_expected_extensions("bad", vec!["../bad".into()], "f", "$LATEST", "h")
            .is_err());
        let names = (0..11).map(|i| format!("ext{i}")).collect();
        assert!(broker
            .discover_expected_extensions("many", names, "f", "$LATEST", "h")
            .is_err());
        broker
            .discover_expected_extensions("err", vec!["one".into()], "f", "$LATEST", "h")
            .unwrap();
        let base = serve(broker.clone()).await;
        let client = reqwest::Client::new();
        let url = format!("{base}/e/err/2020-01-01/extension/register");
        assert_eq!(
            client
                .post(&url)
                .json(&serde_json::json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            400
        );
        assert_eq!(
            client
                .post(&url)
                .header("Lambda-Extension-Name", "one")
                .json(&serde_json::json!({"events":["BAD"]}))
                .send()
                .await
                .unwrap()
                .status(),
            400
        );
        let register = client
            .post(&url)
            .header("Lambda-Extension-Name", "one")
            .json(&serde_json::json!({"events":["INVOKE"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(register.status(), 200);
        let id = register.headers()["Lambda-Extension-Identifier"]
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            client
                .post(&url)
                .header("Lambda-Extension-Name", "one")
                .json(&serde_json::json!({"events":["INVOKE"]}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        let error = client
            .post(format!("{base}/e/err/2020-01-01/extension/init/error"))
            .header("Lambda-Extension-Identifier", id)
            .header(
                "Lambda-Extension-Function-Error-Type",
                "Extension.ConfigInvalid",
            )
            .json(&serde_json::json!({"errorMessage":"bad"}))
            .send()
            .await
            .unwrap();
        assert_eq!(error.status(), 202);
        assert!(broker
            .wait_init_ready("err", Instant::now() + Duration::from_millis(10))
            .await
            .is_err());
    }
}

#[cfg(test)]
mod scoped_endpoint_tests {
    use super::*;

    #[tokio::test]
    async fn authority_endpoint_delivers_official_init_error_to_its_environment() {
        let broker = Arc::new(InvocationBroker::new());
        broker
            .discover_expected_extensions("private", vec![], "probe", "$LATEST", "index.handler")
            .unwrap();
        let (_, result) = broker.submit(
            "private",
            b"{}".to_vec(),
            "arn:aws:lambda:us-east-1:000000000000:function:probe",
            1000,
        );
        let response = environment_router(broker.clone(), "private".into()).oneshot(
            http::Request::builder()
                .method("POST")
                .uri("/2018-06-01/runtime/init/error")
                .header("Lambda-Runtime-Function-Error-Type", "Runtime.ImportModuleError")
                .body(Body::from(r#"{"errorType":"Runtime.ImportModuleError","errorMessage":"missing module"}"#))
                .unwrap(),
        ).await.unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(
            broker.take_init_error("private").unwrap().error_type,
            "Runtime.ImportModuleError"
        );
        assert!(matches!(
            result.await.unwrap(),
            Outcome::Error {
                error_type: FunctionErrorType::Unhandled,
                ..
            }
        ));
    }
}
