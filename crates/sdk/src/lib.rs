//! In-process HTTP transport for AWS Rust SDK tests. See the crate README.

use std::{
    fmt,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use aws_smithy_runtime_api::client::{
    http::{
        HttpClient, HttpConnector, HttpConnectorFuture, HttpConnectorSettings, SharedHttpConnector,
    },
    orchestrator::{HttpRequest, HttpResponse},
    result::ConnectorError,
    runtime_components::RuntimeComponents,
};
use aws_smithy_types::body::SdkBody;
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HOST};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Limited};
use locallycloud_core::{
    config::LocallyCloudConfig, integration::InternalDispatcher, registry::ServiceRegistry,
};
use sync_wrapper::SyncWrapper;

/// The registry must already have its dispatcher installed by native registration
/// or explicit application wiring.
#[derive(Debug, thiserror::Error)]
#[error("register native services or install an InternalDispatcher before creating the SDK client")]
pub struct MissingDispatcher;

/// Cloneable transport sharing exactly the services, state and IAM policy of a registry.
#[derive(Clone)]
pub struct InProcessHttpClient {
    // Standalone dispatchers hold a weak registry reference.
    _registry: Arc<ServiceRegistry>,
    dispatcher: Arc<InternalDispatcher>,
    max_request_body_bytes: usize,
}

impl fmt::Debug for InProcessHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InProcessHttpClient")
            .field("max_request_body_bytes", &self.max_request_body_bytes)
            .finish_non_exhaustive()
    }
}

impl InProcessHttpClient {
    /// Use the same resolved configuration as the supplied registry's dispatcher.
    pub fn new(
        registry: Arc<ServiceRegistry>,
        config: &LocallyCloudConfig,
    ) -> Result<Self, MissingDispatcher> {
        let dispatcher = registry.internal_dispatcher().ok_or(MissingDispatcher)?;
        Ok(Self {
            _registry: registry,
            dispatcher,
            max_request_body_bytes: config.max_request_body_bytes,
        })
    }

    async fn dispatch(&self, request: HttpRequest) -> Result<HttpResponse, ConnectorError> {
        let request = request
            .try_into_http1x()
            .map_err(|e| ConnectorError::user(e.into()))?;
        let (mut parts, body) = request.into_parts();
        if !parts.headers.contains_key(HOST) {
            let authority = parts
                .uri
                .authority()
                .ok_or_else(|| ConnectorError::user("request has no host".into()))?;
            let host = authority
                .as_str()
                .parse()
                .map_err(|e| ConnectorError::user(Box::new(e)))?;
            parts.headers.insert(HOST, host);
        }
        let body = Limited::new(body, self.max_request_body_bytes)
            .collect()
            .await
            .map_err(ConnectorError::user)?
            .to_bytes();
        let response = self
            .dispatcher
            .dispatch(
                &parts.method,
                &parts.uri,
                &parts.headers,
                body,
                &locallycloud_core::observability::new_request_id(),
            )
            .await;
        let (mut parts, body) = response.into_parts();
        if !parts.headers.contains_key(CONTENT_LENGTH)
            && !parts.status.is_informational()
            && parts.status != http::StatusCode::NO_CONTENT
            && parts.status != http::StatusCode::NOT_MODIFIED
        {
            if let Some(length) = body.size_hint().exact() {
                let value = length
                    .to_string()
                    .parse()
                    .map_err(|e| ConnectorError::other(Box::new(e), None))?;
                parts.headers.insert(CONTENT_LENGTH, value);
            }
        }
        let body = SdkBody::from_body_1_x(ResponseBody(SyncWrapper::new(body)));
        HttpResponse::try_from(http::Response::from_parts(parts, body))
            .map_err(|e| ConnectorError::other(e.into(), None))
    }
}

impl HttpClient for InProcessHttpClient {
    fn http_connector(
        &self,
        settings: &HttpConnectorSettings,
        _: &RuntimeComponents,
    ) -> SharedHttpConnector {
        SharedHttpConnector::new(Connector {
            client: self.clone(),
            read_timeout: settings.read_timeout(),
        })
    }
}

#[derive(Clone, Debug)]
struct Connector {
    client: InProcessHttpClient,
    read_timeout: Option<Duration>,
}

impl HttpConnector for Connector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let connector = self.clone();
        HttpConnectorFuture::new(async move {
            let dispatch = connector.client.dispatch(request);
            match connector.read_timeout {
                Some(timeout) => tokio::time::timeout(timeout, dispatch)
                    .await
                    .map_err(|e| ConnectorError::timeout(Box::new(e)))?,
                None => dispatch.await,
            }
        })
    }
}

// Polling requires exclusive access; SyncWrapper adds Sync without locking or unsafe code.
struct ResponseBody(SyncWrapper<axum::body::Body>);

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Pin::new(self.0.get_mut()).poll_frame(cx)
    }
}

#[cfg(test)]
mod tests;
