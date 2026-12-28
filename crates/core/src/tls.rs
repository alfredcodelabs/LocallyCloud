//! HTTP and SNI TLS on the same unprivileged listener. Certificate material stays in memory.
mod guest_callback;
pub use guest_callback::GuestCallbackTls;

use axum::{
    extract::connect_info::Connected,
    serve::{IncomingStream, Listener},
};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
};
use tokio_rustls::{
    rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        ServerConfig,
    },
    LazyConfigAcceptor,
};
use zeroize::Zeroizing;

// RFC 8446 sections 5.1 and 6: plaintext TLS record carrying a fatal
// unrecognized_name alert, before any ServerHello or traffic keys exist.
const UNRECOGNIZED_NAME_ALERT: &[u8] = &[21, 3, 3, 0, 2, 2, 112];

#[derive(Clone)]
pub struct TlsIdentity {
    pub certificate_der: Vec<u8>,
    pub intermediates_der: Vec<Vec<u8>>,
    pub private_key_der: Zeroizing<Vec<u8>>,
}

#[async_trait::async_trait]
pub trait TlsIdentityResolver: Send + Sync {
    async fn resolve(&self, server_name: &str) -> Option<TlsIdentity>;
    /// Identity for ClientHellos without SNI (IP-literal hosts). Guest listeners serve their
    /// IP certificate and the control plane its default identity; domain resolvers require SNI.
    async fn resolve_without_sni(&self) -> Option<TlsIdentity> {
        None
    }
}

pub fn tls_config(identity: &TlsIdentity) -> io::Result<ServerConfig> {
    let provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(
            std::iter::once(identity.certificate_der.clone())
                .chain(identity.intermediates_der.iter().cloned())
                .map(CertificateDer::from)
                .collect(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.private_key_der.to_vec())),
        )
        .map_err(io::Error::other)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// Terminate TLS for an owned listener whose backend only handles HTTP/1.1.
pub async fn accept_http1<I: AsyncRead + AsyncWrite + Unpin>(
    stream: I,
    identity: TlsIdentity,
) -> io::Result<tokio_rustls::server::TlsStream<I>> {
    let mut config = tls_config(&identity)?;
    drop(identity);
    config
        .alpn_protocols
        .retain(|protocol| protocol == b"http/1.1");
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
        .accept(stream)
        .await
}

/// TLS client for existing, owned origin streams. The system trust store is loaded
/// once on first use and never populated with the certificate presented by an origin.
#[derive(Default)]
pub struct OriginTls {
    connector: tokio::sync::OnceCell<Option<tokio_rustls::TlsConnector>>,
}

impl OriginTls {
    pub async fn connect<I: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: I,
        hostname: &str,
    ) -> Option<tokio_rustls::client::TlsStream<I>> {
        use tokio_rustls::rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
        let name = ServerName::try_from(hostname.to_owned()).ok()?;
        let connector = self
            .connector
            .get_or_init(|| async {
                tokio::task::spawn_blocking(|| {
                    let mut roots = RootCertStore::empty();
                    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
                    if roots.is_empty() {
                        return None;
                    }
                    let provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
                    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
                        .with_safe_default_protocol_versions()
                        .ok()?
                        .with_root_certificates(roots)
                        .with_no_client_auth();
                    config.alpn_protocols.push(b"http/1.1".to_vec());
                    config.resumption = tokio_rustls::rustls::client::Resumption::disabled();
                    Some(tokio_rustls::TlsConnector::from(Arc::new(config)))
                })
                .await
                .ok()
                .flatten()
            })
            .await
            .as_ref()?;
        connector.connect(name, stream).await.ok()
    }
}

/// HTTP/2 signs the authority as `host`; expose it consistently before routing and IAM.
pub fn normalize_http2_authority<B>(
    request: &mut http::Request<B>,
) -> Result<(), http::StatusCode> {
    if request.version() != http::Version::HTTP_2 {
        return Ok(());
    }
    let authority = request
        .uri()
        .authority()
        .ok_or(http::StatusCode::BAD_REQUEST)?
        .as_str()
        .to_owned();
    let values = request.headers().get_all(http::header::HOST);
    if values.iter().count() > 1
        || values.iter().any(|host| {
            host.to_str()
                .map_or(true, |host| !host.eq_ignore_ascii_case(&authority))
        })
    {
        return Err(http::StatusCode::BAD_REQUEST);
    }
    if !request.headers().contains_key(http::header::HOST) {
        request.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_str(&authority).map_err(|_| http::StatusCode::BAD_REQUEST)?,
        );
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ConnectionInfo {
    pub peer: SocketAddr,
    pub server_name: Option<String>,
    pub secure_transport: bool,
}

/// Names covered by the endpoint certificate, including local API invocation aliases.
pub fn endpoint_hostname_matches(name: &str, endpoint: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let endpoint = endpoint.to_ascii_lowercase();
    name == endpoint
        || (endpoint == "aws.localhost" && name == "localhost")
        || (endpoint == "aws.localhost"
            && name.strip_suffix(".localhost").is_some_and(|account| {
                account.len() == 12 && account.bytes().all(|c| c.is_ascii_digit())
            }))
        || (endpoint == "aws.localhost" && crate::endpoint::is_local_api_hostname(&name))
        || name == format!("sync-{endpoint}")
        || name
            .strip_suffix(&format!(".{endpoint}"))
            .is_some_and(|label| {
                let single_label = !label.is_empty()
                    && !label.contains('.')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-');
                single_label
                    || label
                        .split_once(".execute-api.")
                        .is_some_and(|(api, region)| {
                            [api, region].iter().all(|part| {
                                !part.is_empty()
                                    && part.len() <= 63
                                    && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            })
                        })
            })
}

pub struct DomainListener {
    tcp: TcpListener,
    resolver: Option<Arc<dyn TlsIdentityResolver>>,
    allow_plain_http: bool,
    pending: JoinSet<()>,
    ready_tx: mpsc::Sender<(DomainIo, ConnectionInfo)>,
    ready_rx: mpsc::Receiver<(DomainIo, ConnectionInfo)>,
}

impl DomainListener {
    pub fn new(tcp: TcpListener, resolver: Option<Arc<dyn TlsIdentityResolver>>) -> Self {
        let (ready_tx, ready_rx) = mpsc::channel(64);
        Self {
            tcp,
            resolver,
            allow_plain_http: true,
            pending: JoinSet::new(),
            ready_tx,
            ready_rx,
        }
    }

    pub fn with_plain_http(mut self, allow: bool) -> Self {
        self.allow_plain_http = allow;
        self
    }
}

impl Connected<IncomingStream<'_, DomainListener>> for ConnectionInfo {
    fn connect_info(stream: IncomingStream<'_, DomainListener>) -> Self {
        stream.remote_addr().clone()
    }
}

impl Listener for DomainListener {
    type Io = DomainIo;
    type Addr = ConnectionInfo;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                Some(connection) = self.ready_rx.recv() => return connection,
                Some(_) = self.pending.join_next(), if !self.pending.is_empty() => {},
                accepted = self.tcp.accept() => {
                    match accepted {
                        Ok((tcp, peer)) if self.pending.len() < 64 => {
                            let resolver = self.resolver.clone();
                            let tx = self.ready_tx.clone();
                            let allow_plain_http = self.allow_plain_http;
                            self.pending.spawn(async move {
                                // Bound both stalled HTTP peers and TLS handshakes without blocking acceptance.
                                if let Ok(Ok(connection)) = tokio::time::timeout(
                                    Duration::from_secs(5), negotiate(tcp, peer, resolver, allow_plain_http),
                                ).await {
                                    let _ = tx.send(connection).await;
                                }
                            });
                        }
                        Ok(_) => {},
                        Err(error) => {
                            tracing::warn!(%error, "HTTP/TLS listener accept failed");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr().map(|peer| ConnectionInfo {
            peer,
            server_name: None,
            secure_transport: false,
        })
    }
}

async fn negotiate(
    tcp: TcpStream,
    peer: SocketAddr,
    resolver: Option<Arc<dyn TlsIdentityResolver>>,
    allow_plain_http: bool,
) -> io::Result<(DomainIo, ConnectionInfo)> {
    let mut first = [0];
    if tcp.peek(&mut first).await? == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    if first[0] != 22 {
        if !allow_plain_http {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        return Ok((
            DomainIo::Http(tcp),
            ConnectionInfo {
                peer,
                server_name: None,
                secure_transport: false,
            },
        ));
    }
    let resolver = resolver.ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;
    let mut start =
        LazyConfigAcceptor::new(tokio_rustls::rustls::server::Acceptor::default(), tcp).await?;
    let server_name = start
        .client_hello()
        .server_name()
        .map(str::to_ascii_lowercase);
    let identity = match &server_name {
        Some(name) => resolver.resolve(name).await,
        None => resolver.resolve_without_sni().await,
    };
    let Some(identity) = identity else {
        if server_name.is_some() {
            start.io.write_all(UNRECOGNIZED_NAME_ALERT).await?;
            start.io.flush().await?;
        }
        return Err(io::ErrorKind::PermissionDenied.into());
    };
    let config = tls_config(&identity)?;
    let stream = start.into_stream(Arc::new(config)).await?;
    Ok((
        DomainIo::Https(Box::new(stream)),
        ConnectionInfo {
            peer,
            server_name,
            secure_transport: true,
        },
    ))
}

pub enum DomainIo {
    Http(TcpStream),
    Https(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for DomainIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(io) => Pin::new(io).poll_read(cx, buf),
            Self::Https(io) => Pin::new(io.as_mut()).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for DomainIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Http(io) => Pin::new(io).poll_write(cx, buf),
            Self::Https(io) => Pin::new(io.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(io) => Pin::new(io).poll_flush(cx),
            Self::Https(io) => Pin::new(io.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(io) => Pin::new(io).poll_shutdown(cx),
            Self::Https(io) => Pin::new(io.as_mut()).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unresolved_sni_receives_unrecognized_name_alert() {
        struct LocalIdentity(TlsIdentity);

        #[async_trait::async_trait]
        impl TlsIdentityResolver for LocalIdentity {
            async fn resolve(&self, name: &str) -> Option<TlsIdentity> {
                (name == "localhost").then(|| TlsIdentity {
                    certificate_der: self.0.certificate_der.clone(),
                    intermediates_der: self.0.intermediates_der.clone(),
                    private_key_der: self.0.private_key_der.clone(),
                })
            }
        }

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let resolver = Arc::new(LocalIdentity(TlsIdentity {
            certificate_der: certificate.cert.der().to_vec(),
            intermediates_der: Vec::new(),
            private_key_der: Zeroizing::new(certificate.signing_key.serialize_der()),
        }));
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(certificate.cert.der().clone()).unwrap();
        let provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
        let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                DomainListener::new(tcp, Some(resolver)),
                axum::Router::new(),
            )
            .await
            .unwrap();
        });

        for name in [
            "unrelated.invalid",
            "api123.execute-api.us-east-1.amazonaws.com",
        ] {
            let stream = TcpStream::connect(address).await.unwrap();
            let name = name.try_into().unwrap();
            let error =
                tokio::time::timeout(Duration::from_secs(2), connector.connect(name, stream))
                    .await
                    .unwrap()
                    .unwrap_err();
            assert!(
                matches!(
                    error
                        .get_ref()
                        .and_then(|error| error.downcast_ref::<tokio_rustls::rustls::Error>()),
                    Some(tokio_rustls::rustls::Error::AlertReceived(
                        tokio_rustls::rustls::AlertDescription::UnrecognisedName
                    ))
                ),
                "{error:?}"
            );
        }
        let stream = TcpStream::connect(address).await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            connector.connect("localhost".try_into().unwrap(), stream),
        )
        .await
        .unwrap()
        .unwrap();
        server.abort();
    }

    #[test]
    fn endpoint_hostname_accepts_only_single_label_local_api_aliases() {
        assert!(endpoint_hostname_matches("localhost", "aws.localhost"));
        assert!(endpoint_hostname_matches(
            "000000000000.localhost",
            "aws.localhost"
        ));
        assert!(!endpoint_hostname_matches(
            "account.localhost",
            "aws.localhost"
        ));
        assert!(!endpoint_hostname_matches(
            "000000000000.localhost.evil",
            "aws.localhost"
        ));
        assert!(!endpoint_hostname_matches(
            "localhost",
            "custom.example.test"
        ));
        assert!(endpoint_hostname_matches(
            "api123.execute-api.localhost",
            "aws.localhost"
        ));
        for host in [
            "execute-api.localhost",
            "localhost.evil",
            "api123.execute-api.us-east-1.amazonaws.localhost.evil",
            "a.b.execute-api.us-east-1.amazonaws.localhost",
            "api123.execute-api.bad.amazonaws.localhost",
            "a.b.execute-api.localhost",
            "api123.execute-api.localhost.evil",
            "api123.execute-api.amazonaws.com",
        ] {
            assert!(!endpoint_hostname_matches(host, "aws.localhost"), "{host}");
        }
        assert!(!endpoint_hostname_matches(
            "api123.execute-api.localhost",
            "custom.example.test"
        ));
        assert!(endpoint_hostname_matches(
            "api123.execute-api.us-east-1.amazonaws.localhost",
            "aws.localhost"
        ));
        assert!(endpoint_hostname_matches(
            "api123.execute-api.eu-central-1.amazonaws.localhost",
            "aws.localhost"
        ));
        assert!(endpoint_hostname_matches(
            "api123.execute-api.us-west-2.custom.example.test",
            "custom.example.test"
        ));
        assert!(!endpoint_hostname_matches(
            "api123.execute-api.us-west-2.custom.example.test.evil",
            "custom.example.test"
        ));
    }

    #[tokio::test]
    async fn disabled_plain_http_closes_before_client_timeout() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                DomainListener::new(tcp, None).with_plain_http(false),
                axum::Router::new().route("/", axum::routing::get(|| async { "ok" })),
            )
            .await
            .unwrap();
        });
        let result = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
            .get(format!("http://{address}/"))
            .send()
            .await;
        server.abort();
        let error = result.unwrap_err();
        assert!(!error.is_timeout(), "{error}");
    }

    #[test]
    fn http2_authority_is_normalized_and_conflicting_host_is_rejected() {
        let mut request = http::Request::builder()
            .version(http::Version::HTTP_2)
            .uri("https://aws.localhost:4566/")
            .body(())
            .unwrap();
        normalize_http2_authority(&mut request).unwrap();
        assert_eq!(request.headers()[http::header::HOST], "aws.localhost:4566");
        request.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_static("other.localhost"),
        );
        assert_eq!(
            normalize_http2_authority(&mut request),
            Err(http::StatusCode::BAD_REQUEST)
        );
    }

    #[tokio::test]
    async fn domain_listener_accepts_cleartext_http2_sdk_connections() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let app = axum::Router::new().route("/", axum::routing::post(|| async { "h2" }));
        let server = tokio::spawn(async move {
            axum::serve(DomainListener::new(tcp, None), app)
                .await
                .unwrap();
        });
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake::<_, _, http_body_util::Empty<bytes::Bytes>>(
                hyper_util::rt::TokioExecutor::new(),
                hyper_util::rt::TokioIo::new(stream),
            )
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            connection.await.unwrap();
        });
        let response = sender
            .send_request(
                http::Request::builder()
                    .method("POST")
                    .uri(format!("http://{addr}/"))
                    .body(http_body_util::Empty::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.version(), http::Version::HTTP_2);
        use http_body_util::BodyExt;
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "h2"
        );
        driver.abort();
        server.abort();
    }

    #[tokio::test]
    async fn stalled_peers_and_unknown_tls_do_not_block_plain_http() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let app =
            axum::Router::new().route(
                "/",
                axum::routing::get(
                    |axum::extract::ConnectInfo(info): axum::extract::ConnectInfo<
                        ConnectionInfo,
                    >| async move {
                        assert!(info.peer.ip().is_loopback());
                        assert!(info.server_name.is_none());
                        "ok"
                    },
                ),
            );
        let server = tokio::spawn(async move {
            axum::serve(
                DomainListener::new(tcp, None),
                app.into_make_service_with_connect_info::<ConnectionInfo>(),
            )
            .await
            .unwrap();
        });
        let idle = TcpStream::connect(addr).await.unwrap();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let tls_error = client
            .get(format!("https://{addr}/"))
            .send()
            .await
            .unwrap_err();
        assert!(!tls_error.is_timeout());
        assert_eq!(
            client
                .get(format!("http://{addr}/"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "ok"
        );
        drop(idle);
        server.abort();
    }
}
