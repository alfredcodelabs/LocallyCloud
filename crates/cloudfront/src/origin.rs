//! Origin selection and request admission for the CloudFront viewer.
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use axum::response::Response;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Uri};
use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::alb::{AlbOriginProtocol, AlbOriginTarget};
use locallycloud_core::integration::amplify::{hosting_site_id, HostingOrigin};
use locallycloud_core::integration::identity::{CallerIdentity, IdentityPropagator};
use locallycloud_core::integration::InternalDispatcher;
use locallycloud_core::registry::{ServiceName, ServiceRegistry};

use super::vpc_origin::{EndpointConfig, Protocol};
use super::{only_children, optional_default, Node, OriginDnsResolver};

const CUSTOM_ORIGIN_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(super) enum Origin {
    S3 {
        bucket: String,
        region: String,
    },
    ApiGateway {
        host: HeaderValue,
        prefix: String,
    },
    Amplify {
        site_id: String,
        host: HeaderValue,
        prefix: String,
    },
    Alb {
        endpoint: AlbEndpoint,
        port: u16,
        prefix: String,
    },
    VpcAlb {
        id: String,
        owner: Option<String>,
        host: String,
        prefix: String,
    },
}

#[derive(Clone)]
pub(super) enum AlbEndpoint {
    Http(Ipv4Addr),
    Https(String),
}

impl Origin {
    pub(super) fn parse(origin: &Node) -> Result<Self, &'static str> {
        let host = origin.value("DomainName")?;
        let path = origin
            .child("OriginPath")
            .map(|path| path.text.as_str())
            .unwrap_or_default();
        match (
            origin.child("S3OriginConfig"),
            origin.child("CustomOriginConfig"),
            origin.child("VpcOriginConfig"),
        ) {
            (Some(s3), None, None) if path.is_empty() => {
                only_children(s3, &["OriginAccessIdentity"])?;
                optional_default(s3, "OriginAccessIdentity", "")?;
                let (bucket, suffix) = host.split_once(".s3.").ok_or("InvalidArgument")?;
                let region = suffix
                    .strip_suffix(".amazonaws.com")
                    .ok_or("InvalidArgument")?;
                if !valid_region(region)
                    || !(3..=63).contains(&bucket.len())
                    || !bucket.bytes().all(|b| label_byte(b) || b == b'.')
                {
                    return Err("InvalidArgument");
                }
                Ok(Self::S3 {
                    bucket: bucket.into(),
                    region: region.into(),
                })
            }
            (None, None, Some(config)) => {
                optional_default(origin, "OriginAccessControlId", "")?;
                only_children(
                    config,
                    &[
                        "VpcOriginId",
                        "OwnerAccountId",
                        "OriginReadTimeout",
                        "OriginKeepaliveTimeout",
                        "OriginHttpVersion",
                    ],
                )?;
                optional_default(config, "OriginReadTimeout", "30")?;
                optional_default(config, "OriginKeepaliveTimeout", "5")?;
                optional_default(config, "OriginHttpVersion", "http1.1")?;
                let id = config.value("VpcOriginId")?;
                if id.is_empty()
                    || id.len() > 64
                    || !id.bytes().all(|b| b.is_ascii_alphanumeric())
                    || host.len() > 253
                    || !host
                        .split('.')
                        .all(locallycloud_core::endpoint::valid_dns_label)
                {
                    return Err("InvalidArgument");
                }
                Ok(Self::VpcAlb {
                    id: id.into(),
                    owner: config
                        .child("OwnerAccountId")
                        .map(|owner| owner.text.clone()),
                    host: host.to_ascii_lowercase(),
                    prefix: origin_prefix(path)?,
                })
            }
            (None, Some(config), None) => {
                optional_default(origin, "OriginAccessControlId", "")?;
                only_children(
                    config,
                    &[
                        "HTTPPort",
                        "HTTPSPort",
                        "OriginProtocolPolicy",
                        "OriginSslProtocols",
                        "OriginReadTimeout",
                        "OriginKeepaliveTimeout",
                        "OriginHttpVersion",
                        "IpAddressType",
                    ],
                )?;
                optional_default(config, "OriginReadTimeout", "30")?;
                optional_default(config, "OriginKeepaliveTimeout", "5")?;
                optional_default(config, "OriginHttpVersion", "http1.1")?;
                optional_default(config, "IpAddressType", "ipv4")?;
                let http_port = parse_port(config.value("HTTPPort")?)?;
                let https_port = parse_port(config.value("HTTPSPort")?)?;
                let protocol_policy = config.value("OriginProtocolPolicy")?;
                if let Some(ssl) = config.child("OriginSslProtocols") {
                    only_children(ssl, &["Quantity", "Items"])?;
                    let items = ssl.child("Items").ok_or("InvalidArgument")?;
                    let [protocol] = items.children.as_slice() else {
                        return Err("InvalidArgument");
                    };
                    if ssl.quantity()? != 1
                        || protocol.name != "SslProtocol"
                        || protocol.text != "TLSv1.2"
                    {
                        return Err("InvalidArgument");
                    }
                }
                let prefix = origin_prefix(path)?;
                if let Some(site_id) = hosting_site_id(host) {
                    if protocol_policy != "https-only" {
                        return Err("InvalidArgument");
                    }
                    return Ok(Self::Amplify {
                        site_id: site_id.to_owned(),
                        host: HeaderValue::from_str(host).map_err(|_| "InvalidArgument")?,
                        prefix,
                    });
                }
                if let Ok(address) = host.parse::<Ipv4Addr>() {
                    if !address.is_loopback() || protocol_policy != "http-only" {
                        return Err("InvalidArgument");
                    }
                    return Ok(Self::Alb {
                        endpoint: AlbEndpoint::Http(address),
                        port: http_port,
                        prefix,
                    });
                }
                let Some((id, suffix)) = host.split_once(".execute-api.") else {
                    if protocol_policy != "https-only"
                        || host.len() > 253
                        || !host.contains('.')
                        || !host
                            .split('.')
                            .all(locallycloud_core::endpoint::valid_dns_label)
                    {
                        return Err("InvalidArgument");
                    }
                    return Ok(Self::Alb {
                        endpoint: AlbEndpoint::Https(host.to_ascii_lowercase()),
                        port: https_port,
                        prefix,
                    });
                };
                if http_port != 80
                    || https_port != 443
                    || protocol_policy != "https-only"
                    || !permitted_invoke_path(path)
                {
                    return Err("InvalidArgument");
                }
                let region = suffix
                    .strip_suffix(".amazonaws.com")
                    .ok_or("InvalidArgument")?;
                if id.is_empty()
                    || id.len() > 63
                    || !id.bytes().all(label_byte)
                    || !valid_region(region)
                {
                    return Err("InvalidArgument");
                }
                Ok(Self::ApiGateway {
                    host: HeaderValue::from_str(host).map_err(|_| "InvalidArgument")?,
                    prefix,
                })
            }
            _ => Err("InvalidArgument"),
        }
    }

    pub(super) fn default_path_is_available(&self) -> bool {
        !matches!(self, Self::S3 { .. })
    }

    pub(super) fn vpc_origin_id(&self) -> Option<&str> {
        if let Self::VpcAlb { id, .. } = self {
            Some(id)
        } else {
            None
        }
    }

    pub(super) fn vpc_origin_owner(&self) -> Option<&str> {
        if let Self::VpcAlb { owner, .. } = self {
            owner.as_deref()
        } else {
            None
        }
    }
}

fn origin_prefix(path: &str) -> Result<String, &'static str> {
    if !path.is_empty()
        && (!path.starts_with('/')
            || path.starts_with("//")
            || path.len() > 255
            || path.parse::<Uri>().ok().is_none_or(|uri| {
                uri.scheme().is_some()
                    || uri.authority().is_some()
                    || uri.query().is_some()
                    || uri.path() != path
            }))
    {
        return Err("InvalidArgument");
    }
    Ok(path.trim_end_matches('/').into())
}

pub(super) fn parse_port(value: &str) -> Result<u16, &'static str> {
    value
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or("InvalidArgument")
}

fn label_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
}

fn valid_region(region: &str) -> bool {
    !region.is_empty() && region.len() <= 32 && region.bytes().all(label_byte)
}

// Keep a viewer request bound to the configured API hostname. The emulator's
// alternate path-style invocations and WebSocket management paths are separate ingress.
pub(super) fn permitted_invoke_path(path: &str) -> bool {
    let mut segments = path.split('/').filter(|segment| !segment.is_empty());
    !matches!(
        segments.next(),
        Some("restapis" | "execute-api" | "@connections")
    ) && !segments.take(1).any(|segment| segment == "@connections")
        && !path.contains("..")
}

impl Origin {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn fetch(
        &self,
        registry: &ServiceRegistry,
        dispatcher: &InternalDispatcher,
        viewer: &ServiceRequest,
        account: &str,
        distribution: &str,
        private_origin: bool,
        uri: Uri,
        mut headers: HeaderMap,
        origin_dns: Option<&Arc<OriginDnsResolver>>,
        amplify: Option<&dyn HostingOrigin>,
        vpc_endpoint: Option<&EndpointConfig>,
    ) -> Result<Response, u16> {
        match self {
            Self::S3 { bucket, region } => {
                let host = HeaderValue::from_str(&format!("{bucket}.s3.{region}.amazonaws.com"))
                    .map_err(|_| 502u16)?;
                headers.insert("host", host);
                if private_origin {
                    if registry
                        .authorization_evaluator(&ServiceName::new("iam"))
                        .is_none()
                        || registry.native_handler(&ServiceName::new("s3")).is_none()
                    {
                        return Err(403);
                    }
                    IdentityPropagator::attach(
                        &mut headers,
                        &CallerIdentity::ServicePrincipal {
                            service: "cloudfront".into(),
                        },
                    );
                    let source = super::distribution_arn(account, distribution);
                    headers.insert(
                        "x-locallycloud-source-arn",
                        source.parse().map_err(|_| 502u16)?,
                    );
                    headers.insert(
                        "x-locallycloud-source-account",
                        account.parse().map_err(|_| 502u16)?,
                    );
                }
                Ok(dispatcher
                    .dispatch_scoped(
                        &viewer.method,
                        &uri,
                        &headers,
                        Bytes::new(),
                        &viewer.request_id,
                        account,
                        region,
                    )
                    .await)
            }
            Self::ApiGateway { host, prefix } => {
                if registry
                    .native_handler(&ServiceName::new("execute-api"))
                    .is_none()
                {
                    return Err(502);
                }
                let target: Uri = origin_uri(prefix, &uri).parse().map_err(|_| 400u16)?;
                if !permitted_invoke_path(target.path()) {
                    return Err(400);
                }
                headers.insert("host", host.clone());
                // The distribution forwards an ordinary public invocation with no caller identity.
                tokio::time::timeout(
                    CUSTOM_ORIGIN_TIMEOUT,
                    dispatcher.dispatch(
                        &viewer.method,
                        &target,
                        &headers,
                        Bytes::new(),
                        &viewer.request_id,
                    ),
                )
                .await
                .map_err(|_| 504)
            }
            Self::Amplify {
                site_id,
                host,
                prefix,
            } => {
                let amplify = amplify.ok_or(503u16)?;
                headers
                    .entry(http::header::HOST)
                    .or_insert_with(|| host.clone());
                let mut request = http::Request::builder()
                    .method(viewer.method.clone())
                    .uri(origin_uri(prefix, &uri))
                    .body(axum::body::Body::empty())
                    .map_err(|_| 400u16)?;
                *request.headers_mut() = headers;
                tokio::time::timeout(CUSTOM_ORIGIN_TIMEOUT, amplify.asset(site_id, request))
                    .await
                    .map_err(|_| 504u16)
            }
            Self::Alb {
                endpoint,
                port,
                prefix,
            } => tokio::time::timeout(CUSTOM_ORIGIN_TIMEOUT, async {
                let (address, host, protocol) = match endpoint {
                    AlbEndpoint::Http(address) => {
                        (*address, address.to_string(), AlbOriginProtocol::Http)
                    }
                    AlbEndpoint::Https(hostname) => {
                        let resolve = origin_dns.ok_or(502u16)?.clone();
                        let account = account.to_owned();
                        let name = hostname.clone();
                        let address = tokio::task::spawn_blocking(move || resolve(&account, &name))
                            .await
                            .ok()
                            .flatten()
                            .filter(Ipv4Addr::is_loopback)
                            .ok_or(502u16)?;
                        (
                            address,
                            hostname.clone(),
                            AlbOriginProtocol::Https { hostname },
                        )
                    }
                };
                dispatch_alb(
                    registry,
                    account,
                    AlbOriginTarget::Published(address),
                    *port,
                    protocol,
                    &host,
                    &viewer.method,
                    origin_uri(prefix, &uri),
                    headers,
                )
                .await
            })
            .await
            .map_err(|_| 504u16)?,
            Self::VpcAlb { host, prefix, .. } => {
                let endpoint = vpc_endpoint.ok_or(502u16)?;
                let protocol = match endpoint.protocol {
                    Protocol::Http => AlbOriginProtocol::Http,
                    Protocol::Https => AlbOriginProtocol::Https { hostname: host },
                };
                tokio::time::timeout(
                    CUSTOM_ORIGIN_TIMEOUT,
                    dispatch_alb(
                        registry,
                        account,
                        AlbOriginTarget::Vpc(endpoint.arn.clone()),
                        endpoint.port(),
                        protocol,
                        host,
                        &viewer.method,
                        origin_uri(prefix, &uri),
                        headers,
                    ),
                )
                .await
                .map_err(|_| 504u16)?
            }
        }
    }
}

fn origin_uri(prefix: &str, uri: &Uri) -> String {
    let target = uri.path_and_query().map_or("/", |target| target.as_str());
    format!("{prefix}{target}")
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_alb(
    registry: &ServiceRegistry,
    account: &str,
    target: AlbOriginTarget,
    port: u16,
    protocol: AlbOriginProtocol<'_>,
    host: &str,
    method: &http::Method,
    path: String,
    mut headers: HeaderMap,
) -> Result<Response, u16> {
    let alb = registry
        .alb_origin_api(&ServiceName::new("elasticloadbalancing"))
        .ok_or(502u16)?;
    if let http::header::Entry::Vacant(entry) = headers.entry(http::header::HOST) {
        entry.insert(host.parse().map_err(|_| 400u16)?);
    }
    let mut request = http::Request::builder()
        .method(method.clone())
        .uri(path)
        .body(axum::body::Body::empty())
        .map_err(|_| 400u16)?;
    *request.headers_mut() = headers;
    alb.request(account, target, port, protocol, request)
        .await
        .ok_or(502)
}
