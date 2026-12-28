//! Origin selection and request admission for the CloudFront viewer.
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use axum::response::Response;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Uri};
use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::alb::AlbOriginProtocol;
use locallycloud_core::integration::identity::{CallerIdentity, IdentityPropagator};
use locallycloud_core::integration::InternalDispatcher;
use locallycloud_core::registry::{ServiceName, ServiceRegistry};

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
    Alb {
        endpoint: AlbEndpoint,
        port: u16,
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
        ) {
            (Some(s3), None) if path.is_empty() => {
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
            (None, Some(config)) => {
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
                let prefix = path.trim_end_matches('/').to_owned();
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
}

fn parse_port(value: &str) -> Result<u16, &'static str> {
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
        origin_dns: Option<&Arc<OriginDnsResolver>>,
    ) -> Result<Response, u16> {
        let mut headers = HeaderMap::new();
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
                let path = format!("{prefix}{}", uri.path());
                if !permitted_invoke_path(&path) {
                    return Err(400);
                }
                let target = path.parse().map_err(|_| 400u16)?;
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
            Self::Alb {
                endpoint,
                port,
                prefix,
            } => {
                let alb = registry
                    .alb_origin_api(&ServiceName::new("elasticloadbalancing"))
                    .ok_or(502u16)?;
                tokio::time::timeout(CUSTOM_ORIGIN_TIMEOUT, async {
                    let (address, host, protocol) = match endpoint {
                        AlbEndpoint::Http(address) => {
                            (*address, address.to_string(), AlbOriginProtocol::Http)
                        }
                        AlbEndpoint::Https(hostname) => {
                            let resolve = origin_dns.ok_or(502u16)?.clone();
                            let account = account.to_owned();
                            let name = hostname.clone();
                            let address =
                                tokio::task::spawn_blocking(move || resolve(&account, &name))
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
                    let request = http::Request::builder()
                        .method(viewer.method.clone())
                        .uri(format!("{prefix}{}", uri.path()))
                        .header("host", host)
                        .body(axum::body::Body::empty())
                        .map_err(|_| 400u16)?;
                    alb.request(account, address, *port, protocol, request)
                        .await
                        .ok_or(502)
                })
                .await
                .map_err(|_| 504u16)?
            }
        }
    }
}
