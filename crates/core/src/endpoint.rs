//! Inter-service endpoint resolution.
//!
//! Resolves the externally-reachable endpoint that running workloads (and cross-service
//! integrations such as Step Functions -> Lambda -> S3) use to call back into locallycloud,
//! across host / container / CI environments. See Requirement 23 and the
//! `locallycloud-integration` spec.

use std::net::SocketAddr;

pub(crate) fn valid_dns_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Resolves the endpoint advertised to compute guests and used for cross-service calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointResolver {
    external_base_url: String,
}

impl EndpointResolver {
    /// Build from the configured external endpoint (e.g. `AWS_ENDPOINT_URL`) when present,
    /// otherwise derive a reachable URL from the listen address. A wildcard bind
    /// (`0.0.0.0` / `[::]`) is rewritten to loopback because the wildcard is not a usable
    /// target address (Req 23.2, 23.6).
    pub fn resolve(external_endpoint: Option<&str>, listen_addr: SocketAddr) -> Self {
        let external_base_url = match external_endpoint {
            Some(url) if !url.is_empty() => url.trim_end_matches('/').to_string(),
            _ => derive_from_listen_addr(listen_addr),
        };
        EndpointResolver { external_base_url }
    }

    /// The endpoint a compute guest's AWS SDK should target to reach locallycloud.
    pub fn guest_endpoint(&self) -> &str {
        &self.external_base_url
    }
}

fn derive_from_listen_addr(addr: SocketAddr) -> String {
    let ip = addr.ip();
    let host = if ip.is_unspecified() {
        if ip.is_ipv6() {
            "[::1]".to_string()
        } else {
            "127.0.0.1".to_string()
        }
    } else if ip.is_ipv6() {
        format!("[{ip}]")
    } else {
        ip.to_string()
    };
    format!("http://{host}:{}", addr.port())
}

/// Whether a normalized DNS name belongs to the local API invocation namespace.
pub fn is_local_api_hostname(name: &str) -> bool {
    name.strip_suffix(".execute-api.localhost")
        .is_some_and(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || local_api_region(name).is_some()
}

/// Region of an AWS-shaped invocation hostname in the reserved localhost namespace.
pub fn local_api_region(name: &str) -> Option<&str> {
    let (api, suffix) = name.split_once(".execute-api.")?;
    let region = suffix.strip_suffix(".amazonaws.localhost")?;
    (!api.is_empty()
        && api.len() <= 63
        && api.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && valid_api_region(region))
    .then_some(region)
}

pub(crate) fn valid_api_region(region: &str) -> bool {
    region.len() <= 32
        && region.rsplit_once('-').is_some_and(|(area, number)| {
            (1..=2).contains(&number.len())
                && !number.starts_with('0')
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && (2..=4).contains(&area.split('-').count())
                && area.split('-').all(|label| {
                    (1..=12).contains(&label.len())
                        && label.bytes().all(|byte| byte.is_ascii_lowercase())
                })
        })
}

/// Advertised invocation origin. Local aliases retain AWS paths without a Host override.
#[derive(Clone, Debug)]
pub struct ApiGatewayEndpoint {
    secure: bool,
    suffix: String,
    port: Option<u16>,
}

impl Default for ApiGatewayEndpoint {
    fn default() -> Self {
        let config = crate::config::LocallyCloudConfig::resolve(&|_| None)
            .expect("core configuration defaults are valid");
        let endpoint = crate::endpoint::EndpointResolver::resolve(None, config.listen_addr);
        Self::parse(endpoint.guest_endpoint()).expect("default invocation endpoint is valid")
    }
}

impl ApiGatewayEndpoint {
    pub fn parse(endpoint: &str) -> Result<Self, String> {
        let uri: http::Uri = endpoint
            .parse()
            .map_err(|_| "invalid API Gateway invocation endpoint")?;
        let host = uri
            .host()
            .ok_or("API Gateway invocation endpoint requires a host")?;
        let authority = uri
            .authority()
            .ok_or("API Gateway invocation endpoint requires a host")?
            .as_str();
        if authority.contains('@') {
            return Err("API Gateway invocation endpoint must not contain credentials".into());
        }
        if !authority.ends_with(']') {
            if let Some((_, port)) = authority.rsplit_once(':') {
                if port.parse::<u16>().ok().filter(|port| *port != 0).is_none() {
                    return Err(
                        "API Gateway invocation endpoint requires a valid nonzero port".into(),
                    );
                }
            }
        }
        let secure = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err("API Gateway invocation endpoint requires HTTP or HTTPS".into()),
        };
        let local = host == "localhost"
            || host.ends_with(".localhost")
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok();
        Ok(Self {
            secure,
            suffix: if local {
                "localhost".into()
            } else {
                host.into()
            },
            port: uri.port_u16(),
        })
    }

    pub fn url(&self, api_id: &str, region: &str, websocket: bool) -> String {
        let scheme = match (self.secure, websocket) {
            (true, false) => "https",
            (false, false) => "http",
            (true, true) => "wss",
            (false, true) => "ws",
        };
        let port = self.port.map(|port| format!(":{port}")).unwrap_or_default();
        let suffix = if self.suffix == "localhost" {
            format!("{region}.amazonaws.localhost")
        } else {
            format!("{region}.{}", self.suffix)
        };
        format!("{scheme}://{api_id}.execute-api.{suffix}{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_endpoint_is_used_verbatim_without_trailing_slash() {
        let r = EndpointResolver::resolve(
            Some("http://host.docker.internal:4566/"),
            "0.0.0.0:4566".parse().unwrap(),
        );
        assert_eq!(r.guest_endpoint(), "http://host.docker.internal:4566");
    }

    #[test]
    fn wildcard_bind_is_rewritten_to_loopback() {
        let r = EndpointResolver::resolve(None, "0.0.0.0:4566".parse().unwrap());
        assert_eq!(r.guest_endpoint(), "http://127.0.0.1:4566");
    }

    #[test]
    fn explicit_bind_address_is_used() {
        let r = EndpointResolver::resolve(None, "192.168.1.10:4566".parse().unwrap());
        assert_eq!(r.guest_endpoint(), "http://192.168.1.10:4566");
    }

    #[test]
    fn empty_external_falls_back_to_listen_addr() {
        let r = EndpointResolver::resolve(Some(""), "127.0.0.1:4566".parse().unwrap());
        assert_eq!(r.guest_endpoint(), "http://127.0.0.1:4566");
    }
}
