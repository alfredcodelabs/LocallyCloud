//! Opt-in local DNS listener settings, resolved before service registration.
use std::ffi::OsString;
use std::net::SocketAddr;

use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Route53Config {
    #[serde(deserialize_with = "bind_override")]
    pub dns_bind: Option<SocketAddr>,
    pub dns_tcp_timeout_secs: u64,
    pub dns_max_tcp_connections: usize,
}
impl Default for Route53Config {
    fn default() -> Self {
        Self {
            dns_bind: None,
            dns_tcp_timeout_secs: 2,
            dns_max_tcp_connections: 32,
        }
    }
}
fn bind_override<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<SocketAddr>, D::Error> {
    SocketAddr::deserialize(deserializer).map(Some)
}
impl Route53Config {
    pub fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        if let Some(value) = get("LOCALLYCLOUD_ROUTE53_DNS_BIND") {
            self.dns_bind = Some(
                value
                    .to_str()
                    .and_then(|value| value.parse().ok())
                    .ok_or("LOCALLYCLOUD_ROUTE53_DNS_BIND must be a socket address")?,
            );
        }
        if let Some(value) = get("LOCALLYCLOUD_ROUTE53_DNS_TCP_TIMEOUT_SECS") {
            self.dns_tcp_timeout_secs = value
                .to_str()
                .and_then(|value| value.parse().ok())
                .ok_or("LOCALLYCLOUD_ROUTE53_DNS_TCP_TIMEOUT_SECS must be an integer")?;
        }
        if let Some(value) = get("LOCALLYCLOUD_ROUTE53_DNS_MAX_TCP_CONNECTIONS") {
            self.dns_max_tcp_connections = value
                .to_str()
                .and_then(|value| value.parse().ok())
                .ok_or("LOCALLYCLOUD_ROUTE53_DNS_MAX_TCP_CONNECTIONS must be an integer")?;
        }
        self.validate()?;
        Ok(self)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.dns_bind.is_some_and(|bind| !bind.ip().is_loopback()) {
            return Err("route53.dns_bind must use a loopback address".into());
        }
        if !(1..=300).contains(&self.dns_tcp_timeout_secs) {
            return Err("route53.dns_tcp_timeout_secs must be between 1 and 300".into());
        }
        if !(1..=1024).contains(&self.dns_max_tcp_connections) {
            return Err("route53.dns_max_tcp_connections must be between 1 and 1024".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_and_environment_settings_are_resolved_before_listening() {
        let file: Route53Config =
            serde_json::from_str(r#"{"dns_bind":"127.0.0.1:1234","dns_tcp_timeout_secs":7}"#)
                .unwrap();
        let settings = file
            .resolve_with(&|key| match key {
                "LOCALLYCLOUD_ROUTE53_DNS_BIND" => Some("127.0.0.1:0".into()),
                "LOCALLYCLOUD_ROUTE53_DNS_MAX_TCP_CONNECTIONS" => Some("1".into()),
                _ => None,
            })
            .unwrap();
        assert_eq!(settings.dns_bind.unwrap().port(), 0);
        assert_eq!(settings.dns_tcp_timeout_secs, 7);
        assert_eq!(settings.dns_max_tcp_connections, 1);
        for document in [
            r#"{"dns_bind":"0.0.0.0:0"}"#,
            r#"{"dns_tcp_timeout_secs":0}"#,
            r#"{"dns_max_tcp_connections":1025}"#,
        ] {
            assert!(serde_json::from_str::<Route53Config>(document)
                .unwrap()
                .resolve_with(&|_| None)
                .is_err());
        }
        assert!(serde_json::from_str::<Route53Config>(r#"{"dns_bind":null}"#).is_err());
        assert!(Route53Config::default()
            .resolve_with(&|key| (key == "LOCALLYCLOUD_ROUTE53_DNS_BIND").then(|| "".into()))
            .is_err());
    }
}
