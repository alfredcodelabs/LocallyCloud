//! Viewer country overrides for local CloudFront requests.
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use http::HeaderValue;
use locallycloud_core::{handler::ServiceRequest, integration::request_context::verified_peer_ip};
use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CloudFrontConfig {
    viewer_countries: BTreeMap<IpAddr, String>,
}

#[derive(Clone, Default)]
pub struct ViewerCountries(Arc<BTreeMap<IpAddr, HeaderValue>>);

impl CloudFrontConfig {
    pub fn resolve(self) -> Result<ViewerCountries, &'static str> {
        let mut countries = BTreeMap::new();
        for (ip, country) in self.viewer_countries {
            if country.len() != 2 || !country.bytes().all(|byte| byte.is_ascii_uppercase()) {
                return Err(
                    "cloudfront.viewer_countries values must be two uppercase ASCII letters",
                );
            }
            let value = HeaderValue::from_str(&country)
                .map_err(|_| "cloudfront.viewer_countries contains an invalid country code")?;
            if countries.insert(ip.to_canonical(), value).is_some() {
                return Err("cloudfront.viewer_countries contains duplicate normalized addresses");
            }
        }
        Ok(ViewerCountries(Arc::new(countries)))
    }
}

impl ViewerCountries {
    pub(super) fn resolve(&self, viewer: &ServiceRequest) -> Option<&HeaderValue> {
        if self.0.is_empty() {
            return None;
        }
        self.0.get(&verified_peer_ip(viewer)?.to_canonical())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_rejects_invalid_codes_and_ambiguous_mapped_addresses() {
        for json in [
            r#"{"viewer_countries":{"127.0.0.1":"us"}}"#,
            r#"{"viewer_countries":{"127.0.0.1":"USA"}}"#,
            r#"{"viewer_countries":{"127.0.0.1":"US","::ffff:127.0.0.1":"GB"}}"#,
        ] {
            let config: CloudFrontConfig = serde_json::from_str(json).unwrap();
            assert!(config.resolve().is_err());
        }
        assert!(serde_json::from_str::<CloudFrontConfig>(
            r#"{"viewer_countries":{"127.0.0.0/8":"US"}}"#,
        )
        .is_err());
    }
}
