//! IAM context derived from Core's verified connection metadata.
use std::collections::BTreeMap;
use std::net::IpAddr;

use http::{HeaderMap, HeaderValue};

use crate::handler::ServiceRequest;

const TRUSTED_PEER_IP: &str = "x-locallycloud-trusted-peer-ip";
const SSM_FORWARDING: &str = "x-locallycloud-ssm-forward-access";

#[derive(Clone, Copy)]
pub(super) struct SsmForwarding {
    source_ip: Option<IpAddr>,
}

impl SsmForwarding {
    pub(super) fn from_request(request: &ServiceRequest) -> Self {
        let external = request
            .headers
            .get("x-locallycloud-verified-external-sigv4")
            .is_some_and(|value| value == "1");
        let source_ip = if external {
            peer_ip(&request.headers)
        } else {
            None
        };
        Self { source_ip }
    }

    pub(super) fn attach(self, headers: &mut HeaderMap) {
        headers.insert(SSM_FORWARDING, HeaderValue::from_static("1"));
        if let Some(value) = self
            .source_ip
            .and_then(|ip| HeaderValue::from_str(&ip.to_string()).ok())
        {
            headers.insert(TRUSTED_PEER_IP, value);
        }
    }
}

pub(super) fn strip_ssm_forwarding(headers: &mut HeaderMap) {
    headers.remove(SSM_FORWARDING);
}

fn peer_ip(headers: &HeaderMap) -> Option<IpAddr> {
    headers.get(TRUSTED_PEER_IP)?.to_str().ok()?.parse().ok()
}

/// Core strips client-supplied values for these reserved headers before native dispatch.
/// Generic internal calls have no network context. The typed SSM forwarding path carries
/// the public caller's attested source IP and its own forwarding identity.
pub fn verified_request_context(request: &ServiceRequest) -> BTreeMap<String, Vec<String>> {
    let mut context =
        BTreeMap::from([("aws:requestedregion".into(), vec![request.region.clone()])]);
    if request
        .headers
        .get("x-locallycloud-verified-internal-scope")
        .is_some_and(|value| value == "1")
    {
        if request
            .headers
            .get(SSM_FORWARDING)
            .is_some_and(|value| value == "1")
        {
            const SSM_PRINCIPAL: &str = "ssm.amazonaws.com";
            for key in ["aws:calledvia", "aws:calledviafirst", "aws:calledvialast"] {
                context.insert(key.into(), vec![SSM_PRINCIPAL.into()]);
            }
            context.insert("aws:viaawsservice".into(), vec!["true".into()]);
            if let Some(ip) = peer_ip(&request.headers) {
                context.insert("aws:sourceip".into(), vec![ip.to_string()]);
            }
        }
        return context;
    }
    if let Some(transport) = request
        .headers
        .get("x-locallycloud-verified-secure-transport")
        .and_then(|value| value.to_str().ok())
        .filter(|value| matches!(*value, "true" | "false"))
    {
        context.insert("aws:securetransport".into(), vec![transport.into()]);
    }
    if let Some(ip) = peer_ip(&request.headers) {
        context.insert("aws:sourceip".into(), vec![ip.to_string()]);
    }
    context
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> ServiceRequest {
        ServiceRequest {
            method: http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: http::HeaderMap::new(),
            body: bytes::Bytes::new(),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "request-context".into(),
        }
    }

    #[test]
    fn network_context_uses_valid_attested_values_and_ignores_forwarding_claims() {
        let mut request = request();
        request
            .headers
            .insert("x-forwarded-proto", "https".parse().unwrap());
        request
            .headers
            .insert("x-forwarded-for", "198.51.100.1".parse().unwrap());
        request
            .headers
            .insert("forwarded", "for=198.51.100.1;proto=https".parse().unwrap());
        assert_eq!(verified_request_context(&request).len(), 1);
        request.headers.insert(
            "x-locallycloud-verified-secure-transport",
            "false".parse().unwrap(),
        );
        request.headers.insert(
            "x-locallycloud-trusted-peer-ip",
            "127.0.0.1".parse().unwrap(),
        );
        let context = verified_request_context(&request);
        assert_eq!(context["aws:securetransport"], ["false"]);
        assert_eq!(context["aws:sourceip"], ["127.0.0.1"]);
        request.headers.insert(
            "x-locallycloud-verified-secure-transport",
            "true".parse().unwrap(),
        );
        request.headers.insert(
            "x-locallycloud-trusted-peer-ip",
            "2001:db8::1".parse().unwrap(),
        );
        let context = verified_request_context(&request);
        assert_eq!(context["aws:securetransport"], ["true"]);
        assert_eq!(context["aws:sourceip"], ["2001:db8::1"]);
        request.headers.insert(
            "x-locallycloud-verified-internal-scope",
            "1".parse().unwrap(),
        );
        assert_eq!(verified_request_context(&request).len(), 1);
    }

    #[test]
    fn only_attested_ssm_forwarding_carries_the_public_source() {
        let mut public = request();
        public
            .headers
            .insert(TRUSTED_PEER_IP, "192.0.2.10".parse().unwrap());
        public.headers.insert(SSM_FORWARDING, "1".parse().unwrap());
        assert!(!verified_request_context(&public).contains_key("aws:viaawsservice"));
        assert!(SsmForwarding::from_request(&public).source_ip.is_none());

        public.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            "1".parse().unwrap(),
        );
        let mut internal = request();
        internal.headers.insert(
            "x-locallycloud-verified-internal-scope",
            "1".parse().unwrap(),
        );
        SsmForwarding::from_request(&public).attach(&mut internal.headers);
        let context = verified_request_context(&internal);
        assert_eq!(context["aws:sourceip"], ["192.0.2.10"]);
        assert_eq!(context["aws:calledvia"], ["ssm.amazonaws.com"]);
        assert_eq!(context["aws:viaawsservice"], ["true"]);
        strip_ssm_forwarding(&mut internal.headers);
        assert_eq!(verified_request_context(&internal).len(), 1);
    }

    #[test]
    fn malformed_reserved_context_is_omitted() {
        let mut request = request();
        request.headers.insert(
            "x-locallycloud-verified-secure-transport",
            "TRUE".parse().unwrap(),
        );
        request.headers.insert(
            "x-locallycloud-trusted-peer-ip",
            "127.0.0.1:4566".parse().unwrap(),
        );
        assert_eq!(verified_request_context(&request).len(), 1);
    }
}
