//! Read-only managed cache policies shared by distribution validation and discovery.
use super::{error, xml_response, CloudFrontHandler, Method, Response, ServiceRequest, NS};

const COLLECTION: &str = "/2020-05-31/cache-policy";
const LIST_PAGE_SIZE: usize = 100;
pub(super) const NOT_FOUND: &str = "NoSuchCachePolicy";

// https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html
pub(super) const CACHING_DISABLED_ID: &str = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad";
pub(super) const CACHING_OPTIMIZED_ID: &str = "658327ea-f89d-4fab-a63d-7e88639e58f6";
pub(super) const CACHING_UNCOMPRESSED_ID: &str = "b2884449-e4de-46a7-ac36-70bc7f1ddd6d";

pub(super) struct ManagedCachePolicy {
    id: &'static str,
    name: &'static str,
    pub(super) min_ttl: u64,
    pub(super) default_ttl: u64,
    pub(super) max_ttl: u64,
    compression_formats: bool,
}

const POLICIES: &[ManagedCachePolicy] = &[
    ManagedCachePolicy {
        id: CACHING_DISABLED_ID,
        name: "Managed-CachingDisabled",
        min_ttl: 0,
        default_ttl: 0,
        max_ttl: 0,
        compression_formats: false,
    },
    ManagedCachePolicy {
        id: CACHING_OPTIMIZED_ID,
        name: "Managed-CachingOptimized",
        min_ttl: 1,
        default_ttl: 86_400,
        max_ttl: 31_536_000,
        compression_formats: true,
    },
    ManagedCachePolicy {
        id: CACHING_UNCOMPRESSED_ID,
        name: "Managed-CachingOptimizedForUncompressedObjects",
        min_ttl: 1,
        default_ttl: 86_400,
        max_ttl: 31_536_000,
        compression_formats: false,
    },
];

pub(super) fn managed(id: &str) -> Option<&'static ManagedCachePolicy> {
    POLICIES.iter().find(|policy| policy.id == id)
}

impl ManagedCachePolicy {
    fn config_xml(&self) -> String {
        let Self {
            name,
            min_ttl,
            default_ttl,
            max_ttl,
            compression_formats,
            ..
        } = self;
        format!(
            "<CachePolicyConfig xmlns=\"{NS}\"><Name>{name}</Name>+            <DefaultTTL>{default_ttl}</DefaultTTL><MaxTTL>{max_ttl}</MaxTTL><MinTTL>{min_ttl}</MinTTL>+            <ParametersInCacheKeyAndForwardedToOrigin>+            <EnableAcceptEncodingGzip>{compression_formats}</EnableAcceptEncodingGzip>+            <EnableAcceptEncodingBrotli>{compression_formats}</EnableAcceptEncodingBrotli>+            <HeadersConfig><HeaderBehavior>none</HeaderBehavior></HeadersConfig>+            <CookiesConfig><CookieBehavior>none</CookieBehavior></CookiesConfig>+            <QueryStringsConfig><QueryStringBehavior>none</QueryStringBehavior></QueryStringsConfig>+            </ParametersInCacheKeyAndForwardedToOrigin></CachePolicyConfig>"
        )
    }

    fn policy_xml(&self) -> String {
        format!(
            "<CachePolicy xmlns=\"{NS}\"><Id>{}</Id><LastModifiedTime>2020-05-31T00:00:00Z</LastModifiedTime>{}</CachePolicy>",
            self.id, self.config_xml()
        )
    }
}

impl CloudFrontHandler {
    pub(super) fn cache_policy(&self, request: &ServiceRequest, path: &str) -> Option<Response> {
        let suffix = path.strip_prefix(COLLECTION)?;
        if !suffix.is_empty() && !suffix.starts_with('/') {
            return None;
        }
        if request.method != Method::GET {
            return Some(error("InvalidArgument", 400));
        }
        if suffix.is_empty() {
            return Some(self.list_cache_policies(request));
        }
        let suffix = suffix.strip_prefix('/')?;
        let (id, config_only) = suffix
            .strip_suffix("/config")
            .map_or((suffix, false), |id| (id, true));
        let action = if config_only {
            "cloudfront:GetCachePolicyConfig"
        } else {
            "cloudfront:GetCachePolicy"
        };
        let Some(policy) = managed(id) else {
            return Some(error(NOT_FOUND, 404));
        };
        if !self.authorize_control_plane(
            request,
            action,
            format!(
                "arn:aws:cloudfront::{}:cache-policy/{id}",
                request.account_id
            ),
        ) {
            return Some(error("AccessDenied", 403));
        }
        let xml = if config_only {
            policy.config_xml()
        } else {
            policy.policy_xml()
        };
        Some(xml_response(200, &xml, Some(id), None, None))
    }

    fn list_cache_policies(&self, request: &ServiceRequest) -> Response {
        if !self.authorize_control_plane(request, "cloudfront:ListCachePolicies", "*".into()) {
            return error("AccessDenied", 403);
        }
        let mut marker = None;
        let mut max_items = None;
        let mut kind = None;
        for part in request
            .uri
            .query()
            .unwrap_or_default()
            .split('&')
            .filter(|part| !part.is_empty())
        {
            match part.split_once('=') {
                Some(("Marker", value))
                    if marker.is_none() && (value.is_empty() || managed(value).is_some()) =>
                {
                    marker = Some(value)
                }
                Some(("MaxItems", value)) if max_items.is_none() => {
                    max_items = value.parse::<usize>().ok().filter(|limit| *limit > 0);
                    if max_items.is_none() {
                        return error("InvalidArgument", 400);
                    }
                }
                Some(("Type", value @ ("managed" | "custom"))) if kind.is_none() => {
                    kind = Some(value)
                }
                _ => return error("InvalidArgument", 400),
            }
        }
        let marker = marker.unwrap_or_default();
        let max_items = max_items.unwrap_or(LIST_PAGE_SIZE);
        let mut policies = POLICIES
            .iter()
            .filter(|policy| kind != Some("custom") && policy.id > marker)
            .peekable();
        let page: Vec<_> = policies.by_ref().take(max_items).collect();
        let truncated = policies.peek().is_some();
        let next = page
            .last()
            .filter(|_| truncated)
            .map(|policy| format!("<NextMarker>{}</NextMarker>", policy.id))
            .unwrap_or_default();
        let items = page
            .iter()
            .map(|policy| {
                format!(
                    "<CachePolicySummary><Type>managed</Type>{}</CachePolicySummary>",
                    policy.policy_xml()
                )
            })
            .collect::<String>();
        let quantity = page.len();
        let xml = format!("<CachePolicyList xmlns=\"{NS}\"><Marker>{marker}</Marker>{next}<MaxItems>{max_items}</MaxItems><IsTruncated>{truncated}</IsTruncated><Quantity>{quantity}</Quantity><Items>{items}</Items></CachePolicyList>");
        xml_response(200, &xml, None, None, None)
    }
}
