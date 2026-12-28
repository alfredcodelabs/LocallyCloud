//! Read-only managed cache policies shared by distribution validation and discovery.
use http::{header, HeaderMap, HeaderName, HeaderValue, Uri};

use super::{
    error, xml_response, CloudFrontHandler, Method, Response, ServiceRequest, ViewerCountries, NS,
};

const COLLECTION: &str = "/2020-05-31/cache-policy";
const LIST_PAGE_SIZE: usize = 100;
pub(super) const NOT_FOUND: &str = "NoSuchCachePolicy";
const MAX_RETAINED_CACHE_KEY_BYTES: usize = 8 * 1024;
const VIEWER_COUNTRY: HeaderName = HeaderName::from_static("cloudfront-viewer-country");

// https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html
pub(super) const CACHING_DISABLED_ID: &str = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad";
pub(super) const CACHING_OPTIMIZED_ID: &str = "658327ea-f89d-4fab-a63d-7e88639e58f6";
pub(super) const CACHING_UNCOMPRESSED_ID: &str = "b2884449-e4de-46a7-ac36-70bc7f1ddd6d";
pub(super) const MEDIA_PACKAGE_ID: &str = "08627262-05a9-4f76-9ded-b50ca2e3a84f";
pub(super) const ORIGIN_CACHE_CONTROL_ID: &str = "83da9c7e-98b4-4e11-a168-04f0df8e2c65";
pub(super) const ORIGIN_CACHE_CONTROL_QUERY_ID: &str = "4cc15a8a-d715-48a4-82b8-cc0b614638fe";

enum Selection {
    None,
    All,
    Allowlist(&'static [&'static str]),
}

pub(super) struct ManagedCachePolicy {
    id: &'static str,
    name: &'static str,
    pub(super) min_ttl: u64,
    pub(super) default_ttl: u64,
    pub(super) max_ttl: u64,
    headers: &'static [&'static str],
    query_strings: Selection,
    cookies: Selection,
    gzip: bool,
    brotli: bool,
    amplify_only: bool,
}

const ORIGIN_CACHE_CONTROL_HEADERS: &[&str] = &[
    "x-method-override",
    "origin",
    "host",
    "x-http-method",
    "x-http-method-override",
];

const ORIGIN_CACHE_CONTROL: ManagedCachePolicy = ManagedCachePolicy {
    id: ORIGIN_CACHE_CONTROL_ID,
    name: "UseOriginCacheControlHeaders",
    min_ttl: 0,
    default_ttl: 0,
    max_ttl: 31_536_000,
    headers: ORIGIN_CACHE_CONTROL_HEADERS,
    query_strings: Selection::None,
    cookies: Selection::All,
    gzip: true,
    brotli: true,
    amplify_only: false,
};

const AMPLIFY_DYNAMIC_HEADERS: &[&str] = &[
    "Authorization",
    "Accept",
    "CloudFront-Viewer-Country",
    "Host",
];

const AMPLIFY_DYNAMIC_V2_HEADERS: &[&str] = &[
    "Authorization",
    "RSC",
    "Accept",
    "CloudFront-Viewer-Country",
    "X-Amplify-Dpl",
    "Host",
];

// Sorted by policy ID for pagination. Amplify settings from AWS ListCachePolicies.
const POLICIES: &[ManagedCachePolicy] = &[
    ManagedCachePolicy {
        id: MEDIA_PACKAGE_ID,
        name: "Managed-Elemental-MediaPackage",
        min_ttl: 0,
        default_ttl: 86_400,
        max_ttl: 31_536_000,
        headers: &["origin"],
        query_strings: Selection::Allowlist(&["aws.manifestfilter", "start", "end", "m"]),
        cookies: Selection::None,
        gzip: true,
        brotli: false,
        amplify_only: false,
    },
    ManagedCachePolicy::amplify(
        "17322e93-4707-445a-93bc-6c8c16621822",
        "Managed-Amplify-DefaultNoCookies-V2",
        AMPLIFY_DYNAMIC_V2_HEADERS,
        Selection::Allowlist(&["__dpl"]),
        Selection::All,
    ),
    ManagedCachePolicy::amplify(
        "1b1c9610-973a-4fb9-9932-a6c274840887",
        "Managed-Amplify-Default-V2",
        AMPLIFY_DYNAMIC_V2_HEADERS,
        Selection::All,
        Selection::All,
    ),
    ManagedCachePolicy::amplify(
        "1c6db51a-a33f-469a-8245-dae26771f530",
        "Managed-Amplify-ImageOptimization",
        &["Authorization", "Accept", "Host"],
        Selection::None,
        Selection::All,
    ),
    ManagedCachePolicy {
        min_ttl: 2,
        default_ttl: 2,
        max_ttl: 600,
        ..ManagedCachePolicy::amplify(
            "2e54312d-136d-493c-8eb9-b001f22f67d2",
            "Managed-Amplify",
            &["Authorization", "CloudFront-Viewer-Country", "Host"],
            Selection::All,
            Selection::All,
        )
    },
    ManagedCachePolicy {
        id: CACHING_DISABLED_ID,
        name: "Managed-CachingDisabled",
        min_ttl: 0,
        default_ttl: 0,
        max_ttl: 0,
        headers: &[],
        query_strings: Selection::None,
        cookies: Selection::None,
        gzip: false,
        brotli: false,
        amplify_only: false,
    },
    ManagedCachePolicy::amplify(
        "4c02794c-7c81-4ba1-8b5d-e05fb0f95ed8",
        "Managed-Amplify-StaticContent-V2",
        &[
            "Authorization",
            "RSC",
            "CloudFront-Viewer-Country",
            "X-Amplify-Dpl",
            "Host",
        ],
        Selection::Allowlist(&["__dpl"]),
        Selection::Allowlist(&["dpl"]),
    ),
    ManagedCachePolicy {
        id: ORIGIN_CACHE_CONTROL_QUERY_ID,
        name: "UseOriginCacheControlHeaders-QueryStrings",
        query_strings: Selection::All,
        ..ORIGIN_CACHE_CONTROL
    },
    ManagedCachePolicy::amplify(
        "4d1d2f1d-3a71-49ad-9e08-7ea5d843a556",
        "Managed-Amplify-Default",
        AMPLIFY_DYNAMIC_HEADERS,
        Selection::All,
        Selection::All,
    ),
    ManagedCachePolicy {
        id: CACHING_OPTIMIZED_ID,
        name: "Managed-CachingOptimized",
        min_ttl: 1,
        default_ttl: 86_400,
        max_ttl: 31_536_000,
        headers: &[],
        query_strings: Selection::None,
        cookies: Selection::None,
        gzip: true,
        brotli: true,
        amplify_only: false,
    },
    ManagedCachePolicy::amplify(
        "766eb028-1aff-4eb2-a5a4-2674e1538f26",
        "Managed-Amplify-ImageOptimization-V2",
        AMPLIFY_DYNAMIC_V2_HEADERS,
        Selection::Allowlist(&["__dpl"]),
        Selection::All,
    ),
    ManagedCachePolicy::amplify(
        "7e5fad67-ee98-4ad0-b05a-394999eefc1a",
        "Managed-Amplify-StaticContent",
        &["Authorization", "Host"],
        Selection::None,
        Selection::None,
    ),
    ORIGIN_CACHE_CONTROL,
    ManagedCachePolicy::amplify(
        "a6bad946-36c3-4c33-aa98-362c74a7fb13",
        "Managed-Amplify-DefaultNoCookies",
        AMPLIFY_DYNAMIC_HEADERS,
        Selection::None,
        Selection::All,
    ),
    ManagedCachePolicy {
        id: CACHING_UNCOMPRESSED_ID,
        name: "Managed-CachingOptimizedForUncompressedObjects",
        min_ttl: 1,
        default_ttl: 86_400,
        max_ttl: 31_536_000,
        headers: &[],
        query_strings: Selection::None,
        cookies: Selection::None,
        gzip: false,
        brotli: false,
        amplify_only: false,
    },
];

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct CacheKey {
    pub(super) uri: Uri,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl CacheKey {
    pub(super) fn new(
        mut path: String,
        viewer: &ServiceRequest,
        policy: Option<&ManagedCachePolicy>,
        viewer_countries: &ViewerCountries,
    ) -> Result<Self, http::uri::InvalidUri> {
        let mut headers = Vec::new();
        if let Some(policy) = policy {
            policy.query_strings.append(&mut path, viewer.uri.query());
            for name in policy.headers {
                if name.eq_ignore_ascii_case(VIEWER_COUNTRY.as_str()) {
                    if let Some(country) = viewer_countries.resolve(viewer) {
                        headers.push((VIEWER_COUNTRY, country.clone()));
                    }
                    continue;
                }
                let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
                    continue;
                };
                headers.extend(
                    viewer
                        .headers
                        .get_all(&name)
                        .iter()
                        .take(if name == header::HOST { 1 } else { usize::MAX })
                        .map(|value| {
                            let mut value = value.clone();
                            if name == header::AUTHORIZATION {
                                value.set_sensitive(true);
                            }
                            (name.clone(), value)
                        }),
                );
            }
            if policy.forwards_cookies() {
                if let Some(cookies) = canonical_cookies(&viewer.headers, &policy.cookies) {
                    headers.push((header::COOKIE, cookies));
                }
            }
            if let Some(encoding) = policy.accept_encoding(&viewer.headers) {
                headers.push((header::ACCEPT_ENCODING, encoding));
            }
        }
        Ok(Self {
            uri: Uri::try_from(path)?,
            headers,
        })
    }

    pub(super) fn origin_headers(
        &self,
        viewer_headers: &HeaderMap,
        policy: Option<&ManagedCachePolicy>,
    ) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in &self.headers {
            headers.append(name, value.clone());
        }
        if policy.is_some_and(|policy| policy.gzip || policy.brotli)
            && viewer_headers.contains_key(header::ACCEPT_ENCODING)
            && !headers.contains_key(header::ACCEPT_ENCODING)
        {
            headers.insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
        }
        headers
    }

    pub(super) fn is_retainable(&self) -> bool {
        let uri_bytes = self
            .uri
            .path_and_query()
            .map_or(0, |target| target.as_str().len());
        let header_bytes = self
            .headers
            .iter()
            .map(|(_, value)| std::mem::size_of::<(HeaderName, HeaderValue)>() + value.len())
            .sum::<usize>();
        uri_bytes + header_bytes <= MAX_RETAINED_CACHE_KEY_BYTES
    }

    pub(super) fn matches_invalidation(&self, pattern: &str) -> bool {
        let target = self
            .uri
            .path_and_query()
            .map_or("/", |value| value.as_str());
        match pattern.strip_suffix('*') {
            Some(prefix) => target.starts_with(prefix),
            None => target == pattern,
        }
    }
}

impl Selection {
    fn append(&self, path: &mut String, query: Option<&str>) {
        let Some(query) = query else { return };
        match self {
            Self::None => {}
            Self::All => {
                path.push('?');
                path.push_str(query);
            }
            Self::Allowlist(names) => {
                let mut separator = '?';
                for pair in query.split('&') {
                    let name = pair.split_once('=').map_or(pair, |(name, _)| name);
                    if names.contains(&name) {
                        path.push(separator);
                        path.push_str(pair);
                        separator = '&';
                    }
                }
            }
        }
    }

    fn includes(&self, name: &str) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::Allowlist(names) => names.contains(&name),
        }
    }

    fn xml(&self, behavior: &str, collection: &str) -> String {
        match self {
            Self::None => format!("<{behavior}>none</{behavior}>"),
            Self::All => format!("<{behavior}>all</{behavior}>"),
            Self::Allowlist(names) => selection_xml(behavior, collection, names.iter().copied()),
        }
    }
}

fn canonical_cookies(headers: &HeaderMap, selection: &Selection) -> Option<HeaderValue> {
    let mut cookies = Vec::new();
    for header in headers.get_all(header::COOKIE) {
        for pair in header.to_str().ok()?.split(';').map(str::trim) {
            let (name, value) = pair.split_once('=')?;
            let octets = value
                .strip_prefix('"')
                .and_then(|quoted| quoted.strip_suffix('"'))
                .unwrap_or(value);
            if HeaderName::from_bytes(name.as_bytes()).is_err()
                || !octets.bytes().all(|byte| matches!(byte, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
            {
                return None;
            }
            if !name.starts_with('$') && selection.includes(name) {
                cookies.push((name, pair));
            }
        }
    }
    if cookies.is_empty() {
        return None;
    }
    cookies.sort_by_key(|&(name, _)| name);
    let mut header = HeaderValue::from_str(
        &cookies
            .into_iter()
            .map(|(_, pair)| pair)
            .collect::<Vec<_>>()
            .join("; "),
    )
    .ok()?;
    header.set_sensitive(true);
    Some(header)
}

fn accepts_encoding(value: &str, encoding: &str) -> bool {
    let mut parts = value.split(';').map(str::trim);
    parts
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case(encoding))
        && parts.all(|parameter| {
            parameter.split_once('=').is_some_and(|(name, value)| {
                name.trim().eq_ignore_ascii_case("q")
                    && value
                        .trim()
                        .parse::<f32>()
                        .is_ok_and(|quality| quality > 0.0 && quality <= 1.0)
            })
        })
}

fn selection_xml<'a>(
    behavior: &str,
    collection: &str,
    names: impl ExactSizeIterator<Item = &'a str>,
) -> String {
    let quantity = names.len();
    if quantity == 0 {
        return format!("<{behavior}>none</{behavior}>");
    }
    let items: String = names.map(|name| format!("<Name>{name}</Name>")).collect();
    format!("<{behavior}>whitelist</{behavior}><{collection}><Quantity>{quantity}</Quantity><Items>{items}</Items></{collection}>")
}

pub(super) fn managed(id: &str) -> Option<&'static ManagedCachePolicy> {
    POLICIES.iter().find(|policy| policy.id == id)
}

impl ManagedCachePolicy {
    const fn amplify(
        id: &'static str,
        name: &'static str,
        headers: &'static [&'static str],
        cookies: Selection,
        query_strings: Selection,
    ) -> Self {
        Self {
            id,
            name,
            min_ttl: 0,
            default_ttl: 0,
            max_ttl: 31_536_000,
            headers,
            cookies,
            query_strings,
            gzip: true,
            brotli: true,
            amplify_only: true,
        }
    }

    pub(super) fn forwards_host(&self) -> bool {
        self.headers
            .iter()
            .any(|name| name.eq_ignore_ascii_case(header::HOST.as_str()))
    }

    pub(super) fn forwards_cookies(&self) -> bool {
        !matches!(self.cookies, Selection::None)
    }

    pub(super) fn requires_amplify(&self) -> bool {
        self.amplify_only
    }

    fn accept_encoding(&self, headers: &HeaderMap) -> Option<HeaderValue> {
        if !self.gzip && !self.brotli {
            return None;
        }
        let accepts = |encoding| {
            headers
                .get_all(header::ACCEPT_ENCODING)
                .iter()
                .filter_map(|header| header.to_str().ok())
                .flat_map(|header| header.split(','))
                .any(|value| accepts_encoding(value, encoding))
        };
        let gzip = self.gzip && accepts("gzip");
        let brotli = self.brotli && accepts("br");
        match (brotli, gzip) {
            (true, true) => Some(HeaderValue::from_static("br,gzip")),
            (true, false) => Some(HeaderValue::from_static("br")),
            (false, true) => Some(HeaderValue::from_static("gzip")),
            (false, false) => None,
        }
    }

    fn config_xml(&self) -> String {
        let Self {
            name,
            min_ttl,
            default_ttl,
            max_ttl,
            gzip,
            brotli,
            ..
        } = self;
        let headers = selection_xml("HeaderBehavior", "Headers", self.headers.iter().copied());
        let query = self
            .query_strings
            .xml("QueryStringBehavior", "QueryStrings");
        let cookies = self.cookies.xml("CookieBehavior", "Cookies");
        format!(
            "<CachePolicyConfig xmlns=\"{NS}\"><Name>{name}</Name>\
             <DefaultTTL>{default_ttl}</DefaultTTL><MaxTTL>{max_ttl}</MaxTTL><MinTTL>{min_ttl}</MinTTL>\
             <ParametersInCacheKeyAndForwardedToOrigin>\
             <EnableAcceptEncodingGzip>{gzip}</EnableAcceptEncodingGzip>\
             <EnableAcceptEncodingBrotli>{brotli}</EnableAcceptEncodingBrotli>\
             <HeadersConfig>{headers}</HeadersConfig>\
             <CookiesConfig>{cookies}</CookiesConfig>\
             <QueryStringsConfig>{query}</QueryStringsConfig>\
             </ParametersInCacheKeyAndForwardedToOrigin></CachePolicyConfig>"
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
